"""SQLite audit trail.

Tables
------
cases          one row per case_id (idempotent upsert), latest decision + payloads + review state
review_events  append-only log of every review_status change (who/what/when is never overwritten)

Re-running ingestion for a case_id updates the row in place. If the decision,
extracted data and rule results are byte-identical to what is stored, the
human review state is preserved; if anything changed, the review state is
reset (AUTO_APPROVED or PENDING) because the earlier human decision no longer
covers the new evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from pathlib import Path
from typing import Iterator

from pydantic import BaseModel, ConfigDict

from compliance_pipeline.schemas import AuditDecision, AuditReport, CaseBundle, RuleResult

DEFAULT_DB_PATH = "compliance_audit.db"
DB_ENV_VARS = ("COMPLIANCE_DB_PATH", "COMPLIANCE_DB")  # first set wins; COMPLIANCE_DB is a legacy alias


def default_db_path() -> str:
    """DB path from the environment, else ``compliance_audit.db`` in the working directory."""
    return next((os.environ[v] for v in DB_ENV_VARS if os.environ.get(v)), DEFAULT_DB_PATH)


class ReviewStatus(StrEnum):
    PENDING = "PENDING"
    AUTO_APPROVED = "AUTO_APPROVED"
    HUMAN_APPROVED = "HUMAN_APPROVED"
    HUMAN_REJECTED = "HUMAN_REJECTED"


HUMAN_STATUSES = {ReviewStatus.HUMAN_APPROVED, ReviewStatus.HUMAN_REJECTED}
# Allowed human transitions. Human decisions are final; an auto-approval may be overturned on spot-check.
TRANSITIONS: dict[ReviewStatus, set[ReviewStatus]] = {
    ReviewStatus.PENDING: {ReviewStatus.HUMAN_APPROVED, ReviewStatus.HUMAN_REJECTED},
    ReviewStatus.AUTO_APPROVED: {ReviewStatus.HUMAN_REJECTED},
    ReviewStatus.HUMAN_APPROVED: set(),
    ReviewStatus.HUMAN_REJECTED: set(),
}


class CaseNotFound(KeyError):
    pass


class InvalidReviewTransition(ValueError):
    """The requested review is not allowed from the case's current review_status."""


class ReviewValidationError(InvalidReviewTransition):
    """The review request itself is malformed (blank note, non-human status)."""


class StoredCase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str
    profile: str
    decision: AuditDecision
    extracted: CaseBundle
    rules: list[RuleResult]
    reasons: list[str]
    review_status: ReviewStatus
    reviewer_note: str | None
    content_hash: str
    created_at: datetime
    updated_at: datetime


class ReviewEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: int
    case_id: str
    from_status: ReviewStatus | None
    to_status: ReviewStatus
    note: str | None
    actor: str
    created_at: datetime


SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_id        TEXT PRIMARY KEY,
    profile        TEXT NOT NULL,
    decision       TEXT NOT NULL CHECK (decision IN ('APPROVED','NEEDS_REVIEW','REJECTED')),
    extracted_json TEXT NOT NULL,
    rules_json     TEXT NOT NULL,
    reasons_json   TEXT NOT NULL DEFAULT '[]',
    review_status  TEXT NOT NULL CHECK (review_status IN ('PENDING','AUTO_APPROVED','HUMAN_APPROVED','HUMAN_REJECTED')),
    reviewer_note  TEXT,
    content_hash   TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_cases_decision ON cases(decision);
CREATE INDEX IF NOT EXISTS ix_cases_review_status ON cases(review_status);
CREATE TABLE IF NOT EXISTS review_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    from_status TEXT,
    to_status   TEXT NOT NULL,
    note        TEXT,
    actor       TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events_case ON review_events(case_id);
"""


def _now(after: str | None = None) -> str:
    """UTC timestamp, strictly later than ``after`` (coarse clocks, e.g. on Windows, can repeat)."""
    now = datetime.now(timezone.utc)
    if after is not None:
        prev = datetime.fromisoformat(after)
        if now <= prev:
            now = prev + timedelta(microseconds=1)
    return now.isoformat(timespec="microseconds")


def _dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def initial_review_status(decision: AuditDecision) -> ReviewStatus:
    return ReviewStatus.AUTO_APPROVED if decision is AuditDecision.APPROVED else ReviewStatus.PENDING


class ComplianceStore:
    """Thin repository over sqlite3. Use ``":memory:"`` or a tmp path in tests."""

    def __init__(self, path: str | Path | None = None):
        self.path = str(path or default_db_path())
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)

    # -- lifecycle --------------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "ComplianceStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._conn:  # commits on success, rolls back on exception
            yield self._conn

    # -- writes ----------------------------------------------------------------

    def save_report(self, report: AuditReport, bundle: CaseBundle) -> StoredCase:
        """Insert or update the case row for ``report.case_id`` (idempotent)."""
        if bundle.case_id != report.case_id:
            raise ValueError(f"bundle {bundle.case_id} does not match report {report.case_id}")
        extracted_json = bundle.model_dump_json()
        rules_json = _dumps([r.model_dump(mode="json") for r in report.rule_results])
        reasons_json = _dumps(report.reasons)
        # Hash the evidence, not where it was read from: re-running the same files from
        # another working directory must count as an identical re-run.
        portable = _dumps(bundle.model_dump(mode="json", exclude={"documents": {"__all__": {"source_path"}}}))
        content_hash = hashlib.sha256(
            "\x1f".join([report.decision.value, report.profile_id, portable, rules_json]).encode("utf-8")
        ).hexdigest()
        now = _now()
        with self._tx() as c:
            row = c.execute("SELECT content_hash, review_status, updated_at FROM cases WHERE case_id = ?",
                            (report.case_id,)).fetchone()
            if row is None:
                status = initial_review_status(report.decision)
                c.execute(
                    "INSERT INTO cases (case_id, profile, decision, extracted_json, rules_json, reasons_json,"
                    " review_status, reviewer_note, content_hash, created_at, updated_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (report.case_id, report.profile_id, report.decision.value, extracted_json, rules_json,
                     reasons_json, status.value, None, content_hash, now, now),
                )
                self._log(c, report.case_id, None, status, "initial decision", "system", now)
            elif row["content_hash"] == content_hash:
                pass  # identical re-run: nothing to change, human review preserved
            else:
                old = ReviewStatus(row["review_status"])
                status = initial_review_status(report.decision)
                now = _now(after=row["updated_at"])
                c.execute(
                    "UPDATE cases SET profile=?, decision=?, extracted_json=?, rules_json=?, reasons_json=?,"
                    " review_status=?, reviewer_note=NULL, content_hash=?, updated_at=? WHERE case_id=?",
                    (report.profile_id, report.decision.value, extracted_json, rules_json, reasons_json,
                     status.value, content_hash, now, report.case_id),
                )
                self._log(c, report.case_id, old, status, "re-evaluated with changed evidence", "system", now)
        return self.get_case(report.case_id)

    def submit_human_review(self, case_id: str, status: ReviewStatus | str, note: str | None = None,
                            reviewer: str = "human") -> StoredCase:
        new = ReviewStatus(status)
        if new not in HUMAN_STATUSES:
            raise ReviewValidationError(f"human review must be one of {sorted(s.value for s in HUMAN_STATUSES)}")
        note = (note or "").strip()
        if not note:
            raise ReviewValidationError("a reviewer note is required for the audit trail")
        with self._tx() as c:
            row = c.execute("SELECT review_status, updated_at FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if row is None:
                raise CaseNotFound(case_id)
            old = ReviewStatus(row["review_status"])
            if new not in TRANSITIONS[old]:
                raise InvalidReviewTransition(f"{case_id}: cannot move from {old.value} to {new.value}")
            now = _now(after=row["updated_at"])
            c.execute("UPDATE cases SET review_status=?, reviewer_note=?, updated_at=? WHERE case_id=?",
                      (new.value, note, now, case_id))
            self._log(c, case_id, old, new, note, reviewer, now)
        return self.get_case(case_id)

    @staticmethod
    def _log(c, case_id, old, new, note, actor, at) -> None:
        c.execute("INSERT INTO review_events (case_id, from_status, to_status, note, actor, created_at)"
                  " VALUES (?,?,?,?,?,?)", (case_id, old.value if old else None, new.value, note, actor, at))

    # -- reads -----------------------------------------------------------------

    @staticmethod
    def _row_to_case(row: sqlite3.Row) -> StoredCase:
        return StoredCase(
            case_id=row["case_id"], profile=row["profile"], decision=AuditDecision(row["decision"]),
            extracted=CaseBundle.model_validate_json(row["extracted_json"]),
            rules=[RuleResult.model_validate(r) for r in json.loads(row["rules_json"])],
            reasons=json.loads(row["reasons_json"]), review_status=ReviewStatus(row["review_status"]),
            reviewer_note=row["reviewer_note"], content_hash=row["content_hash"],
            created_at=datetime.fromisoformat(row["created_at"]), updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    def get_case(self, case_id: str) -> StoredCase:
        row = self._conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise CaseNotFound(case_id)
        return self._row_to_case(row)

    def list_cases(self, decision: AuditDecision | str | None = None,
                   review_status: ReviewStatus | str | None = None,
                   profile: str | None = None) -> list[StoredCase]:
        sql, params = "SELECT * FROM cases WHERE 1=1", []
        if profile is not None:
            sql += " AND profile = ?"
            params.append(profile)
        if decision is not None:
            sql += " AND decision = ?"
            params.append(AuditDecision(decision).value)
        if review_status is not None:
            sql += " AND review_status = ?"
            params.append(ReviewStatus(review_status).value)
        sql += " ORDER BY created_at, case_id"
        return [self._row_to_case(r) for r in self._conn.execute(sql, params).fetchall()]

    def review_history(self, case_id: str) -> list[ReviewEvent]:
        rows = self._conn.execute("SELECT * FROM review_events WHERE case_id = ? ORDER BY id", (case_id,)).fetchall()
        return [ReviewEvent(**dict(r)) for r in rows]

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
