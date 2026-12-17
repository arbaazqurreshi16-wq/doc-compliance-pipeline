"""FastAPI service over the pipeline and the SQLite audit trail.

No ``from __future__ import annotations`` here: FastAPI must see the real
(locally defined) dependency types at route-definition time.

    uv run compliance-pipeline serve --port 8020 --db compliance_audit.db

Configuration (arguments to ``create_app`` win over environment variables):
  COMPLIANCE_DB_PATH     SQLite path (default ``compliance_audit.db``; ``COMPLIANCE_DB`` is a legacy alias)
  COMPLIANCE_CASE_ROOTS  os.pathsep-separated folders that ``case_dir`` may point into
                         (default: the bundled fixtures folder). Paths outside are refused.
"""


import os
import re
import tempfile
from collections.abc import Iterator
from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from compliance_pipeline import __version__
from compliance_pipeline.extractor import ExtractorUnavailable, get_extractor
from compliance_pipeline.ingest import FIXTURES_DIR, MANIFEST
from compliance_pipeline.io_utils import write_json, write_text
from compliance_pipeline.pipeline import run_case
from compliance_pipeline.profiles import available_profiles
from compliance_pipeline.schemas import AuditDecision, AuditReport, CaseBundle, RuleResult
from compliance_pipeline.store import (
    CaseNotFound,
    ComplianceStore,
    InvalidReviewTransition,
    ReviewEvent,
    ReviewStatus,
    ReviewValidationError,
    default_db_path,
)

_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,120}$")


# ------------------------------------------------------------------ request / response models


class InlineDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    file: str = Field(description="File name incl. extension, e.g. passport.txt (no folders).")
    content: str = Field(description="Document text (UTF-8). JSON documents as a JSON string.")
    doc_type: str | None = None

    @field_validator("file")
    @classmethod
    def _plain_name(cls, v: str) -> str:
        if not _SAFE_NAME.match(v) or v == MANIFEST or ".." in v:
            raise ValueError("file must be a plain file name without folders")
        return v


class InlineCase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    profile_id: str
    as_of: date
    description: str = ""
    documents: list[InlineDocument] = Field(min_length=1)


class EvaluateRequest(BaseModel):
    """Exactly one of ``case_dir`` (a folder on the server) or ``case`` (inline documents)."""

    model_config = ConfigDict(extra="forbid")
    case_dir: str | None = Field(default=None, description="Absolute, or relative to the fixtures folder.")
    case: InlineCase | None = None
    extractor: str = "offline"

    @model_validator(mode="after")
    def _exactly_one(self):
        if (self.case_dir is None) == (self.case is None):
            raise ValueError("provide exactly one of case_dir or case")
        return self


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["HUMAN_APPROVED", "HUMAN_REJECTED"]
    note: str = Field(min_length=1)
    reviewer: str = "api"

    @field_validator("note")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("note must not be blank")
        return v.strip()


class CaseSummary(BaseModel):
    case_id: str
    profile: str
    decision: AuditDecision
    review_status: ReviewStatus
    reviewer_note: str | None
    reasons: list[str]
    created_at: datetime
    updated_at: datetime


class CaseDetail(CaseSummary):
    extracted: CaseBundle
    rules: list[RuleResult]
    review_events: list[ReviewEvent]


class Health(BaseModel):
    status: Literal["ok"]
    version: str
    profiles: list[str]
    db_path: str
    case_count: int


# ------------------------------------------------------------------ app factory


def create_app(db_path: str | Path | None = None, case_roots: list[str | Path] | None = None) -> FastAPI:
    db = str(db_path or default_db_path())
    if case_roots is None:
        env_roots = os.environ.get("COMPLIANCE_CASE_ROOTS")
        case_roots = env_roots.split(os.pathsep) if env_roots else [FIXTURES_DIR]
    roots = [Path(r).resolve() for r in case_roots]

    ComplianceStore(db).close()  # create schema eagerly so /health works on a fresh DB

    app = FastAPI(
        title="doc-compliance-pipeline",
        version=__version__,
        description="Document intake & compliance validation: deterministic rules, auditable decisions, human review.",
    )
    app.state.db_path = db
    app.state.case_roots = roots

    def get_store() -> Iterator[ComplianceStore]:
        # One connection per request: sqlite3 connections must not cross threads.
        store = ComplianceStore(db)
        try:
            yield store
        finally:
            store.close()

    StoreDep = Annotated[ComplianceStore, Depends(get_store)]

    def summary(c) -> CaseSummary:
        return CaseSummary(**c.model_dump(include=set(CaseSummary.model_fields)))

    def resolve_case_dir(raw: str) -> Path:
        p = Path(raw)
        candidate = (p if p.is_absolute() else roots[0] / p).resolve()
        if not any(candidate == r or candidate.is_relative_to(r) for r in roots):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "case_dir is outside the allowed case roots")
        if not (candidate / MANIFEST).is_file():
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"no {MANIFEST} found in case_dir")
        return candidate

    @app.get("/health", response_model=Health, tags=["meta"])
    def health(store: StoreDep) -> Health:
        return Health(status="ok", version=__version__, profiles=available_profiles(), db_path=db,
                      case_count=store.count())

    @app.get("/cases", response_model=list[CaseSummary], tags=["cases"])
    def list_cases(
        store: StoreDep,
        profile: str | None = None,
        decision: AuditDecision | None = None,
        review_status: ReviewStatus | None = None,
    ) -> list[CaseSummary]:
        return [summary(c) for c in store.list_cases(decision=decision, review_status=review_status, profile=profile)]

    @app.get("/cases/{case_id}", response_model=CaseDetail, tags=["cases"])
    def get_case(case_id: str, store: StoreDep) -> CaseDetail:
        try:
            c = store.get_case(case_id)
        except CaseNotFound:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"case {case_id!r} not found") from None
        return CaseDetail(**summary(c).model_dump(), extracted=c.extracted, rules=c.rules,
                          review_events=store.review_history(case_id))

    @app.post("/cases/evaluate", response_model=AuditReport, tags=["cases"])
    def evaluate(req: EvaluateRequest, store: StoreDep) -> AuditReport:
        try:
            extractor = get_extractor(req.extractor)
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
        if req.case is not None and req.case.profile_id not in available_profiles():
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"unknown profile {req.case.profile_id!r}")
        try:
            if req.case_dir is not None:
                _, report = run_case(resolve_case_dir(req.case_dir), extractor=extractor, store=store)
            else:
                with tempfile.TemporaryDirectory(prefix="case-") as tmp:
                    case_dir = Path(tmp)
                    for d in req.case.documents:
                        write_text(case_dir / d.file, d.content)
                    write_json(case_dir / MANIFEST, {
                        "case_id": req.case.case_id, "profile_id": req.case.profile_id,
                        "as_of": req.case.as_of.isoformat(), "description": req.case.description,
                        "documents": [{"file": d.file, "doc_type": d.doc_type} for d in req.case.documents],
                    })
                    _, report = run_case(case_dir, extractor=extractor, store=store)
        except ExtractorUnavailable as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
        except FileNotFoundError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
        return report

    @app.post("/cases/{case_id}/review", response_model=CaseDetail, tags=["review"])
    def review(case_id: str, req: ReviewRequest, store: StoreDep) -> CaseDetail:
        try:
            store.submit_human_review(case_id, req.status, req.note, reviewer=req.reviewer)
        except CaseNotFound:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"case {case_id!r} not found") from None
        except ReviewValidationError as exc:
            raise HTTPException(422, str(exc)) from None
        except InvalidReviewTransition as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
        return get_case(case_id, store)

    return app


def __getattr__(name: str):
    # Lazy module-level ``app`` for `uvicorn compliance_pipeline.api:app` (reads env at import of the attr).
    if name == "app":
        return create_app()
    raise AttributeError(name)
