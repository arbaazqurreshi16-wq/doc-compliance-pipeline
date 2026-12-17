"""Offline evaluation harness: benchmark the pipeline against labelled fixture cases.

    uv run compliance-pipeline eval --output eval_report.md

Each case folder's ``case.json`` carries ``expected_decision``. The harness runs
extraction + rules for every case and reports:

* overall decision accuracy
* per-decision precision / recall (+ confusion matrix)
* hard-reject recall        - share of truly REJECTED cases the pipeline rejected
* false-approval count      - non-APPROVED cases the pipeline auto-approved (the costly error)
* human-review escalation   - share of cases routed to NEEDS_REVIEW, and share needing any human touch
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field

from compliance_pipeline import __version__
from compliance_pipeline.extractor import BaseExtractor
from compliance_pipeline.ingest import FIXTURES_DIR, discover_cases, load_manifest
from compliance_pipeline.io_utils import write_text
from compliance_pipeline.pipeline import run_case
from compliance_pipeline.schemas import AuditDecision

DECISIONS = [AuditDecision.APPROVED, AuditDecision.NEEDS_REVIEW, AuditDecision.REJECTED]


class CaseOutcome(BaseModel):
    case_id: str
    profile_id: str
    case_dir: str
    expected: AuditDecision
    predicted: AuditDecision
    hard_failures: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    @property
    def correct(self) -> bool:
        return self.expected is self.predicted


class ClassMetrics(BaseModel):
    support: int  # how many cases truly have this decision
    predicted: int  # how many cases the pipeline gave this decision
    true_positives: int
    precision: float | None  # None when nothing was predicted for this class
    recall: float | None  # None when the class has no support


class EvalMetrics(BaseModel):
    total: int
    correct: int
    accuracy: float
    per_decision: dict[AuditDecision, ClassMetrics]
    confusion: dict[AuditDecision, dict[AuditDecision, int]]  # expected -> predicted -> count
    hard_reject_recall: float | None
    false_approvals: int
    escalation_rate: float  # predicted NEEDS_REVIEW / total
    human_touch_rate: float  # predicted != APPROVED / total (everything that lands in a review queue)


class EvalResult(BaseModel):
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    version: str = __version__
    outcomes: list[CaseOutcome]
    metrics: EvalMetrics


def _ratio(num: int, den: int) -> float | None:
    return None if den == 0 else num / den


def compute_metrics(outcomes: list[CaseOutcome]) -> EvalMetrics:
    """Pure function of (expected, predicted) pairs."""
    total = len(outcomes)
    if total == 0:
        raise ValueError("no cases to evaluate")
    confusion = {e: {p: 0 for p in DECISIONS} for e in DECISIONS}
    for o in outcomes:
        confusion[o.expected][o.predicted] += 1
    per: dict[AuditDecision, ClassMetrics] = {}
    for d in DECISIONS:
        tp = confusion[d][d]
        support = sum(confusion[d].values())
        predicted = sum(confusion[e][d] for e in DECISIONS)
        per[d] = ClassMetrics(support=support, predicted=predicted, true_positives=tp,
                              precision=_ratio(tp, predicted), recall=_ratio(tp, support))
    correct = sum(confusion[d][d] for d in DECISIONS)
    predicted_review = per[AuditDecision.NEEDS_REVIEW].predicted
    return EvalMetrics(
        total=total, correct=correct, accuracy=correct / total, per_decision=per, confusion=confusion,
        hard_reject_recall=per[AuditDecision.REJECTED].recall,
        false_approvals=sum(confusion[e][AuditDecision.APPROVED] for e in DECISIONS if e is not AuditDecision.APPROVED),
        escalation_rate=predicted_review / total,
        human_touch_rate=(total - per[AuditDecision.APPROVED].predicted) / total,
    )


def run_eval(root: str | Path = FIXTURES_DIR, extractor: BaseExtractor | None = None) -> EvalResult:
    cases = discover_cases(root)
    outcomes: list[CaseOutcome] = []
    for case_dir in cases:
        manifest = load_manifest(case_dir)
        if manifest.expected_decision is None:
            continue  # unlabelled case: nothing to score against
        _, report = run_case(case_dir, extractor=extractor)
        outcomes.append(CaseOutcome(
            case_id=report.case_id, profile_id=report.profile_id,
            case_dir=case_dir.relative_to(Path(root).resolve()).as_posix() if case_dir.is_relative_to(Path(root).resolve())
            else case_dir.as_posix(),
            expected=manifest.expected_decision, predicted=report.decision,
            hard_failures=[r.rule_id for r in report.rule_results if r.is_hard_failure],
            warnings=[r.rule_id for r in report.rule_results if r.is_warning],
        ))
    outcomes.sort(key=lambda o: (o.profile_id, o.case_id))
    return EvalResult(outcomes=outcomes, metrics=compute_metrics(outcomes))


def _pct(v: float | None) -> str:
    return "n/a" if v is None else f"{v * 100:.1f}%"


def render_markdown(result: EvalResult) -> str:
    m = result.metrics
    status = "PASS" if m.correct == m.total else "FAIL"
    lines = [
        "# Evaluation report",
        "",
        f"- Generated: {result.generated_at.strftime('%Y-%m-%d %H:%M UTC')} · pipeline v{result.version} · offline extractor",
        f"- Cases: **{m.total}** across {len({o.profile_id for o in result.outcomes})} profiles · result: **{status}**",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Decision accuracy | **{_pct(m.accuracy)}** ({m.correct}/{m.total}) |",
        f"| Hard-reject recall | {_pct(m.hard_reject_recall)} |",
        f"| False approvals (non-APPROVED auto-approved) | {m.false_approvals} |",
        f"| Human-review escalation rate (NEEDS_REVIEW) | {_pct(m.escalation_rate)} |",
        f"| Human-touch rate (any non-APPROVED) | {_pct(m.human_touch_rate)} |",
        "",
        "## Per-decision precision / recall",
        "",
        "| Decision | Support | Predicted | Precision | Recall |",
        "|---|---:|---:|---:|---:|",
    ]
    for d, c in m.per_decision.items():
        lines.append(f"| {d.value} | {c.support} | {c.predicted} | {_pct(c.precision)} | {_pct(c.recall)} |")
    lines += ["", "## Confusion matrix (rows = expected, columns = predicted)", "",
              "| expected \\ predicted | " + " | ".join(d.value for d in DECISIONS) + " |",
              "|---|" + "---:|" * len(DECISIONS)]
    for e in DECISIONS:
        lines.append(f"| {e.value} | " + " | ".join(str(m.confusion[e][p]) for p in DECISIONS) + " |")
    lines += ["", "## Cases", "", "| Case | Profile | Expected | Predicted | ✓ | Triggered rules |", "|---|---|---|---|:-:|---|"]
    for o in result.outcomes:
        rules = ", ".join([*(f"**{r}**" for r in o.hard_failures), *o.warnings]) or "—"
        lines.append(f"| {o.case_id} | {o.profile_id} | {o.expected.value} | {o.predicted.value} | "
                     f"{'✅' if o.correct else '❌'} | {rules} |")
    lines += ["", "Bold rule ids are HARD failures; the rest are WARNING-level.", ""]
    return "\n".join(lines)


def write_report(result: EvalResult, path: str | Path = "eval_report.md") -> Path:
    path = Path(path)
    write_text(path, render_markdown(result))  # explicit UTF-8 inside write_text
    return path


def print_summary(result: EvalResult) -> None:
    m = result.metrics
    print(f"cases={m.total} accuracy={_pct(m.accuracy)} hard_reject_recall={_pct(m.hard_reject_recall)} "
          f"false_approvals={m.false_approvals} escalation_rate={_pct(m.escalation_rate)} "
          f"human_touch_rate={_pct(m.human_touch_rate)}")
    for d, c in m.per_decision.items():
        print(f"  {d.value:<13} support={c.support} predicted={c.predicted} "
              f"precision={_pct(c.precision)} recall={_pct(c.recall)}")
    for o in result.outcomes:
        mark = "ok " if o.correct else "MISS"
        print(f"  [{mark}] {o.case_id:<8} {o.profile_id:<22} expected={o.expected.value:<12} predicted={o.predicted.value}")
