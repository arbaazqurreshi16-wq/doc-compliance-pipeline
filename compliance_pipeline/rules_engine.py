"""Deterministic rule engine and decision logic.

Every check is pure Python over already-extracted, typed fields: no model
calls, no guessing. Each check returns ``RuleResult``s whose ``evidence``
points at the exact document, field, normalized value and verbatim source
quote that drove the outcome.

Decision policy (``decide``):
  * any FAIL with severity HARD     -> REJECTED
  * else any FAIL with WARNING      -> NEEDS_REVIEW
  * else                            -> APPROVED
INFO-severity failures are recorded but never change the decision.
"""

from __future__ import annotations

import operator
import re
import unicodedata
from datetime import date
from pathlib import Path
from typing import Any

from compliance_pipeline.profiles import load_profile
from compliance_pipeline.schemas import (
    AuditDecision,
    AuditReport,
    CaseBundle,
    ComplianceProfile,
    CrossDocumentRule,
    DocumentRecord,
    Evidence,
    ExpiryRule,
    ExtractedField,
    FieldRef,
    RuleResult,
    RuleStatus,
    Severity,
    ThresholdRule,
)

ProfileLike = ComplianceProfile | dict[str, Any] | str | Path | None


# ------------------------------------------------------------------ helpers


def resolve_profile(profile: ProfileLike, bundle: CaseBundle) -> ComplianceProfile:
    """Accept a ComplianceProfile, a raw dict (e.g. parsed JSON), a profile id/path, or None."""
    if profile is None:
        resolved = load_profile(bundle.profile_id)
    elif isinstance(profile, ComplianceProfile):
        resolved = profile
    elif isinstance(profile, dict):
        resolved = ComplianceProfile.model_validate(profile)
    else:
        resolved = load_profile(profile)
    if resolved.profile_id != bundle.profile_id:
        raise ValueError(f"case {bundle.case_id} targets profile {bundle.profile_id!r}, got {resolved.profile_id!r}")
    return resolved


def normalize_text(value: Any) -> str:
    """Case-, accent-, punctuation- and whitespace-insensitive form used by equals_normalized."""
    s = unicodedata.normalize("NFKD", str(value))
    s = "".join(c for c in s if not unicodedata.combining(c)).casefold()
    return re.sub(r"[^0-9a-z]+", " ", s).strip()


def _ev(doc: DocumentRecord | None, field: ExtractedField | None = None, *, field_name: str | None = None,
        value: Any = None) -> Evidence:
    return Evidence(
        doc_id=doc.doc_id if doc else None,
        field=field.name if field else field_name,
        value=field.value if field else value,
        source_quote=field.source_quote if field else None,
    )


def _fmt(v: Any) -> str:
    if isinstance(v, float):
        return f"{v:,.2f}"
    return str(v)


def _lookup(bundle: CaseBundle, ref: FieldRef) -> tuple[list[DocumentRecord], list[tuple[DocumentRecord, ExtractedField]]]:
    docs = bundle.documents_of_type(ref.doc_type)
    found = [(d, f) for d in docs if (f := d.get(ref.field)) is not None and f.value is not None]
    return docs, found


# ------------------------------------------------------------------ (a) completeness


def check_required_documents(bundle: CaseBundle, profile: ComplianceProfile) -> list[RuleResult]:
    results: list[RuleResult] = []
    present = sorted(bundle.doc_types)
    for spec in profile.required_documents:
        docs = bundle.documents_of_type(spec.doc_type)
        rule_id = f"DOC-REQ:{spec.doc_type}"
        if not docs:
            if spec.mandatory:
                results.append(RuleResult(
                    rule_id=rule_id, check="completeness", severity=Severity.HARD, status=RuleStatus.FAIL,
                    message=f"Mandatory document missing: {spec.doc_type}",
                    evidence=[Evidence(field="doc_types_present", value=", ".join(present) or "(none)")],
                ))
            else:
                results.append(RuleResult(
                    rule_id=rule_id, check="completeness", severity=Severity.INFO, status=RuleStatus.NOT_EVALUATED,
                    message=f"Optional document not supplied: {spec.doc_type}",
                ))
            continue
        results.append(RuleResult(
            rule_id=rule_id, check="completeness", severity=Severity.HARD if spec.mandatory else Severity.INFO,
            status=RuleStatus.PASS, message=f"{spec.doc_type} present",
            evidence=[Evidence(doc_id=d.doc_id, field="sha256", value=d.sha256) for d in docs],
        ))
        # A document that is present but unreadable/incomplete cannot be verified -> human review.
        for d in docs:
            missing = [f for f in spec.required_fields if d.get(f) is None or d.get(f).value is None]
            status = RuleStatus.FAIL if missing else RuleStatus.PASS
            results.append(RuleResult(
                rule_id=f"FIELD-REQ:{d.doc_id}", check="required_field", severity=Severity.WARNING, status=status,
                message=(f"{spec.doc_type}: required fields not extracted: {', '.join(missing)}" if missing
                         else f"{spec.doc_type}: all required fields extracted"),
                evidence=[_ev(d, field_name=f) for f in missing],
            ))
    for d in bundle.documents:
        if profile.document_spec(d.doc_type) is None:
            results.append(RuleResult(
                rule_id=f"DOC-UNKNOWN:{d.doc_id}", check="completeness", severity=Severity.INFO,
                status=RuleStatus.FAIL, message=f"Document type {d.doc_type!r} is not part of profile {profile.profile_id}",
                evidence=[_ev(d, field_name="doc_type", value=d.doc_type)],
            ))
    return results


# ------------------------------------------------------------------ (b) expiry


def check_expiry(bundle: CaseBundle, profile: ComplianceProfile) -> list[RuleResult]:
    return [r for rule in profile.expiry_rules for r in _check_one_expiry(bundle, rule)]


def _check_one_expiry(bundle: CaseBundle, rule: ExpiryRule) -> list[RuleResult]:
    docs, found = _lookup(bundle, FieldRef(doc_type=rule.doc_type, field=rule.field))
    if not docs:
        return [RuleResult(rule_id=rule.rule_id, check="expiry", severity=rule.severity,
                           status=RuleStatus.NOT_EVALUATED,
                           message=f"{rule.doc_type} not supplied; expiry not evaluated (see completeness check)")]
    if not found:
        return [RuleResult(rule_id=rule.rule_id, check="expiry", severity=Severity.WARNING, status=RuleStatus.FAIL,
                           message=f"{rule.doc_type}.{rule.field} could not be extracted; expiry cannot be verified",
                           evidence=[_ev(d, field_name=rule.field) for d in docs])]
    out = []
    for doc, f in found:
        expiry: date = f.value  # typed by schema
        days_left = (expiry - bundle.as_of).days
        ev = [_ev(doc, f), Evidence(field="as_of", value=bundle.as_of), Evidence(field="days_remaining", value=float(days_left))]
        if days_left < rule.min_days_valid:
            state = "expired" if days_left < 0 else "expires too soon"
            out.append(RuleResult(
                rule_id=rule.rule_id, check="expiry", severity=rule.severity, status=RuleStatus.FAIL, evidence=ev,
                message=(f"{rule.doc_type} {state}: {rule.field}={expiry.isoformat()} is {days_left} days from "
                         f"{bundle.as_of.isoformat()}; policy requires at least {rule.min_days_valid} days"),
            ))
        elif rule.warn_within_days is not None and days_left < rule.warn_within_days:
            out.append(RuleResult(
                rule_id=rule.rule_id, check="expiry", severity=Severity.WARNING, status=RuleStatus.FAIL, evidence=ev,
                message=(f"{rule.doc_type} valid but expiring soon: {expiry.isoformat()} ({days_left} days; "
                         f"warning window {rule.warn_within_days} days)"),
            ))
        else:
            out.append(RuleResult(
                rule_id=rule.rule_id, check="expiry", severity=rule.severity, status=RuleStatus.PASS, evidence=ev,
                message=f"{rule.doc_type} valid until {expiry.isoformat()} ({days_left} days remaining)",
            ))
    return out


# ------------------------------------------------------------------ (c) cross-document & thresholds


def compare(comparator: str, left: Any, right: Any, tolerance: float) -> tuple[bool, str]:
    """Return (ok, human-readable detail). Pure and deterministic."""
    match comparator:
        case "equals":
            return left == right, f"{_fmt(left)!r} vs {_fmt(right)!r}"
        case "equals_normalized":
            a, b = normalize_text(left), normalize_text(right)
            return a == b, f"{a!r} vs {b!r} (normalized)"
        case "date_within_days":
            diff = abs((left - right).days)
            return diff <= tolerance, f"{left.isoformat()} vs {right.isoformat()}: {diff} days apart (tolerance {tolerance:g})"
        case "amount_within_pct":
            base = max(abs(left), abs(right))
            pct = 0.0 if base == 0 else abs(left - right) / base * 100
            return pct <= tolerance + 1e-9, f"{_fmt(left)} vs {_fmt(right)}: {pct:.2f}% apart (tolerance {tolerance:g}%)"
        case "amount_within_abs":
            diff = abs(left - right)
            return diff <= tolerance + 1e-9, f"{_fmt(left)} vs {_fmt(right)}: differ by {_fmt(diff)} (tolerance {_fmt(tolerance)})"
    raise ValueError(f"unknown comparator {comparator!r}")


def check_cross_documents(bundle: CaseBundle, profile: ComplianceProfile) -> list[RuleResult]:
    return [r for rule in profile.cross_document_rules for r in _check_one_cross(bundle, rule)]


def _check_one_cross(bundle: CaseBundle, rule: CrossDocumentRule) -> list[RuleResult]:
    l_docs, left = _lookup(bundle, rule.left)
    r_docs, right = _lookup(bundle, rule.right)
    label = f"{rule.left.doc_type}.{rule.left.field} vs {rule.right.doc_type}.{rule.right.field}"
    if not l_docs or not r_docs:
        return [RuleResult(rule_id=rule.rule_id, check="cross_document", severity=rule.severity,
                           status=RuleStatus.NOT_EVALUATED, message=f"{label}: a document is not supplied")]
    if not left or not right:
        side = rule.left if not left else rule.right
        docs = l_docs if not left else r_docs
        return [RuleResult(rule_id=rule.rule_id, check="cross_document", severity=Severity.WARNING,
                           status=RuleStatus.FAIL,
                           message=f"{label}: {side.doc_type}.{side.field} could not be extracted; cannot cross-check",
                           evidence=[_ev(d, field_name=side.field) for d in docs])]
    out = []
    for ld, lf in left:
        for rd, rf in right:
            ok, detail = compare(rule.comparator, lf.value, rf.value, rule.tolerance)
            desc = rule.description or label
            out.append(RuleResult(
                rule_id=rule.rule_id, check="cross_document", severity=rule.severity,
                status=RuleStatus.PASS if ok else RuleStatus.FAIL,
                message=f"{'Consistent' if ok else 'Mismatch'}: {desc} [{detail}]",
                evidence=[_ev(ld, lf), _ev(rd, rf)],
            ))
    return out


_OPS = {">=": operator.ge, "<=": operator.le, ">": operator.gt, "<": operator.lt, "==": operator.eq}


def check_thresholds(bundle: CaseBundle, profile: ComplianceProfile) -> list[RuleResult]:
    out: list[RuleResult] = []
    for rule in profile.threshold_rules:
        out.extend(_check_one_threshold(bundle, rule))
    return out


def _check_one_threshold(bundle: CaseBundle, rule: ThresholdRule) -> list[RuleResult]:
    docs, found = _lookup(bundle, rule.target)
    t = f"{rule.target.doc_type}.{rule.target.field}"
    if not docs:
        return [RuleResult(rule_id=rule.rule_id, check="threshold", severity=rule.severity,
                           status=RuleStatus.NOT_EVALUATED, message=f"{t}: document not supplied")]
    if not found:
        return [RuleResult(rule_id=rule.rule_id, check="threshold", severity=Severity.WARNING, status=RuleStatus.FAIL,
                           message=f"{t} could not be extracted; threshold cannot be verified",
                           evidence=[_ev(d, field_name=rule.target.field) for d in docs])]
    out = []
    for doc, f in found:
        ok = _OPS[rule.op](f.value, rule.value)
        out.append(RuleResult(
            rule_id=rule.rule_id, check="threshold", severity=rule.severity,
            status=RuleStatus.PASS if ok else RuleStatus.FAIL,
            message=f"{'Within' if ok else 'Violates'} limit: {rule.description or t} [{_fmt(f.value)} {rule.op} {_fmt(rule.value)}]",
            evidence=[_ev(doc, f)],
        ))
    return out


# ------------------------------------------------------------------ (d) confidence


def critical_fields(profile: ComplianceProfile) -> dict[str, set[str]]:
    """Fields whose confidence matters: required fields plus every field a rule reads."""
    crit: dict[str, set[str]] = {d.doc_type: set(d.required_fields) for d in profile.required_documents}
    for r in profile.expiry_rules:
        crit[r.doc_type].add(r.field)
    for r in profile.cross_document_rules:
        crit[r.left.doc_type].add(r.left.field)
        crit[r.right.doc_type].add(r.right.field)
    for r in profile.threshold_rules:
        crit[r.target.doc_type].add(r.target.field)
    return crit


def check_confidence(bundle: CaseBundle, profile: ComplianceProfile, threshold: float | None = None) -> list[RuleResult]:
    threshold = profile.min_field_confidence if threshold is None else threshold
    crit = critical_fields(profile)
    out = []
    for doc in bundle.documents:
        names = crit.get(doc.doc_type)
        if not names:
            continue
        low = [f for n in sorted(names) if (f := doc.get(n)) is not None and f.confidence < threshold]
        out.append(RuleResult(
            rule_id=f"CONF:{doc.doc_id}", check="confidence", severity=Severity.WARNING,
            status=RuleStatus.FAIL if low else RuleStatus.PASS,
            message=(f"Low extraction confidence in {doc.doc_type}: "
                     + ", ".join(f"{f.name}={f.confidence:.2f}" for f in low) + f" (threshold {threshold:.2f})"
                     if low else f"{doc.doc_type}: critical fields at or above confidence {threshold:.2f}"),
            evidence=[_ev(doc, f) for f in low],
        ))
    return out


# ------------------------------------------------------------------ decision


CHECKS = (check_required_documents, check_expiry, check_cross_documents, check_thresholds, check_confidence)


def run_rules(bundle: CaseBundle, profile: ProfileLike = None) -> list[RuleResult]:
    p = resolve_profile(profile, bundle)
    return [r for check in CHECKS for r in check(bundle, p)]


def decide(results: list[RuleResult]) -> tuple[AuditDecision, list[str]]:
    hard = [r for r in results if r.is_hard_failure]
    warn = [r for r in results if r.is_warning]
    if hard:
        return AuditDecision.REJECTED, [f"[{r.rule_id}] {r.message}" for r in hard + warn]
    if warn:
        return AuditDecision.NEEDS_REVIEW, [f"[{r.rule_id}] {r.message}" for r in warn]
    return AuditDecision.APPROVED, ["All rules passed with high-confidence extraction"]


def evaluate_case(bundle: CaseBundle, profile: ProfileLike = None) -> AuditReport:
    """Run every deterministic check and compute the final AuditDecision."""
    p = resolve_profile(profile, bundle)
    results = run_rules(bundle, p)
    decision, reasons = decide(results)
    return AuditReport(
        case_id=bundle.case_id, profile_id=p.profile_id, profile_version=p.version, as_of=bundle.as_of,
        decision=decision, rule_results=results, reasons=reasons,
    )
