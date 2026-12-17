"""Step 2: deterministic rule engine, decision logic, SQLite audit trail."""

from __future__ import annotations

import copy
import os
import sqlite3
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from compliance_pipeline.ingest import load_manifest
from compliance_pipeline.io_utils import read_json
from compliance_pipeline.pipeline import build_case_bundle, run_case
from compliance_pipeline.profiles import load_profile
from compliance_pipeline.rules_engine import (
    check_confidence,
    check_cross_documents,
    check_expiry,
    check_required_documents,
    compare,
    critical_fields,
    decide,
    evaluate_case,
    normalize_text,
)
from compliance_pipeline.schemas import (
    AuditDecision,
    AuditReport,
    CaseBundle,
    DocumentRecord,
    ExtractedField,
    MediaType,
    RuleResult,
    RuleStatus,
    Severity,
)
from compliance_pipeline.store import (
    CaseNotFound,
    ComplianceStore,
    InvalidReviewTransition,
    ReviewStatus,
)

PKG = Path(__file__).resolve().parents[1] / "compliance_pipeline"
FIXTURES = PKG / "fixtures"
PROFILES = ["relocation_audit", "clinic_vendor_intake"]
ALL_CASES = sorted(FIXTURES.glob("*/*/case.json"))
SHA = "a" * 64


def bundle_of(profile: str, case: str) -> CaseBundle:
    return build_case_bundle(FIXTURES / profile / case)


def failed(report: AuditReport, check: str | None = None) -> list[RuleResult]:
    return [r for r in report.rule_results if r.status is RuleStatus.FAIL and (check is None or r.check == check)]


def with_field(bundle: CaseBundle, doc_type: str, name: str, **changes) -> CaseBundle:
    """Return a deep copy of ``bundle`` with one extracted field modified."""
    b = bundle.model_copy(deep=True)
    doc = b.documents_of_type(doc_type)[0]
    f = doc.fields[name]
    doc.fields[name] = ExtractedField(**{**f.model_dump(), **changes})
    return b


def without_doc(bundle: CaseBundle, doc_type: str) -> CaseBundle:
    return bundle.model_copy(update={"documents": [d for d in bundle.documents if d.doc_type != doc_type]}, deep=True)


# ------------------------------------------------------------------ fixtures end-to-end


@pytest.mark.parametrize("manifest", ALL_CASES, ids=lambda p: f"{p.parent.parent.name}/{p.parent.name}")
def test_fixture_decision_matches_expected(manifest):
    case_dir = manifest.parent
    report = evaluate_case(build_case_bundle(case_dir))
    assert report.decision is load_manifest(case_dir).expected_decision, report.reasons


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("case", ["clean_a", "clean_b"])
def test_clean_cases_approved_with_no_failures(profile, case):
    report = evaluate_case(bundle_of(profile, case))
    assert report.decision is AuditDecision.APPROVED
    assert failed(report) == []
    assert report.profile_version == "1.0.0" and report.as_of == date(2027, 1, 15)


def test_relocation_expired_missing_rejected_with_evidence():
    report = evaluate_case(bundle_of("relocation_audit", "expired_missing"))
    assert report.decision is AuditDecision.REJECTED
    hard = {r.rule_id: r for r in report.rule_results if r.is_hard_failure}
    assert set(hard) == {"DOC-REQ:lease_agreement", "REL-EXP-001"}
    exp = hard["REL-EXP-001"]
    assert exp.evidence[0].doc_id == "REL-003:passport.txt"
    assert exp.evidence[0].source_quote == "Date of Expiry: 2027-03-10"
    assert exp.evidence[0].value == "2027-03-10"
    assert {e.field: e.value for e in exp.evidence[1:]} == {"as_of": "2027-01-15", "days_remaining": 54.0}
    assert "lease_agreement" not in hard["DOC-REQ:lease_agreement"].evidence[0].value


def test_clinic_expired_missing_rejected():
    report = evaluate_case(bundle_of("clinic_vendor_intake", "expired_missing"))
    assert report.decision is AuditDecision.REJECTED
    assert {r.rule_id for r in report.rule_results if r.is_hard_failure} == {"DOC-REQ:hipaa_baa", "CVI-EXP-002"}
    assert any("expired" in reason and "CVI-EXP-002" in reason for reason in report.reasons)


def test_relocation_cross_doc_mismatch_needs_review():
    report = evaluate_case(bundle_of("relocation_audit", "cross_doc_mismatch"))
    assert report.decision is AuditDecision.NEEDS_REVIEW
    fails = {r.rule_id: r for r in failed(report)}
    assert set(fails) == {"REL-X-002", "REL-X-003"}
    x3 = fails["REL-X-003"]
    assert "103 days apart" in x3.message
    assert [e.source_quote for e in x3.evidence] == ["Lease Start: 2027-05-15", "Start Date: 2027-02-01"]
    assert [e.value for e in fails["REL-X-002"].evidence] == ["May Chen", "Mei Lin Chen"]


def test_clinic_cross_doc_mismatch_needs_review():
    report = evaluate_case(bundle_of("clinic_vendor_intake", "cross_doc_mismatch"))
    assert report.decision is AuditDecision.NEEDS_REVIEW
    fails = {r.rule_id: r for r in failed(report)}
    assert set(fails) == {"CVI-X-002", "CVI-X-004"}
    assert "50.00% apart" in fails["CVI-X-004"].message
    assert [e.source_quote for e in fails["CVI-X-004"].evidence] == ["Coverage: $1,000,000", "Each Occurrence: $2,000,000"]


# ------------------------------------------------------------------ (a) completeness


def test_missing_optional_document_does_not_block():
    b = bundle_of("clinic_vendor_intake", "clean_a")
    b = without_doc(b, "intake_email")
    report = evaluate_case(b)
    assert report.decision is AuditDecision.APPROVED
    opt = next(r for r in report.rule_results if r.rule_id == "DOC-REQ:intake_email")
    assert opt.status is RuleStatus.NOT_EVALUATED
    x4 = next(r for r in report.rule_results if r.rule_id == "CVI-X-004")
    assert x4.status is RuleStatus.NOT_EVALUATED


@pytest.mark.parametrize("doc_type", ["passport", "offer_letter", "lease_agreement", "expense_claim"])
def test_each_mandatory_relocation_doc_is_required(doc_type):
    report = evaluate_case(without_doc(bundle_of("relocation_audit", "clean_a"), doc_type))
    assert report.decision is AuditDecision.REJECTED
    assert any(r.rule_id == f"DOC-REQ:{doc_type}" and r.is_hard_failure for r in report.rule_results)


def test_present_but_unreadable_document_needs_review():
    b = bundle_of("relocation_audit", "clean_a").model_copy(deep=True)
    lease = b.documents_of_type("lease_agreement")[0]
    lease.fields = {}  # e.g. a scanned PDF the offline extractor could not read
    report = evaluate_case(b)
    assert report.decision is AuditDecision.NEEDS_REVIEW
    rule_ids = {r.rule_id for r in failed(report)}
    assert "FIELD-REQ:REL-001:lease_agreement.txt" in rule_ids
    assert "REL-X-003" in rule_ids  # cannot cross-check without lease_start


def test_unknown_document_is_informational_only():
    b = bundle_of("relocation_audit", "clean_a")
    extra = DocumentRecord(doc_id="REL-001:junk.txt", case_id="REL-001", doc_type="unknown", source_path="junk.txt",
                           media_type=MediaType.TEXT, sha256=SHA, extractor="offline")
    b = b.model_copy(update={"documents": [*b.documents, extra]})
    results = check_required_documents(b, load_profile("relocation_audit"))
    unk = next(r for r in results if r.rule_id == "DOC-UNKNOWN:REL-001:junk.txt")
    assert unk.severity is Severity.INFO
    assert evaluate_case(b).decision is AuditDecision.APPROVED


# ------------------------------------------------------------------ (b) expiry


@pytest.mark.parametrize(
    ("expiry", "status", "severity"),
    [
        (date(2027, 1, 14), RuleStatus.FAIL, Severity.HARD),   # already expired
        (date(2027, 7, 13), RuleStatus.FAIL, Severity.HARD),   # 179 days < 180
        (date(2027, 7, 14), RuleStatus.FAIL, Severity.WARNING),  # exactly 180: valid, inside 365-day warn window
        (date(2028, 1, 14), RuleStatus.FAIL, Severity.WARNING),  # 364 days
        (date(2028, 1, 15), RuleStatus.PASS, Severity.HARD),   # 365 days: clean
    ],
)
def test_expiry_boundaries(expiry, status, severity):
    b = with_field(bundle_of("relocation_audit", "clean_a"), "passport", "expiry_date",
                   value=expiry, source_quote=f"Date of Expiry: {expiry.isoformat()}")
    [r] = check_expiry(b, load_profile("relocation_audit"))
    assert (r.status, r.severity) == (status, severity)


def test_expiring_soon_is_needs_review_not_rejected():
    b = with_field(bundle_of("relocation_audit", "clean_a"), "passport", "expiry_date",
                   value=date(2027, 10, 1), source_quote="Date of Expiry: 2027-10-01")
    report = evaluate_case(b)
    assert report.decision is AuditDecision.NEEDS_REVIEW
    assert any("expiring soon" in r for r in report.reasons)


def test_insurance_expiry_threshold_uses_profile_days():
    # Clinic insurance must be valid >= 30 days after as_of (2027-01-15).
    b = with_field(bundle_of("clinic_vendor_intake", "clean_a"), "insurance_certificate", "expiry_date",
                   value=date(2027, 2, 1), source_quote="Policy Expiration: 2027-02-01")
    report = evaluate_case(b)
    assert report.decision is AuditDecision.REJECTED
    assert any(r.rule_id == "CVI-EXP-002" and r.is_hard_failure for r in report.rule_results)


# ------------------------------------------------------------------ (c) cross-document & tolerance


def test_normalize_text_ignores_case_accents_and_punctuation():
    assert normalize_text("José  MÜLLER.") == normalize_text("jose muller")
    assert normalize_text("Harbor Point Lab Partners LLC") != normalize_text("Harborpoint Laboratory Partners Inc")


@pytest.mark.parametrize(
    ("comparator", "left", "right", "tol", "ok"),
    [
        ("equals", "A", "A", 0, True),
        ("equals", "A", "a", 0, False),
        ("equals_normalized", "Café Ltd.", "cafe ltd", 0, True),
        ("date_within_days", date(2027, 1, 1), date(2027, 1, 31), 30, True),
        ("date_within_days", date(2027, 1, 1), date(2027, 2, 1), 30, False),
        ("amount_within_pct", 1000.0, 1010.0, 1.0, True),
        ("amount_within_pct", 1000.0, 1011.0, 1.0, False),
        ("amount_within_abs", 4999.50, 5000.00, 0.5, True),
        ("amount_within_abs", 4999.00, 5000.00, 0.5, False),
    ],
)
def test_comparators(comparator, left, right, tol, ok):
    assert compare(comparator, left, right, tol)[0] is ok


def _po_invoice_profile(tolerance: float, comparator: str = "amount_within_pct") -> dict:
    """A purchase-order vs invoice SOP supplied as a plain dict (as from any JSON source)."""
    return {
        "profile_id": "po_invoice", "name": "PO vs Invoice", "version": "0.1",
        "min_field_confidence": 0.85,
        "required_documents": [
            {"doc_type": "purchase_order", "fields": [{"name": "amount", "type": "money"}], "required_fields": ["amount"]},
            {"doc_type": "invoice", "fields": [{"name": "amount", "type": "money"},
                                               {"name": "batch_expiry", "type": "date"}],
             "required_fields": ["amount"]},
        ],
        "expiry_rules": [{"rule_id": "PO-EXP-1", "doc_type": "invoice", "field": "batch_expiry",
                          "min_days_valid": 90, "severity": "HARD"}],
        "cross_document_rules": [{"rule_id": "PO-X-1", "left": {"doc_type": "invoice", "field": "amount"},
                                  "right": {"doc_type": "purchase_order", "field": "amount"},
                                  "comparator": comparator, "tolerance": tolerance, "severity": "WARNING"}],
    }


def _po_bundle(po: float, inv: float, batch_expiry: date = date(2028, 1, 1)) -> CaseBundle:
    def doc(doc_type: str, fields: list[ExtractedField]) -> DocumentRecord:
        return DocumentRecord(doc_id=f"PO-1:{doc_type}.txt", case_id="PO-1", doc_type=doc_type,
                              source_path=f"{doc_type}.txt", media_type=MediaType.TEXT, sha256=SHA,
                              extractor="offline", fields={f.name: f for f in fields})

    money = lambda v: ExtractedField(name="amount", value=v, value_type="money", confidence=0.97,  # noqa: E731
                                     source_quote=f"Total: {v:,.2f}")
    exp = ExtractedField(name="batch_expiry", value=batch_expiry, value_type="date", confidence=0.97,
                         source_quote=f"Batch Expiry: {batch_expiry.isoformat()}")
    return CaseBundle(case_id="PO-1", profile_id="po_invoice", as_of=date(2027, 1, 15),
                      documents=[doc("purchase_order", [money(po)]), doc("invoice", [money(inv), exp])])


@pytest.mark.parametrize(("inv", "decision"), [(10_150.0, AuditDecision.APPROVED), (10_250.0, AuditDecision.NEEDS_REVIEW)])
def test_po_invoice_tolerance_from_dict_profile(inv, decision):
    report = evaluate_case(_po_bundle(10_000.0, inv), _po_invoice_profile(tolerance=2.0))
    assert report.decision is decision


def test_po_invoice_absolute_tolerance_and_batch_expiry():
    profile = _po_invoice_profile(tolerance=25.0, comparator="amount_within_abs")
    assert evaluate_case(_po_bundle(500.0, 520.0), profile).decision is AuditDecision.APPROVED
    assert evaluate_case(_po_bundle(500.0, 530.0), profile).decision is AuditDecision.NEEDS_REVIEW
    expired_batch = evaluate_case(_po_bundle(500.0, 500.0, batch_expiry=date(2027, 3, 1)), profile)
    assert expired_batch.decision is AuditDecision.REJECTED


def test_profile_id_mismatch_is_rejected_loudly():
    with pytest.raises(ValueError, match="targets profile"):
        evaluate_case(bundle_of("relocation_audit", "clean_a"), "clinic_vendor_intake")


def test_threshold_rule_hard_fail():
    b = with_field(bundle_of("relocation_audit", "clean_a"), "expense_claim", "total_claimed",
                   value=30_000.0, source_quote='"total_claimed": "30,000.00"')
    report = evaluate_case(b)
    assert report.decision is AuditDecision.REJECTED
    assert any(r.rule_id == "REL-T-001" and r.is_hard_failure for r in report.rule_results)


def test_low_coverage_threshold_rejected():
    b = with_field(bundle_of("clinic_vendor_intake", "clean_b"), "insurance_certificate", "coverage_amount",
                   value=500_000.0, source_quote="Coverage Limit: USD 500,000.00")
    assert evaluate_case(b).decision is AuditDecision.REJECTED


# ------------------------------------------------------------------ (d) confidence


def test_low_confidence_critical_field_needs_review():
    b = with_field(bundle_of("relocation_audit", "clean_a"), "offer_letter", "start_date", confidence=0.6)
    report = evaluate_case(b)
    assert report.decision is AuditDecision.NEEDS_REVIEW
    [conf] = failed(report, "confidence")
    assert conf.rule_id == "CONF:REL-001:offer_letter.txt"
    assert conf.evidence[0].field == "start_date" and conf.evidence[0].source_quote == "Start Date: 2027-03-01"


def test_low_confidence_non_critical_field_is_ignored():
    # destination_city is neither required nor used by any rule.
    assert "destination_city" not in critical_fields(load_profile("relocation_audit"))["offer_letter"]
    b = with_field(bundle_of("relocation_audit", "clean_a"), "offer_letter", "destination_city", confidence=0.1)
    assert evaluate_case(b).decision is AuditDecision.APPROVED


def test_confidence_threshold_comes_from_profile():
    b = bundle_of("relocation_audit", "clean_a")
    p = load_profile("relocation_audit").model_copy(update={"min_field_confidence": 0.98})
    assert any(r.status is RuleStatus.FAIL for r in check_confidence(b, p))  # text fields are 0.97
    assert evaluate_case(b, p).decision is AuditDecision.NEEDS_REVIEW


def test_hard_failure_beats_warnings():
    b = with_field(bundle_of("relocation_audit", "cross_doc_mismatch"), "passport", "expiry_date",
                   value=date(2026, 12, 1), source_quote="Date of Expiry: 2026-12-01")
    report = evaluate_case(b)
    assert report.decision is AuditDecision.REJECTED
    assert report.reasons[0].startswith("[REL-EXP-001]")  # hard reasons listed first, warnings after
    assert any("REL-X-003" in r for r in report.reasons)


def test_decide_ignores_info_failures():
    info = RuleResult(rule_id="I", check="other", severity=Severity.INFO, status=RuleStatus.FAIL, message="fyi")
    assert decide([info])[0] is AuditDecision.APPROVED


def test_evaluation_is_deterministic():
    b = bundle_of("clinic_vendor_intake", "cross_doc_mismatch")
    a1, a2 = evaluate_case(b), evaluate_case(copy.deepcopy(b))
    assert a1.model_dump(exclude={"decided_at"}) == a2.model_dump(exclude={"decided_at"})


def test_cross_document_rules_skip_when_doc_missing():
    b = without_doc(bundle_of("relocation_audit", "clean_a"), "lease_agreement")
    results = {r.rule_id: r for r in check_cross_documents(b, load_profile("relocation_audit"))}
    assert results["REL-X-003"].status is RuleStatus.NOT_EVALUATED
    assert results["REL-X-001"].status is RuleStatus.PASS


# ------------------------------------------------------------------ SQLite store


@pytest.fixture
def store(tmp_path):
    with ComplianceStore(tmp_path / "audit" / "compliance_audit.db") as s:
        yield s


def _save(store: ComplianceStore, profile: str, case: str):
    bundle, report = run_case(FIXTURES / profile / case, store=store)
    return bundle, report


def test_save_and_get_case_roundtrip(store):
    bundle, report = _save(store, "relocation_audit", "clean_a")
    c = store.get_case("REL-001")
    assert c.decision is AuditDecision.APPROVED and c.review_status is ReviewStatus.AUTO_APPROVED
    assert c.profile == "relocation_audit"
    assert c.extracted == bundle  # full typed extraction round-trips, including dates and "José Müller"
    assert c.rules == report.rule_results
    assert c.reasons == report.reasons
    assert c.created_at == c.updated_at


def test_db_columns_match_spec(store):
    cols = {r[1] for r in store._conn.execute("PRAGMA table_info(cases)")}
    assert {"case_id", "profile", "decision", "extracted_json", "rules_json", "review_status",
            "reviewer_note", "created_at", "updated_at"} <= cols


def test_initial_review_status_by_decision(store):
    for profile in PROFILES:
        for case in ("clean_a", "expired_missing", "cross_doc_mismatch"):
            _save(store, profile, case)
    statuses = {c.case_id: (c.decision, c.review_status) for c in store.list_cases()}
    assert statuses["REL-001"] == (AuditDecision.APPROVED, ReviewStatus.AUTO_APPROVED)
    assert statuses["REL-003"] == (AuditDecision.REJECTED, ReviewStatus.PENDING)
    assert statuses["CVI-004"] == (AuditDecision.NEEDS_REVIEW, ReviewStatus.PENDING)


def test_list_cases_filters(store):
    for profile in PROFILES:
        for case in ("clean_a", "clean_b", "expired_missing", "cross_doc_mismatch"):
            _save(store, profile, case)
    assert store.count() == 8
    assert {c.case_id for c in store.list_cases(decision="APPROVED")} == {"REL-001", "REL-002", "CVI-001", "CVI-002"}
    assert {c.case_id for c in store.list_cases(decision=AuditDecision.REJECTED)} == {"REL-003", "CVI-003"}
    assert {c.case_id for c in store.list_cases(review_status="PENDING")} == {"REL-003", "REL-004", "CVI-003", "CVI-004"}
    assert {c.case_id for c in store.list_cases(decision="NEEDS_REVIEW", review_status="PENDING")} == {"REL-004", "CVI-004"}
    assert store.list_cases(decision="APPROVED", review_status="PENDING") == []
    with pytest.raises(ValueError):
        store.list_cases(decision="MAYBE")


def test_idempotent_upsert_does_not_duplicate(store):
    for _ in range(3):
        _save(store, "relocation_audit", "cross_doc_mismatch")
    assert store.count() == 1
    rows = store._conn.execute("SELECT COUNT(*) FROM cases WHERE case_id='REL-004'").fetchone()[0]
    assert rows == 1
    assert len(store.review_history("REL-004")) == 1  # only the initial decision event


def test_identical_rerun_preserves_human_review(store):
    _save(store, "relocation_audit", "cross_doc_mismatch")
    store.submit_human_review("REL-004", ReviewStatus.HUMAN_APPROVED, "HR confirmed 'May' is Mei Lin's preferred name")
    before = store.get_case("REL-004")
    _save(store, "relocation_audit", "cross_doc_mismatch")
    after = store.get_case("REL-004")
    assert after.review_status is ReviewStatus.HUMAN_APPROVED
    assert after.reviewer_note == before.reviewer_note
    assert after.updated_at == before.updated_at


def test_rerun_with_changed_evidence_resets_review(store):
    bundle, report = _save(store, "relocation_audit", "cross_doc_mismatch")
    store.submit_human_review("REL-004", "HUMAN_REJECTED", "Lease date gap unexplained")
    fixed = with_field(bundle, "lease_agreement", "lease_start", value=date(2027, 2, 1),
                       source_quote="Lease Start: 2027-02-01")
    fixed = with_field(fixed, "expense_claim", "employee_name", value="Mei Lin Chen",
                       source_quote='"employee": "Mei Lin Chen"')
    fixed = with_field(fixed, "expense_claim", "move_date", value=date(2027, 1, 30),
                       source_quote='"move_date": "2027-01-30"')
    new_report = evaluate_case(fixed)
    assert new_report.decision is AuditDecision.APPROVED
    c = store.save_report(new_report, fixed)
    assert store.count() == 1
    assert c.decision is AuditDecision.APPROVED
    assert c.review_status is ReviewStatus.AUTO_APPROVED and c.reviewer_note is None
    assert c.created_at < c.updated_at
    history = [(e.from_status, e.to_status) for e in store.review_history("REL-004")]
    assert history == [(None, ReviewStatus.PENDING),
                       (ReviewStatus.PENDING, ReviewStatus.HUMAN_REJECTED),
                       (ReviewStatus.HUMAN_REJECTED, ReviewStatus.AUTO_APPROVED)]


def test_rerun_from_a_different_working_directory_is_identical(store, tmp_path, monkeypatch):
    _save(store, "clinic_vendor_intake", "cross_doc_mismatch")
    store.submit_human_review("CVI-004", "HUMAN_APPROVED", "Broker confirmed DBA name")
    monkeypatch.chdir(FIXTURES / "clinic_vendor_intake")
    run_case(Path("cross_doc_mismatch"), store=store)  # relative path this time
    assert store.get_case("CVI-004").review_status is ReviewStatus.HUMAN_APPROVED


def test_human_review_transitions(store):
    _save(store, "clinic_vendor_intake", "cross_doc_mismatch")
    c = store.submit_human_review("CVI-004", ReviewStatus.HUMAN_APPROVED, "  Insured name is registered DBA  ",
                                  reviewer="alex")
    assert c.review_status is ReviewStatus.HUMAN_APPROVED
    assert c.reviewer_note == "Insured name is registered DBA"
    assert c.updated_at > c.created_at
    # Human decisions are final.
    with pytest.raises(InvalidReviewTransition):
        store.submit_human_review("CVI-004", ReviewStatus.HUMAN_REJECTED, "changed my mind")
    events = store.review_history("CVI-004")
    assert events[-1].actor == "alex" and events[-1].note == "Insured name is registered DBA"


def test_auto_approved_can_be_overturned_but_not_re_approved(store):
    _save(store, "relocation_audit", "clean_b")
    with pytest.raises(InvalidReviewTransition):
        store.submit_human_review("REL-002", "HUMAN_APPROVED", "looks fine")
    c = store.submit_human_review("REL-002", "HUMAN_REJECTED", "Spot-check: lease is a sublet, not allowed")
    assert c.review_status is ReviewStatus.HUMAN_REJECTED


def test_human_review_validation(store):
    _save(store, "relocation_audit", "expired_missing")
    with pytest.raises(InvalidReviewTransition, match="human review must be"):
        store.submit_human_review("REL-003", ReviewStatus.AUTO_APPROVED, "x")
    with pytest.raises(InvalidReviewTransition, match="note is required"):
        store.submit_human_review("REL-003", ReviewStatus.HUMAN_REJECTED, "   ")
    with pytest.raises(ValueError):
        store.submit_human_review("REL-003", "LGTM", "x")
    with pytest.raises(CaseNotFound):
        store.submit_human_review("NOPE", ReviewStatus.HUMAN_APPROVED, "x")
    with pytest.raises(CaseNotFound):
        store.get_case("NOPE")
    assert store.get_case("REL-003").review_status is ReviewStatus.PENDING  # nothing half-applied


def test_save_report_rejects_mismatched_bundle(store):
    b1, _ = _save(store, "relocation_audit", "clean_a")
    _, r2 = run_case(FIXTURES / "relocation_audit" / "clean_b")
    with pytest.raises(ValueError):
        store.save_report(r2, b1)


def test_db_check_constraints_guard_enum_columns(store):
    _save(store, "relocation_audit", "clean_a")
    with pytest.raises(sqlite3.IntegrityError):
        with store._conn:
            store._conn.execute("UPDATE cases SET review_status='MAYBE' WHERE case_id='REL-001'")


def test_store_persists_across_connections_and_keeps_unicode(tmp_path):
    db = tmp_path / "compliance_audit.db"
    with ComplianceStore(db) as s:
        run_case(FIXTURES / "clinic_vendor_intake" / "clean_b", store=s)
    with ComplianceStore(db) as s:
        c = s.get_case("CVI-002")
        assert c.extracted.documents_of_type("w9")[0].get("legal_name").value == "Café Lumière Diagnostics Inc."
    conn = sqlite3.connect(db)
    try:
        raw = conn.execute("SELECT extracted_json FROM cases").fetchone()[0]
    finally:
        conn.close()  # Windows cannot delete tmp files with open handles
    assert "Café Lumière" in raw  # stored as real UTF-8 text, not \\u escapes


def test_in_memory_store():
    with ComplianceStore(":memory:") as s:
        run_case(FIXTURES / "relocation_audit" / "clean_a", store=s)
        assert s.count() == 1


# ------------------------------------------------------------------ CLI


def test_cli_evaluate_review_and_list_under_cp1252(tmp_path):
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    db = tmp_path / "audit.db"
    py = [sys.executable, "-m", "compliance_pipeline"]

    def run(*args):
        p = subprocess.run([*py, *args], capture_output=True, env=env, timeout=60)
        assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
        return p.stdout.decode("utf-8")

    out = run("evaluate", str(FIXTURES / "clinic_vendor_intake" / "clean_b"), "--db", str(db))
    assert AuditReport.model_validate_json(out).decision is AuditDecision.APPROVED
    run("evaluate", str(FIXTURES / "relocation_audit" / "cross_doc_mismatch"), "--db", str(db))
    assert "REL-004: HUMAN_APPROVED" in run("review", "REL-004", "HUMAN_APPROVED", "Préféré: May ✓", "--db", str(db))
    listing = run("cases", "--db", str(db))
    assert "CVI-002\tclinic_vendor_intake\tAPPROVED\tAUTO_APPROVED" in listing
    assert "Préféré: May ✓" in listing
