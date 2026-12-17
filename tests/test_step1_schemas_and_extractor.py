"""Step 1: schemas, profiles, ingestion, offline extractor, LLM plug-in, UTF-8 safety."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest
from pydantic import ValidationError

from compliance_pipeline.extractor import (
    ExtractorUnavailable,
    LLMExtractor,
    OfflineExtractor,
    get_extractor,
    parse_date,
    parse_money,
)
from compliance_pipeline.ingest import RawDocument, ingest_case, load_manifest
from compliance_pipeline.io_utils import configure_utf8_stdio, read_json, read_text, write_json, write_text
from compliance_pipeline.pipeline import build_case_bundle
from compliance_pipeline.profiles import available_profiles, load_profile
from compliance_pipeline.schemas import (
    AuditDecision,
    CaseBundle,
    ComplianceProfile,
    DocumentRecord,
    ExtractedField,
    MediaType,
    RuleResult,
    RuleStatus,
    Severity,
)

PKG = Path(__file__).resolve().parents[1] / "compliance_pipeline"
FIXTURES = PKG / "fixtures"
PROFILES = ["relocation_audit", "clinic_vendor_intake"]
CASE_NAMES = ["clean_a", "clean_b", "expired_missing", "cross_doc_mismatch"]
ALL_CASES = [FIXTURES / p / c for p in PROFILES for c in CASE_NAMES]
SHA = "0" * 64


def _case_id(path: Path) -> str:
    return f"{path.parent.name}/{path.name}"


# ------------------------------------------------------------------ schemas


class TestSchemas:
    def test_audit_decision_values(self):
        assert {d.value for d in AuditDecision} == {"APPROVED", "NEEDS_REVIEW", "REJECTED"}
        assert AuditDecision("NEEDS_REVIEW") is AuditDecision.NEEDS_REVIEW

    @pytest.mark.parametrize("conf", [-0.01, 1.01])
    def test_confidence_bounds(self, conf):
        with pytest.raises(ValidationError):
            ExtractedField(name="x", value="a", confidence=conf, source_quote="a")

    def test_value_requires_source_quote(self):
        with pytest.raises(ValidationError):
            ExtractedField(name="x", value="a", confidence=0.9, source_quote="  ")
        # A missing value needs no quote.
        assert ExtractedField(name="x", value=None, confidence=0.0).value is None

    def test_typed_coercion_and_json_roundtrip(self):
        f = ExtractedField(name="expiry_date", value="2030-01-31", value_type="date",
                           confidence=0.97, source_quote="Expiry: 2030-01-31")
        assert f.value == date(2030, 1, 31)
        again = ExtractedField.model_validate_json(f.model_dump_json())
        assert again == f and isinstance(again.value, date)
        m = ExtractedField(name="amt", value=1500, value_type="money", confidence=1, source_quote="1500")
        assert m.value == 1500.0 and isinstance(m.value, float)

    def test_bad_date_rejected(self):
        with pytest.raises(ValidationError):
            ExtractedField(name="d", value="not-a-date", value_type="date", confidence=1, source_quote="x")

    def test_extra_fields_forbidden(self):
        with pytest.raises(ValidationError):
            ExtractedField(name="x", value="a", confidence=1, source_quote="a", surprise=True)

    def test_document_record_key_must_match_field_name(self):
        f = ExtractedField(name="a", value="v", confidence=1, source_quote="v")
        with pytest.raises(ValidationError):
            DocumentRecord(doc_id="d", case_id="c", doc_type="t", source_path="p", media_type=MediaType.TEXT,
                           sha256=SHA, extractor="offline", fields={"b": f})

    def test_case_bundle_rejects_duplicate_doc_ids(self):
        doc = DocumentRecord(doc_id="d", case_id="c", doc_type="t", source_path="p",
                             media_type=MediaType.TEXT, sha256=SHA, extractor="offline")
        with pytest.raises(ValidationError):
            CaseBundle(case_id="c", profile_id="p", as_of=date(2027, 1, 1), documents=[doc, doc])

    def test_rule_result(self):
        r = RuleResult(rule_id="R-1", severity=Severity.HARD, status=RuleStatus.FAIL, message="expired",
                       evidence=[{"doc_id": "c:passport.txt", "field": "expiry_date",
                                  "value": "2027-03-10", "source_quote": "Date of Expiry: 2027-03-10"}])
        assert RuleResult.model_validate_json(r.model_dump_json()) == r
        with pytest.raises(ValidationError):
            RuleResult(rule_id="R-1", severity="CATASTROPHIC", status="FAIL", message="x")


# ------------------------------------------------------------------ profiles


class TestProfiles:
    def test_both_profiles_available_and_valid(self):
        assert set(PROFILES) <= set(available_profiles())
        for name in PROFILES:
            p = load_profile(name)
            assert p.profile_id == name
            assert any(d.mandatory for d in p.required_documents)
            assert p.expiry_rules and p.cross_document_rules

    def test_profile_rejects_dangling_rule_reference(self):
        data = read_json(PKG / "profiles" / "relocation_audit.json")
        data["cross_document_rules"][0]["left"]["field"] = "no_such_field"
        with pytest.raises(ValidationError, match="unknown field"):
            ComplianceProfile.model_validate(data)

    def test_profile_rejects_undeclared_required_field(self):
        data = read_json(PKG / "profiles" / "clinic_vendor_intake.json")
        data["required_documents"][0]["required_fields"].append("ghost")
        with pytest.raises(ValidationError, match="required_fields"):
            ComplianceProfile.model_validate(data)

    def test_unknown_profile(self):
        with pytest.raises(FileNotFoundError):
            load_profile("does_not_exist")


# ------------------------------------------------------------------ fixtures & ingestion


@pytest.mark.parametrize("case_dir", ALL_CASES, ids=_case_id)
def test_fixture_manifest_and_ingestion(case_dir):
    manifest, raws = ingest_case(case_dir)
    assert manifest.profile_id == case_dir.parent.name
    assert manifest.expected_decision is not None
    assert raws and all(r.text for r in raws)
    assert all(len(r.sha256) == 64 for r in raws)


def test_fixture_set_covers_required_scenarios():
    for profile in PROFILES:
        expected = [load_manifest(FIXTURES / profile / c).expected_decision for c in CASE_NAMES]
        assert expected == [AuditDecision.APPROVED, AuditDecision.APPROVED,
                            AuditDecision.REJECTED, AuditDecision.NEEDS_REVIEW]


def test_email_media_type_detected():
    _, raws = ingest_case(FIXTURES / "clinic_vendor_intake" / "clean_a")
    assert {r.doc_type_hint: r.media_type for r in raws}["intake_email"] is MediaType.EMAIL


# ------------------------------------------------------------------ offline extractor


@pytest.mark.parametrize("case_dir", ALL_CASES, ids=_case_id)
def test_offline_extracts_all_required_fields(case_dir):
    bundle = build_case_bundle(case_dir)
    profile = load_profile(bundle.profile_id)
    assert bundle.documents
    for doc in bundle.documents:
        spec = profile.document_spec(doc.doc_type)
        assert spec is not None, doc.doc_type
        assert doc.extractor == "offline"
        for name in spec.required_fields:
            f = doc.get(name)
            assert f is not None, f"{doc.doc_id} missing {name}"
            assert f.confidence >= profile.min_field_confidence
            assert f.source_quote and f.source_quote in read_text(doc.source_path) or doc.media_type is MediaType.JSON


@pytest.mark.parametrize("profile", PROFILES)
def test_clean_cases_have_every_mandatory_document(profile):
    p = load_profile(profile)
    mandatory = {d.doc_type for d in p.required_documents if d.mandatory}
    for name in ("clean_a", "clean_b"):
        assert mandatory <= build_case_bundle(FIXTURES / profile / name).doc_types


def test_relocation_clean_a_values_and_unicode():
    b = build_case_bundle(FIXTURES / "relocation_audit" / "clean_a")
    passport = b.documents_of_type("passport")[0]
    assert passport.get("full_name").value == "José Müller"
    assert passport.get("expiry_date").value == date(2031, 8, 20)
    assert passport.get("expiry_date").source_quote == "Date of Expiry: 2031-08-20"
    claim = b.documents_of_type("expense_claim")[0]
    assert claim.get("total_claimed").value == 11840.50
    assert claim.get("employee_name").source_quote == '"employee": "José Müller"'


def test_relocation_clean_b_long_dates_and_nested_json():
    b = build_case_bundle(FIXTURES / "relocation_audit" / "clean_b")
    assert b.documents_of_type("passport")[0].get("expiry_date").value == date(2030, 3, 14)
    assert b.documents_of_type("offer_letter")[0].get("start_date").value == date(2027, 4, 5)
    assert b.documents_of_type("lease_agreement")[0].get("monthly_rent").value == 1250.0
    assert b.documents_of_type("expense_claim")[0].get("employee_name").value == "Priya Raman"


def test_expired_missing_cases_expose_the_problem():
    rel = build_case_bundle(FIXTURES / "relocation_audit" / "expired_missing")
    assert "lease_agreement" not in rel.doc_types
    assert rel.documents_of_type("passport")[0].get("expiry_date").value < date(2027, 7, 14)  # < as_of + 180d
    cvi = build_case_bundle(FIXTURES / "clinic_vendor_intake" / "expired_missing")
    assert "hipaa_baa" not in cvi.doc_types
    assert cvi.documents_of_type("insurance_certificate")[0].get("expiry_date").value < cvi.as_of


def test_cross_doc_mismatch_cases_expose_the_conflict():
    rel = build_case_bundle(FIXTURES / "relocation_audit" / "cross_doc_mismatch")
    offer = rel.documents_of_type("offer_letter")[0]
    lease = rel.documents_of_type("lease_agreement")[0]
    claim = rel.documents_of_type("expense_claim")[0]
    assert (lease.get("lease_start").value - offer.get("start_date").value).days > 30
    assert claim.get("employee_name").value != offer.get("employee_name").value
    cvi = build_case_bundle(FIXTURES / "clinic_vendor_intake" / "cross_doc_mismatch")
    coi = cvi.documents_of_type("insurance_certificate")[0]
    assert coi.get("insured_name").value != cvi.documents_of_type("w9")[0].get("legal_name").value
    assert cvi.documents_of_type("intake_email")[0].get("stated_coverage").value != coi.get("coverage_amount").value


@pytest.mark.parametrize(
    ("raw", "expected", "min_factor", "max_factor"),
    [
        ("2027-03-01", date(2027, 3, 1), 1.0, 1.0),
        ("March 5, 2027", date(2027, 3, 5), 0.95, 1.0),
        ("14 March 2030", date(2030, 3, 14), 0.95, 1.0),
        ("12/31/2027", date(2027, 12, 31), 0.9, 1.0),  # unambiguous (31 can't be a month)
        ("03/04/2027", date(2027, 3, 4), 0.0, 0.6),  # ambiguous -> low confidence
    ],
)
def test_parse_date(raw, expected, min_factor, max_factor):
    value, factor = parse_date(raw)
    assert value == expected and min_factor <= factor <= max_factor


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("$2,000,000", 2_000_000.0), ("USD 3,000,000.00", 3_000_000.0), ("£1,250 per month", 1250.0),
     ("EUR 15,000.00", 15_000.0), ("2.5M", 2_500_000.0)],
)
def test_parse_money(raw, expected):
    assert parse_money(raw)[0] == expected


def _raw(tmp_path: Path, name: str, text: str, hint: str | None = None, media=MediaType.TEXT) -> RawDocument:
    p = tmp_path / name
    write_text(p, text)
    return RawDocument(case_id="T-1", path=p, media_type=media, sha256=SHA, text=text, doc_type_hint=hint)


def test_doc_type_detected_from_header_and_filename(tmp_path):
    profile = load_profile("relocation_audit")
    ex = OfflineExtractor()
    by_header = _raw(tmp_path, "scan_0001.txt", "Document Type: Tenancy Agreement\nTenant: A B\nLease Start: 2027-01-01\n")
    assert ex.resolve_doc_type(by_header, profile) == "lease_agreement"
    by_name = _raw(tmp_path, "my_passport_scan.txt", "Full Name: A B\n")
    assert ex.resolve_doc_type(by_name, profile) == "passport"
    unknown = _raw(tmp_path, "random.txt", "hello\n")
    record = ex.extract(unknown, profile)
    assert record.doc_type == "unknown" and record.notes


def test_prose_fallback_is_low_confidence(tmp_path):
    profile = load_profile("clinic_vendor_intake")
    raw = _raw(tmp_path, "mail.eml", "From: a@b.example\nSubject: hi\n\nOur coverage is $2,000,000 per occurrence.\n",
               hint="intake_email", media=MediaType.EMAIL)
    rec = OfflineExtractor().extract(raw, profile)
    f = rec.get("stated_coverage")
    assert f.value == 2_000_000.0
    assert f.confidence < profile.min_field_confidence
    assert "coverage is $2,000,000" in f.source_quote


def test_missing_required_fields_are_noted(tmp_path):
    raw = _raw(tmp_path, "passport.txt", "Full Name: Only Name\n", hint="passport")
    rec = OfflineExtractor().extract(raw, load_profile("relocation_audit"))
    assert "passport_number" not in rec.fields
    assert any("required fields not found" in n for n in rec.notes)


def test_binary_media_is_not_guessed(tmp_path):
    p = tmp_path / "passport.pdf"
    p.write_bytes(b"%PDF-1.4 fake")
    raw = RawDocument(case_id="T-1", path=p, media_type=MediaType.PDF, sha256=SHA, text=None, doc_type_hint="passport")
    rec = OfflineExtractor().extract(raw, load_profile("relocation_audit"))
    assert rec.fields == {} and any("cannot read pdf" in n for n in rec.notes)


# ------------------------------------------------------------------ LLM plug-in


def test_extractor_registry():
    assert isinstance(get_extractor("offline"), OfflineExtractor)
    assert isinstance(get_extractor("llm"), LLMExtractor)
    with pytest.raises(ValueError):
        get_extractor("nope")


def test_llm_extractor_requires_backend(tmp_path):
    raw = _raw(tmp_path, "passport.txt", "Full Name: A B\n", hint="passport")
    with pytest.raises(ExtractorUnavailable):
        LLMExtractor().extract(raw, load_profile("relocation_audit"))


def test_llm_extractor_with_fake_backend_verifies_quotes(tmp_path):
    text = "Full Name: Ana Silva\nPassport No: P999\nDate of Expiry: 01 June 2031\n"
    raw = _raw(tmp_path, "passport.txt", text, hint="passport")
    prompts: list[str] = []

    def fake_llm(prompt: str) -> str:
        prompts.append(prompt)
        return json.dumps({"fields": [
            {"name": "full_name", "value": "Ana Silva", "confidence": 0.95, "source_quote": "Full Name: Ana Silva"},
            {"name": "passport_number", "value": "P999", "confidence": 0.9, "source_quote": "Passport #P999"},
            {"name": "expiry_date", "value": "2031-06-01", "confidence": 0.93, "source_quote": "Date of Expiry: 01 June 2031"},
            {"name": "not_in_profile", "value": "x", "confidence": 1, "source_quote": "x"},
        ]})

    rec = LLMExtractor(complete=fake_llm).extract(raw, load_profile("relocation_audit"))
    assert "expiry_date (date)" in prompts[0] and text in prompts[0]
    assert rec.extractor == "llm"
    assert rec.get("full_name").confidence == 0.95
    assert rec.get("expiry_date").value == date(2031, 6, 1)
    assert rec.get("passport_number").confidence <= 0.5  # hallucinated quote -> capped
    assert "not_in_profile" not in rec.fields
    assert any("not found verbatim" in n for n in rec.notes)


def test_llm_non_json_output_is_handled(tmp_path):
    raw = _raw(tmp_path, "passport.txt", "Full Name: A\n", hint="passport")
    rec = LLMExtractor(complete=lambda _: "sorry, I can't").extract(raw, load_profile("relocation_audit"))
    assert rec.fields == {} and any("non-JSON" in n for n in rec.notes)


# ------------------------------------------------------------------ UTF-8 safety


def test_utf8_io_roundtrip(tmp_path):
    data = {"name": "Café Lumière — Müller ✓"}
    write_json(tmp_path / "x.json", data)
    raw_bytes = (tmp_path / "x.json").read_bytes()
    assert "Café".encode("utf-8") in raw_bytes  # not \u-escaped, not cp1252
    assert read_json(tmp_path / "x.json") == data
    (tmp_path / "bom.txt").write_bytes("\ufeffLicensee: Ünïcode".encode("utf-8"))
    assert read_text(tmp_path / "bom.txt") == "Licensee: Ünïcode"


def test_configure_utf8_stdio_is_safe_to_call():
    configure_utf8_stdio()
    configure_utf8_stdio()


def test_all_package_io_specifies_encoding():
    """Guard: no open()/Path.read_text()/Path.write_text() without an explicit encoding in package code."""
    import re

    offenders = []
    for py in PKG.rglob("*.py"):
        for i, line in enumerate(read_text(py).splitlines(), 1):
            # Methods on Path/file objects must pass encoding; the io_utils helpers already do.
            if re.search(r"(\bopen\(|\.read_text\(|\.write_text\()", line) and "encoding" not in line:
                offenders.append(f"{py.name}:{i}: {line.strip()}")
    assert not offenders, offenders


def test_cli_prints_unicode_under_cp1252_console(tmp_path):
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    case = FIXTURES / "clinic_vendor_intake" / "clean_b"
    proc = subprocess.run([sys.executable, "-m", "compliance_pipeline", "extract", str(case)],
                          capture_output=True, env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    out = proc.stdout.decode("utf-8")
    assert "Café Lumière Diagnostics Inc." in out
    bundle = CaseBundle.model_validate_json(out)
    assert bundle.case_id == "CVI-002"

    target = tmp_path / "bundle.json"
    proc = subprocess.run([sys.executable, "-m", "compliance_pipeline", "extract", str(case), "-o", str(target)],
                          capture_output=True, env=env, timeout=60)
    assert proc.returncode == 0
    assert CaseBundle.model_validate_json(read_text(target)).case_id == "CVI-002"


def test_string_field_that_looks_like_a_date_survives_json_roundtrip():
    f = ExtractedField(name="ref", value="2027-03-10", value_type="string", confidence=1, source_quote="Ref: 2027-03-10")
    assert ExtractedField.model_validate_json(f.model_dump_json()).value == "2027-03-10"


@pytest.mark.parametrize("case_dir", ALL_CASES, ids=_case_id)
def test_case_bundle_json_roundtrip(case_dir):
    bundle = build_case_bundle(case_dir)
    assert CaseBundle.model_validate_json(bundle.model_dump_json()) == bundle
