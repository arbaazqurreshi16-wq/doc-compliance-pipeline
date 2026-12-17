"""Step 3: FastAPI service and evaluation harness."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from compliance_pipeline.api import create_app
from compliance_pipeline.eval import CaseOutcome, compute_metrics, render_markdown, run_eval, write_report
from compliance_pipeline.ingest import FIXTURES_DIR, discover_cases
from compliance_pipeline.io_utils import read_text
from compliance_pipeline.schemas import AuditDecision, AuditReport

A, N, R = AuditDecision.APPROVED, AuditDecision.NEEDS_REVIEW, AuditDecision.REJECTED


# ------------------------------------------------------------------ API fixtures


@pytest.fixture
def db_path(tmp_path) -> Path:
    return tmp_path / "api_audit.db"


@pytest.fixture
def client(db_path) -> TestClient:
    with TestClient(create_app(db_path=db_path)) as c:
        yield c


@pytest.fixture
def loaded(client) -> TestClient:
    for case_dir in discover_cases():
        rel = case_dir.relative_to(FIXTURES_DIR).as_posix()
        assert client.post("/cases/evaluate", json={"case_dir": rel}).status_code == 200
    return client


# ------------------------------------------------------------------ /health


def test_health_on_fresh_db(client, db_path):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert {"relocation_audit", "clinic_vendor_intake"} <= set(body["profiles"])
    assert body["case_count"] == 0 and body["db_path"] == str(db_path)
    assert db_path.is_file()


@pytest.mark.parametrize("var", ["COMPLIANCE_DB_PATH", "COMPLIANCE_DB"])
def test_db_path_from_environment(tmp_path, monkeypatch, var):
    monkeypatch.delenv("COMPLIANCE_DB_PATH", raising=False)
    monkeypatch.delenv("COMPLIANCE_DB", raising=False)
    env_db = tmp_path / "from_env.db"
    monkeypatch.setenv(var, str(env_db))
    with TestClient(create_app()) as c:
        assert c.get("/health").json()["db_path"] == str(env_db)


def test_compliance_db_path_wins_over_legacy_alias(tmp_path, monkeypatch):
    monkeypatch.setenv("COMPLIANCE_DB_PATH", str(tmp_path / "new.db"))
    monkeypatch.setenv("COMPLIANCE_DB", str(tmp_path / "old.db"))
    with TestClient(create_app()) as c:
        assert c.get("/health").json()["db_path"] == str(tmp_path / "new.db")


# ------------------------------------------------------------------ /cases/evaluate


def test_evaluate_fixture_by_relative_path(client):
    r = client.post("/cases/evaluate", json={"case_dir": "relocation_audit/expired_missing"})
    assert r.status_code == 200
    report = AuditReport.model_validate(r.json())
    assert report.case_id == "REL-003" and report.decision is R
    assert any(rr.rule_id == "REL-EXP-001" and rr.evidence for rr in report.rule_results)


def test_evaluate_absolute_path_inside_root(client):
    r = client.post("/cases/evaluate", json={"case_dir": str(FIXTURES_DIR / "clinic_vendor_intake" / "clean_b")})
    assert r.status_code == 200 and r.json()["decision"] == "APPROVED"


def test_evaluate_is_idempotent(client):
    for _ in range(3):
        client.post("/cases/evaluate", json={"case_dir": "clinic_vendor_intake/clean_a"})
    assert client.get("/health").json()["case_count"] == 1
    assert len(client.get("/cases/CVI-001").json()["review_events"]) == 1


def test_evaluate_inline_payload_unicode(client):
    payload = {"case": {
        "case_id": "INLINE-1", "profile_id": "relocation_audit", "as_of": "2027-01-15",
        "documents": [
            {"file": "passport.txt", "doc_type": "passport",
             "content": "Full Name: Zoë Ångström\nPassport No: Z1\nDate of Expiry: 2031-01-01\n"},
            {"file": "offer.txt", "doc_type": "offer_letter",
             "content": "Employee Name: Zoë Ångström\nStart Date: 2027-03-01\nRelocation Allowance: EUR 9,000\n"},
            {"file": "lease.txt", "doc_type": "lease_agreement",
             "content": "Tenant: Zoë Ångström\nLease Start: 2027-02-25\n"},
            {"file": "claim.json", "doc_type": "expense_claim",
             "content": json.dumps({"employee": "Zoë Ångström", "total": 4000, "move_date": "2027-02-24"})},
        ]}}
    r = client.post("/cases/evaluate", json=payload)
    assert r.status_code == 200, r.text
    assert r.json()["decision"] == "APPROVED"
    detail = client.get("/cases/INLINE-1").json()
    names = [d["fields"]["full_name"]["value"] for d in detail["extracted"]["documents"] if d["doc_type"] == "passport"]
    assert names == ["Zoë Ångström"]


def test_evaluate_inline_missing_doc_is_rejected(client):
    payload = {"case": {"case_id": "INLINE-2", "profile_id": "clinic_vendor_intake", "as_of": "2027-01-15",
                        "documents": [{"file": "w9.json", "doc_type": "w9",
                                       "content": "{\"legal_name\": \"X LLC\", \"tin\": \"1\"}"}]}}
    assert client.post("/cases/evaluate", json=payload).json()["decision"] == "REJECTED"


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({}, 422),  # neither case_dir nor case
        ({"case_dir": "relocation_audit/clean_a", "case": {"case_id": "X", "profile_id": "relocation_audit",
          "as_of": "2027-01-01", "documents": [{"file": "a.txt", "content": "x"}]}}, 422),  # both
        ({"case_dir": "../../../etc"}, 403),  # path traversal outside allowed roots
        ({"case_dir": "/etc"}, 403),
        ({"case_dir": "relocation_audit"}, 404),  # inside root but not a case folder
        ({"case_dir": "relocation_audit/clean_a", "extractor": "gpt-magic"}, 400),
        ({"case_dir": "relocation_audit/clean_a", "extractor": "llm"}, 400),  # LLM backend not configured
        ({"case": {"case_id": "X", "profile_id": "nope", "as_of": "2027-01-01",
                   "documents": [{"file": "a.txt", "content": "x"}]}}, 400),
        ({"case": {"case_id": "X", "profile_id": "relocation_audit", "as_of": "2027-01-01",
                   "documents": [{"file": "../evil.txt", "content": "x"}]}}, 422),
    ],
)
def test_evaluate_rejects_bad_requests(client, body, code):
    assert client.post("/cases/evaluate", json=body).status_code == code


def test_extra_case_roots(tmp_path, db_path):
    root = tmp_path / "incoming"
    shutil.copytree(FIXTURES_DIR / "relocation_audit" / "clean_b", root / "batch1" / "REL-002")
    with TestClient(create_app(db_path=db_path, case_roots=[root])) as c:
        assert c.post("/cases/evaluate", json={"case_dir": "batch1/REL-002"}).json()["decision"] == "APPROVED"
        # bundled fixtures are no longer reachable once roots are overridden
        assert c.post("/cases/evaluate", json={"case_dir": str(FIXTURES_DIR / "relocation_audit" / "clean_a")}).status_code == 403


# ------------------------------------------------------------------ /cases listing & detail


def test_list_cases_and_filters(loaded):
    all_cases = loaded.get("/cases").json()
    assert len(all_cases) == 8
    assert set(all_cases[0]) >= {"case_id", "profile", "decision", "review_status", "reasons", "created_at"}

    def ids(**params):
        return {c["case_id"] for c in loaded.get("/cases", params=params).json()}

    assert ids(profile="relocation_audit") == {"REL-001", "REL-002", "REL-003", "REL-004"}
    assert ids(decision="REJECTED") == {"REL-003", "CVI-003"}
    assert ids(review_status="AUTO_APPROVED") == {"REL-001", "REL-002", "CVI-001", "CVI-002"}
    assert ids(profile="clinic_vendor_intake", decision="NEEDS_REVIEW", review_status="PENDING") == {"CVI-004"}
    assert ids(profile="no_such_profile") == set()
    assert loaded.get("/cases", params={"decision": "MAYBE"}).status_code == 422


def test_case_detail_has_extraction_trace_and_history(loaded):
    r = loaded.get("/cases/REL-004")
    assert r.status_code == 200
    d = r.json()
    assert d["decision"] == "NEEDS_REVIEW" and d["review_status"] == "PENDING"
    assert {doc["doc_type"] for doc in d["extracted"]["documents"]} == {
        "passport", "offer_letter", "lease_agreement", "expense_claim"}
    x3 = next(rule for rule in d["rules"] if rule["rule_id"] == "REL-X-003")
    assert x3["status"] == "FAIL"
    assert [e["source_quote"] for e in x3["evidence"]] == ["Lease Start: 2027-05-15", "Start Date: 2027-02-01"]
    assert [(e["from_status"], e["to_status"]) for e in d["review_events"]] == [(None, "PENDING")]


def test_case_detail_404(client):
    r = client.get("/cases/DOES-NOT-EXIST")
    assert r.status_code == 404 and "not found" in r.json()["detail"]


# ------------------------------------------------------------------ /cases/{id}/review


def test_review_valid_then_409_on_second_final_review(loaded):
    r = loaded.post("/cases/REL-004/review",
                    json={"status": "HUMAN_APPROVED", "note": "HR confirmed preferred name; lease delay approved",
                          "reviewer": "dana"})
    assert r.status_code == 200
    d = r.json()
    assert d["review_status"] == "HUMAN_APPROVED"
    assert d["reviewer_note"] == "HR confirmed preferred name; lease delay approved"
    assert d["review_events"][-1]["actor"] == "dana"
    assert d["review_events"][-1]["to_status"] == "HUMAN_APPROVED"

    again = loaded.post("/cases/REL-004/review", json={"status": "HUMAN_REJECTED", "note": "second thoughts"})
    assert again.status_code == 409
    assert loaded.get("/cases/REL-004").json()["review_status"] == "HUMAN_APPROVED"
    assert loaded.get("/cases", params={"review_status": "HUMAN_APPROVED"}).json()[0]["case_id"] == "REL-004"


@pytest.mark.parametrize("note", ["", "   ", "\n\t"])
def test_review_blank_note_rejected(loaded, note):
    r = loaded.post("/cases/CVI-004/review", json={"status": "HUMAN_APPROVED", "note": note})
    assert r.status_code in (400, 422)
    assert loaded.get("/cases/CVI-004").json()["review_status"] == "PENDING"


def test_review_missing_note_and_bad_status(loaded):
    assert loaded.post("/cases/CVI-004/review", json={"status": "HUMAN_APPROVED"}).status_code == 422
    assert loaded.post("/cases/CVI-004/review", json={"status": "AUTO_APPROVED", "note": "x"}).status_code == 422


def test_review_404(client):
    r = client.post("/cases/NOPE/review", json={"status": "HUMAN_REJECTED", "note": "x"})
    assert r.status_code == 404


def test_auto_approved_spot_check(loaded):
    # Re-approving an auto-approval is a conflict; overturning it on spot-check is allowed.
    assert loaded.post("/cases/CVI-001/review", json={"status": "HUMAN_APPROVED", "note": "ok"}).status_code == 409
    r = loaded.post("/cases/CVI-001/review", json={"status": "HUMAN_REJECTED", "note": "Spot-check: COI is a draft"})
    assert r.status_code == 200 and r.json()["review_status"] == "HUMAN_REJECTED"


def test_reevaluation_with_identical_evidence_keeps_review(loaded):
    loaded.post("/cases/CVI-003/review", json={"status": "HUMAN_REJECTED", "note": "Confirmed expired COI"})
    loaded.post("/cases/evaluate", json={"case_dir": "clinic_vendor_intake/expired_missing"})
    assert loaded.get("/cases/CVI-003").json()["review_status"] == "HUMAN_REJECTED"


def test_openapi_lists_all_endpoints(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert {"/health", "/cases", "/cases/{case_id}", "/cases/evaluate", "/cases/{case_id}/review"} <= set(paths)


# ------------------------------------------------------------------ eval harness


def test_eval_on_bundled_fixtures_is_perfect():
    result = run_eval()
    m = result.metrics
    assert m.total == 8 and m.correct == 8 and m.accuracy == 1.0
    assert {d: c.support for d, c in m.per_decision.items()} == {A: 4, N: 2, R: 2}
    assert all(c.precision == 1.0 and c.recall == 1.0 for c in m.per_decision.values())
    assert m.hard_reject_recall == 1.0 and m.false_approvals == 0
    assert m.escalation_rate == 0.25 and m.human_touch_rate == 0.5
    assert {o.profile_id for o in result.outcomes} == {"relocation_audit", "clinic_vendor_intake"}
    rel3 = next(o for o in result.outcomes if o.case_id == "REL-003")
    assert set(rel3.hard_failures) == {"DOC-REQ:lease_agreement", "REL-EXP-001"}


def _outcomes(pairs):
    return [CaseOutcome(case_id=f"C{i}", profile_id="p", case_dir=f"c{i}", expected=e, predicted=p)
            for i, (e, p) in enumerate(pairs)]


def test_compute_metrics_with_errors():
    # 6 cases: one REJECTED missed as NEEDS_REVIEW, one NEEDS_REVIEW wrongly APPROVED.
    m = compute_metrics(_outcomes([(A, A), (A, A), (N, N), (N, A), (R, R), (R, N)]))
    assert m.correct == 4 and m.accuracy == pytest.approx(4 / 6)
    assert m.per_decision[A].precision == pytest.approx(2 / 3) and m.per_decision[A].recall == 1.0
    assert m.per_decision[N].precision == pytest.approx(1 / 2) and m.per_decision[N].recall == pytest.approx(1 / 2)
    assert m.per_decision[R].precision == 1.0 and m.per_decision[R].recall == pytest.approx(1 / 2)
    assert m.hard_reject_recall == pytest.approx(1 / 2)
    assert m.false_approvals == 1
    assert m.escalation_rate == pytest.approx(2 / 6)
    assert m.human_touch_rate == pytest.approx(3 / 6)
    assert m.confusion[R][N] == 1 and m.confusion[N][A] == 1


def test_compute_metrics_undefined_ratios():
    m = compute_metrics(_outcomes([(A, A), (A, A)]))
    assert m.per_decision[R].precision is None and m.per_decision[R].recall is None
    assert m.hard_reject_recall is None
    assert "n/a" in render_markdown(run_eval().model_copy(update={"metrics": m}))
    with pytest.raises(ValueError):
        compute_metrics([])


def test_eval_report_markdown(tmp_path):
    result = run_eval()
    path = write_report(result, tmp_path / "reports" / "eval_report.md")
    text = read_text(path)
    assert text.startswith("# Evaluation report")
    assert "| Decision accuracy | **100.0%** (8/8) |" in text
    assert "| Hard-reject recall | 100.0% |" in text
    assert "| NEEDS_REVIEW | 2 | 2 | 100.0% | 100.0% |" in text
    assert "**DOC-REQ:hipaa_baa**" in text and "✅" in text
    assert path.read_bytes().decode("utf-8") == text  # really UTF-8 on disk (✅, —, ·)


def test_eval_detects_a_regression(tmp_path):
    # Mislabel one fixture: the harness must report it as a miss.
    root = tmp_path / "fixtures"
    shutil.copytree(FIXTURES_DIR, root)
    manifest = root / "relocation_audit" / "clean_a" / "case.json"
    data = json.loads(read_text(manifest))
    data["expected_decision"] = "REJECTED"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    m = run_eval(root).metrics
    assert m.correct == 7 and m.per_decision[R].precision == pytest.approx(2 / 2)
    assert m.per_decision[R].recall == pytest.approx(2 / 3)
    assert "❌" in render_markdown(run_eval(root))


def test_eval_cli_under_cp1252(tmp_path):
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    out = tmp_path / "eval_report.md"
    p = subprocess.run([sys.executable, "-m", "compliance_pipeline", "eval", "-o", str(out), "--min-accuracy", "1.0"],
                       capture_output=True, env=env, timeout=120)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    assert "accuracy=100.0%" in p.stdout.decode("utf-8")
    assert "✅" in read_text(out)


def test_eval_cli_min_accuracy_gate(tmp_path):
    root = tmp_path / "fixtures"
    shutil.copytree(FIXTURES_DIR / "relocation_audit" / "clean_a", root / "x")
    data = json.loads(read_text(root / "x" / "case.json"))
    data["expected_decision"] = "REJECTED"
    (root / "x" / "case.json").write_text(json.dumps(data), encoding="utf-8")
    p = subprocess.run([sys.executable, "-m", "compliance_pipeline", "eval", "--fixtures", str(root),
                        "-o", str(tmp_path / "r.md"), "--min-accuracy", "0.9"], capture_output=True, timeout=120)
    assert p.returncode == 1


def test_serve_command_is_wired():
    p = subprocess.run([sys.executable, "-m", "compliance_pipeline", "serve", "--help"], capture_output=True, timeout=60)
    assert p.returncode == 0 and b"--port" in p.stdout
