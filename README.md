# doc-compliance-pipeline

Document Intake & Compliance Validation Pipeline. Ingests messy multi-format
documents, extracts strictly typed fields (Pydantic), checks them against a
swappable SOP/compliance profile, and produces an auditable decision:

| Decision | When |
|---|---|
| `APPROVED` | All required documents present, high-confidence fields, zero rule violations |
| `NEEDS_REVIEW` | Low extraction confidence, conflicting dates/amounts across documents, warnings |
| `REJECTED` | Missing mandatory documents, expired IDs/certificates, hard violations |

## Status

- **Step 1:** project scaffold, schemas, compliance profiles, ingestion, offline
  deterministic extractor + LLM plug-in interface, fixtures, tests.
- **Step 2:** deterministic rule engine (`rules_engine.py`), decision logic, and the
  SQLite audit trail with human review (`store.py`).
- Next: FastAPI service.

## Decision policy

Checks: mandatory-document completeness, required-field extraction, expiry
windows, cross-document consistency (exact / normalized text / date-within-days /
amount within % or absolute tolerance), numeric thresholds, and confidence of
every critical field (required fields + any field a rule reads).

| Result | Decision |
|---|---|
| any FAIL with severity `HARD` | `REJECTED` |
| otherwise any FAIL with severity `WARNING` | `NEEDS_REVIEW` |
| otherwise | `APPROVED` |

A field that cannot be extracted, or a document that is valid but inside its
expiry warning window, is a `WARNING`, never a silent pass. Every `RuleResult`
carries evidence: doc id, field, normalized value, and the verbatim source quote.

## Audit store

`ComplianceStore(path)` (default `compliance_audit.db`, `":memory:"` for tests):
`save_report`, `get_case`, `list_cases(decision=, review_status=)`,
`submit_human_review(case_id, status, note)`, `review_history`.

- One row per `case_id` (upsert). An identical re-run changes nothing and keeps any
  human review; changed evidence resets review state and is logged.
- `APPROVED` starts as `AUTO_APPROVED`; everything else starts as `PENDING`.
- Allowed human transitions: `PENDING -> HUMAN_APPROVED | HUMAN_REJECTED`,
  `AUTO_APPROVED -> HUMAN_REJECTED` (spot-check). Human decisions are final and need a note.
- `review_events` is an append-only log of every status change.

## Quick start

```powershell
uv sync
uv run pytest
uv run compliance-pipeline profiles
uv run compliance-pipeline extract compliance_pipeline/fixtures/relocation_audit/clean_a
uv run compliance-pipeline evaluate compliance_pipeline/fixtures/relocation_audit/cross_doc_mismatch --db compliance_audit.db
uv run compliance-pipeline cases --db compliance_audit.db --review-status PENDING
uv run compliance-pipeline review REL-004 HUMAN_APPROVED "HR confirmed preferred name" --db compliance_audit.db
```

## Layout

```
compliance_pipeline/
  schemas.py        DocumentRecord, ExtractedField, CaseBundle, RuleResult, AuditDecision, ComplianceProfile
  io_utils.py       UTF-8-only read/write helpers + configure_utf8_stdio()
  ingest.py         case folder (case.json manifest + docs) -> RawDocument list
  extractor.py      BaseExtractor, OfflineExtractor, LLMExtractor, get_extractor()
  rules_engine.py   deterministic checks + evaluate_case(bundle, profile) -> AuditReport
  store.py          SQLite audit trail (cases, review_events) + human review
  pipeline.py       build_case_bundle(case_dir) -> CaseBundle; run_case(..., store=)
  cli.py            `compliance-pipeline` entrypoint
  profiles/         relocation_audit.json, clinic_vendor_intake.json (+ load_profile)
  fixtures/<profile>/{clean_a,clean_b,expired_missing,cross_doc_mismatch}/
tests/
```

## Encoding

All file I/O goes through `io_utils` with an explicit `utf-8` encoding (reads
accept a BOM). CLI entrypoints call `configure_utf8_stdio()` first, so
non-ASCII names print safely on a Windows cp1252 console.

## Plugging in an LLM

`LLMExtractor(complete=fn)` takes any `prompt -> JSON text` callable. Returned
`source_quote`s are verified verbatim against the document; unverifiable quotes
cap confidence at 0.5, which routes the case to human review.
