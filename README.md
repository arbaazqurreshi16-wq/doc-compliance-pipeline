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

**Step 1 (this commit):** project scaffold, schemas, compliance profiles,
ingestion, offline deterministic extractor + LLM plug-in interface, fixtures, tests.
Step 2 will add the rules engine and decision logic; step 3 the FastAPI service.

## Quick start

```powershell
uv sync
uv run pytest
uv run compliance-pipeline profiles
uv run compliance-pipeline extract compliance_pipeline/fixtures/relocation_audit/clean_a
```

## Layout

```
compliance_pipeline/
  schemas.py        DocumentRecord, ExtractedField, CaseBundle, RuleResult, AuditDecision, ComplianceProfile
  io_utils.py       UTF-8-only read/write helpers + configure_utf8_stdio()
  ingest.py         case folder (case.json manifest + docs) -> RawDocument list
  extractor.py      BaseExtractor, OfflineExtractor, LLMExtractor, get_extractor()
  pipeline.py       build_case_bundle(case_dir) -> CaseBundle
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
