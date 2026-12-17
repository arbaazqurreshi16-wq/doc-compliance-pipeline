# doc-compliance-pipeline

**Document Intake & Compliance Validation Pipeline.** Ingests messy multi-format
documents (scan transcriptions, emails, JSON exports), extracts strictly typed
fields with Pydantic, checks them against a swappable SOP/compliance profile using
deterministic rules, and produces a verifiable audit decision with evidence for
every rule. Every decision is persisted to an SQLite audit trail with a human
review queue, exposed over a FastAPI service, and benchmarked by an offline
evaluation harness.

| Decision | When |
|---|---|
| `APPROVED` | All required documents present, critical fields extracted with high confidence, zero rule violations |
| `NEEDS_REVIEW` | Low extraction confidence, conflicting names/dates/amounts across documents, expiring-soon or other warnings |
| `REJECTED` | Missing mandatory documents, expired IDs/certificates, or hard compliance violations |

Current benchmark ([eval_report.md](eval_report.md)): **8/8 cases correct**, 100% hard-reject recall, 0 false approvals.

## Architecture

```
                    case folder (case.json + .txt / .eml / .json / .pdf / images)
                    or inline JSON payload  ──────────────────────────────┐
                                  │                                       │
                                  ▼                                       │
  ┌──────────────┐     ┌─────────────────┐     ┌──────────────────────┐   │
  │  profiles/   │────▶│   ingest.py     │────▶│    extractor.py      │   │
  │  *.json SOP  │     │ manifest, media │     │ Offline (default)    │   │
  │ (swappable)  │     │ type, sha256,   │     │ LLM (pluggable,      │   │
  └──────┬───────┘     │ UTF-8 read      │     │  quote-verified)     │   │
         │             └─────────────────┘     └──────────┬───────────┘   │
         │                                                │ CaseBundle    │
         │                                                ▼ (typed fields │
         │             ┌──────────────────────────────────────┐ + quotes) │
         └────────────▶│           rules_engine.py            │           │
                       │ completeness · required fields ·     │           │
                       │ expiry · cross-document · thresholds │           │
                       │ · confidence  ──▶ decide()           │           │
                       └──────────────────┬───────────────────┘           │
                                          │ AuditReport (RuleResult[] +   │
                                          ▼  evidence, decision, reasons) │
  ┌──────────────┐     ┌──────────────────────────────────────┐           │
  │   eval.py    │     │              store.py                │◀──────────┘
  │ benchmark vs │     │ SQLite: cases (idempotent upsert),   │   api.py (FastAPI)
  │ expected →   │     │ review_events (append-only history), │   cli.py (evaluate,
  │ eval_report  │     │ human review state machine           │   cases, review,
  └──────────────┘     └──────────────────────────────────────┘   eval, serve)
```

## Profiles

Profiles are JSON files in `compliance_pipeline/profiles/`, validated by
`ComplianceProfile` at load time (a rule that references an unknown document or
field fails immediately). Add a new SOP by dropping in another JSON file.

### `relocation_audit` — Employee Relocation Audit

| Document | Mandatory | Key fields |
|---|:-:|---|
| `passport` | ✓ | full_name, passport_number, expiry_date |
| `offer_letter` | ✓ | employee_name, start_date, relocation_allowance |
| `lease_agreement` | ✓ | tenant_name, lease_start, monthly_rent |
| `expense_claim` (JSON) | ✓ | employee_name, total_claimed, move_date |

Rules: passport valid ≥ 180 days (HARD), warning inside 365 days · passport name =
offer name · claimant = offer name · lease start within 30 days of job start ·
move date within 14 days of lease start (WARNING) · claim ≤ 25,000 (HARD).

### `clinic_vendor_intake` — Clinic Vendor Intake

| Document | Mandatory | Key fields |
|---|:-:|---|
| `business_license` | ✓ | vendor_name, license_number, expiry_date |
| `insurance_certificate` | ✓ | insured_name, policy_number, coverage_amount, expiry_date |
| `w9` (JSON) | ✓ | legal_name, tin |
| `hipaa_baa` | ✓ | vendor_name, effective_date, signed_by |
| `intake_email` (.eml) | – | contact_email, stated_coverage |

Rules: license not expired, insurance valid ≥ 30 days (HARD) with warning windows ·
license, insured and BAA names = W-9 legal name · emailed coverage within 1% of the
certificate (WARNING) · coverage ≥ USD 1,000,000 (HARD).

### Fixtures

Each profile ships 4 labelled cases in `compliance_pipeline/fixtures/<profile>/`:
`clean_a`, `clean_b` (APPROVED), `expired_missing` (REJECTED) and
`cross_doc_mismatch` (NEEDS_REVIEW). `case.json` holds `as_of` (the reference date
for expiry checks, so runs are reproducible) and `expected_decision`.

## Decision policy

| Rule outcome | Decision |
|---|---|
| any FAIL with severity `HARD` | `REJECTED` |
| otherwise any FAIL with severity `WARNING` | `NEEDS_REVIEW` |
| otherwise | `APPROVED` |

- A required field that could not be extracted, or a rule that cannot be verified, is a
  `WARNING` — never a silent pass.
- Confidence is checked on every *critical* field (required fields plus any field a rule
  reads) against the profile's `min_field_confidence` (0.85). Ambiguous dates such as
  `03/04/2027` (0.6) and values found only in free text (0.7) fall below it by design.
- Every `RuleResult` carries evidence: doc id, field, normalized value and the verbatim
  source quote (e.g. `Date of Expiry: 2027-03-10`, `days_remaining: 54`).

## Quick start

Requires [uv](https://docs.astral.sh/uv/). Python 3.11+ is installed by uv if needed.

```powershell
uv sync
uv run pytest                                   # 197 tests

# Benchmark all fixtures, write eval_report.md (non-zero exit below the gate)
uv run compliance-pipeline eval --min-accuracy 1.0

# Evaluate one case, print the AuditReport, and save it to the audit DB
uv run compliance-pipeline evaluate compliance_pipeline/fixtures/relocation_audit/cross_doc_mismatch --db compliance_audit.db

# Review queue
uv run compliance-pipeline cases --db compliance_audit.db --review-status PENDING
uv run compliance-pipeline review REL-004 HUMAN_APPROVED "HR confirmed preferred name" --db compliance_audit.db

# Inspect raw extraction only
uv run compliance-pipeline extract compliance_pipeline/fixtures/clinic_vendor_intake/clean_b

# API on http://127.0.0.1:8020 (interactive docs at /docs)
uv run compliance-pipeline serve --port 8020 --db compliance_audit.db
```

## API

| Method & path | Purpose | Notable responses |
|---|---|---|
| `GET /health` | Service status, version, loaded profiles, DB path, case count | 200 |
| `GET /cases?profile=&decision=&review_status=` | List case summaries (all filters optional, combinable) | 200, 422 on an invalid enum |
| `GET /cases/{case_id}` | Full record: extracted bundle, rule-by-rule trace with evidence, `review_events` history | 404 |
| `POST /cases/evaluate` | Run extraction + rules, upsert to SQLite, return the `AuditReport` | 400, 403, 404, 422 |
| `POST /cases/{case_id}/review` | Human decision `HUMAN_APPROVED` / `HUMAN_REJECTED` with a required note | 404, 409, 422 |

`POST /cases/evaluate` takes exactly one of:

```jsonc
{"case_dir": "relocation_audit/clean_a"}            // relative to an allowed case root, or absolute inside one
{"case": {"case_id": "NEW-1", "profile_id": "relocation_audit", "as_of": "2027-01-15",
          "documents": [{"file": "passport.txt", "doc_type": "passport", "content": "Full Name: ..."}]}}
```

`case_dir` may only point inside the allowed case roots (default: the bundled fixtures;
set `COMPLIANCE_CASE_ROOTS`, `os.pathsep`-separated, to add your intake folders). Paths
outside them get `403`. The DB path comes from `--db` / `create_app(db_path=)` /
`COMPLIANCE_DB_PATH` (default `compliance_audit.db`).

### Review rules

- `APPROVED` cases start as `AUTO_APPROVED`; everything else starts as `PENDING`.
- `PENDING → HUMAN_APPROVED | HUMAN_REJECTED`; `AUTO_APPROVED → HUMAN_REJECTED` (spot-check override).
- Human decisions are final: a second review returns `409 Conflict`. A blank note returns `422`.
- Re-evaluating a case with identical evidence keeps the human review. If the evidence changes,
  review state resets (`AUTO_APPROVED`/`PENDING`) and the change is logged in `review_events`.

## Evaluation metrics

`compliance-pipeline eval` reports overall decision accuracy, per-decision
precision/recall with a confusion matrix, **hard-reject recall** (share of truly
REJECTED cases caught), **false approvals** (non-APPROVED cases auto-approved; the
costly error), the **escalation rate** (share routed to NEEDS_REVIEW) and the
**human-touch rate** (share needing any human look).

## CI & Docker

### Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request to `main`:

1. **Matrix:** `ubuntu-latest` and `windows-latest` × Python 3.11 and 3.13, all with `PYTHONUTF8=1`.
   The Windows legs are there for the cp1252 console and CRLF problems this project guards against.
2. `uv sync --dev --locked` installs the exact versions from `uv.lock`.
3. `uv run pytest` runs the full suite.
4. **Eval gate:** `uv run python -m compliance_pipeline.cli eval --min-accuracy 1.0` re-scores every
   labelled fixture and exits non-zero if any decision regresses. The resulting `eval_report.md`
   is posted to the job summary and uploaded as an artifact.
5. **Docker job** (after tests pass): builds the image, starts it, and checks `/health`, a real
   `/cases/evaluate` call and that the container is not running as root.

Run the same gate locally:

```powershell
uv run pytest
uv run python -m compliance_pipeline.cli eval --min-accuracy 1.0
```

### Container

`python:3.11-slim` + `uv` (locked, no dev dependencies), runs as the non-root `app` user
(uid 10001), serves on port 8020, keeps the audit DB at `/data/compliance_audit.db` on a volume,
and has a `HEALTHCHECK` on `/health`.

```bash
docker build -t doc-compliance-pipeline .
docker run --rm -p 8020:8020 -v dcp-data:/data doc-compliance-pipeline
# open http://127.0.0.1:8020/docs

# with your own intake folder and settings (see .env.example)
docker run --rm -p 8020:8020 -v dcp-data:/data \
  -v /srv/intake:/intake:ro -e COMPLIANCE_CASE_ROOTS=/intake \
  --env-file .env doc-compliance-pipeline
```

### Configuration

All settings are optional environment variables, documented in [`.env.example`](.env.example):
`COMPLIANCE_DB_PATH` (audit DB; `COMPLIANCE_DB` still works as an alias), `COMPLIANCE_CASE_ROOTS`
(the `/cases/evaluate` allowlist) and placeholder keys for a future LLM extractor adapter. With
nothing set, everything runs offline.

## Windows / encoding

All file I/O passes an explicit `encoding="utf-8"` (reads accept a BOM); a test
scans the package to enforce it. Every CLI entrypoint calls `configure_utf8_stdio()`
before printing, and tests run the CLI under a `cp1252` console to prove non-ASCII
names (`José Müller`, `Café Lumière`) print safely. `.vscode/settings.json` opens
terminals in the workspace folder with PowerShell `-NoLogo` and `PYTHONUTF8=1`, and
`.gitattributes` keeps every file LF so fixture hashes match across operating systems.

## Plugging in an LLM

`LLMExtractor(complete=fn)` accepts any `prompt -> JSON text` callable and has the same
contract as the offline extractor. Each returned `source_quote` is checked against the
document word for word: an unverifiable quote caps that field's confidence at 0.5, so the
case is routed to human review instead of being approved on a hallucination.

## Layout

```
compliance_pipeline/
  schemas.py        DocumentRecord, ExtractedField, CaseBundle, RuleResult, AuditReport, ComplianceProfile
  io_utils.py       UTF-8-only file helpers + configure_utf8_stdio()
  ingest.py         case folder -> RawDocument[]; discover_cases()
  extractor.py      BaseExtractor, OfflineExtractor, LLMExtractor, get_extractor()
  rules_engine.py   deterministic checks + evaluate_case(bundle, profile) -> AuditReport
  store.py          SQLite audit trail (cases, review_events) + review state machine
  pipeline.py       build_case_bundle(), run_case(..., store=)
  api.py            FastAPI app factory create_app(db_path, case_roots)
  eval.py           benchmark harness + Markdown report
  cli.py            extract · evaluate · cases · review · eval · serve
  profiles/         relocation_audit.json, clinic_vendor_intake.json
  fixtures/         <profile>/{clean_a, clean_b, expired_missing, cross_doc_mismatch}/
tests/              test_step1_* … test_step4_* (197 tests)
.github/workflows/  ci.yml (tests + eval gate on Linux/Windows, Docker smoke test)
Dockerfile          python:3.11-slim + uv, non-root, port 8020
.env.example        optional configuration (offline by default)
```
