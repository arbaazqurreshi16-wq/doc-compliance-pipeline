# Evaluation report

- Generated: 2026-12-17 14:44 UTC · pipeline v0.1.0 · offline extractor
- Cases: **8** across 2 profiles · result: **PASS**

## Summary

| Metric | Value |
|---|---|
| Decision accuracy | **100.0%** (8/8) |
| Hard-reject recall | 100.0% |
| False approvals (non-APPROVED auto-approved) | 0 |
| Human-review escalation rate (NEEDS_REVIEW) | 25.0% |
| Human-touch rate (any non-APPROVED) | 50.0% |

## Per-decision precision / recall

| Decision | Support | Predicted | Precision | Recall |
|---|---:|---:|---:|---:|
| APPROVED | 4 | 4 | 100.0% | 100.0% |
| NEEDS_REVIEW | 2 | 2 | 100.0% | 100.0% |
| REJECTED | 2 | 2 | 100.0% | 100.0% |

## Confusion matrix (rows = expected, columns = predicted)

| expected \ predicted | APPROVED | NEEDS_REVIEW | REJECTED |
|---|---:|---:|---:|
| APPROVED | 4 | 0 | 0 |
| NEEDS_REVIEW | 0 | 2 | 0 |
| REJECTED | 0 | 0 | 2 |

## Cases

| Case | Profile | Expected | Predicted | ✓ | Triggered rules |
|---|---|---|---|:-:|---|
| CVI-001 | clinic_vendor_intake | APPROVED | APPROVED | ✅ | — |
| CVI-002 | clinic_vendor_intake | APPROVED | APPROVED | ✅ | — |
| CVI-003 | clinic_vendor_intake | REJECTED | REJECTED | ✅ | **DOC-REQ:hipaa_baa**, **CVI-EXP-002** |
| CVI-004 | clinic_vendor_intake | NEEDS_REVIEW | NEEDS_REVIEW | ✅ | CVI-X-002, CVI-X-004 |
| REL-001 | relocation_audit | APPROVED | APPROVED | ✅ | — |
| REL-002 | relocation_audit | APPROVED | APPROVED | ✅ | — |
| REL-003 | relocation_audit | REJECTED | REJECTED | ✅ | **DOC-REQ:lease_agreement**, **REL-EXP-001** |
| REL-004 | relocation_audit | NEEDS_REVIEW | NEEDS_REVIEW | ✅ | REL-X-002, REL-X-003 |

Bold rule ids are HARD failures; the rest are WARNING-level.
