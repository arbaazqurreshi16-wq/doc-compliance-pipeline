"""Strictly typed data contracts for the pipeline.

Documents -> ExtractedField -> DocumentRecord -> CaseBundle -> RuleResult -> AuditDecision.
Compliance profiles (the SOP/Matrix) are validated by ComplianceProfile.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


# --------------------------------------------------------------------------- enums


class AuditDecision(StrEnum):
    APPROVED = "APPROVED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    REJECTED = "REJECTED"


class Severity(StrEnum):
    INFO = "INFO"
    WARNING = "WARNING"  # failure -> NEEDS_REVIEW
    HARD = "HARD"  # failure -> REJECTED


class RuleStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_EVALUATED = "NOT_EVALUATED"


class MediaType(StrEnum):
    TEXT = "text"
    EMAIL = "email"
    JSON = "json"
    PDF = "pdf"
    IMAGE = "image"
    UNKNOWN = "unknown"


FieldType = Literal["string", "date", "money", "number", "email"]
FieldValue = date | float | str | None


# ----------------------------------------------------------------- extraction


class ExtractedField(_Strict):
    name: str = Field(min_length=1)
    value: FieldValue
    value_type: FieldType = "string"
    confidence: float = Field(ge=0.0, le=1.0)
    source_quote: str = Field(
        default="", description="Verbatim text from the source document supporting the value."
    )

    @model_validator(mode="after")
    def _coerce_and_check(self) -> "ExtractedField":
        v = self.value
        if v is not None:
            if self.value_type == "date" and not isinstance(v, date):
                object.__setattr__(self, "value", date.fromisoformat(str(v)))
            elif self.value_type in ("money", "number") and not isinstance(v, float):
                object.__setattr__(self, "value", float(v))
            elif self.value_type in ("string", "email") and not isinstance(v, str):
                # JSON-mode validation may parse an ISO-looking string as a date; keep it a string.
                if isinstance(v, date):
                    object.__setattr__(self, "value", v.isoformat())
                else:
                    raise ValueError(f"{self.name}: expected str value for {self.value_type}")
            if not self.source_quote.strip():
                raise ValueError(f"{self.name}: a non-empty source_quote is required for a value")
        return self


class DocumentRecord(_Strict):
    doc_id: str
    case_id: str
    doc_type: str
    source_path: str
    media_type: MediaType
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    extractor: str
    fields: dict[str, ExtractedField] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _keys_match_names(self) -> "DocumentRecord":
        for key, f in self.fields.items():
            if key != f.name:
                raise ValueError(f"field key {key!r} does not match field name {f.name!r}")
        return self

    def get(self, field_name: str) -> ExtractedField | None:
        return self.fields.get(field_name)

    @property
    def min_confidence(self) -> float:
        return min((f.confidence for f in self.fields.values()), default=0.0)


class CaseBundle(_Strict):
    case_id: str
    profile_id: str
    as_of: date = Field(description="Reference date for expiry checks (makes runs reproducible).")
    documents: list[DocumentRecord] = Field(default_factory=list)

    @field_validator("documents")
    @classmethod
    def _unique_doc_ids(cls, docs: list[DocumentRecord]) -> list[DocumentRecord]:
        ids = [d.doc_id for d in docs]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate doc_id in bundle")
        return docs

    @property
    def doc_types(self) -> set[str]:
        return {d.doc_type for d in self.documents}

    def documents_of_type(self, doc_type: str) -> list[DocumentRecord]:
        return [d for d in self.documents if d.doc_type == doc_type]


# ----------------------------------------------------------------- rule output


class Evidence(_Strict):
    doc_id: str | None = None
    field: str | None = None
    value: str | float | None = Field(default=None, description="Display value; dates as ISO strings.")
    source_quote: str | None = None

    @field_validator("value", mode="before")
    @classmethod
    def _dates_to_iso(cls, v: object) -> object:
        return v.isoformat() if isinstance(v, date) else v


class RuleResult(_Strict):
    rule_id: str = Field(min_length=1)
    check: Literal["completeness", "required_field", "expiry", "cross_document", "threshold", "confidence", "other"] = "other"
    severity: Severity
    status: RuleStatus
    message: str = Field(min_length=1)
    evidence: list[Evidence] = Field(default_factory=list)

    @property
    def is_hard_failure(self) -> bool:
        return self.status is RuleStatus.FAIL and self.severity is Severity.HARD

    @property
    def is_warning(self) -> bool:
        return self.status is RuleStatus.FAIL and self.severity is Severity.WARNING


class AuditReport(_Strict):
    case_id: str
    profile_id: str
    profile_version: str = ""
    as_of: date | None = None
    decision: AuditDecision
    rule_results: list[RuleResult]
    reasons: list[str] = Field(default_factory=list)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ------------------------------------------------------- compliance profile


class FieldSpec(_Strict):
    name: str
    type: FieldType = "string"
    aliases: list[str] = Field(default_factory=list, description="Labels the field may appear under.")


class RequiredDocument(_Strict):
    doc_type: str
    description: str = ""
    mandatory: bool = True
    aliases: list[str] = Field(default_factory=list, description="Alternate names / filename hints.")
    fields: list[FieldSpec]
    required_fields: list[str]

    @model_validator(mode="after")
    def _required_fields_declared(self) -> "RequiredDocument":
        declared = {f.name for f in self.fields}
        missing = set(self.required_fields) - declared
        if missing:
            raise ValueError(f"{self.doc_type}: required_fields not declared in fields: {sorted(missing)}")
        return self


class FieldRef(_Strict):
    doc_type: str
    field: str


class ExpiryRule(_Strict):
    rule_id: str
    doc_type: str
    field: str
    min_days_valid: int = Field(ge=0, description="Must still be valid this many days after as_of.")
    severity: Severity = Severity.HARD
    warn_within_days: int | None = Field(
        default=None, ge=0, description="Valid but expiring within this window -> WARNING."
    )


class CrossDocumentRule(_Strict):
    rule_id: str
    description: str = ""
    left: FieldRef
    right: FieldRef
    comparator: Literal["equals", "equals_normalized", "date_within_days", "amount_within_pct", "amount_within_abs"]
    tolerance: float = Field(
        default=0.0, ge=0, description="days for dates, percent for amount_within_pct, currency units for amount_within_abs"
    )
    severity: Severity = Severity.WARNING


class ThresholdRule(_Strict):
    rule_id: str
    description: str = ""
    target: FieldRef
    op: Literal[">=", "<=", ">", "<", "=="]
    value: float
    severity: Severity = Severity.HARD


class ComplianceProfile(_Strict):
    profile_id: str
    name: str
    version: str
    description: str = ""
    min_field_confidence: float = Field(default=0.85, ge=0, le=1)
    required_documents: list[RequiredDocument]
    expiry_rules: list[ExpiryRule] = Field(default_factory=list)
    cross_document_rules: list[CrossDocumentRule] = Field(default_factory=list)
    threshold_rules: list[ThresholdRule] = Field(default_factory=list)

    @model_validator(mode="after")
    def _refs_resolve(self) -> "ComplianceProfile":
        declared = {d.doc_type: {f.name for f in d.fields} for d in self.required_documents}

        def check(ref_doc: str, ref_field: str, rule_id: str) -> None:
            if ref_doc not in declared:
                raise ValueError(f"{rule_id}: unknown doc_type {ref_doc!r}")
            if ref_field not in declared[ref_doc]:
                raise ValueError(f"{rule_id}: unknown field {ref_doc}.{ref_field}")

        ids: list[str] = []
        for r in self.expiry_rules:
            check(r.doc_type, r.field, r.rule_id)
            ids.append(r.rule_id)
        for r in self.cross_document_rules:
            check(r.left.doc_type, r.left.field, r.rule_id)
            check(r.right.doc_type, r.right.field, r.rule_id)
            ids.append(r.rule_id)
        for r in self.threshold_rules:
            check(r.target.doc_type, r.target.field, r.rule_id)
            ids.append(r.rule_id)
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate rule_id in profile")
        return self

    def document_spec(self, doc_type: str) -> RequiredDocument | None:
        return next((d for d in self.required_documents if d.doc_type == doc_type), None)
