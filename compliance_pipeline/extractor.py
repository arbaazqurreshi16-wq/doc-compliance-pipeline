"""Pluggable field extractors.

``BaseExtractor`` owns everything that is extractor-independent (doc-type
resolution, building the ``DocumentRecord``). Concrete extractors only
implement ``extract_fields``:

* ``OfflineExtractor`` - deterministic, no network. Parses ``Label: value``
  lines in text/email documents and keys in JSON documents, using the field
  specs and aliases declared in the compliance profile.
* ``LLMExtractor`` - same contract, backed by any ``prompt -> JSON text``
  callable you inject later (Claude, a local model, a test fake). Quotes the
  model returns are verified against the source text.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import date, datetime
from typing import Any

from compliance_pipeline.ingest import RawDocument
from compliance_pipeline.schemas import (
    ComplianceProfile,
    DocumentRecord,
    ExtractedField,
    FieldSpec,
    FieldType,
    MediaType,
    RequiredDocument,
)

UNKNOWN_DOC_TYPE = "unknown"

# Base confidence by how the value was located.
CONF_JSON_KEY = 0.99
CONF_LABELLED_LINE = 0.97
CONF_PROSE_FALLBACK = 0.70  # deliberately below typical profile thresholds


class ExtractorUnavailable(RuntimeError):
    """Raised when an extractor cannot run (e.g. LLM backend not configured)."""


def norm_label(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^0-9a-z]+", " ", text.lower())).strip()


# ------------------------------------------------------------------ normalizers

_ISO_DATE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_TEXT_DATE_FORMATS = ("%d %B %Y", "%d %b %Y", "%B %d %Y", "%b %d %Y", "%d %B, %Y", "%B %d, %Y", "%b %d, %Y")
_NUMERIC_DATE = re.compile(r"\b(\d{1,2})[/.](\d{1,2})[/.](\d{4})\b")
_TEXT_DATE = re.compile(
    r"\b(\d{1,2}\s+[A-Za-z]{3,9},?\s+\d{4}|[A-Za-z]{3,9}\.?\s+\d{1,2},?\s+\d{4})\b"
)
_MONEY = re.compile(
    r"(?P<cur>[A-Z]{3}|\$|€|£)?\s*(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?P<mult>million|mm|m|k)?\b",
    re.IGNORECASE,
)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def parse_date(raw: str) -> tuple[date, float] | None:
    """Return (date, confidence factor). Ambiguous dd/mm vs mm/dd lowers confidence."""
    if m := _ISO_DATE.search(raw):
        try:
            return date(int(m[1]), int(m[2]), int(m[3])), 1.0
        except ValueError:
            return None
    if m := _TEXT_DATE.search(raw):
        candidate = re.sub(r"\s+", " ", m[1].replace(".", ""))
        for fmt in _TEXT_DATE_FORMATS:
            for c in (candidate, candidate.replace(",", "")):
                try:
                    return datetime.strptime(c, fmt).date(), 0.99
                except ValueError:
                    continue
    if m := _NUMERIC_DATE.search(raw):
        a, b, y = int(m[1]), int(m[2]), int(m[3])
        options = []
        for month, day in ((a, b), (b, a)):  # US first, then day-first
            try:
                options.append(date(y, month, day))
            except ValueError:
                pass
        if not options:
            return None
        if len(set(options)) == 1:
            return options[0], 0.95
        return options[0], 0.6  # genuinely ambiguous -> force human review
    return None


def parse_money(raw: str) -> tuple[float, float] | None:
    m = _MONEY.search(raw.replace("\u00a0", " "))
    if not m:
        return None
    value = float(m["num"].replace(",", ""))
    mult = (m["mult"] or "").lower()
    if mult in ("m", "mm", "million"):
        return value * 1_000_000, 0.92
    if mult == "k":
        return value * 1_000, 0.92
    return value, 1.0


def normalize_value(raw: str, ftype: FieldType) -> tuple[Any, float] | None:
    raw = raw.strip()
    if not raw:
        return None
    match ftype:
        case "date":
            return parse_date(raw)
        case "money" | "number":
            return parse_money(raw)
        case "email":
            m = _EMAIL.search(raw)
            return (m[0].lower(), 1.0) if m else None
        case _:
            return raw.strip(" \t,;"), 1.0


# ------------------------------------------------------------------ base class


class BaseExtractor(ABC):
    name: str = "base"

    @abstractmethod
    def extract_fields(
        self, raw: RawDocument, spec: RequiredDocument
    ) -> tuple[dict[str, ExtractedField], list[str]]:
        """Return (fields keyed by name, notes)."""

    # Shared, extractor-independent logic -------------------------------------

    def resolve_doc_type(self, raw: RawDocument, profile: ComplianceProfile) -> str:
        known = {d.doc_type for d in profile.required_documents}
        if raw.doc_type_hint:
            return raw.doc_type_hint
        declared = _declared_doc_type(raw)
        candidates = [declared] if declared else []
        candidates.append(raw.path.stem)
        for cand in candidates:
            n = norm_label(cand)
            for d in profile.required_documents:
                if n == norm_label(d.doc_type) or n in {norm_label(a) for a in d.aliases}:
                    return d.doc_type
        stem = norm_label(raw.path.stem)
        for d in profile.required_documents:
            for label in [d.doc_type, *d.aliases]:
                if norm_label(label) and norm_label(label) in stem:
                    return d.doc_type
        return declared if declared in known else UNKNOWN_DOC_TYPE

    def extract(self, raw: RawDocument, profile: ComplianceProfile) -> DocumentRecord:
        doc_type = self.resolve_doc_type(raw, profile)
        spec = profile.document_spec(doc_type)
        fields: dict[str, ExtractedField] = {}
        notes: list[str] = []
        if spec is None:
            notes.append(f"doc_type {doc_type!r} is not defined in profile {profile.profile_id!r}")
        else:
            fields, notes = self.extract_fields(raw, spec)
            missing = [f for f in spec.required_fields if f not in fields]
            if missing:
                notes.append(f"required fields not found: {', '.join(missing)}")
        return DocumentRecord(
            doc_id=raw.doc_id,
            case_id=raw.case_id,
            doc_type=doc_type,
            source_path=raw.path.as_posix(),
            media_type=raw.media_type,
            sha256=raw.sha256,
            extractor=self.name,
            fields=fields,
            notes=notes,
        )


def _declared_doc_type(raw: RawDocument) -> str | None:
    if raw.text is None:
        return None
    if raw.media_type is MediaType.JSON:
        try:
            data = json.loads(raw.text)
        except json.JSONDecodeError:
            return None
        return data.get("document_type") if isinstance(data, dict) else None
    m = re.search(r"^\s*document[ _-]?type\s*:\s*(.+?)\s*$", raw.text, re.IGNORECASE | re.MULTILINE)
    return m[1] if m else None


# ------------------------------------------------------------------ offline


_LABEL_LINE = re.compile(r"^\s*(?P<label>[A-Za-z][A-Za-z0-9 /#()'&.\-]{0,60}?)\s*[:=]\s*(?P<value>.+?)\s*$")


class OfflineExtractor(BaseExtractor):
    """Deterministic extractor for ``.txt`` / ``.eml`` / ``.json`` fixtures."""

    name = "offline"

    def extract_fields(self, raw, spec):
        if raw.text is None:
            return {}, [
                f"offline extractor cannot read {raw.media_type.value} files; "
                "route to an OCR/LLM extractor or human review"
            ]
        if raw.media_type is MediaType.JSON:
            return self._from_json(raw.text, spec)
        return self._from_text(raw.text, spec)

    @staticmethod
    def _label_map(spec: RequiredDocument) -> dict[str, FieldSpec]:
        out: dict[str, FieldSpec] = {}
        for f in spec.fields:
            for label in [f.name, *f.aliases]:
                out.setdefault(norm_label(label), f)
        return out

    def _from_json(self, text, spec):
        notes: list[str] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return {}, [f"invalid JSON: {exc}"]
        if not isinstance(data, dict):
            return {}, ["JSON document root is not an object"]
        flat = dict(data)
        if isinstance(data.get("fields"), dict):
            flat.update(data["fields"])
        labels = self._label_map(spec)
        fields: dict[str, ExtractedField] = {}
        for key, val in flat.items():
            fspec = labels.get(norm_label(key))
            if fspec is None or fspec.name in fields or val is None or isinstance(val, (dict, list)):
                continue
            parsed = normalize_value(str(val), fspec.type)
            quote = f'"{key}": {json.dumps(val, ensure_ascii=False)}'
            if parsed is None:
                notes.append(f"could not parse {fspec.name} from {quote}")
                continue
            value, factor = parsed
            fields[fspec.name] = ExtractedField(
                name=fspec.name, value=value, value_type=fspec.type,
                confidence=round(CONF_JSON_KEY * factor, 4), source_quote=quote,
            )
        return fields, notes

    def _from_text(self, text, spec):
        notes: list[str] = []
        labels = self._label_map(spec)
        fields: dict[str, ExtractedField] = {}
        for line in text.splitlines():
            m = _LABEL_LINE.match(line)
            if not m:
                continue
            fspec = labels.get(norm_label(m["label"]))
            if fspec is None or fspec.name in fields:
                continue
            parsed = normalize_value(m["value"], fspec.type)
            if parsed is None:
                notes.append(f"could not parse {fspec.name} from line: {line.strip()!r}")
                continue
            value, factor = parsed
            fields[fspec.name] = ExtractedField(
                name=fspec.name, value=value, value_type=fspec.type,
                confidence=round(CONF_LABELLED_LINE * factor, 4), source_quote=line.strip(),
            )
        # Prose fallback for typed fields mentioned in running text ("our coverage is $2M").
        for fspec in spec.fields:
            if fspec.name in fields or fspec.type not in ("date", "money", "number"):
                continue
            hit = self._prose_search(text, fspec)
            if hit:
                fields[fspec.name] = hit
                notes.append(f"{fspec.name} found in free text (low confidence)")
        return fields, notes

    @staticmethod
    def _prose_search(text: str, fspec: FieldSpec) -> ExtractedField | None:
        for label in [fspec.name.replace("_", " "), *fspec.aliases]:
            for sentence in re.split(r"(?<=[.!?])\s+|\n", text):
                if norm_label(label) and f" {norm_label(label)} " in f" {norm_label(sentence)} ":
                    idx = sentence.lower().find(label.lower())
                    tail = sentence[idx + len(label):] if idx >= 0 else sentence
                    parsed = normalize_value(tail, fspec.type)
                    if parsed:
                        value, factor = parsed
                        return ExtractedField(
                            name=fspec.name, value=value, value_type=fspec.type,
                            confidence=round(CONF_PROSE_FALLBACK * factor, 4),
                            source_quote=sentence.strip(),
                        )
        return None


# ------------------------------------------------------------------ LLM (pluggable)

CompletionFn = Callable[[str], str]
"""Takes a prompt, returns the model's raw text (expected to be JSON)."""

LLM_PROMPT_TEMPLATE = """You extract fields from a {doc_type} document for a compliance audit.
Return ONLY a JSON object: {{"fields": [{{"name": str, "value": str|number|null, "confidence": 0..1, "source_quote": str}}]}}.
Rules: source_quote must be copied verbatim from the document; dates as YYYY-MM-DD; money as a plain number;
omit fields you cannot find. Do not guess.

Fields:
{field_lines}

Document:
<<<
{text}
>>>"""


class LLMExtractor(BaseExtractor):
    """LLM-backed extractor. Inject ``complete`` (prompt -> JSON text) to enable it."""

    name = "llm"

    def __init__(self, complete: CompletionFn | None = None, model: str = "unconfigured"):
        self.complete = complete
        self.model = model

    def build_prompt(self, raw: RawDocument, spec: RequiredDocument) -> str:
        field_lines = "\n".join(
            f"- {f.name} ({f.type}){' aka ' + ', '.join(f.aliases) if f.aliases else ''}" for f in spec.fields
        )
        return LLM_PROMPT_TEMPLATE.format(doc_type=spec.doc_type, field_lines=field_lines, text=raw.text or "")

    def extract_fields(self, raw, spec):
        if self.complete is None:
            raise ExtractorUnavailable("LLMExtractor has no completion function configured")
        if raw.text is None:
            return {}, [f"{raw.media_type.value} input needs OCR/vision before LLM extraction"]
        try:
            payload = json.loads(self.complete(self.build_prompt(raw, spec)))
        except json.JSONDecodeError as exc:
            return {}, [f"LLM returned non-JSON output: {exc}"]
        specs = {f.name: f for f in spec.fields}
        fields: dict[str, ExtractedField] = {}
        notes: list[str] = []
        for item in payload.get("fields", []):
            fspec = specs.get(item.get("name"))
            if fspec is None or item.get("value") is None:
                continue
            quote = str(item.get("source_quote", "")).strip()
            parsed = normalize_value(str(item["value"]), fspec.type)
            if parsed is None:
                notes.append(f"LLM value for {fspec.name} failed normalization: {item['value']!r}")
                continue
            conf = float(item.get("confidence", 0.0)) * parsed[1]
            if not quote or quote not in raw.text:
                notes.append(f"{fspec.name}: source_quote not found verbatim in document; confidence capped")
                conf = min(conf, 0.5)
                quote = quote or "<no quote returned>"
            fields[fspec.name] = ExtractedField(
                name=fspec.name, value=parsed[0], value_type=fspec.type,
                confidence=round(max(0.0, min(conf, 1.0)), 4), source_quote=quote,
            )
        return fields, notes


# ------------------------------------------------------------------ registry

EXTRACTORS: dict[str, type[BaseExtractor]] = {
    OfflineExtractor.name: OfflineExtractor,
    LLMExtractor.name: LLMExtractor,
}


def get_extractor(name: str = "offline", **kwargs: Any) -> BaseExtractor:
    try:
        return EXTRACTORS[name](**kwargs)
    except KeyError:
        raise ValueError(f"unknown extractor {name!r}; available: {sorted(EXTRACTORS)}") from None
