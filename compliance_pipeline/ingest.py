"""Ingestion: turn a case folder on disk into raw documents ready for extraction.

A case folder contains a ``case.json`` manifest plus the document files::

    {
      "case_id": "REL-001",
      "profile_id": "relocation_audit",
      "as_of": "2027-01-15",
      "expected_decision": "APPROVED",
      "documents": [{"file": "passport.txt", "doc_type": "passport"}, ...]
    }

``doc_type`` in the manifest is optional: when absent, it is detected from a
``Document-Type:`` header / ``document_type`` key, then from the filename.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from compliance_pipeline.io_utils import read_json, read_text, sha256_file
from compliance_pipeline.schemas import AuditDecision, MediaType

MANIFEST = "case.json"

_EXT_MEDIA = {
    ".txt": MediaType.TEXT,
    ".md": MediaType.TEXT,
    ".eml": MediaType.EMAIL,
    ".json": MediaType.JSON,
    ".pdf": MediaType.PDF,
    ".png": MediaType.IMAGE,
    ".jpg": MediaType.IMAGE,
    ".jpeg": MediaType.IMAGE,
    ".tif": MediaType.IMAGE,
    ".tiff": MediaType.IMAGE,
}
TEXT_MEDIA = {MediaType.TEXT, MediaType.EMAIL, MediaType.JSON}


class ManifestDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    file: str
    doc_type: str | None = None


class CaseManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    case_id: str
    profile_id: str
    as_of: date
    description: str = ""
    expected_decision: AuditDecision | None = None
    documents: list[ManifestDocument] = Field(default_factory=list)


@dataclass
class RawDocument:
    case_id: str
    path: Path
    media_type: MediaType
    sha256: str
    text: str | None  # None for binary media (pdf/image) the offline path cannot read
    doc_type_hint: str | None = None
    meta: dict = field(default_factory=dict)

    @property
    def doc_id(self) -> str:
        return f"{self.case_id}:{self.path.name}"


def detect_media_type(path: Path) -> MediaType:
    media = _EXT_MEDIA.get(path.suffix.lower(), MediaType.UNKNOWN)
    if media is MediaType.TEXT:
        head = read_text(path)[:500].lower()
        if head.startswith(("from:", "to:", "subject:")) or "\nsubject:" in head:
            return MediaType.EMAIL
    return media


def load_manifest(case_dir: str | Path) -> CaseManifest:
    return CaseManifest.model_validate(read_json(Path(case_dir) / MANIFEST))


def ingest_case(case_dir: str | Path) -> tuple[CaseManifest, list[RawDocument]]:
    """Read the manifest and every listed document (UTF-8, explicit)."""
    case_dir = Path(case_dir)
    manifest = load_manifest(case_dir)
    docs: list[RawDocument] = []
    for entry in manifest.documents:
        path = case_dir / entry.file
        if not path.is_file():
            raise FileNotFoundError(f"{manifest.case_id}: listed document not found: {path}")
        media = detect_media_type(path)
        text = read_text(path) if media in TEXT_MEDIA else None
        docs.append(
            RawDocument(
                case_id=manifest.case_id,
                path=path,
                media_type=media,
                sha256=sha256_file(path),
                text=text,
                doc_type_hint=entry.doc_type,
            )
        )
    return manifest, docs


FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def discover_cases(root: str | Path = FIXTURES_DIR) -> list[Path]:
    """Every folder under ``root`` that contains a case.json manifest, sorted for stable output."""
    return sorted(p.parent for p in Path(root).rglob(MANIFEST))
