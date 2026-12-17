"""Glue: case folder -> CaseBundle (rules engine & decisions arrive in step 2)."""

from __future__ import annotations

from pathlib import Path

from compliance_pipeline.extractor import BaseExtractor, OfflineExtractor
from compliance_pipeline.ingest import ingest_case
from compliance_pipeline.profiles import load_profile
from compliance_pipeline.schemas import CaseBundle, ComplianceProfile


def build_case_bundle(
    case_dir: str | Path,
    extractor: BaseExtractor | None = None,
    profile: ComplianceProfile | None = None,
) -> CaseBundle:
    manifest, raws = ingest_case(case_dir)
    profile = profile or load_profile(manifest.profile_id)
    if profile.profile_id != manifest.profile_id:
        raise ValueError(f"case {manifest.case_id} targets {manifest.profile_id}, got profile {profile.profile_id}")
    extractor = extractor or OfflineExtractor()
    return CaseBundle(
        case_id=manifest.case_id,
        profile_id=manifest.profile_id,
        as_of=manifest.as_of,
        documents=[extractor.extract(raw, profile) for raw in raws],
    )
