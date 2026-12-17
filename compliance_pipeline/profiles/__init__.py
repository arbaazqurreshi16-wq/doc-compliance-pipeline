"""Swappable SOP / compliance rule profiles (one JSON file per profile)."""

from __future__ import annotations

from pathlib import Path

from compliance_pipeline.io_utils import read_json
from compliance_pipeline.schemas import ComplianceProfile

PROFILES_DIR = Path(__file__).resolve().parent


def available_profiles() -> list[str]:
    return sorted(p.stem for p in PROFILES_DIR.glob("*.json"))


def load_profile(name_or_path: str | Path) -> ComplianceProfile:
    """Load a profile by id (e.g. ``relocation_audit``) or by path to a JSON file."""
    p = Path(name_or_path)
    if p.suffix.lower() != ".json":
        p = PROFILES_DIR / f"{name_or_path}.json"
    if not p.is_file():
        raise FileNotFoundError(f"profile not found: {name_or_path} (available: {available_profiles()})")
    return ComplianceProfile.model_validate(read_json(p))
