"""Command-line entrypoint.

    uv run compliance-pipeline profiles
    uv run compliance-pipeline extract compliance_pipeline/fixtures/relocation_audit/clean_a
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from compliance_pipeline.io_utils import configure_utf8_stdio, write_text
from compliance_pipeline.profiles import available_profiles


def main(argv: list[str] | None = None) -> int:
    configure_utf8_stdio()  # must run before anything is printed (Windows cp1252 safety)
    parser = argparse.ArgumentParser(prog="compliance-pipeline")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("profiles", help="list available compliance profiles")
    ex = sub.add_parser("extract", help="ingest a case folder and print the extracted CaseBundle as JSON")
    ex.add_argument("case_dir", type=Path)
    ex.add_argument("--extractor", default="offline")
    ex.add_argument("-o", "--output", type=Path, help="write JSON to this file (UTF-8) instead of stdout")
    args = parser.parse_args(argv)

    if args.cmd == "profiles":
        print("\n".join(available_profiles()))
        return 0

    from compliance_pipeline.extractor import get_extractor
    from compliance_pipeline.pipeline import build_case_bundle

    bundle = build_case_bundle(args.case_dir, extractor=get_extractor(args.extractor))
    payload = bundle.model_dump_json(indent=2)
    if args.output:
        write_text(args.output, payload + "\n")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
