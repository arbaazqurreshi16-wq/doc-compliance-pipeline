"""Command-line entrypoint.

    uv run compliance-pipeline profiles
    uv run compliance-pipeline extract compliance_pipeline/fixtures/relocation_audit/clean_a
    uv run compliance-pipeline evaluate compliance_pipeline/fixtures/relocation_audit/clean_a --db compliance_audit.db
    uv run compliance-pipeline cases --db compliance_audit.db --decision NEEDS_REVIEW
    uv run compliance-pipeline review REL-004 HUMAN_APPROVED "Name variant confirmed by HR" --db compliance_audit.db
    uv run compliance-pipeline eval --output eval_report.md
    uv run compliance-pipeline serve --port 8020 --db compliance_audit.db
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from compliance_pipeline.io_utils import configure_utf8_stdio, write_text
from compliance_pipeline.profiles import available_profiles


DB_HELP = "SQLite audit DB (default: $COMPLIANCE_DB_PATH, else compliance_audit.db)"


def main(argv: list[str] | None = None) -> int:
    configure_utf8_stdio()  # must run before anything is printed (Windows cp1252 safety)
    parser = argparse.ArgumentParser(prog="compliance-pipeline")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("profiles", help="list available compliance profiles")
    ex = sub.add_parser("extract", help="ingest a case folder and print the extracted CaseBundle as JSON")
    ex.add_argument("case_dir", type=Path)
    ex.add_argument("--extractor", default="offline")
    ex.add_argument("-o", "--output", type=Path, help="write JSON to this file (UTF-8) instead of stdout")
    ev = sub.add_parser("evaluate", help="run extraction + rules and print the AuditReport as JSON")
    ev.add_argument("case_dir", type=Path)
    ev.add_argument("--extractor", default="offline")
    ev.add_argument("--db", type=Path, help="also save to this SQLite audit database (default: don't save)")
    ev.add_argument("-o", "--output", type=Path, help="write report JSON to this file (UTF-8)")
    ls = sub.add_parser("cases", help="list stored cases")
    ls.add_argument("--db", type=Path, help=DB_HELP)
    ls.add_argument("--decision")
    ls.add_argument("--review-status")
    rv = sub.add_parser("review", help="record a human review decision")
    rv.add_argument("case_id")
    rv.add_argument("status", choices=["HUMAN_APPROVED", "HUMAN_REJECTED"])
    rv.add_argument("note")
    rv.add_argument("--reviewer", default="human")
    rv.add_argument("--db", type=Path, help=DB_HELP)
    evp = sub.add_parser("eval", help="benchmark all labelled fixture cases and write a Markdown report")
    evp.add_argument("--fixtures", type=Path, help="root folder of case folders (default: bundled fixtures)")
    evp.add_argument("-o", "--output", type=Path, default=Path("eval_report.md"))
    evp.add_argument("--min-accuracy", type=float, default=None,
                     help="exit with status 1 if accuracy is below this fraction (for CI)")
    sv = sub.add_parser("serve", help="run the FastAPI service")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8020)
    sv.add_argument("--db", type=Path, help=DB_HELP)
    args = parser.parse_args(argv)

    if args.cmd == "profiles":
        print("\n".join(available_profiles()))
        return 0

    from compliance_pipeline.extractor import get_extractor
    from compliance_pipeline.pipeline import build_case_bundle, run_case
    from compliance_pipeline.store import ComplianceStore

    if args.cmd == "evaluate":
        store = ComplianceStore(args.db) if args.db else None
        try:
            _, report = run_case(args.case_dir, extractor=get_extractor(args.extractor), store=store)
        finally:
            if store:
                store.close()
        payload = report.model_dump_json(indent=2)
        if args.output:
            write_text(args.output, payload + "\n")
        else:
            print(payload)
        print(f"{report.case_id}: {report.decision.value}", file=sys.stderr)
        return 0
    if args.cmd == "cases":
        with ComplianceStore(args.db) as store:
            for c in store.list_cases(decision=args.decision, review_status=args.review_status):
                print(f"{c.case_id}\t{c.profile}\t{c.decision.value}\t{c.review_status.value}\t{c.reviewer_note or ''}")
        return 0
    if args.cmd == "eval":
        from compliance_pipeline.eval import print_summary, run_eval, write_report
        from compliance_pipeline.ingest import FIXTURES_DIR

        result = run_eval(args.fixtures or FIXTURES_DIR)
        print_summary(result)
        print(f"wrote {write_report(result, args.output)}")
        if args.min_accuracy is not None and result.metrics.accuracy < args.min_accuracy:
            print(f"accuracy {result.metrics.accuracy:.3f} < required {args.min_accuracy:.3f}", file=sys.stderr)
            return 1
        return 0
    if args.cmd == "serve":
        import uvicorn

        from compliance_pipeline.api import create_app

        uvicorn.run(create_app(db_path=args.db), host=args.host, port=args.port)
        return 0
    if args.cmd == "review":
        with ComplianceStore(args.db) as store:
            c = store.submit_human_review(args.case_id, args.status, args.note, reviewer=args.reviewer)
        print(f"{c.case_id}: {c.review_status.value}")
        return 0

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
