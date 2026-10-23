"""Command line: alibitrace parse | carve | schema | ui."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from . import __version__


def _setup_logging(out_dir: str | None, verbose: bool) -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    handlers = [logging.StreamHandler(sys.stderr)]
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
        handlers.append(logging.FileHandler(os.path.join(out_dir, "parser.log"), encoding="utf-8"))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", handlers=handlers)


def _print_summary(summary: dict, out_dir: str) -> None:
    c = summary["counts"]
    print(f"\nAlibiTrace {summary['version']}: {summary['records']} records -> {out_dir}")
    print(f"  input     {summary['input']['kind']} {summary['input']['path']} (host {summary['input']['host']})")
    print(f"  time zone {summary['timezone']['used']} ({summary['timezone']['method']})")
    for h in summary.get("hermes", []):
        rec = h.get("recovery", {}).get("recovered", {})
        wal = h.get("wal") or {}
        print(f"  hermes    {h['home']}: {h.get('sessions', 0)} sessions, {h.get('messages_live', 0)} messages, "
              f"WAL frames {wal.get('frames', 0)} ({wal.get('stale_frames', 0)} stale), recovered {rec}")
    print(f"  provenance  {c['by_provenance']}")
    print(f"  attribution {c['by_attribution']}")
    for cv in summary.get("carving", []):
        print(f"  carved    {cv['file']}: {cv['bytes']:,} bytes, new {cv['new_records']}, hits {cv['hits']}")
    for w in summary["warnings"][:5]:
        print(f"  WARNING   {w}")
    if len(summary["warnings"]) > 5:
        print(f"  ... {len(summary['warnings']) - 5} more warnings in summary.json")


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(prog="alibitrace",
                                 description="LLM-aware parsing, recovery and attribution of local LLM and agent artifacts.")
    ap.add_argument("--version", action="version", version=f"alibitrace {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("parse", help="parse a UAC collection, a mounted image or a copied application home")
    p.add_argument("input", help="uac-*.tar.gz, extracted UAC directory, mounted filesystem root, or ~/.hermes copy")
    p.add_argument("-o", "--out", required=True, help="output directory")
    p.add_argument("--tz", help="time zone of the evidence host (IANA name or +HH:MM); default: from the collection")
    p.add_argument("--swap", action="append", default=[], help="additional swap image to carve (repeatable)")
    p.add_argument("--unallocated", action="append", default=[],
                   help="unallocated-space image to carve, e.g. from `blkls -A` (repeatable)")
    p.add_argument("--original-root", help="on-system path of INPUT when it is a copied directory")
    p.add_argument("--no-recovery", action="store_true", help="skip deleted-row recovery")
    p.add_argument("--no-carve", action="store_true", help="skip carving swap/unallocated images")
    p.add_argument("--show-secrets", action="store_true", help="do not redact credentials in the output")
    p.add_argument("--workspace", help="working directory for evidence copies (default: temporary, deleted)")
    p.add_argument("--keep-workspace", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")

    c = sub.add_parser("carve", help="carve a raw image (swap, unallocated) on its own")
    c.add_argument("image")
    c.add_argument("-o", "--out", required=True)
    c.add_argument("--kind", choices=("swap", "unallocated"), default="swap")
    c.add_argument("--tz", help="time zone for local log/history times (IANA name or +HH:MM)")
    c.add_argument("--show-secrets", action="store_true")

    s = sub.add_parser("schema", help="write the shared record JSON Schema")
    s.add_argument("-o", "--out", default="-")

    from .ui.server import DEFAULT_CASES_DIR, DEFAULT_PORT
    u = sub.add_parser("ui", help="open the web interface: upload collections and browse the agent's history")
    u.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"port on 127.0.0.1 (default {DEFAULT_PORT})")
    u.add_argument("--cases", default=DEFAULT_CASES_DIR, help=f"where cases are stored (default {DEFAULT_CASES_DIR})")
    u.add_argument("--no-browser", action="store_true", help="do not open a browser window")

    args = ap.parse_args(argv)

    if args.cmd == "ui":
        from .ui.server import serve
        return serve(args.cases, args.port, open_browser=not args.no_browser)

    if args.cmd == "schema":
        from .schema import dump_json_schema, json_schema
        if args.out == "-":
            print(json.dumps(json_schema(), indent=2))
        else:
            dump_json_schema(args.out)
        return 0

    if args.cmd == "parse":
        if not os.path.exists(args.input):
            print(f"alibitrace: input not found: {args.input}\n"
                  "  INPUT is a UAC collection (uac-*.tar.gz or its extracted folder), a mounted filesystem,\n"
                  "  or a Hermes home folder (~/.hermes by default; another user's home needs sudo).",
                  file=sys.stderr)
            return 2
        _setup_logging(args.out, args.verbose)
        from .pipeline import run
        summary = run(args.input, args.out, tz=args.tz, swap=args.swap, unallocated=args.unallocated,
                      show_secrets=args.show_secrets, recover=not args.no_recovery, carve=not args.no_carve,
                      workspace=args.workspace, keep_workspace=args.keep_workspace, original_root=args.original_root)
        _print_summary(summary, args.out)
        return 0

    if args.cmd == "carve":
        _setup_logging(args.out, False)
        import tempfile
        from .carve.carver import Carver
        from .context import ParseContext
        from .inputs.rawdir import RawDirSource
        from .output import ensure_dir, write_csv, write_json, write_jsonl
        from .redact import Redactor
        from .schema import assign_ids
        from .timeutil import LocalTime
        ensure_dir(args.out)
        ctx = ParseContext(source=RawDirSource(tempfile.gettempdir(), original_root="/"), workspace=args.out,
                           redactor=Redactor(not args.show_secrets))
        ctx.tz = LocalTime.from_spec(args.tz, "command line") if args.tz else None
        records, stats = Carver(ctx, []).carve(args.image, os.path.basename(args.image), f"carved_{args.kind}")
        assign_ids(records)
        write_jsonl(records, os.path.join(args.out, "records.jsonl"))
        write_csv(records, os.path.join(args.out, "records.csv"))
        write_json(stats, os.path.join(args.out, "summary.json"))
        print(json.dumps(stats, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
