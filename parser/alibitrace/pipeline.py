"""One parser run: open the evidence, parse, recover, carve, attribute, write."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from typing import Optional

from . import __version__
from .apps import hermes
from .attribution import attribute
from .carve.carver import carve_all
from .context import ParseContext
from .inputs import open_input
from .output import ensure_dir, write_csv, write_json, write_jsonl
from .redact import Redactor
from .report import write_readme
from .schema import SCHEMA_VERSION, assign_ids
from . import system
from .timeutil import LocalTime, tz_from_rfc2822

log = logging.getLogger("alibitrace")


def collected_timezone(src) -> Optional[LocalTime]:
    """Time zone evidence inside the collection, IANA name preferred over a fixed offset."""
    names = []
    for rel in ("alibitrace/system/timezone.txt",):
        local = src.collection_local(rel)
        if local:
            with open(local, "r", encoding="utf-8", errors="replace") as fh:
                names += [l.strip() for l in fh if l.strip()]
    if src.isfile("/etc/timezone"):
        names.append(src.read_text("/etc/timezone").strip())
    for rel in src.collection_files("live_response/system/"):
        if "timedatectl" in rel:
            with open(src.collection_local(rel), "r", encoding="utf-8", errors="replace") as fh:
                m = re.search(r"Time zone:\s*(\S+)", fh.read())
                if m:
                    names.append(m.group(1))
    for name in names:
        name = name.replace("/usr/share/zoneinfo/", "")
        tz = LocalTime.from_spec(name, "collected time zone name")
        if tz is not None:
            return tz
    local = src.collection_local("alibitrace/system/date.txt")
    if local:
        with open(local, "r", encoding="utf-8", errors="replace") as fh:
            tz = tz_from_rfc2822(fh.readline())
            if tz is not None:
                return tz
    return None


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(input_path: str, out_dir: str, tz: Optional[str] = None, swap: Optional[list] = None,
        unallocated: Optional[list] = None, show_secrets: bool = False, recover: bool = True,
        carve: bool = True, workspace: Optional[str] = None, keep_workspace: bool = False,
        original_root: Optional[str] = None) -> dict:
    started = datetime.now(timezone.utc)
    ensure_dir(out_dir)
    ws = workspace or tempfile.mkdtemp(prefix="alibitrace_")
    os.makedirs(ws, exist_ok=True)
    try:
        source = open_input(input_path, ws, original_root)
        ctx = ParseContext(source=source, workspace=ws, recover=recover, redactor=Redactor(not show_secrets))
        if tz:
            ctx.tz = LocalTime.from_spec(tz, "command line")
            ctx.tz_explicit = True
            if ctx.tz is None:
                raise SystemExit(f"unknown time zone {tz!r} (use an IANA name such as Europe/London, "
                                 f"or an offset such as -05:00)")
        else:
            ctx.tz = collected_timezone(source)

        system.prepass(ctx)
        records = hermes.collect(ctx)
        if not ctx.summary.get("hermes"):
            ctx.warn("no Hermes Agent home found in the input (looked for ~/.hermes*, its profiles and "
                     "HERMES_HOME); check the path, or whether Hermes runs under another user")
        records += system.collect(ctx)
        if carve:
            records += carve_all(ctx, records, swap or [], unallocated or [])

        assign_ids(records)
        attribution = attribute(records)
        assign_ids(records)
        records.sort(key=lambda r: (r.timestamp_utc is None, r.timestamp_utc or "", r.app, r.session_id or "",
                                    r.sequence if r.sequence is not None else -1, r.artifact_type))

        counts = {"by_artifact_type": {}, "by_provenance": {}, "by_attribution": {}}
        for r in records:
            counts["by_artifact_type"][r.artifact_type] = counts["by_artifact_type"].get(r.artifact_type, 0) + 1
            counts["by_provenance"][r.provenance] = counts["by_provenance"].get(r.provenance, 0) + 1
            if r.attribution:
                counts["by_attribution"][r.attribution] = counts["by_attribution"].get(r.attribution, 0) + 1

        summary = {
            "tool": "alibitrace", "version": __version__, "schema_version": SCHEMA_VERSION,
            "started_utc": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "finished_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "input": {"path": os.path.abspath(input_path), "kind": source.kind, "host": source.host, "os": source.os,
                      "sha256": _sha256_file(input_path) if os.path.isfile(input_path) else None,
                      "original_root": getattr(source, "original_root", None)},
            "timezone": {"used": ctx.tz.description if ctx.tz else "UTC (no evidence)",
                         "method": ctx.tz.method if ctx.tz else None},
            "records": len(records),
            "counts": counts,
            "attribution": attribution,
            "redactions": ctx.redactor.counts,
            "secrets_redacted": not show_secrets,
            "integrity": source.integrity,
            **ctx.summary,
            "warnings": ctx.warnings,
        }
        write_jsonl(records, os.path.join(out_dir, "records.jsonl"))
        write_csv(records, os.path.join(out_dir, "records.csv"))
        write_json(summary, os.path.join(out_dir, "summary.json"))
        write_readme(summary, os.path.join(out_dir, "README.md"))
        return summary
    finally:
        if not keep_workspace and not workspace:
            shutil.rmtree(ws, ignore_errors=True)
