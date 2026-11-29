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

from . import __version__, progress
from .apps import hermes
from .apps.registry import adapters, discover
from .attribution import attribute
from .carve.carver import carve_all
from .context import ParseContext
from .inputs import open_input
from .foundation import inventory, require_separate_paths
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


def _attribute_per_home(ctx, records: list) -> tuple[dict, list]:
    """Run attribution separately for each Hermes home (the longest home path that contains a
    record's source file). Returns combined statistics and the records, including any log-only
    tool calls attribution adds."""
    homes = sorted({h["home"] for h in ctx.summary.get("hermes", []) if h.get("home")}, key=len, reverse=True)
    groups: dict = {}
    for r in records:
        path = r.source_original_path or ""
        home = next((h for h in homes if path == h or path.startswith(h + "/")), None)
        groups.setdefault(home, []).append(r)
    totals: dict = {}
    out: list = []
    for home in sorted(groups, key=lambda h: h or ""):
        group = groups[home]
        for key, value in attribute(group).items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                totals[key] = totals.get(key, 0) + value
        out += group
    totals["scope"] = "per Hermes home"
    totals["homes"] = len([h for h in groups if h])
    return totals, out


def _ntfs_loader(ctx, source, out_dir: str, fs_evidence: list):
    """For a Windows collection: a loader of the MFTECmd $MFT/$J CSVs found in the collection, in
    --fs-evidence folders, or in KAPE's module output next to ours (<mdest>/FileSystem). None if
    there are none, so the file check reports why nothing was checked."""
    if source.os != "windows":
        return None
    from . import ntfs
    dirs = _evidence_dirs(source, out_dir, fs_evidence)
    for d in fs_evidence:
        if not os.path.isdir(d):
            ctx.warn(f"--fs-evidence {d}: not a folder")
    csvs = ntfs.find_csvs(dirs)
    if not csvs["mft"] and not csvs["usn"]:
        note = "no MFTECmd $MFT/$J CSV found; Windows file checks skipped"
        kape = (ctx.summary.get("kape") or {}).get("sources", {})
        why = [kape[s]["note"] for s in ("mft", "usn") if s in kape]
        ctx.summary["ntfs"] = {"sources": [], "note": note + (" (" + "; ".join(why) + ")" if why else "")}
        return None
    drives = sorted(getattr(source, "drives", {}) or {})
    default_drive = drives[0] if len(drives) == 1 else None

    def load(wanted, ranges, is_noise, word_queries=None):
        raw_mfts = {}
        root = str(getattr(source, "root", "") or "")
        if root and os.path.isdir(root):
            from .kape_modules import find_raw
            for p in find_raw(root)["mft"]:
                d = ntfs.drive_of_source(p)
                if d:
                    raw_mfts.setdefault(d, p)
        ev = ntfs.load(csvs, wanted, ntfs.Spans(ranges), is_noise, default_drive,
                       word_queries=word_queries, raw_mfts=raw_mfts)
        summary = ev.summary()
        summary["sources"] = [{"path": p, "kind": kind, "sha256": _sha256_file(p), "size": os.path.getsize(p)}
                              for kind in ("mft", "usn") for p in csvs[kind]]
        ctx.summary["ntfs"] = summary
        for w in ev.warnings:
            ctx.warn(w)
        if not csvs["usn"]:
            ctx.warn("no $J CSV: Windows file checks use $MFT times only (no change history)")
        return ev
    return load


# KAPE writes each module's output to <mdest>/<category>: MFTECmd to FileSystem, PECmd and
# AmcacheParser to ProgramExecution, SrumECmd to SRUMDatabase. AlibiTrace writes to <mdest>/AlibiTrace.
KAPE_MODULE_FOLDERS = ("FileSystem", "ProgramExecution", "SRUMDatabase")


def _evidence_dirs(source, out_dir: str, fs_evidence: list) -> list:
    dirs = [str(getattr(source, "root", "") or "")] + list(fs_evidence)
    mdest = os.path.dirname(os.path.abspath(out_dir))
    dirs += [os.path.join(mdest, f) for f in KAPE_MODULE_FOLDERS if os.path.isdir(os.path.join(mdest, f))]
    return dirs


def _execution_check(ctx, source, out_dir: str, fs_evidence: list, records: list) -> dict:
    """Windows: Prefetch, Amcache and SRUM (PECmd, AmcacheParser, SrumECmd CSVs) against the tool calls."""
    from . import winexec
    csvs = winexec.find_csvs(_evidence_dirs(source, out_dir, fs_evidence))
    summary = winexec.check_execution(records, csvs, host=source.host, os_name=source.os)
    summary["csv_files"] = [{"path": p, "kind": kind, "sha256": _sha256_file(p), "size": os.path.getsize(p)}
                            for kind, paths in csvs.items() for p in paths]
    for w in summary.pop("warnings", []):
        ctx.warn(w)
    kape = (ctx.summary.get("kape") or {}).get("sources", {})
    for s, v in summary["sources"].items():
        k = kape.get(s)
        if not k:
            continue
        v["kape"] = {key: k[key] for key in ("status", "module", "note", "error", "repairs") if k.get(key)}
        if v["status"] == "missing" and k["status"] != "csv_in_zip":
            v["note"] = k["note"]
    missing = [f"{winexec.SOURCE_LABEL[s]}: {v['note'] if v.get('kape') else v['tool'] + ' CSV not found'}"
               for s, v in summary["sources"].items() if v["status"] != "found"]
    if missing:
        ctx.warn("execution evidence missing. " + ". ".join(missing))
    return summary


def _linux_logs_check(ctx, records: list, swap: list, unallocated: list, carve: bool) -> dict:
    """Linux: system logs, coverage, executable identity and resources against the tool calls."""
    from . import linuxlogs
    images = []
    if carve:
        from .carve.carver import discover_images
        images = [(p, d, "carved_swap") for p, d in discover_images(ctx)]
        images += [(p, os.path.basename(p), "carved_swap") for p in swap]
        images += [(p, os.path.basename(p), "carved_unallocated") for p in unallocated]
    try:
        summary = linuxlogs.check(ctx, records, images)
    except Exception as exc:  # noqa: BLE001 - a reader bug must not lose the rest of the case
        log.exception("Linux system-log check failed")
        ctx.warn(f"Linux system-log check failed: {exc}")
        return {"platform": "linux", "error": str(exc), "sources": {}}
    for key, s in summary["sources"].items():
        if key in ("audit", "pacct", "journal", "auth") and s["status"] not in ("found", "empty"):
            ctx.warn(f"Linux logs: {s['label']} {s['status'].replace('_', ' ')}: {s.get('note') or ''}")
    return summary


def _finish_linux_summary(summary: dict) -> None:
    """Record ids exist only after assign_ids: copy them into the summary's references."""
    new = summary.pop("_records", [])
    by_loc = {r.extra.get("locator"): r.record_id for r in new}
    for item in summary.get("agent_activity_no_chat", []):
        if not item.get("record_id"):
            item["record_id"] = by_loc.get(item.get("locator"))
    summary["record_ids"] = {"execution": sum(1 for r in new if r.artifact_type == "execution"),
                             "deletion_indicator": sum(1 for r in new if r.artifact_type == "deletion_indicator")}


def _run_kape_modules(ctx, source, ws: str, out_dir: str, fs_evidence: list, kape: Optional[str],
                      use_kape: bool) -> Optional[str]:
    """Windows: run KAPE's modules for raw artifacts that have no CSV yet. Returns the folder the
    CSVs were written to (searched like --fs-evidence), or None."""
    root = str(getattr(source, "root", "") or "")
    if source.os != "windows" or not root:
        return None
    from . import kape_modules
    mdest = os.path.join(ws, kape_modules.OUTPUT_FOLDER)
    existing = kape_modules.existing_csvs(_evidence_dirs(source, out_dir, fs_evidence))
    result = kape_modules.run_modules(root, mdest, existing, kape=kape, enabled=use_kape)
    ctx.summary["kape"] = result
    for s, info in result["sources"].items():
        if info["status"] in ("kape_not_found", "kape_failed", "tool_failed"):
            ctx.warn(f"KAPE module {info['module']}: {info['note']}")
    return mdest if os.path.isdir(mdest) else None


def run(input_path: str, out_dir: str, tz: Optional[str] = None, swap: Optional[list] = None,
        unallocated: Optional[list] = None, show_secrets: bool = False, recover: bool = True,
        carve: bool = True, workspace: Optional[str] = None, keep_workspace: bool = False,
        original_root: Optional[str] = None, input_format: str = "auto",
        hermes_homes: Optional[list] = None, scan_only: bool = False, app: str = "all",
        ollama_homes: Optional[list] = None, ollama_desktop_dirs: Optional[list] = None,
        ollama_model_roots: Optional[list] = None, extract_attachments: bool = False,
        openclaw_homes: Optional[list] = None, lmstudio_homes: Optional[list] = None,
        fs_evidence: Optional[list] = None, kape: Optional[str] = None, use_kape: bool = True,
        system_logs: bool = True) -> dict:
    require_separate_paths(input_path, out_dir, workspace)
    selected = adapters(app)
    started = datetime.now(timezone.utc)
    ensure_dir(out_dir)
    ws = workspace or tempfile.mkdtemp(prefix="alibitrace_")
    os.makedirs(ws, exist_ok=True)
    try:
        progress.plan("linux")      # until the collection says which platform it is from
        progress.stage("open")
        source = open_input(input_path, ws, original_root, input_format)
        ctx = ParseContext(source=source, workspace=ws, recover=recover, redactor=Redactor(not show_secrets))
        ctx.extra_hermes_homes += [h.replace("\\", "/").rstrip("/") for h in (hermes_homes or [])]
        ctx.ollama_homes = [h.replace("\\", "/").rstrip("/") for h in (ollama_homes or [])]
        ctx.ollama_desktop_dirs = [h.replace("\\", "/").rstrip("/") for h in (ollama_desktop_dirs or [])]
        ctx.ollama_model_roots = [h.replace("\\", "/").rstrip("/") for h in (ollama_model_roots or [])]
        ctx.openclaw_homes = [h.replace("\\", "/").rstrip("/") for h in (openclaw_homes or [])]
        ctx.lmstudio_homes = [h.replace("\\", "/").rstrip("/") for h in (lmstudio_homes or [])]
        ctx.output_dir = out_dir
        ctx.extract_attachments = extract_attachments
        if tz:
            ctx.tz = LocalTime.from_spec(tz, "command line")
            ctx.tz_explicit = True
            if ctx.tz is None:
                raise SystemExit(f"unknown time zone {tz!r} (use an IANA name such as Europe/London, "
                                 f"or an offset such as -05:00)")
        else:
            ctx.tz = collected_timezone(source)

        skip = set()
        if source.os != "windows":
            skip.add("kape")
            if not system_logs:
                skip.add("execution")
        if not carve:
            skip.add("carve")
        progress.plan(source.os, skip)

        fs_evidence = list(fs_evidence or [])
        if not scan_only:
            if source.os == "windows":
                progress.stage("kape")
            # Before the file and execution checks, which read the CSVs this produces. The CSVs live
            # in the workspace and are read (and hashed) during this run.
            mdest = _run_kape_modules(ctx, source, ws, out_dir, fs_evidence, kape, use_kape)
            if mdest:
                fs_evidence.append(mdest)
        progress.stage("read")
        if source.os != "windows":
            system.prepass(ctx)
        discovered = [(name, module, discover(name, module, ctx)) for name, module in selected]
        manifest = inventory(source, [], ctx.warn,
                             paths=sorted({p for _, _, spec in discovered for p in spec.files}),
                             databases=sorted({p for _, _, spec in discovered for p in spec.databases}))
        manifest["applications"] = {name: {"roots": spec.roots, "application_version": None}
                                    for name, _, spec in discovered}
        records = []
        for done, (name, module, spec) in enumerate(discovered):
            progress.step(done, len(discovered) + 1)
            if not spec.roots:
                # Auto/all mode stays quiet for absent optional apps when another app is found.
                if app != "all" or not any(s.roots for _, _, s in discovered):
                    label = "Hermes Agent home" if name == "hermes" else ("LM Studio artifacts" if name == "lmstudio" else f"{name.title()} artifacts")
                    ctx.warn(f"no {label} found in the input; custom paths may need explicit path options")
            if not scan_only:
                records += module.collect(ctx)
        if not scan_only and source.os != "windows":
            records += system.collect(ctx)
        if carve and not scan_only:
            progress.stage("carve")
            records += carve_all(ctx, records, swap or [], unallocated or [])
        progress.stage("link")
        assign_ids(records)
        # One attribution method for Linux (UAC) and Windows (KAPE) evidence: it works on records
        # alone. It adds log-only tool calls, so the record list is rebuilt from its output.
        if source.os == "windows":
            # A KAPE collection often holds several users' Hermes homes, whose session ids can
            # repeat. Attribute each home on its own so one user's prompt never explains another
            # user's actions.
            attribution, hermes_records = _attribute_per_home(ctx, [r for r in records if r.app == "hermes"])
            records = hermes_records + [r for r in records if r.app != "hermes"]
        else:
            hermes_records = [r for r in records if r.app in ("hermes", "system")]
            attribution = attribute(hermes_records)
            records = hermes_records + [r for r in records if r.app not in ("hermes", "system")]
        from .apps.ollama import infer_history_times, link_records
        attribution["ollama"] = link_records([r for r in records if r.app == "ollama"])
        attribution["ollama"]["history_times"] = infer_history_times(records)
        from .apps.openclaw import link_records as link_openclaw
        attribution["openclaw"] = link_openclaw([r for r in records if r.app == "openclaw"])
        from .apps.lmstudio import link_records as link_lmstudio
        attribution["lmstudio"] = link_lmstudio([r for r in records if r.app == "lmstudio"])
        assign_ids(records)
        if not scan_only:
            # After attribution, so tool calls it rebuilds from logs are checked too; the file
            # records the check adds copy their call's attribution.
            from .filecheck import check_files
            progress.stage("files")
            ctx.summary["file_checks"] = check_files(records, source.bodyfile(), source.os,
                                                     _ntfs_loader(ctx, source, out_dir, fs_evidence or []))
            assign_ids(records)
            if source.os == "windows" or system_logs:
                progress.stage("execution")
            if source.os == "windows":
                # After the file check, so programs the agent wrote are known by their resolved path.
                ctx.summary["execution"] = _execution_check(ctx, source, out_dir, fs_evidence or [], records)
                assign_ids(records)
            elif system_logs:
                # Linux: after the file check too (downloads by resolved path, file verdicts).
                ctx.summary["linux_logs"] = _linux_logs_check(ctx, records, swap or [], unallocated or [], carve)
                assign_ids(records)
                _finish_linux_summary(ctx.summary["linux_logs"])
        progress.stage("scan")
        from .correlation import runtime_candidates
        correlations = runtime_candidates(records)
        from .gaps import find_gaps
        gaps = find_gaps(records)
        from .models import identify_models
        models = identify_models(records)
        from .keywords import find_keywords
        keywords = find_keywords(records)
        from .prompt_risk import scan_prompts, unavailable_reason
        progress.stage("classify")
        prompt_risk = scan_prompts(records)
        if prompt_risk is None:
            ctx.warn(f"Prompts were not scored: the prompt classifier is not available: {unavailable_reason()}")
        progress.stage("write")
        records.sort(key=lambda r: (r.timestamp_utc is None, r.timestamp_utc or "", r.app, r.session_id or "",
                                    r.sequence if r.sequence is not None else -1, r.artifact_type))

        # Include OS context sources as well as the scoped application inventory.
        inventoried = {f["original_path"] for f in manifest["files"]}
        for done, record in enumerate(records):
            progress.step(done, len(records) * 2)    # the second half is writing the files
            path = record.source_original_path
            if path and path not in inventoried and source.isfile(path):
                manifest["files"].append({"original_path": path, "collected_path": source.display_path(path),
                                          "sha256": source.sha256(path), "size": source.size(path),
                                          "timestamps": source.file_times(path)})
                inventoried.add(path)
        manifest["files"].sort(key=lambda f: f["original_path"])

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
            "selected_applications": [name for name, _ in selected],
            "correlation": {"candidate_groups": len(correlations), "confirmed_links": 0},
            "counts": counts,
            "attribution": attribution,
            "redactions": ctx.redactor.counts,
            "secrets_redacted": not show_secrets,
            "integrity": source.integrity,
            "gaps": gaps,
            "models": models,
            "keywords": keywords,
            "prompt_risk": prompt_risk,
            **ctx.summary,
            "warnings": ctx.warnings,
        }
        write_jsonl(records, os.path.join(out_dir, "records.jsonl"))
        write_csv(records, os.path.join(out_dir, "records.csv"))
        write_csv(records, os.path.join(out_dir, "timeline.csv"))
        write_json(manifest, os.path.join(out_dir, "evidence_manifest.json"))
        write_json(ctx.summary.get("ollama_metadata_requests", []), os.path.join(out_dir, "metadata_requests.json"))
        with open(os.path.join(out_dir, "correlations.jsonl"), "w", encoding="utf-8") as fh:
            import json
            for group in correlations:
                fh.write(json.dumps(group) + "\n")
        with open(os.path.join(out_dir, "errors.jsonl"), "w", encoding="utf-8") as fh:
            import json
            for warning in ctx.warnings:
                fh.write(json.dumps({"severity": "warning", "message": warning}) + "\n")
        write_json(summary, os.path.join(out_dir, "summary.json"))
        write_readme(summary, os.path.join(out_dir, "README.md"))
        return summary
    finally:
        if not keep_workspace and not workspace:
            shutil.rmtree(ws, ignore_errors=True)
