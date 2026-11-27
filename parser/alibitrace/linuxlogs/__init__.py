"""Linux system logs, executable identity and resource evidence (the Linux counterpart of winexec.py).

``read_all`` reads every supported source in a UAC collection or mounted root into one ``Evidence``
object: typed events, per-file parse status, per-source observations (counts, first/last time),
journal file headers, boots and sequence numbers, and integrity observations. ``coverage.assess``
turns that into per-source statuses; ``linexec.check_linux_execution`` matches it to tool calls.

Readers never write into the evidence and never run host tools against it.
"""

from __future__ import annotations

import bisect
import posixpath
import re
from collections import Counter, defaultdict
from typing import Optional

from . import audit_log, live, pacct, sysstat, syslog_text, user_histories, utmp
from .common import event
from .journal_file import JournalError, open_journal

AGENT_RE = re.compile(r"(?i)hermes|ollama|openclaw|clawdbot|moltbot|lm[ -]?studio|llama-server|llama-cli|koboldcpp|"
                      r"gpt4all|open-webui|vllm")
JOURNAL_DIRS = ("/var/log/journal", "/run/log/journal")
UNIT_RESOURCES_ID = "ae8f7b866b0347b9af31fe1c80b127c0"
KEEP_MARGIN_S = 120


class Evidence:
    def __init__(self, src, tz, windows: Optional[list] = None):
        self.src = src
        self.tz = tz
        self.events: list = []
        self.files: dict = {}
        self.obs = defaultdict(lambda: {"events": 0, "timed": 0, "first": None, "last": None, "kinds": Counter(),
                                        "time_bases": Counter()})
        self.indicators: list = []
        self.journal_files: list = []
        self.boots: dict = {}            # boot_id -> {first, last, files}
        self.seqnums = defaultdict(list)  # seqnum_id -> [(seqnum, realtime, file)]
        self.file_last: dict = {}        # source_file -> last event time (every parsed line, kept or not)
        self.collection_time: Optional[float] = None
        self.live_info: dict = {}
        merged: list = []
        for a, b in sorted((a - KEEP_MARGIN_S, b + KEEP_MARGIN_S) for a, b in (windows or [])):
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        self._starts = [a for a, _ in merged]
        self._spans = merged

    # -- the sink interface the readers use
    def file(self, source: str, path: str) -> dict:
        key = (source, path)
        if key not in self.files:
            self.files[key] = {"source": source, "path": path}
        return self.files[key]

    def observe(self, source: str, e: dict) -> None:
        o = self.obs[source]
        o["events"] += 1
        o["kinds"][e.get("kind")] += 1
        o["time_bases"][e.get("time_basis")] += 1
        t = e.get("start_time") or e.get("time")
        if t is not None and e.get("time_basis") != "collection_time":
            f = e.get("source_file")
            if f and (self.file_last.get(f) is None or t > self.file_last[f]):
                self.file_last[f] = t
            o["timed"] += 1
            o["first"] = t if o["first"] is None else min(o["first"], t)
            o["last"] = t if o["last"] is None else max(o["last"], t)

    def add(self, e: dict) -> None:
        self.events.append(e)

    def indicator(self, source: str, path: str, ind: dict) -> None:
        self.indicators.append(dict(ind, source=source, path=path))

    def local_epoch(self, naive) -> float:
        return self.tz.to_utc(naive).timestamp()

    def keep(self, e: dict) -> bool:
        """Generic log lines are kept when they fall near a tool call or name an agent."""
        for k in ("comm", "unit", "cmdline", "exe"):
            v = e.get(k)
            if v and AGENT_RE.search(str(v)):
                return True
        if e.get("message") and AGENT_RE.search(e["message"][:500]):
            return True
        t = e.get("time")
        if t is None or not self._spans:
            return False
        i = bisect.bisect_right(self._starts, t) - 1
        return i >= 0 and self._spans[i][1] >= t


# ---------------------------------------------------------------- journal entries -> events
def _num(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def journal_event(entry: dict, path: str) -> dict:
    f = entry["fields"]
    t = entry["realtime"] / 1e6
    src_t = _num(f.get("_SOURCE_REALTIME_TIMESTAMP"))
    tag = f.get("SYSLOG_IDENTIFIER") or f.get("_COMM") or ""
    pid = _num(f.get("SYSLOG_PID")) or _num(f.get("_PID"))
    msg = f.get("MESSAGE") or ""
    kind, fields = syslog_text.classify(tag, pid, msg) if msg else ("log", {})
    subject_unit = f.get("UNIT") or f.get("USER_UNIT")
    if f.get("MESSAGE_ID") == UNIT_RESOURCES_ID or any(k in f for k in ("CPU_USAGE_NSEC", "IP_METRIC_INGRESS_BYTES")):
        metrics = dict(fields.get("metrics") or {})
        for key, name, scale in (("CPU_USAGE_NSEC", "cpu_seconds", 1e-9), ("MEMORY_PEAK", "memory_peak_bytes", 1),
                                 ("MEMORY_SWAP_PEAK", "swap_peak_bytes", 1), ("IO_METRIC_READ_BYTES", "io_read_bytes", 1),
                                 ("IO_METRIC_WRITE_BYTES", "io_write_bytes", 1),
                                 ("IP_METRIC_INGRESS_BYTES", "ip_ingress_bytes", 1),
                                 ("IP_METRIC_EGRESS_BYTES", "ip_egress_bytes", 1)):
            v = _num(f.get(key))
            if v is not None and v < (1 << 63) - 1:
                metrics[name] = round(v * scale, 6) if scale != 1 else v
        kind, fields = "resource_accounting", {"unit": subject_unit or fields.get("unit"), "metrics": metrics,
                                                "metrics_source": "structured journal fields"}
    if kind == "log" and (f.get("_CMDLINE") or f.get("_EXE")):
        fields = {"claim": "exec_success", "claim_subject": "logging_process"}
    elif fields.get("claim") == "privileged_invocation":
        fields["claim_subject"] = "target_command"
    ev = event("journal", kind, t, "exact", path, offset=entry["offset"], seqnum=entry["seqnum"],
               boot_id=f.get("_BOOT_ID") or entry["boot_id"], host=f.get("_HOSTNAME"),
               comm=f.get("_COMM") or tag or None, syslog_identifier=f.get("SYSLOG_IDENTIFIER"),
               pid=_num(f.get("_PID")) or pid, uid=_num(f.get("_UID")), exe=f.get("_EXE"),
               process_cmdline=f.get("_CMDLINE"),
               unit=f.get("_SYSTEMD_UNIT") or f.get("_SYSTEMD_USER_UNIT"),
               subject_unit=subject_unit, invocation_id=f.get("_SYSTEMD_INVOCATION_ID") or f.get("INVOCATION_ID"),
               audit_session=_num(f.get("_AUDIT_SESSION")), audit_loginuid=_num(f.get("_AUDIT_LOGINUID")),
               transport=f.get("_TRANSPORT"), message=msg[:2000] if msg else None,
               source_time=src_t / 1e6 if src_t else None, unreadable_fields=len(entry["unreadable"]) or None)
    for k, v in fields.items():
        if v is None:
            continue
        if k == "unit":                       # the unit a systemd message is about, not the logging process's
            ev["subject_unit"] = v
        elif k in ("uid", "user", "pid") and ev.get(k) is not None:
            ev["record_" + k] = v             # identity named in the message text, kept apart
        else:
            ev[k] = v
    if kind in ("sudo", "pkexec", "cron_cmd", "snoopy_exec", "shell_logger") and fields.get("cmdline"):
        ev["cmdline"] = fields["cmdline"]
    return ev


def read_journals(ev: Evidence) -> None:
    src = ev.src
    for d in JOURNAL_DIRS:
        for path in src.walk(d):
            name = posixpath.basename(path)
            if not (name.endswith(".journal") or name.endswith(".journal~")):
                continue
            info = ev.file("journal", path)
            info["volatile"] = d.startswith("/run")
            try:
                data = src.read_bytes(path)
            except OSError as exc:
                info.update(status="unreadable", reason=str(exc))
                continue
            try:
                jf = open_journal(data, path)
            except JournalError as exc:
                info.update(status="unreadable", reason=str(exc), size=len(data))
                continue
            entries = []
            n = 0
            for entry in jf.entries():
                n += 1
                e = journal_event(entry, path)
                ev.observe("journal", e)
                if e["kind"] != "log" or ev.keep(e):
                    ev.add(e)
                b = ev.boots.setdefault(e.get("boot_id"), {"first": e["time"], "last": e["time"], "files": set()})
                b["first"], b["last"] = min(b["first"], e["time"]), max(b["last"], e["time"])
                b["files"].add(path)
                ev.seqnums[jf.seqnum_id].append((entry["seqnum"], e["time"], path))
                if entry["fields"].get("_TRANSPORT") == "audit":
                    entries.append(entry)
            for a in audit_log.from_journal(entries, path):
                ev.add(a)
            hdr = jf.header()
            st = jf.stats
            info.update(header=hdr, entries=n, complete=st.get("complete"), stop_reason=st.get("stop_reason"),
                        stopped_at=st.get("stopped_at"), unreadable_fields=dict(st["unreadable_fields"]),
                        status="found" if n else "empty", dirty=name.endswith("~") or hdr["state"] == "ONLINE")
            if not st.get("complete"):
                info["parsing"] = "partial"
            elif st["unreadable_fields"]:
                info["parsing"] = "partial_fields"
            else:
                info["parsing"] = "complete"
            ev.journal_files.append({"path": path, **hdr, "entries_read": n, "stop_reason": st.get("stop_reason"),
                                     "complete": st.get("complete")})


def read_all(ctx, windows: Optional[list] = None) -> Evidence:
    src = ctx.source
    tz = ctx.local_tz()
    ev = Evidence(src, tz, windows)
    homes = getattr(src, "home_dirs", lambda: [])()
    for family in syslog_text.FAMILIES:
        syslog_text.read_family(src, tz, family, ev.keep, ev)
    read_journals(ev)
    audit_log.read_audit(src, ev)
    utmp.read_logins(src, ev)
    pacct.read_pacct(src, ev)
    user_histories.read_shell(src, ev, homes)
    user_histories.read_other(src, ev, homes)
    sysstat.read_sysstat(src, tz, ev)
    live.read_live(src, tz, ev)
    for b in ev.boots.values():
        b["files"] = sorted(b["files"])
    return ev


# ---------------------------------------------------------------- one entry point for the pipeline
def _activity_spans(records: list) -> list:
    """(app, session_id, first, last) of every agent session with timed chat records."""
    from .common import parse_epoch_iso
    spans = {}
    for r in records:
        if r.artifact_type in ("message", "tool_call", "tool_result") and r.session_id:
            t = parse_epoch_iso(r.timestamp_utc)
            if t is None:
                continue
            k = (r.app, r.session_id)
            a, b = spans.get(k, (t, t))
            spans[k] = (min(a, t), max(b, t))
    return [(app, sid, a, b) for (app, sid), (a, b) in sorted(spans.items(), key=lambda kv: kv[1][0])]


def check(ctx, records: list, images: Optional[list] = None) -> dict:
    """Read every Linux source, assess coverage, carve images, match to tool calls; add records in place and
    return summary['linux_logs'] (same keys as summary['execution'] where they mean the same thing)."""
    from . import carve_logs, coverage, linexec
    from .common import iso
    src = ctx.source
    calls = linexec.Calls(records)
    ev = read_all(ctx, calls.windows())
    homes = getattr(src, "home_dirs", lambda: [])()
    cfg = coverage.logging_config(src, homes)
    spans = _activity_spans(records)
    earliest = min((a for _, _, a, _ in spans), default=None)
    cov = coverage.assess(ev, cfg, spans, earliest)
    carved, carve_stats = carve_logs.carve_images(images or [], ev.events) if images else ([], [])
    result = linexec.check_linux_execution(records, ev, cfg, cov, ctx, carved)
    new = result.pop("_new_records")
    sources = {}
    for k, s in cov.items():
        entry = dict(s)
        if s["status"] != "found":
            entry["means"] = f"would show: {s['would_show']}"
            entry["note"] = s.get("reason") or s["status"].replace("_", " ")
        sources[k] = entry
    stats = result.pop("stats")
    summary = {
        "platform": "linux",
        "sources": sources,
        "coverage": {"activity_sessions": [{"app": a, "session_id": sid, "start_utc": iso(x), "end_utc": iso(y)}
                                           for a, sid, x, y in spans],
                     "boots": [{"boot_id": b, "first_utc": iso(v["first"]), "last_utc": iso(v["last"])}
                               for b, v in sorted(ev.boots.items(), key=lambda kv: kv[1]["first"])],
                     "journal_files": [{k: v for k, v in f.items() if k not in ("machine_id",)}
                                       for f in ev.journal_files],
                     "collection_time_utc": iso(ev.collection_time),
                     "collection_time_origin": ev.live_info.get("collection_time_origin")},
        "logging_config": {k: v for k, v in cfg.items() if k != "mounts"},
        "carving": carve_stats,
        **result,
        **stats,
        "records_added": len(new),
        "limitations": [
            "a journal or syslog spanning a tool call does not mean every process the call started was logged",
            "'none' is only reported when auditd (with execve records) or process accounting covered the window, "
            "or for a sudo-only command when auth.log/journal covered it",
            "time-only and program-name-only matches are listed as weak candidates and never confirm execution",
            "shell history without timestamps is order-only; no times are invented for it",
            "zstd/lz4-compressed journal fields cannot be decoded with the Python standard library; the rest of each "
            "entry is kept",
            "traditional syslog lines have no year or zone: the year comes from the file's mtime, the zone from the host",
            "process accounting keeps 15-character names without arguments and only processes that ended",
            "binary sysstat (saDD), RPM databases and lastlog2 are not decoded",
        ],
    }
    summary["_records"] = new
    return summary
