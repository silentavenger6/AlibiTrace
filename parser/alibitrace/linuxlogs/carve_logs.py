"""Carve deleted or paged-out system log fragments from swap and unallocated images (fallback 3).

What is looked for, with literal prefilters so a multi-GB image streams quickly:

- syslog lines of the kinds that carry commands: ``sudo: ... COMMAND=``, ``CRON[...]: (...) CMD (...)``,
  ``pkexec``, in RFC 3339 or traditional form (the year of a traditional line is unknown: ``time = None``);
- journal DATA payloads ``_CMDLINE=...`` with a nearby ``_COMM=``/``_PID=`` (journal objects paged out or left in
  freed blocks); no time unless a ``__REALTIME`` value is adjacent, which journal objects do not carry;
- auditd ``type=EXECVE msg=audit(<epoch>:<serial>)`` lines (exact time, argv decoded).

Fragments identical to events already parsed from intact logs are dropped. Every carved event has provenance
``carved_swap`` / ``carved_unallocated`` and ``claim`` no stronger than its source line would allow.
"""

from __future__ import annotations

import gzip
import re

from . import audit_log, syslog_text
from .common import event, parse_rfc3339

CHUNK = 16 << 20
OVERLAP = 64 << 10
MAX_HITS = 5000
PREFILTER = re.compile(rb"COMMAND=|\) CMD \(|_CMDLINE=|type=EXECVE msg=audit\(")
SYSLOG_RX = re.compile(rb"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})|[A-Z][a-z]{2} [ \d]\d "
                       rb"\d{2}:\d{2}:\d{2}) (\S{1,64}) (sudo|CRON|pkexec)(?:\[(\d+)\])?: ([^\x00\r\n]{4,2000})")
JOURNAL_RX = re.compile(rb"_CMDLINE=([^\x00]{1,2000})")
COMM_RX = re.compile(rb"_COMM=([^\x00]{1,64})")
AUDIT_RX = re.compile(rb"type=EXECVE msg=audit\((\d+\.\d+):(\d+)\): ([^\x00\r\n]{1,4000})")


def carve(path: str, display: str, provenance: str, known: set) -> tuple[list, dict]:
    stats = {"file": display, "provenance": provenance, "bytes": 0, "hits": 0, "duplicates": 0}
    out = []
    seen = set()
    opener = gzip.open if path.endswith(".gz") else open
    base = 0
    tail = b""
    with opener(path, "rb") as fh:
        while len(out) < MAX_HITS:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            stats["bytes"] += len(chunk)
            window = tail + chunk
            wstart = base - len(tail)
            for m in PREFILTER.finditer(window):
                lo = max(0, m.start() - 2200)
                seg = window[lo:m.end() + 2200]
                for e in _from_segment(seg, wstart + lo, display, provenance):
                    key = (e["kind"], e.get("cmdline"), int(e["time"]) if e.get("time") else None)
                    if key in seen:
                        continue
                    seen.add(key)
                    if (e.get("cmdline"), int(e["time"]) if e.get("time") else None) in known or \
                            (e.get("time") is None and e.get("cmdline") in {k[0] for k in known if k[1] is None}):
                        stats["duplicates"] += 1
                        continue
                    out.append(e)
            tail = window[-OVERLAP:]
            base += len(chunk)
    stats["hits"] = len(out)
    return out, stats


def _from_segment(seg: bytes, off: int, display: str, provenance: str):
    for m in SYSLOG_RX.finditer(seg):
        ts, host, tag, pid, msg = (g.decode("utf-8", "replace") if g else None for g in m.groups())
        t = parse_rfc3339(ts) if "T" in ts else None
        kind, fields = syslog_text.classify(tag, int(pid) if pid else None, msg)
        if kind == "log":
            continue
        yield event("carved", kind, t, "exact" if t else "order_only", display, offset=off + m.start(),
                    provenance=provenance, comm=tag, pid=int(pid) if pid else None, message=msg[:500],
                    collection_file=False, time_note=None if t else "carved traditional syslog line: year unknown",
                    **{k: v for k, v in fields.items() if k not in ("claim",)},
                    claim=fields.get("claim"))
    for m in JOURNAL_RX.finditer(seg):
        cmd = m.group(1).decode("utf-8", "replace").strip()
        if len(cmd) < 3 or not cmd.isprintable():
            continue
        cm = COMM_RX.search(seg, max(0, m.start() - 1500), m.end() + 1500)
        yield event("carved", "journal_fragment", None, "order_only", display, offset=off + m.start(),
                    provenance=provenance, process_cmdline=cmd[:1000], cmdline=cmd[:1000],
                    comm=cm.group(1).decode("utf-8", "replace") if cm else None, collection_file=False,
                    time_note="journal DATA object fragment: no time", claim="exec_success",
                    claim_subject="logging_process")
    for m in AUDIT_RX.finditer(seg):
        f = audit_log.fields(m.group(3).decode("utf-8", "replace"))
        argv = [audit_log.unhex(f[k]) for k in sorted((k for k in f if re.fullmatch(r"a\d+", k)), key=lambda k: int(k[1:]))]
        yield event("carved", "audit_exec", float(m.group(1)), "exact", display, offset=off + m.start(),
                    provenance=provenance, cmdline=" ".join(a for a in argv if a), audit_serial=int(m.group(2)),
                    collection_file=False, claim="exec_attempt",
                    time_note="carved EXECVE line: the SYSCALL line with success= was not recovered")


def carve_images(images: list, events: list) -> tuple[list, list]:
    known = {(e.get("cmdline"), int(e["time"]) if e.get("time") else None) for e in events if e.get("cmdline")}
    out, stats = [], []
    for path, display, prov in images:
        try:
            found, st = carve(path, display, prov, known)
        except OSError as exc:
            stats.append({"file": display, "provenance": prov, "error": str(exc)})
            continue
        out += found
        stats.append(st)
    return out, stats
