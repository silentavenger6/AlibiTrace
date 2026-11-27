"""sysstat history: text ``sar`` reports (``/var/log/sysstat/sarDD``, ``/var/log/sa/sarDD``).

Only when sysstat was installed and enabled before the activity. The daily text reports are parsed:
the CPU section (system-wide utilisation per interval) and the IFACE section (per-interface receive and
transmit rates). Each row's time ends its interval; the interval starts at the previous row of the same
section. Times are the host's local time (sar's default), so the host zone is applied.

Scope matters: these are *system* (CPU) and *interface* (network) measurements. They are never
attributed to an individual application. Byte totals are derived from the average rate times the
interval and are labelled as derived. The binary ``saDD`` files use a versioned format that this
reader does not decode; they are reported as unsupported rather than ignored.
"""

from __future__ import annotations

import posixpath
import re
from datetime import datetime, timedelta

from .common import event, read_evidence, text_lines

DIRS = ("/var/log/sysstat", "/var/log/sa")
_HEAD = re.compile(r"^Linux \S+ \((\S+)\)\s+(\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{2,4})\s")
_ROW = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:\s+(AM|PM))?\s+(.*)$")


def _date(text: str):
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%m/%d/%y"):
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


def parse_sar(text: str, path: str, tz) -> tuple[list, dict]:
    lines = text.splitlines()
    info = {"lines": len(lines)}
    m = _HEAD.match(lines[0]) if lines else None
    if not m or not _date(m.group(2)):
        info.update(status="unreadable", reason="not a sar text report (no 'Linux ... (host) date' header)")
        return [], info
    day = _date(m.group(2))
    events: list = []
    header = None
    prev: dict = {}
    last_naive = None
    rollover = 0
    for i, line in enumerate(lines[1:], 2):
        if not line.strip() or line.startswith("Average:"):
            header = None if not line.strip() else header
            continue
        r = _ROW.match(line)
        if not r:
            continue
        hh, mm, ss = int(r.group(1)), int(r.group(2)), int(r.group(3))
        if r.group(4):
            hh = hh % 12 + (12 if r.group(4) == "PM" else 0)
        cols = r.group(5).split()
        if cols and not re.match(r"^-?\d", cols[-1]):
            if header is None or header[0] != cols[0]:
                rollover, last_naive = 0, None   # a new section restarts at the first interval of the day
            header = cols
            continue
        if not header or len(cols) != len(header):
            continue
        naive = datetime.combine(day, datetime.min.time()) + timedelta(days=rollover, hours=hh, minutes=mm, seconds=ss)
        if last_naive and naive < last_naive - timedelta(hours=1):
            rollover += 1           # a report that runs past midnight
            naive += timedelta(days=1)
        last_naive = naive
        t = tz.to_utc(naive).timestamp()
        row = dict(zip(header, cols))
        section = header[0]
        key = (section, cols[0])
        start = prev.get(key)
        prev[key] = t
        if section == "CPU" and cols[0] == "all":
            try:
                busy = round(100.0 - float(row.get("%idle", "nan")), 2)
            except ValueError:
                continue
            events.append(event("sysstat", "measurement", t, "local_no_zone", path, line_no=i,
                                measurement={"scope": "system", "subject": "all CPUs", "metric": "cpu_busy_percent",
                                             "value": busy, "unit": "percent (average over interval)",
                                             "interval_start": start, "interval_end": t, "cumulative": False,
                                             "observation": "historical", "derived": False}))
        elif section == "IFACE" and "rxkB/s" in row and cols[0] != "lo":
            try:
                rx, tx = float(row["rxkB/s"]), float(row["txkB/s"])
            except ValueError:
                continue
            span = (t - start) if start else None
            events.append(event("sysstat", "measurement", t, "local_no_zone", path, line_no=i,
                                measurement={"scope": "interface", "subject": cols[0], "metric": "network_bytes",
                                             "rx_rate_kBps": rx, "tx_rate_kBps": tx,
                                             "rx_bytes": int(rx * 1024 * span) if span else None,
                                             "tx_bytes": int(tx * 1024 * span) if span else None,
                                             "unit": "bytes (derived: average rate x interval)" if span else "kB/s",
                                             "interval_start": start, "interval_end": t, "cumulative": False,
                                             "observation": "historical", "derived": bool(span)}))
    info["status"] = "found" if events else "empty"
    info["host"] = m.group(1)
    return events, info


def read_sysstat(src, tz, sink) -> None:
    for d in DIRS:
        for name in src.listdir(d):
            path = posixpath.join(d, name)
            if not src.isfile(path):
                continue
            if re.fullmatch(r"sar\d{1,2}(\.gz|\.xz|\.bz2)?", name):
                res = read_evidence(src, path)
                info = sink.file("sysstat", path)
                if res.error:
                    info.update(status="unreadable", reason=res.error)
                    continue
                events, i = parse_sar(res.data.decode("utf-8", errors="replace"), path, tz)
                info.update(i)
                for e in events:
                    sink.observe("sysstat", e)
                    sink.add(e)
            elif re.fullmatch(r"sa\d{1,2}(\.gz|\.xz|\.bz2)?", name):
                sink.file("sysstat", path).update(
                    status="unreadable", reason="binary sysstat data file (saDD): format not decoded by AlibiTrace; "
                                                "text sarDD reports are parsed when present")
