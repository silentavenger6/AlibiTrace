"""Live-response snapshots in a UAC collection: running processes, sockets and cumulative counters.

They describe the host *at collection time* (``time_basis = collection_time``); they are never
history. A process listed by ``ps`` was running then; its start time (``lstart``, host local time) says
when it started. Socket lines tie a connection to a PID at that moment only. Counters from
/proc/net/dev and /proc/<pid>/io are cumulative since boot or process start: they are reported as
cumulative snapshots and never summed with each other or with historical measurements.
"""

from __future__ import annotations

import os
import re
from datetime import datetime
from typing import Optional

from .common import event

PS_LSTART = re.compile(r"^(\S+)\s+(\d+)\s+(\d+)\s+(?:\S+\s+){0,4}?(\w{3} \w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\s+(.*)$")
PS_AGENTS = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\w{3} \w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4})\s+(\S+)\s+(.*)$")
SS_LINE = re.compile(r"^(\S+)\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s*(.*)$")
SS_USERS = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')
CLK_TCK = 100


def _local(text: str):
    try:
        return datetime.strptime(" ".join(text.split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None


def collection_time(src, tz) -> tuple[Optional[float], str]:
    from email.utils import parsedate_to_datetime
    local = src.collection_local("alibitrace/system/date.txt")
    if local:
        with open(local, "r", encoding="utf-8", errors="replace") as fh:
            try:
                return parsedate_to_datetime(fh.readline().strip()).timestamp(), "alibitrace/system/date.txt (date -R)"
            except (TypeError, ValueError):
                pass
    ts = getattr(src, "collected_at", None)
    if ts and tz:
        try:
            return tz.to_utc(datetime.strptime(ts, "%Y%m%d%H%M%S")).timestamp(), "UAC archive name (host local time)"
        except ValueError:
            pass
    return None, "unknown"


def _sha(src, rel):
    import hashlib
    h = hashlib.sha256()
    with open(src.collection_local(rel), "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_live(src, tz, sink) -> None:
    files = src.collection_files("")
    when, origin = collection_time(src, tz)
    sink.collection_time = when
    seen_pids = set()
    for rel in files:
        name = rel.rsplit("/", 1)[-1]
        local = src.collection_local(rel)
        if not local:
            continue
        if rel.startswith("live_response/process/") and "lstart" in name:
            _ps(src, rel, local, tz, when, sink, seen_pids, PS_LSTART, lstart_group=4, args_group=5, user_group=1,
                pid_group=2, ppid_group=3)
        elif rel.startswith(("alibitrace/agents/processes", "alibitrace/hermes_execution/hermes_processes")):
            _ps(src, rel, local, tz, when, sink, seen_pids, PS_AGENTS, lstart_group=4, args_group=6, user_group=3,
                pid_group=1, ppid_group=2)
        elif (rel.startswith("live_response/network/ss_-tanp") or rel.startswith("live_response/network/ss_-uanp")
              or rel.startswith(("alibitrace/agents/connections", "alibitrace/hermes_execution/hermes_connections"))):
            _ss(rel, local, when, sink)
        elif rel == "alibitrace/system_logs/proc_net_dev.txt":
            _net_dev(rel, local, when, sink)
        elif rel == "alibitrace/system_logs/agent_proc_counters.txt":
            _proc_counters(rel, local, when, sink)
    sink.live_info = {"collection_time": when, "collection_time_origin": origin}


def _ps(src, rel, local, tz, when, sink, seen, rx, lstart_group, args_group, user_group, pid_group, ppid_group):
    info = sink.file("live", rel)
    n = 0
    with open(local, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            m = rx.match(line.rstrip("\n"))
            if not m:
                continue
            pid = int(m.group(pid_group))
            naive = _local(m.group(lstart_group))
            if pid in seen or naive is None:
                continue
            seen.add(pid)
            n += 1
            args = m.group(args_group).strip()
            start = tz.to_utc(naive).timestamp() if tz else None
            e = event("live", "running_process", when, "collection_time", rel, line_no=i, pid=pid,
                      ppid=int(m.group(ppid_group)), user=m.group(user_group), cmdline=args,
                      comm=os.path.basename(args.split(" ", 1)[0]) if args else None, start_time=start,
                      start_time_basis="local_no_zone", claim="exec_success", collection_file=True)
            sink.observe("live", e)
            sink.add(e)
    info.update(status="found" if n else "empty", processes=n, collection_file=True)


def _ss(rel, local, when, sink):
    info = sink.file("live", rel)
    n = 0
    with open(local, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, 1):
            m = SS_LINE.match(line.strip())
            if not m or m.group(1) in ("State", "Netid"):
                continue
            users = SS_USERS.findall(m.group(4))
            for comm, pid in users or [(None, None)]:
                n += 1
                e = event("live", "socket", when, "collection_time", rel, line_no=i, state=m.group(1),
                          local_addr=m.group(2), remote_addr=m.group(3), comm=comm, pid=int(pid) if pid else None,
                          collection_file=True)
                sink.add(e)
    info.update(status="found" if n else "empty", sockets=n, collection_file=True)


def _net_dev(rel, local, when, sink):
    info = sink.file("live", rel)
    btime = None
    rows = []
    with open(local, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("btime"):
                btime = float(line.split()[1])
            if ":" in line and "|" not in line:
                iface, _, rest = line.partition(":")
                cols = rest.split()
                if len(cols) >= 16 and cols[0].isdigit():
                    rows.append((iface.strip(), int(cols[0]), int(cols[8])))
    for iface, rx, tx in rows:
        if iface == "lo":
            continue
        sink.add(event("live", "measurement", when, "collection_time", rel, collection_file=True,
                       measurement={"scope": "interface", "subject": iface, "metric": "network_bytes",
                                    "rx_bytes": rx, "tx_bytes": tx, "unit": "bytes", "cumulative": True,
                                    "since": btime, "since_meaning": "boot (btime)", "interval_start": btime,
                                    "interval_end": when, "observation": "live_snapshot", "derived": False}))
    info.update(status="found" if rows else "empty", interfaces=len(rows), collection_file=True)


def _proc_counters(rel, local, when, sink):
    info = sink.file("live", rel)
    procs = []
    cur = None
    with open(local, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("== pid "):
                cur = {"pid": int(line.split()[2])}
                procs.append(cur)
            elif cur is not None and re.match(r"^\d+ \(", line):
                rest = line[line.rfind(")") + 2:].split()
                try:
                    cur.update(comm=line[line.find("(") + 1:line.rfind(")")], ppid=int(rest[1]),
                               utime_s=int(rest[11]) / CLK_TCK, stime_s=int(rest[12]) / CLK_TCK,
                               starttime_ticks=int(rest[19]))
                except (IndexError, ValueError):
                    pass
            elif cur is not None and ":" in line:
                k, _, v = line.partition(":")
                v = v.strip().split()[0] if v.strip() else ""
                if k in ("rchar", "wchar", "read_bytes", "write_bytes", "syscr", "syscw") and v.isdigit():
                    cur[k] = int(v)
                elif k in ("VmHWM", "VmRSS", "VmPeak") and v.isdigit():
                    cur[k.lower() + "_kb"] = int(v)
                elif k == "Uid" and v.isdigit():
                    cur["uid"] = int(v)
    for p in procs:
        sink.add(event("live", "measurement", when, "collection_time", rel, pid=p["pid"], comm=p.get("comm"),
                       ppid=p.get("ppid"), uid=p.get("uid"), collection_file=True,
                       measurement={"scope": "process", "subject": f"{p.get('comm')} (pid {p['pid']})",
                                    "metric": "process_counters",
                                    "cpu_user_s": p.get("utime_s"), "cpu_system_s": p.get("stime_s"),
                                    "io_read_bytes": p.get("read_bytes"), "io_write_bytes": p.get("write_bytes"),
                                    "chars_read": p.get("rchar"), "chars_written": p.get("wchar"),
                                    "memory_peak_kb": p.get("vmhwm_kb"), "unit": "seconds / bytes / kB",
                                    "cumulative": True, "since_meaning": "process start", "interval_end": when,
                                    "observation": "live_snapshot", "derived": False,
                                    "note": f"CPU seconds assume CLK_TCK={CLK_TCK}"}))
    info.update(status="found" if procs else "empty", processes=len(procs), collection_file=True)
