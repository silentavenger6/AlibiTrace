"""BSD process accounting (``/var/log/account/pacct*``, ``acct_v3``, 64 bytes per record).

Only present when the ``acct`` package was installed and accounting switched on before the activity.
The kernel writes a record when a process *ends*: processes still running at collection are absent,
and the command name is cut to 15 characters with no arguments. ``ac_btime`` is the start (epoch
seconds) and ``ac_etime`` the elapsed time in AHZ (100 Hz) ticks, so start and end are both known.
CPU, memory and I/O are ``comp_t`` (13-bit mantissa, 3-bit base-8 exponent) in ticks, kB and characters.

The version byte is checked (3; bit 7 set means big-endian); v0/v1/v2 records (other layouts) are
reported unsupported. A record with the AFORK flag forked without exec: it is not an execution of
the named program.
"""

from __future__ import annotations

import struct

from .common import event, read_evidence, rotated

RECORD = 64
AHZ = 100
AFORK, ASU, ACORE, AXSIG = 0x01, 0x02, 0x08, 0x10


def comp_t(v: int) -> int:
    return (v & 0x1FFF) << (((v >> 13) & 7) * 3)


def parse(data: bytes, path: str) -> tuple[list, dict]:
    info = {"records": len(data) // RECORD}
    if len(data) % RECORD:
        info["layout_note"] = f"size {len(data)} is not a multiple of {RECORD}"
    events = []
    versions = {}
    for off in range(0, len(data) - RECORD + 1, RECORD):
        rec = data[off:off + RECORD]
        ver = rec[1]
        versions[ver & 0x7F] = versions.get(ver & 0x7F, 0) + 1
        if ver & 0x7F != 3:
            continue
        bo = ">" if ver & 0x80 else "<"
        (flag, _v, tty, exitcode, uid, gid, pid, ppid, btime, etime, utime, stime, mem, io, rw, minflt, majflt,
         swaps) = struct.unpack_from(bo + "BBHIIIIIIf8H", rec, 0)
        comm = rec[48:64].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        if not (315532800 <= btime <= 4102444800) or etime < 0 or etime != etime:
            info["invalid_records"] = info.get("invalid_records", 0) + 1
            continue
        elapsed = etime / AHZ
        status = exitcode >> 8 if not (exitcode & 0x7F) else None
        signal = exitcode & 0x7F or None
        forked_only = bool(flag & AFORK)
        events.append(event(
            "pacct", "process_end", float(btime) + elapsed, "exact", path, offset=off, comm=comm, pid=pid, ppid=ppid,
            uid=uid, gid=gid, start_time=float(btime), elapsed_s=round(elapsed, 2), exit_status=status,
            signal=signal, superuser=bool(flag & ASU) or None, forked_only=forked_only or None,
            cpu_user_s=round(comp_t(utime) / AHZ, 2), cpu_system_s=round(comp_t(stime) / AHZ, 2),
            avg_memory_kb=comp_t(mem), io_chars=comp_t(io), tty=tty or None,
            claim="presence" if forked_only else "completion"))
    unsupported = {v: n for v, n in versions.items() if v != 3}
    if unsupported:
        info["unsupported_versions"] = unsupported
    if not events and unsupported:
        info.update(status="unreadable", reason=f"accounting record version(s) {sorted(unsupported)} not supported "
                                                f"(only acct_v3)")
    else:
        info["status"] = "found" if events else "empty"
    return events, info


def read_pacct(src, sink) -> None:
    for folder, base in (("/var/log/account", "pacct"), ("/var/account", "pacct"), ("/var/log", "pacct")):
        for path in rotated(src, folder, (base,)):
            res = read_evidence(src, path)
            info = sink.file("pacct", path)
            if res.error:
                info.update(status="unreadable", reason=res.error)
                continue
            events, i = parse(res.data, path)
            info.update(i)
            for e in events:
                sink.observe("pacct", e)
                sink.add(e)
