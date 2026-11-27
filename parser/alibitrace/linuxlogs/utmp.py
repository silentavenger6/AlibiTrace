"""Login records: wtmp/btmp (``struct utmp``) and lastlog (``struct lastlog``).

The layouts are the glibc ones on 64-bit Linux (x86_64, aarch64): utmp is 384 bytes, its timestamp two
32-bit fields; lastlog is 292 bytes per UID. Neither carries a version or architecture marker, so the
reader validates its assumptions instead of trusting them: the file size must be a multiple of the record
size, the record types must be 0..9 and the times plausible, for little- and big-endian; the byte order
with clearly more plausible records wins. A file that fits neither is reported as an unsupported layout
(for example 32-bit-time records from another architecture), not parsed into nonsense.

Integrity indicators (never proof of tampering on their own): all-zero records in the middle of wtmp
(``utmpdump``-style editing leaves them; so can a crash), and times going backwards by more than a minute
outside a clock change (NEW_TIME/OLD_TIME) record.
"""

from __future__ import annotations

import socket
import struct
from typing import Optional

from .common import event, read_evidence, rotated

UTMP_SIZE = 384
LASTLOG_SIZE = 292
TYPES = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME", 4: "OLD_TIME", 5: "INIT_PROCESS",
         6: "LOGIN_PROCESS", 7: "USER_PROCESS", 8: "DEAD_PROCESS", 9: "ACCOUNTING"}
T_MIN, T_MAX = 315532800, 4102444800  # 1980 .. 2100


def _s(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def _records(data: bytes, bo: str):
    for off in range(0, len(data) - UTMP_SIZE + 1, UTMP_SIZE):
        rec = data[off:off + UTMP_SIZE]
        typ, pid = struct.unpack_from(bo + "hxxi", rec, 0)
        sec, usec = struct.unpack_from(bo + "ii", rec, 340)
        yield off, rec, typ, pid, sec, usec


def detect_order(data: bytes) -> tuple[Optional[str], int, int]:
    """(byte order or None, plausible records, non-empty records)."""
    nonempty = sum(1 for off in range(0, len(data) - UTMP_SIZE + 1, UTMP_SIZE) if any(data[off:off + UTMP_SIZE]))
    best = (None, 0, nonempty)
    for bo in ("<", ">"):
        good = total = 0
        for _off, rec, typ, _pid, sec, usec in _records(data, bo):
            if not any(rec):
                continue
            total += 1
            if 0 <= typ <= 9 and T_MIN <= sec <= T_MAX and 0 <= usec < 1_000_000:
                good += 1
        if good > best[1]:
            best = (bo, good, total)
    return best


def parse_utmp(data: bytes, source: str, path: str) -> tuple[list, dict, list]:
    """(events, info, integrity observations)."""
    info: dict = {"records": len(data) // UTMP_SIZE}
    indicators: list = []
    if len(data) % UTMP_SIZE:
        info["layout_note"] = f"size {len(data)} is not a multiple of {UTMP_SIZE}: trailing partial record ignored"
    bo, good, total = detect_order(data)
    if total and good * 2 < total:
        info.update(status="unreadable", reason="record layout does not match 64-bit glibc struct utmp "
                                                "(other architecture or ABI); not parsed")
        return [], info, indicators
    info["byte_order"] = {"<": "little", ">": "big", None: None}[bo]
    events: list = []
    prev_t = None
    zero_run = []
    n = len(data) // UTMP_SIZE
    for idx, (off, rec, typ, pid, sec, usec) in enumerate(_records(data, bo or "<")):
        if not any(rec):
            zero_run.append(off)
            continue
        if zero_run and events:
            indicators.append({"kind": "zeroed_records", "offsets": zero_run[:20], "count": len(zero_run),
                               "observation": f"{len(zero_run)} all-zero record(s) between valid records at offset {zero_run[0]}"})
        zero_run = []
        if not (0 <= typ <= 9 and T_MIN <= sec <= T_MAX):
            info["invalid_records"] = info.get("invalid_records", 0) + 1
            continue
        t = sec + usec / 1e6
        line, ut_id, user, host = _s(rec[8:40]), _s(rec[40:44]), _s(rec[44:76]), _s(rec[76:332])
        addr = rec[348:364]
        ip = None
        if any(addr):
            ip = socket.inet_ntop(socket.AF_INET6, addr) if any(addr[4:]) else socket.inet_ntoa(addr[:4])
        if prev_t is not None and t < prev_t - 60 and typ not in (3, 4):
            indicators.append({"kind": "time_backwards", "offset": off,
                               "observation": f"record at offset {off} is {int(prev_t - t)} s earlier than the one before it"})
        prev_t = t if typ not in (3, 4) else None
        kind = {2: "boot", 1: "runlevel", 7: "login", 8: "logout", 6: "login_process"}.get(typ, TYPES[typ].lower())
        if source == "btmp":
            kind = "failed_login"
        if typ == 1 and user == "shutdown":
            kind = "shutdown"
        events.append(event(source, kind, t, "exact", path, offset=off, pid=pid or None, tty=line or None,
                            user=user or None, remote_host=host or None, remote_addr=ip, utmp_type=TYPES[typ],
                            utmp_id=ut_id or None))
    if zero_run and n:
        info["trailing_zero_records"] = len(zero_run)
    info["status"] = "found" if events else "empty"
    return events, info, indicators


def parse_lastlog(data: bytes, path: str, users: dict) -> tuple[list, dict]:
    """lastlog is sparse, indexed by UID. USERS maps uid -> name (from /etc/passwd) when known."""
    events = []
    info = {"size": len(data)}
    if len(data) % LASTLOG_SIZE:
        info["layout_note"] = f"size {len(data)} is not a multiple of {LASTLOG_SIZE}"
    for uid in range(len(data) // LASTLOG_SIZE):
        rec = data[uid * LASTLOG_SIZE:(uid + 1) * LASTLOG_SIZE]
        if not any(rec):
            continue
        t = struct.unpack_from("<i", rec, 0)[0]
        if not (T_MIN <= t <= T_MAX):
            info["invalid_records"] = info.get("invalid_records", 0) + 1
            continue
        events.append(event("lastlog", "last_login", float(t), "exact", path, offset=uid * LASTLOG_SIZE, uid=uid,
                            user=users.get(uid), tty=_s(rec[4:36]) or None, remote_host=_s(rec[36:292]) or None))
    info["status"] = "found" if events else "empty"
    return events, info


def passwd_users(src) -> dict:
    out = {}
    if src.isfile("/etc/passwd"):
        for line in src.read_text("/etc/passwd").splitlines():
            parts = line.split(":")
            if len(parts) >= 7 and parts[2].isdigit():
                out[int(parts[2])] = parts[0]
    return out


def read_logins(src, sink) -> None:
    for source, base in (("wtmp", "wtmp"), ("btmp", "btmp")):
        for path in rotated(src, "/var/log", (base,)):
            res = read_evidence(src, path)
            info = sink.file(source, path)
            if res.error:
                info.update(status="unreadable", reason=res.error)
                continue
            events, i, indicators = parse_utmp(res.data, source, path)
            info.update(i)
            for e in events:
                sink.observe(source, e)
                sink.add(e)
            for ind in indicators:
                sink.indicator(source, path, ind)
    users = passwd_users(src)
    for path in rotated(src, "/var/log", ("lastlog",)):
        res = read_evidence(src, path)
        info = sink.file("lastlog", path)
        if res.error:
            info.update(status="unreadable", reason=res.error)
            continue
        events, i = parse_lastlog(res.data, path, users)
        info.update(i)
        for e in events:
            sink.observe("lastlog", e)
            sink.add(e)
