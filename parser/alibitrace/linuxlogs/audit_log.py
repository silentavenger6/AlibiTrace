"""auditd logs (/var/log/audit/audit.log*) and kernel audit records forwarded to the journal.

Lines are grouped by ``msg=audit(<epoch>:<serial>)``; SYSCALL + EXECVE + CWD + PATH + PROCTITLE of one
event are joined. Hex-encoded values (``a0=2F62696E``, ``proctitle=...``) are decoded. ``auid`` is the
original login user and survives sudo/su. An EXECVE event is an exec *attempt*: ``success=no`` with an
``exit`` code means it failed, so the claim is ``exec_success`` only when ``success=yes``.

Other record types kept because they bear on coverage or integrity: USER_CMD (sudo via PAM),
CONFIG_CHANGE (audit rules changed, e.g. ``auditctl -D``), DAEMON_START/DAEMON_END/DAEMON_ABORT,
SERVICE_START/SERVICE_STOP, USER_LOGIN/USER_START/USER_END.
"""

from __future__ import annotations

import re
from typing import Optional

from .common import event, read_evidence, rotated, text_lines

_HEAD = re.compile(r"type=(\S+) msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s?(.*)$")
_KV = re.compile(r"(\w+)=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|\S+)")
EXEC_SYSCALLS = {("c000003e", "59"), ("c000003e", "322"), ("40000003", "11"), ("40000003", "358"),
                 ("c00000b7", "221"), ("c00000b7", "281")}
KEEP_TYPES = {"USER_CMD", "CONFIG_CHANGE", "DAEMON_START", "DAEMON_END", "DAEMON_ABORT", "SERVICE_START",
              "SERVICE_STOP", "USER_LOGIN", "USER_START", "USER_END", "ANOM_ABEND"}


def unhex(value: Optional[str]) -> Optional[str]:
    """Decode an audit field: quoted -> as is; hex -> bytes (NULs become spaces)."""
    if value is None:
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    if value in ("(null)", "?"):
        return None
    if len(value) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", value):
        try:
            return bytes.fromhex(value).replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        except ValueError:
            return value
    return value


def fields(text: str) -> dict:
    # Enriched logs append ``\x1dUID="root" ...`` translations: keep the raw part.
    raw = text.split("\x1d", 1)[0]
    return {k: v for k, v in _KV.findall(raw)}


def group_lines(lines):
    """Yield (epoch, serial, [(type, fields, line_no)]) in first-seen order."""
    groups: dict = {}
    order: list = []
    for i, line in lines:
        m = _HEAD.search(line)
        if not m:
            continue
        key = (m.group(2), m.group(3))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append((m.group(1), fields(m.group(4)), i))
    for key in order:
        yield float(key[0]), int(key[1]), groups[key]


def to_event(t: float, serial: int, recs: list, source: str, path: str) -> Optional[dict]:
    by = {}
    for typ, f, i in recs:
        by.setdefault(typ, []).append((f, i))
    line_no = recs[0][2]
    sc = by.get("SYSCALL", [({}, line_no)])[0][0]
    if "EXECVE" in by or (sc.get("arch"), sc.get("syscall")) in EXEC_SYSCALLS:
        argv = []
        for f, _ in by.get("EXECVE", []):
            argc = int(f.get("argc", "0") or 0)
            for n in range(argc):
                v = f.get(f"a{n}")
                if v is None:  # long arguments are split: a1_len=..., a1[0]=..., a1[1]=...
                    parts = [unhex(f[k]) or "" for k in sorted((k for k in f if k.startswith(f"a{n}[")),
                                                               key=lambda k: int(k.split("[")[1].rstrip("]")))]
                    v = "".join(parts) if parts else None
                else:
                    v = unhex(v)
                if v is not None:
                    argv.append(v)
        cmdline = " ".join(argv) or unhex(by.get("PROCTITLE", [({}, 0)])[0][0].get("proctitle"))
        cwd = unhex(by.get("CWD", [({}, 0)])[0][0].get("cwd"))
        paths = [unhex(f.get("name")) for f, _ in by.get("PATH", []) if f.get("name")]
        success = sc.get("success")
        ok = None if success is None else success == "yes"
        return event(source, "audit_exec", t, "exact", path, line_no=line_no, audit_serial=serial,
                     pid=_int(sc.get("pid")), ppid=_int(sc.get("ppid")), uid=_int(sc.get("uid")),
                     auid=_int(sc.get("auid")), audit_session=_int(sc.get("ses")), comm=unhex(sc.get("comm")),
                     exe=unhex(sc.get("exe")), cmdline=cmdline, cwd=cwd, tty=sc.get("tty"),
                     success=ok, exit=sc.get("exit"), audit_key=unhex(sc.get("key")), paths=paths or None,
                     claim="exec_success" if ok else "exec_attempt")
    for typ in KEEP_TYPES:
        if typ in by:
            f, i = by[typ][0]
            msg = unhex(f.get("msg")) or ""
            inner = dict(_KV.findall(msg)) if msg else {}
            cmd = unhex(inner.get("cmd") or f.get("cmd"))
            ev = event(source, "audit_" + typ.lower(), t, "exact", path, line_no=i, audit_serial=serial,
                       pid=_int(f.get("pid")), uid=_int(f.get("uid")), auid=_int(f.get("auid")),
                       audit_session=_int(f.get("ses")), unit=unhex(inner.get("unit")), op=unhex(f.get("op") or inner.get("op")),
                       cmdline=cmd, exe=unhex(inner.get("exe") or f.get("exe")),
                       success=None if f.get("res") is None and inner.get("res") is None
                       else (f.get("res") or inner.get("res")) in ("1", "success"),
                       message=" ".join(f"{k}={v}" for k, v in list(f.items())[:12]))
            if typ == "USER_CMD" and cmd:
                ev["claim"] = "privileged_invocation"
            return ev
    return None


def _int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def read_audit(src, sink) -> None:
    for path in rotated(src, "/var/log/audit", ("audit.log",)):
        res = read_evidence(src, path)
        info = sink.file("audit", path)
        if res.error:
            info.update(status="unreadable", reason=res.error)
            continue
        lines = text_lines(res.data)
        n = 0
        for t, serial, recs in group_lines(enumerate(lines, 1)):
            n += 1
            sink.observe("audit", {"time": t, "time_basis": "exact", "kind": "audit_record",
                                   "types": [r[0] for r in recs]})
            e = to_event(t, serial, recs, "audit", path)
            if e:
                sink.add(e)
        info.update(lines=len(lines), records=n, status="found" if n else ("empty" if not any(l.strip() for l in lines)
                                                                          else "unreadable"))
        if lines and not n:
            info["reason"] = "no audit record lines"


def from_journal(entries: list, path: str) -> list:
    """Kernel audit records received by journald (_TRANSPORT=audit): MESSAGE holds the record body,
    _AUDIT_TYPE_NAME the type and _AUDIT_ID the serial. Grouped and converted like audit.log lines."""
    groups: dict = {}
    for e in entries:
        f = e["fields"]
        if f.get("_TRANSPORT") != "audit" or not f.get("_AUDIT_ID"):
            continue
        key = (e["realtime"] // 1000, f["_AUDIT_ID"])
        groups.setdefault(key, []).append((f.get("_AUDIT_TYPE_NAME") or "UNKNOWN", fields(f.get("MESSAGE", "")),
                                           e["offset"]))
    out = []
    for (ms, serial), recs in groups.items():
        ev = to_event(ms / 1000.0, int(serial), recs, "journal_audit", path)
        if ev:
            ev.pop("line_no", None)
            ev["offset"] = recs[0][2]
            out.append(ev)
    return out
