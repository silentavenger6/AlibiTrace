"""Text syslog files: auth.log, syslog, kern.log (Debian/Ubuntu), secure, messages, cron (RHEL).

Both timestamp styles are read:
- RFC 3339 (rsyslog default on Ubuntu 24.04+): ``2026-11-27T10:15:02.123456+08:00 host tag[pid]: msg`` (exact);
- traditional: ``Nov 27 10:15:02 host tag[pid]: msg``: no year, no zone (``time_basis = syslog_no_year``).

Structured parsers turn the lines that matter into typed events: sudo, pkexec, su, sshd logins,
CRON commands, systemd service lifecycle and resource accounting, account changes, UFW, NetworkManager,
OOM kills, snoopy exec logging and common PROMPT_COMMAND history loggers. Other lines are kept as
``kind = log`` only when the caller's ``keep`` predicate wants them (inside an agent tool-call window,
or naming an agent), so a large syslog does not have to sit in memory.
"""

from __future__ import annotations

import re
from typing import Callable, Optional

from .common import YearlessClock, event, parse_rfc3339, read_evidence, rotated, text_lines

FAMILIES = {
    "auth": ("/var/log", ("auth.log", "secure")),
    "syslog": ("/var/log", ("syslog", "messages")),
    "kern": ("/var/log", ("kern.log",)),
    "cron": ("/var/log", ("cron", "cron.log")),
}

_RFC_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2}))\s+(\S+)\s+(.*)$")
_OLD_LINE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(.*)$")
_TAG = re.compile(r"^([^\s\[:]{1,64})(?:\[(\d+)\])?:\s?(.*)$")

SUDO = re.compile(r"^\s*(\S+) : (?:(?P<fail>.*?) ; )?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; USER=(?P<user>\S+) ;"
                  r"(?: GROUP=\S+ ;)?(?: TSID=\S+ ;)?(?: ENV=.*? ;)? COMMAND=(?P<cmd>.*)$")
PKEXEC = re.compile(r"^(\S+): Executing command \[USER=(\S+)\] \[TTY=(\S+)\] \[CWD=(.*?)\] \[COMMAND=(.*)\]$")
SU_OK = re.compile(r"^(?:Successful su for (\S+) by (\S+)|\(to (\S+)\) (\S+) on (\S+))")
PAM_SESSION = re.compile(r"pam_unix\((\S+?):session\): session (opened|closed) for user (\S+?)(?:\(uid=(\d+)\))?"
                         r"(?: by (\S*?)(?:\(uid=(\d+)\))?)?$")
SSH_OK = re.compile(r"^Accepted (\S+) for (\S+) from (\S+) port (\d+)")
SSH_FAIL = re.compile(r"^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
SSH_CLOSE = re.compile(r"^(?:Disconnected from|Connection closed by) (?:(?:authenticating |invalid )?user (\S+) )?(\S+) port (\d+)")
CRON_CMD = re.compile(r"^\((\S+)\) CMD \((.*)\)$")
SYSTEMD_START = re.compile(r"^(Started|Starting|Stopped|Stopping|Finished|Reloaded) (.+?)\.?$")
SYSTEMD_UNIT_DESC = re.compile(r"^(\S+\.(?:service|scope|timer|socket|mount|target|slice)) - (.*)$")
SYSTEMD_DEACT = re.compile(r"^(\S+\.(?:service|scope|timer|socket)): (Deactivated successfully|Succeeded|Failed with result '([^']+)')")
SYSTEMD_EXIT = re.compile(r"^(\S+\.service): Main process exited, code=(\w+), status=(\S+)")
SYSTEMD_CONSUMED = re.compile(r"^(\S+\.(?:service|scope|slice|socket|mount|swap)): Consumed (.+?)\.?$")
ACCOUNT = re.compile(r"^(new user|new group|delete user|change user|add '\S+' to group|removed group)[:\s](.*)$")
UFW = re.compile(r"\[UFW (BLOCK|ALLOW|AUDIT|LIMIT BLOCK)\] IN=(\S*) OUT=(\S*) .*?SRC=(\S+) DST=(\S+) .*?PROTO=(\S+)"
                 r"(?: SPT=(\d+) DPT=(\d+))?")
NM_STATE = re.compile(r"device \((\S+)\): state change: (\S+) -> (\S+)")
NM_ACTIVATED = re.compile(r"device \((\S+)\): Activation: (successful|failed)")
OOM = re.compile(r"Out of memory: Killed process (\d+) \((\S+)\)")
SNOOPY = re.compile(r"^\[(?P<meta>[^\]]*)\]: (?P<cmd>.*)$")
HISTORY_LOGGER = re.compile(r"HISTORY: PID=(\d+) UID=(\d+) (.*)$")
GIN = re.compile(r"\[GIN\] (\d{4}/\d{2}/\d{2} - \d{2}:\d{2}:\d{2}) \| (\d{3}) \|\s*(\S+) \|\s*(\S+) \| (\w+)\s+\"([^\"]*)\"")


def parse_consumed(text: str) -> dict:
    """'2.345s CPU time, 12.5M memory peak, 0B memory swap peak, 1.2M read from disk, 8K written to disk,
    3.1M incoming IP traffic, 900K outgoing IP traffic' -> measurements (seconds, bytes)."""
    out = {}
    for part in text.split(","):
        part = part.strip()
        m = re.match(r"^((?:\d+(?:\.\d+)?(?:min|ms|us|h|d|s)\s*)+) CPU time$", part)
        if m:
            out["cpu_seconds"] = _duration(m.group(1))
            continue
        m = re.match(r"^(\d+(?:\.\d+)?)([BKMGT]?)\s+(memory peak|memory swap peak|read from disk|written to disk|"
                     r"incoming IP traffic|outgoing IP traffic)$", part)
        if m:
            key = {"memory peak": "memory_peak_bytes", "memory swap peak": "swap_peak_bytes",
                   "read from disk": "io_read_bytes", "written to disk": "io_write_bytes",
                   "incoming IP traffic": "ip_ingress_bytes", "outgoing IP traffic": "ip_egress_bytes"}[m.group(3)]
            out[key] = int(float(m.group(1)) * 1024 ** "BKMGT".index(m.group(2) or "B"))
    return out


def _duration(text: str) -> float:
    total = 0.0
    for n, unit in re.findall(r"(\d+(?:\.\d+)?)(min|ms|us|h|d|s)", text):
        total += float(n) * {"d": 86400, "h": 3600, "min": 60, "s": 1, "ms": 1e-3, "us": 1e-6}[unit]
    return round(total, 6)


def classify(tag: str, pid: Optional[int], msg: str) -> tuple[str, dict]:
    """(kind, fields) for one message. kind 'log' when nothing specific matched."""
    t = tag.lower()
    if t == "sudo":
        m = SUDO.match(msg)
        if m:
            fail = m.group("fail")
            return "sudo", {"user": m.group(1), "tty": m.group("tty"), "cwd": m.group("pwd"),
                            "run_as": m.group("user"), "cmdline": m.group("cmd").strip(),
                            "success": not fail, "failure": fail, "claim": "privileged_invocation"}
    if t == "pkexec":
        m = PKEXEC.match(msg)
        if m:
            return "pkexec", {"user": m.group(1), "run_as": m.group(2), "tty": m.group(3), "cwd": m.group(4),
                              "cmdline": m.group(5).strip(), "claim": "privileged_invocation"}
    if t == "su":
        m = SU_OK.match(msg)
        if m:
            return "su", {"run_as": m.group(1) or m.group(3), "user": m.group(2) or m.group(4), "tty": m.group(5)}
    m = PAM_SESSION.search(msg)
    if m:
        return "session", {"service": m.group(1), "action": m.group(2), "run_as": m.group(3),
                           "uid": int(m.group(4)) if m.group(4) else None, "user": m.group(5) or None}
    if t == "sshd" or t.startswith("sshd-"):
        for rx, kind in ((SSH_OK, "ssh_login"), (SSH_FAIL, "ssh_failed")):
            m = rx.match(msg)
            if m:
                return kind, {"method": m.group(1), "user": m.group(2), "remote_addr": m.group(3),
                              "remote_port": int(m.group(4)), "success": kind == "ssh_login"}
        m = SSH_CLOSE.match(msg)
        if m:
            return "ssh_close", {"user": m.group(1), "remote_addr": m.group(2), "remote_port": int(m.group(3))}
    if t == "cron":
        m = CRON_CMD.match(msg)
        if m:
            return "cron_cmd", {"user": m.group(1), "cmdline": m.group(2), "claim": "exec_attempt"}
    if t == "systemd" or t.startswith("systemd["):
        m = SYSTEMD_CONSUMED.match(msg)
        if m:
            return "resource_accounting", {"unit": m.group(1), "metrics": parse_consumed(m.group(2))}
        m = SYSTEMD_DEACT.match(msg)
        if m:
            return "unit_stop", {"unit": m.group(1), "result": m.group(3) or "success"}
        m = SYSTEMD_EXIT.match(msg)
        if m:
            return "unit_exit", {"unit": m.group(1), "exit_code": m.group(2), "exit_status": m.group(3)}
        m = SYSTEMD_START.match(msg)
        if m:
            d = SYSTEMD_UNIT_DESC.match(m.group(2))
            unit, desc = (d.group(1), d.group(2)) if d else (None, m.group(2))
            return "unit_" + m.group(1).lower(), {"unit": unit, "description": desc}
    if t in ("useradd", "usermod", "userdel", "groupadd", "groupdel", "gpasswd", "chpasswd", "passwd"):
        m = ACCOUNT.match(msg)
        if m or "password changed" in msg:
            return "account_change", {"action": (m.group(1) if m else "password changed"), "detail": m.group(2) if m else msg}
    m = UFW.search(msg)
    if m:
        return "firewall", {"action": m.group(1), "in_iface": m.group(2) or None, "out_iface": m.group(3) or None,
                            "src": m.group(4), "dst": m.group(5), "proto": m.group(6),
                            "src_port": int(m.group(7)) if m.group(7) else None,
                            "dst_port": int(m.group(8)) if m.group(8) else None}
    if t == "networkmanager":
        m = NM_STATE.search(msg)
        if m:
            return "network_iface", {"interface": m.group(1), "from_state": m.group(2), "to_state": m.group(3)}
        m = NM_ACTIVATED.search(msg)
        if m:
            return "network_iface", {"interface": m.group(1), "activation": m.group(2)}
    m = OOM.search(msg)
    if m:
        return "oom_kill", {"victim_pid": int(m.group(1)), "victim_comm": m.group(2)}
    if t == "snoopy":
        m = SNOOPY.match(msg)
        if m:
            meta = dict(re.findall(r"(\w+):(\S+)", m.group("meta")))
            uid = re.match(r"(\d+)", meta.get("uid", "")) or re.search(r"\((\d+)\)", meta.get("uid", ""))
            return "snoopy_exec", {"cmdline": m.group("cmd"), "cwd": meta.get("cwd"), "tty": meta.get("tty"),
                                   "user": meta.get("login"), "uid": int(uid.group(1)) if uid else None,
                                   "claim": "exec_attempt"}
    m = HISTORY_LOGGER.search(msg)
    if m:
        return "shell_logger", {"logged_pid": int(m.group(1)), "uid": int(m.group(2)), "cmdline": m.group(3),
                                "claim": "recorded_command"}
    m = GIN.search(msg)
    if m:
        return "app_request", {"status": int(m.group(2)), "duration": m.group(3), "client": m.group(4),
                               "method": m.group(5), "path": m.group(6)}
    return "log", {}


def parse_line(line: str, clock: Optional[YearlessClock]) -> Optional[tuple]:
    """(time, time_basis, time_note, host, tag, pid, message) or None."""
    m = _RFC_LINE.match(line)
    if m:
        t = parse_rfc3339(m.group(1))
        host, rest, basis, note = m.group(2), m.group(3), "exact", None
    else:
        m = _OLD_LINE.match(line)
        if not m:
            return None
        t, note = clock.convert(m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)),
                                int(m.group(5))) if clock else (None, "no clock")
        host, rest, basis = m.group(6), m.group(7), "syslog_no_year"
    tm = _TAG.match(rest)
    tag, pid, msg = (tm.group(1), int(tm.group(2)) if tm.group(2) else None, tm.group(3)) if tm else ("", None, rest)
    return t, basis, note, host, tag, pid, msg


def read_family(src, tz, family: str, keep: Callable[[dict], bool], sink) -> None:
    folder, bases = FAMILIES[family]
    for path in rotated(src, folder, bases):
        read_file(src, tz, path, family, keep, sink)


def read_file(src, tz, path: str, family: str, keep: Callable[[dict], bool], sink) -> None:
    res = read_evidence(src, path)
    info = sink.file(family, path)
    if res.error:
        info.update(status="unreadable", reason=res.error)
        return
    if res.truncated:
        info["truncated"] = f"read limited to {len(res.data)} bytes"
    times = src.file_times(path)
    clock = YearlessClock(tz, times.get("mtime"), times.get("origin") or "unknown") if tz else None
    n = parsed = 0
    lines = text_lines(res.data)
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        n += 1
        p = parse_line(line, clock)
        if p is None:
            info["unparsed_lines"] = info.get("unparsed_lines", 0) + 1
            continue
        t, basis, note, host, tag, pid, msg = p
        parsed += 1
        kind, fields = classify(tag, pid, msg)
        e = event(family, kind, t, basis, path, line_no=i, host=host, comm=tag, pid=pid, message=msg[:2000],
                  time_note=note, **fields)
        sink.observe(family, e)
        if kind != "log" or keep(e):
            sink.add(e)
    info.update(lines=n, parsed=parsed, status="found" if parsed else ("empty" if not n else "unreadable"))
    if n and not parsed:
        info["reason"] = "no line in a known syslog format"
    if res.compression:
        info["compression"] = res.compression
