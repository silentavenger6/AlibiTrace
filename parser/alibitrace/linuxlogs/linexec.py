"""Linux execution check: system logs matched to the agent's tool calls (shaped like winexec.py).

For each shell/code tool call (Hermes ``terminal``/``execute_code``, OpenClaw ``exec`` ...) the events in its run
window are examined. Two questions are kept apart (supplementary handoff §6-7):

1. *Execution evidence*: what the record can say. Each event carries a ``claim`` (presence, possible_access,
   recorded_command, privileged_invocation, exec_attempt, exec_success, completion). A shell-history line is a
   recorded command, a sudo line a privileged invocation, an audit EXECVE an attempt (success=yes makes it a
   success), a pacct record a completed process, a journal line written by a process proves that process ran.
2. *Attribution to the agent*: why the event is tied to this call. ``basis``: ``pid`` (process lineage to an agent
   process, same boot), ``same_session`` (audit/login session of the agent), ``command`` (the recorded command line
   contains the call's command), ``program`` (only the executable's basename matches), ``time_window`` (only the
   time). ``strength``: strong (lineage plus command/program), moderate (command, lineage, or session plus program),
   weak (program or time only). Time-only and basename-only matches never make a call ``matched``.

Per call ``extra.execution.status``:
- ``matched``     at least one event tied by lineage, session or command;
- ``none``        nothing matched, and a source whose *recording scope* includes this activity covered the whole
                  window (auditd with execve records, process accounting, or auth.log/journal for a sudo-only call);
- ``not_checked`` otherwise, with the reason (a journal spanning the window is not enough: it only holds processes
                  that chose to log).

Copies of one event (journal + rsyslog, audit + pacct of the same process) are merged and counted once;
``observed_executions`` counts distinct observations and is never the total historical number of runs.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import os
import posixpath
import re
import shlex
from collections import defaultdict
from typing import Optional

from .. import filecheck as fc
from .. import winexec
from ..schema import Record
from . import coverage as cov_mod
from . import exeinfo
from .common import CLAIM_MEANS, CLAIM_RANK, EXEC_CLAIMS, iso, parse_epoch_iso, stronger

WINDOW_BEFORE_S = 1
WINDOW_AFTER_S = 2
NO_RESULT_S = 60
MAX_WINDOW_S = 900
CHAT_MARGIN_S = 600
BURST_GAP_S = 600
MAX_EVIDENCE_PER_CALL = 25
EXEC_TOOLS = set(fc.SHELL_TOOLS) | set(fc.CODE_TOOLS) | {"exec", "run", "bash_exec", "execute"}
EXEC_KINDS = {"audit_exec", "process_end", "snoopy_exec", "shell_logger", "sudo", "pkexec", "running_process",
              "shell_command", "log", "audit_user_cmd", "cron_cmd"}
# Programs that run on their own on a default Ubuntu host; dropped unless the call names them.
BACKGROUND = {
    "systemd", "systemd-journal", "systemd-journald", "systemd-logind", "systemd-resolve", "systemd-resolved",
    "systemd-timesyncd", "systemd-udevd", "systemd-networkd", "systemd-oomd", "systemd-userdbd", "systemd-userwork",
    "systemd-hostnamed", "systemd-timedated", "systemd-localed", "systemd-tmpfile", "systemd-tmpfiles",
    "dbus-daemon", "dbus-broker", "networkmanager", "nm-dispatcher", "snapd", "packagekitd", "unattended-upgr",
    "unattended-upgrade", "cron", "anacron", "chronyd", "rsyslogd", "polkitd", "gnome-shell", "gdm", "gdm3",
    "gsd-sharing", "gsd-power", "gsd-housekeepi", "xdg-desktop-por", "pipewire", "wireplumber", "pulseaudio",
    "tracker-miner-f", "kernel", "avahi-daemon", "cupsd", "cups-browsed", "fwupd", "whoopsie", "kerneloops",
    "ubuntu-insights", "update-notifier", "apport", "accounts-daemon", "udisksd", "upowerd", "colord",
    "rtkit-daemon", "thermald", "irqbalance", "multipathd", "vmtoolsd", "vgauthservice", "containerd", "dockerd",
    "gnome-session-b", "gnome-keyring-d", "evolution-sourc", "goa-daemon", "nautilus", "dconf-service",
    "at-spi-bus-laun", "ibus-daemon", "xwayland", "mutter-x11-fram", "power-profiles-", "switcheroo-cont",
    "wpa_supplicant", "modemmanager", "bluetoothd", "boltd", "sudo", "pkexec", "(sd-pam)", "login", "agetty",
}
LAUNCH_WRAPPERS = set(fc._WRAPPERS) | {"env", "xargs", "nohup", "setsid", "unbuffer", "stdbuf", "ionice", "chrt",
                                       "taskset", "flock", "su", "runuser", "pkexec", "doas"}
SHELLS = {"bash", "sh", "dash", "zsh", "fish"}
EXEC_SOURCES_SCOPE = ("audit", "pacct")
DOWNLOAD_EXT = (".sh", ".bash", ".py", ".pl", ".rb", ".bin", ".run", ".appimage", ".elf", ".out", ".so", ".jar")


# ---------------------------------------------------------------- the calls
def _args(call: Record) -> dict:
    try:
        a = json.loads(call.tool_args) if call.tool_args else {}
    except (ValueError, TypeError):
        a = {}
    return a if isinstance(a, dict) else {}


def _norm(cmd: str) -> str:
    return " ".join((cmd or "").replace("\\\n", " ").split())


def _simple_commands(text: str, depth: int = 0) -> list:
    """Split a shell string into simple commands (list of argv), unwrapping bash -c strings."""
    toks = fc._tokens(text)
    if toks is None:
        return [text.split()] if text.strip() else []
    out, cur = [], []
    for t in toks + [";"]:
        if t in fc._SEPARATORS or t in fc._REDIR or t in ("<", ">&", "<&", "<<", "<<<"):
            if cur:
                out.append(cur)
            cur = []
            continue
        cur.append(t)
    final = []
    for argv in out:
        a = _strip_wrappers(argv)
        if a and posixpath.basename(a[0]) in SHELLS and depth < 3:
            opts, rest = fc._options_and_args(a[1:])
            if rest and any(o.startswith("-") and "c" in o for o in opts):
                final += _simple_commands(rest[0], depth + 1)
                continue
        final.append(argv)
    return final


def _strip_wrappers(argv: list) -> list:
    a = list(argv)
    while a and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a[0]):
        a = a[1:]
    while a and posixpath.basename(a[0]) in LAUNCH_WRAPPERS:
        a = a[1:]
        while a and (a[0].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a[0]) or a[0].isdigit()):
            a = a[1:]
    return a


def call_commands(call: Record) -> dict:
    """{'commands': [normalized simple commands], 'programs': {basenames}, 'sudo': bool, 'paths': {absolute programs}}"""
    args = _args(call)
    texts = []
    for k in fc.SHELL_ARG_KEYS:
        v = args.get(k)
        if isinstance(v, list):
            v = " ; ".join(x for x in v if isinstance(x, str))
        if isinstance(v, str) and v.strip():
            texts.append(v)
    code = next((args[k] for k in fc.CODE_ARG_KEYS if isinstance(args.get(k), str)), None)
    if code:
        texts += re.findall(r"(?:os\.system|subprocess\.\w+|os\.popen)\(\s*[rbf]?['\"]([^'\"]+)['\"]", code)
        for lst in re.findall(r"subprocess\.\w+\(\s*\[([^\]]+)\]", code):
            parts = re.findall(r"['\"]([^'\"]*)['\"]", lst)
            if parts:
                texts.append(" ".join(shlex.quote(p) for p in parts))
    cmds, progs, paths, sudo = [], set(), set(), False
    for t in texts:
        for argv in _simple_commands(t):
            if argv and posixpath.basename(argv[0]) in ("sudo", "doas", "pkexec"):
                sudo = True
            a = _strip_wrappers(argv)
            if not a:
                continue
            cmds.append(_norm(" ".join(a)))
            prog = posixpath.basename(a[0])
            progs.add(prog)
            if a[0].startswith(("/", "./", "~/")):
                paths.add(a[0])
            if prog.startswith("python") and len(a) > 1 and not a[1].startswith("-"):
                paths.add(a[1])
                progs.add(posixpath.basename(a[1]))
    if code and not texts:
        progs.add("python3")
    return {"commands": cmds, "programs": progs, "sudo": sudo, "paths": paths, "is_code": bool(code),
            "texts": [_norm(t) for t in texts]}


class Calls:
    def __init__(self, records: list):
        results = {(r.app, r.session_id, r.tool_call_id): r for r in records
                   if r.artifact_type == "tool_result" and r.tool_call_id}
        self.items = []
        for c in records:
            if c.artifact_type != "tool_call" or (c.extra or {}).get("compaction_replay"):
                continue
            if (c.tool_name or "").lower() not in EXEC_TOOLS:
                continue
            start = parse_epoch_iso(c.timestamp_utc)
            if start is None:
                continue
            res = results.get((c.app, c.session_id, c.tool_call_id)) if c.tool_call_id else None
            end = parse_epoch_iso(res.timestamp_utc) if res is not None else None
            if end is None and isinstance(c.extra.get("duration_s"), (int, float)):
                end = start + c.extra["duration_s"]
            missing = end is None
            if end is None or end < start:
                end = start + (NO_RESULT_S if missing else 0)
            capped = end - start > MAX_WINDOW_S
            end = min(end, start + MAX_WINDOW_S)
            self.items.append({"call": c, "start": start, "end": end, "a": start - WINDOW_BEFORE_S,
                               "b": end + WINDOW_AFTER_S, "capped": capped, "result_missing": missing,
                               "cmd": call_commands(c)})
        self.items.sort(key=lambda x: x["a"])
        self.starts = [x["a"] for x in self.items]

    def windows(self) -> list:
        return [(x["a"], x["b"]) for x in self.items]


# ---------------------------------------------------------------- events: dedupe, agent processes, lineage
def _t(e: dict) -> Optional[float]:
    """The time an event says the program started (pacct and ps keep the start separately)."""
    return e.get("start_time") if e.get("kind") in ("process_end", "running_process") else e.get("time")


def _comm(e: dict) -> str:
    c = e.get("comm") or (posixpath.basename(e["exe"]) if e.get("exe") else "")
    return (c or "").lower()[:15]


def dedupe(events: list) -> list:
    """Merge copies of one underlying event. Journal + rsyslog lines of one message become one event (the
    journal copy, which has more fields, is kept with ``copies``); records of one process from several
    sources (audit, pacct, journal, ps) share an ``execution_id``."""
    journal_idx = defaultdict(list)
    for e in events:
        if e["source"] == "journal" and e.get("message"):
            journal_idx[(e.get("pid"), e["message"][:120])].append(e)
    kept = []
    for e in events:
        if e["source"] in ("auth", "syslog", "kern") and e.get("message") and e.get("time_basis") in ("exact", "syslog_no_year"):
            twins = journal_idx.get((e.get("pid"), e["message"][:120]), [])
            twin = next((j for j in twins if abs((j.get("source_time") or j["time"]) - e["time"]) <= 2.5), None)
            if twin is not None:
                twin.setdefault("copies", []).append({"source": e["source"], "file": e["source_file"],
                                                      "line_no": e.get("line_no")})
                continue
        kept.append(e)
    # one execution seen by several sources
    by_pid = defaultdict(list)
    for e in kept:
        if e.get("pid") and _t(e) is not None and e.get("kind") in ("audit_exec", "process_end", "running_process",
                                                                     "snoopy_exec"):
            by_pid[e["pid"]].append(e)
    n = 0
    for pid, group in by_pid.items():
        group.sort(key=_t)
        for i, e in enumerate(group):
            if "execution_id" in e:
                continue
            n += 1
            e["execution_id"] = f"x{n}"
            for o in group[i + 1:]:
                if "execution_id" not in o and abs(_t(o) - _t(e)) <= 3 and (
                        not _comm(o) or not _comm(e) or _comm(o)[:15] == _comm(e)[:15]
                        or _comm(o) in (e.get("cmdline") or "").lower()):
                    o["execution_id"] = e["execution_id"]
    return kept


class AgentProcs:
    """Processes of the agent frameworks (Hermes, Ollama, OpenClaw ...), keyed by (boot, pid), with the time
    span each was seen, and a parent map from records that keep the parent PID (audit, pacct, ps)."""

    def __init__(self, events: list, current_boot: Optional[str]):
        self.procs: dict = {}
        self.parent: dict = {}
        self.current_boot = current_boot
        for e in events:
            pid = e.get("pid")
            if not pid:
                continue
            boot = e.get("boot_id") or (current_boot if e.get("kind") == "running_process" else None)
            t = _t(e) or e.get("time")
            if e.get("ppid"):
                self.parent[(boot, pid)] = (e["ppid"], t)
            app = None
            for k in ("exe", "process_cmdline", "cmdline", "comm", "unit"):
                if e.get(k) and (k != "cmdline" or e.get("kind") in ("running_process", "audit_exec")):
                    app = winexec.agent_app(str(e[k]))
                    if app:
                        break
            if not app or e.get("kind") in ("sudo", "pkexec", "shell_command"):
                continue
            key = (boot, pid)
            p = self.procs.setdefault(key, {"app": app, "first": t, "last": t, "uid": e.get("uid"),
                                            "comm": e.get("comm"), "session": e.get("audit_session"),
                                            "sources": set()})
            if t is not None:
                p["first"] = t if p["first"] is None else min(p["first"], t)
                p["last"] = t if p["last"] is None else max(p["last"], t)
            p["sources"].add(e["source"])
        self.sessions = {p["session"] for p in self.procs.values() if p.get("session") not in (None, 4294967295)}

    def lineage(self, e: dict) -> Optional[dict]:
        """The agent process this event's process descends from (same boot), or None."""
        boot = e.get("boot_id") or (self.current_boot if e.get("kind") == "running_process" else None)
        pid, ppid = e.get("pid"), e.get("ppid")
        t = _t(e)
        seen = set()
        cur = ppid
        depth = 0
        while cur and depth < 6 and cur not in seen:
            seen.add(cur)
            for b in ({boot} if boot else {k[0] for k in self.procs}):
                p = self.procs.get((b, cur))
                if p and (t is None or p["first"] is None or p["first"] - 5 <= t):
                    # PID reuse: the agent process must have been seen before the child started, in the same boot
                    return {"agent": p["app"], "agent_pid": cur, "boot_id": b, "depth": depth + 1}
            nxt = self.parent.get((boot, cur)) or (None if boot else next(
                (v for k, v in self.parent.items() if k[1] == cur), None))
            cur = nxt[0] if nxt else None
            depth += 1
        if pid and (boot, pid) in self.procs:
            return None
        return None


def _match(e: dict, item: dict, agents: AgentProcs) -> Optional[dict]:
    """Basis and strength tying event E to the call ITEM, or None when it is not even a candidate."""
    cmd = item["cmd"]
    comm = _comm(e)
    if winexec.agent_app(comm) or winexec.agent_app(e.get("exe") or ""):
        return None                                   # the agent's own process is not what the call ran
    text = _norm(e.get("cmdline") or e.get("process_cmdline") or "")
    low = text.lower()
    basis = []
    lin = agents.lineage(e) if e.get("ppid") else None
    other_agent = None
    if lin and lin["agent"] != (item["call"].app or "").lower() and (item["call"].app or "").lower() in (
            "hermes", "ollama", "openclaw", "lmstudio"):
        other_agent, lin = lin, None          # a child of another agent sharing the account: not this call's
    if lin:
        basis.append("pid")
    if e.get("audit_session") is not None and e["audit_session"] in agents.sessions:
        basis.append("same_session")
    named = {p.lower() for p in cmd["programs"]}
    cmd_hit = False
    if text:
        ev_argv = _strip_wrappers(text.split())
        ev_prog = posixpath.basename(ev_argv[0]).lower() if ev_argv else ""
        for c in cmd["commands"]:
            cl = c.lower()
            c_argv = cl.split()
            if not c_argv:
                continue
            if cl == low or (len(cl) >= 8 and cl in low) or (len(low) >= 8 and low in cl and
                                                             posixpath.basename(c_argv[0]) == ev_prog):
                cmd_hit = True
                break
            # same program and the same significant arguments, paths compared by basename
            if posixpath.basename(c_argv[0]) == ev_prog and len(c_argv) > 1:
                sig = {posixpath.basename(x) for x in c_argv[1:] if len(x) > 2 and not x.startswith("-")}
                have = {posixpath.basename(x.lower()) for x in ev_argv[1:]}
                if sig and sig <= have:
                    cmd_hit = True
                    break
    if cmd_hit:
        basis.append("command")
    prog_hit = comm in named or (e.get("exe") and posixpath.basename(e["exe"]).lower() in named) or \
        any(len(n) >= 15 and n[:15] == comm for n in named)
    if prog_hit and not cmd_hit:
        basis.append("program")
    if not basis:
        if comm in BACKGROUND or (e.get("unit") or "").startswith(("snap.", "systemd-")):
            return None
        if e.get("kind") == "shell_command" and e.get("time") is None:
            return None
    if e.get("kind") == "log" and not basis:
        return None                                   # a random log line in the window is not a candidate
    if _t(e) is not None:
        basis.append("time_window")
    if ("pid" in basis and ("command" in basis or "program" in basis)):
        strength = "strong"
    elif "command" in basis or "pid" in basis:
        strength = "moderate"
    # A login session (audit ses / _AUDIT_SESSION) is shared by everything the desktop user runs, so it is
    # recorded as a basis but never raises the strength on its own or with a program-name match.
    else:
        strength = "weak"
    out = {"basis": basis, "strength": strength}
    if lin:
        out["lineage"] = lin
    if other_agent:
        out["note"] = f"descends from another agent's process ({other_agent['agent']} pid {other_agent['agent_pid']})"
    return out


# ---------------------------------------------------------------- downloads and executables
def _downloads(records: list, bodyfile: dict) -> dict:
    """path -> the agent's file record that wrote an executable (Linux: exec bit in the bodyfile, chmod +x
    by the agent, or an executable/script extension)."""
    chmod_x = {}
    for f in records:
        if f.artifact_type == "file_operation" and (f.extra or {}).get("operation") == "permissions":
            p = f.extra.get("resolved_path") or f.extra.get("path")
            if p:
                chmod_x[p] = f
    out = {}
    for f in records:
        if f.artifact_type != "file_operation":
            continue
        e = f.extra or {}
        path = e.get("resolved_path") or e.get("path") or f.content or ""
        ops = set(e.get("operations") or [e.get("operation")])
        if not path.startswith("/") or e.get("group_count") or not ops & set(winexec.WRITE_OPS + ("modify",)):
            continue
        if set(e.get("detection") or []) == {"time_window"}:
            continue   # changed while the call ran, but nothing ties the change to the agent
        mode = (bodyfile.get(path) or {}).get("mode")
        flags = exeinfo.mode_flags(mode)
        why = ("executable bit set (bodyfile)" if flags.get("executable") and flags.get("file_type") == "file" else
               "made executable by the agent (chmod)" if path in chmod_x else
               "executable or script extension" if path.lower().endswith(DOWNLOAD_EXT) else None)
        if not why:
            continue
        t = parse_epoch_iso(f.timestamp_utc)
        prev = out.get(path)
        if prev is None or (t or 0) >= (prev["t"] or 0):
            out[path] = {"t": t, "path": path, "why": why, "file_record_id": f.record_id, "app": f.app,
                         "session_id": f.session_id, "tool_call_id": f.tool_call_id, "tool_name": f.tool_name,
                         "timestamp_utc": f.timestamp_utc, "call_record_id": e.get("call_record_id"),
                         "operation": e.get("operation"), "on_disk": e.get("on_disk"),
                         "disk_verdict": e.get("disk_verdict")}
    return out


def _dl_ref(d: dict) -> dict:
    return {k: d[k] for k in ("path", "why", "file_record_id", "app", "session_id", "tool_call_id", "tool_name",
                              "timestamp_utc", "call_record_id", "operation") if d.get(k) is not None}


def _references(e: dict, path: str) -> str:
    """'path' when the event names the full path, 'basename' when only the name, '' otherwise."""
    name = posixpath.basename(path)
    for k in ("exe", "cmdline", "process_cmdline"):
        v = e.get(k) or ""
        if path in v:
            return "path"
    if _comm(e) and (_comm(e) == name.lower()[:15]):
        return "basename"
    return ""


# ---------------------------------------------------------------- records
class _Emitter:
    def __init__(self, src, host, os_name):
        self.src, self.host, self.os = src, host, os_name
        self._sha_local: dict = {}

    def record(self, e: dict, content: str, extra: dict, artifact_type: str = "execution", notes: str = None) -> Record:
        r = Record(app="linux", artifact_type=artifact_type, host=self.host, os=self.os,
                   provenance=e.get("provenance") or "intact",
                   timestamp_utc=iso(_t(e) if _t(e) is not None else e.get("time")),
                   timestamp_origin=_origin(e), content=content[:4000] if content else content, notes=notes)
        path = e.get("source_file")
        if e.get("collection_file") or e.get("provenance", "").startswith("carved"):
            r.source_file = path
            local = self.src.collection_local(path) if e.get("collection_file") else None
            if local:
                if local not in self._sha_local:
                    h = hashlib.sha256()
                    with open(local, "rb") as fh:
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            h.update(chunk)
                    self._sha_local[local] = h.hexdigest()
                r.source_sha256 = self._sha_local[local]
        elif path and self.src.isfile(path):
            r.source_original_path = path
            r.source_file = self.src.display_path(path)
            r.source_sha256 = self.src.sha256(path)
        else:
            r.source_file = path
        r.source_offset = e.get("offset")
        loc = e.get("line_no") if e.get("line_no") is not None else e.get("offset")
        r.extra = {"source": e["source"], "kind": e["kind"],
                   "locator": f"linux|{e['source']}|{path}|{loc}|{e['kind']}|{extra.pop('_loc', '')}",
                   **extra}
        return r


def _origin(e: dict) -> str:
    basis = e.get("time_basis")
    src = e.get("source")
    if e.get("kind") == "process_end":
        return "pacct ac_btime (process start, UTC epoch)"
    if e.get("kind") == "running_process":
        return "ps lstart at collection (host local time)"
    return {"exact": f"{src}: absolute time recorded by the source",
            "syslog_no_year": f"{src}: syslog time without year or zone; " + (e.get("time_note") or ""),
            "local_no_zone": f"{src}: local time, host zone applied",
            "collection_time": "live snapshot at collection time",
            "order_only": "no time recorded (order only)"}.get(basis, basis or "unknown")


def _event_extra(e: dict) -> dict:
    keep = ("comm", "pid", "ppid", "uid", "auid", "user", "run_as", "tty", "cwd", "exe", "cmdline", "process_cmdline",
            "unit", "subject_unit", "invocation_id", "boot_id", "seqnum", "audit_serial", "audit_session", "success",
            "exit", "exit_status", "signal", "elapsed_s", "start_time", "cpu_user_s", "cpu_system_s", "avg_memory_kb",
            "io_chars", "time_basis", "time_note", "line_no", "offset", "message", "copies", "execution_id",
            "forked_only", "failure", "position", "remote_addr", "remote_port", "transport")
    out = {k: e[k] for k in keep if e.get(k) is not None}
    if "start_time" in out:
        out["start_time_utc"] = iso(out.pop("start_time"))
    if e.get("claim"):
        out["claim"] = e["claim"]
        out["claim_means"] = CLAIM_MEANS.get(e["claim"])
        if e.get("claim_subject"):
            out["claim_subject"] = e["claim_subject"]
    return out


# ---------------------------------------------------------------- main entry
def check_linux_execution(records: list, ev, cfg: dict, cov: dict, ctx, carved: Optional[list] = None) -> dict:
    src = ctx.source
    bodyfile = src.bodyfile()
    host, os_name = src.host, src.os
    calls = Calls(records)
    events = dedupe(ev.events + list(carved or []))
    current_boot = max(ev.boots.items(), key=lambda kv: kv[1]["last"])[0] if ev.boots else None
    agents = AgentProcs(events, current_boot)
    chats = winexec._chat_spans(records)
    emit = _Emitter(src, host, os_name)
    stats = defaultdict(int)
    new: list = []
    by_event: dict = {}            # id(event) -> record
    timed = sorted((e for e in events if _t(e) is not None and e.get("kind") in EXEC_KINDS),
                   key=lambda e: _t(e))
    times = [_t(e) for e in timed]
    untimed_cmds = [e for e in events if e.get("kind") in ("shell_command", "python_history") and e.get("time") is None]
    status = {k: v["status"] for k, v in cov.items()}

    def exec_scope_covers(a: float, b: float) -> list:
        """Sources whose recording scope includes every execution and whose records span [a, b]."""
        out = []
        for key in EXEC_SOURCES_SCOPE:
            s = cov.get(key, {})
            if s.get("status") not in ("found", "rotated_out"):
                continue
            if key == "audit" and not s.get("execve_records_seen"):
                continue
            o = ev.obs.get(key)
            if o and o["first"] is not None and o["first"] <= a and o["last"] >= b:
                out.append(key)
        return out

    def privileged_scope_covers(a: float, b: float) -> list:
        out = []
        for key in ("auth", "journal"):
            o = ev.obs.get(key)
            if cov.get(key, {}).get("status") == "found" and o and o["first"] is not None and o["first"] <= a \
                    and o["last"] >= b:
                out.append(key)
        return out

    # ---- per call
    agent_cmds = []
    call_evidence = defaultdict(list)
    for item in calls.items:
        c = item["call"]
        if item["cmd"]["commands"]:
            agent_cmds.append({"command": " ; ".join(item["cmd"]["commands"])[:1000], "tool_name": c.tool_name,
                               "record_id": c.record_id, "time": item["start"], "source_file": c.source_original_path})
        lo = bisect.bisect_left(times, item["a"] - 1)
        hi = bisect.bisect_right(times, item["b"])
        matches = []
        for e in timed[lo:hi]:
            m = _match(e, item, agents)
            if m:
                matches.append((e, m))
        # order-only history lines: command text only, time unknown
        wanted = {x.lower() for x in item["cmd"]["commands"] + item["cmd"]["texts"]}
        for e in untimed_cmds:
            if wanted and _norm(e.get("cmdline")).lower() in wanted:
                matches.append((e, {"basis": ["command"], "strength": "weak",
                                    "note": "command text matches a history line with no time: it may be another run"}))
        strong = [(e, m) for e, m in matches if set(m["basis"]) & {"pid", "command"} and m["strength"] != "weak"]
        weak = [(e, m) for e, m in matches if (e, m) not in strong]
        ids = set()
        best_claim = None
        evidence = []
        for e, m in sorted(strong, key=lambda x: (-("pid" in x[1]["basis"]), _t(x[0]) or 0))[:MAX_EVIDENCE_PER_CALL]:
            ids.add(e.get("execution_id") or id(e))
            best_claim = stronger(best_claim, e.get("claim"))
            call_evidence[id(e)].append((c, m))
            evidence.append(e)
        info = {"window_utc": [iso(item["a"]), iso(item["b"])]}
        if strong:
            info["status"] = "matched"
            info["strength"] = "strong" if any(m["strength"] == "strong" for _, m in strong) else "moderate"
            info["claim"] = best_claim
            info["claim_means"] = CLAIM_MEANS.get(best_claim)
            info["observed_executions"] = len(ids)
            info["observed_meaning"] = ("distinct executions observed in the surviving records (copies merged); "
                                        "not the total number of times it ran")
            progs = []
            for e in evidence:
                p = _comm(e) if e.get("kind") not in ("sudo", "pkexec", "cron_cmd", "shell_command") else \
                    posixpath.basename((_strip_wrappers((e.get("cmdline") or "").split()) or [""])[0])
                if p and p not in progs:
                    progs.append(p)
            info["programs"] = progs[:20]
            info["sources_matched"] = sorted({e["source"] for e in evidence})
        else:
            scope = exec_scope_covers(item["a"], item["b"])
            priv = privileged_scope_covers(item["a"], item["b"])
            if scope:
                info["status"] = "none"
                info["reason"] = (f"no execution recorded although {', '.join(scope)} records every execution and "
                                  f"covers this window")
                info["sources_with_scope"] = scope
            elif item["cmd"]["sudo"] and priv and _all_sudo(c):
                info["status"] = "none"
                info["reason"] = (f"the command uses sudo and {', '.join(priv)} covered the window, but no sudo "
                                  f"invocation of it is recorded (sudo logs every invocation by default)")
                info["sources_with_scope"] = priv
                info["scope"] = "sudo invocations only"
            else:
                info["status"] = "not_checked"
                info["reason"] = _indeterminate(cov, ev, item)
        # weak candidates and fallbacks are listed, never promoted
        if weak:
            info["weak_candidates"] = [{"program": _comm(e) or (e.get("cmdline") or "")[:60], "source": e["source"],
                                        "time_utc": iso(_t(e)), "basis": m["basis"], "strength": "weak",
                                        "claim": e.get("claim"), "note": m.get("note")} for e, m in weak[:10]]
        fb = _fallback_atime(item, bodyfile, cfg, c)
        if fb:
            info["fallback"] = fb
        if winexec._no_args(c):
            info["arguments_logged"] = False
            stats["calls_without_arguments"] += 1
            pool = [x for x in strong if "pid" in x[1]["basis"]] or [x for x in matches if x[0].get("kind") != "log"]
            if pool:
                info["inferred"] = [{"command": (e.get("cmdline") or e.get("process_cmdline") or _comm(e))[:500],
                                     "source": e["source"], "time_utc": iso(_t(e)), "basis": m["basis"],
                                     "strength": m["strength"], "claim": e.get("claim")} for e, m in pool[:15]]
                info["inferred_note"] = ("commands seen in system logs while the call ran; inferred, not the "
                                         "original tool arguments (which were not logged)")
                stats["calls_without_arguments_filled"] += 1
        if item["capped"]:
            info["window_capped"] = f"window capped at {MAX_WINDOW_S} s"
        if item["result_missing"]:
            info["result_missing"] = f"no result time: window extended by {NO_RESULT_S} s"
        info["sources_checked"] = sorted(k for k, s in status.items() if s in ("found", "rotated_out")
                                         and k not in ("user_histories", "sysstat", "wtmp", "btmp", "lastlog"))
        info["missing_sources"] = sorted(cov_mod.SOURCES[k][0] for k, s in status.items()
                                         if s not in ("found",) and k in ("audit", "pacct", "journal", "auth"))
        c.extra["execution"] = info
        stats[f"calls_{info['status']}"] += 1

    # ---- records for matched events
    by_id = {id(x): x for x in events}
    for e_id, refs in call_evidence.items():
        e = by_id[e_id]
        content = _content(e)
        extra = _event_extra(e)
        extra["calls"] = [winexec._call_ref(c, m["basis"], {"strength": m["strength"], **({"lineage": m["lineage"]}
                                                                                         if m.get("lineage") else {})})
                          for c, m in refs]
        if len(refs) > 1:
            extra["window_shared"] = True
        r = emit.record(e, content, extra,
                        notes=("Tied to the call by process lineage and command" if any(m["strength"] == "strong" for _, m in refs)
                               else "Tied to the call by its recorded command line" if any("command" in m["basis"] for _, m in refs)
                               else "Tied to the call by process lineage or session"))
        r.extra["strength"] = "strong" if any(m["strength"] == "strong" for _, m in refs) else             "moderate" if any(m["strength"] == "moderate" for _, m in refs) else "weak"
        by_event[e_id] = r
        new.append(r)
        stats["events_matched_to_calls"] += 1

    # ---- programs the agent wrote: did they run?
    downloads = _downloads(records, bodyfile)
    pkgdb = exeinfo.PackageDb(src, ev.tz)
    caps = exeinfo.capabilities(src)
    desktop = exeinfo.desktop_entries(src, getattr(src, "home_dirs", lambda: [])())
    exec_events = [e for e in events if e.get("claim") in EXEC_CLAIMS or e.get("kind") in ("sudo", "pkexec")]
    dl_summary = []
    for path, d in sorted(downloads.items(), key=lambda kv: kv[1]["t"] or 0):
        runs, weak_runs = [], []
        for e in exec_events:
            if d["t"] is not None and _t(e) is not None and _t(e) < d["t"] - WINDOW_BEFORE_S:
                continue
            how = _references(e, path)
            if how == "path":
                runs.append(e)
            elif how == "basename":
                weak_runs.append(e)
        ident = exeinfo.identify(src, path, pkgdb, caps, desktop, bodyfile)
        bf = bodyfile.get(path) or {}
        access = None
        atime = bf.get("atime")
        if atime and d["t"] and atime > d["t"] + WINDOW_AFTER_S:
            pol = cov_mod.atime_policy(cfg["mounts"], path)
            access = {"atime_utc": iso(atime), "policy": pol["policy"],
                      "means": "possible access after the write; " +
                               cov_mod.ATIME_MEANS.get(pol["policy"].split(" ")[0], "")}
        scope = exec_scope_covers(d["t"] or 0, ev.collection_time or (d["t"] or 0)) if d["t"] else []
        ran = ("yes" if runs else "possible_access" if access else "no" if scope else "unknown")
        entry = {**_dl_ref(d), "ran": ran, "runs": len({e.get("execution_id") or id(e) for e in runs}),
                 "first_run_utc": min((iso(_t(e)) for e in runs if _t(e)), default=None),
                 "run_sources": sorted({e["source"] for e in runs}),
                 "claim": max((e.get("claim") for e in runs if e.get("claim")), key=lambda c: CLAIM_RANK.get(c, -1),
                              default=None),
                 "name_only_matches": len(weak_runs), "possible_access": access, "executable": _brief(ident),
                 "sha256": (ident.get("hashes") or {}).get("current_sha256"),
                 "present_at_collection": ident.get("present_at_collection")}
        if ran == "unknown":
            entry["reason"] = ("no source records every execution (auditd execve, process accounting) from the write "
                               "to collection; no log names the file")
        if ran == "no":
            entry["reason"] = f"{', '.join(scope)} records every execution and shows none of this file"
        for e in runs:
            r = by_event.get(id(e))
            if r is None:
                r = emit.record(e, _content(e), {**_event_extra(e), "calls": []},
                                notes="Program the agent wrote to disk, run later")
                by_event[id(e)] = r
                new.append(r)
            r.extra["agent_download"] = _dl_ref(d)
            stats["downloaded_program_runs"] += 1
        dl_summary.append(entry)

    # ---- activity of agent processes with no surviving chat
    no_chat = []
    agent_events = [e for e in events if e.get("time") is not None and e.get("kind") not in ("measurement", "socket")
                    and _agent_of(e)]
    agent_events.sort(key=lambda e: e["time"])
    bursts: dict = defaultdict(list)
    for e in agent_events:
        app = _agent_of(e)
        spans = chats.get(app) if app != "other" else chats.get(None)
        if spans and spans.contains(e["time"]):
            continue
        b = bursts[app]
        if b and e["time"] - b[-1][-1]["time"] <= BURST_GAP_S:
            b[-1].append(e)
        else:
            b.append([e])
    for app, groups in bursts.items():
        for g in groups:
            first, last = g[0], g[-1]
            kinds = defaultdict(int)
            for e in g:
                kinds[e["kind"]] += 1
            sample = [{"time_utc": iso(e["time"]), "source": e["source"], "kind": e["kind"],
                       "text": (e.get("message") or e.get("cmdline") or "")[:200]} for e in g[:8]]
            r = emit.record(first, f"{app}: {len(g)} log record(s) with no surviving chat",
                            {"agent_program": app, "no_chat": True, "events": len(g), "kinds": dict(kinds),
                             "first_utc": iso(first["time"]), "last_utc": iso(last["time"]), "sample": sample,
                             "units": sorted({e.get("unit") or e.get("subject_unit") for e in g} - {None})[:5],
                             "_loc": f"nochat|{app}|{int(first['time'])}"},
                            notes="Agent process activity with no message, tool call or result within 10 minutes")
            new.append(r)
            no_chat.append({"agent": app, "first_utc": iso(first["time"]), "last_utc": iso(last["time"]),
                            "events": len(g), "kinds": dict(kinds), "record_id": None,
                            "locator": r.extra["locator"]})
            stats["agent_bursts_no_chat"] += 1

    # ---- resources, network, filesystem, executables
    resources = _resources(events, agents, emit, new, stats, calls)
    network = _network(events, agents)
    executables = _executables(events, evidence_events=[e for e in events if id(e) in call_evidence],
                               downloads=downloads, src=src, pkgdb=pkgdb, caps=caps, desktop=desktop,
                               bodyfile=bodyfile, records=records)
    filesystem = _filesystem(records, downloads, executables, bodyfile, cfg, events)

    # ---- integrity indicators -> deletion_indicator records
    indicators = cov_mod.integrity(ev, cfg, agent_cmds)
    for i, ind in enumerate(indicators):
        e = {"source": ind["source"] if ind["source"] in cov_mod.SOURCES else "integrity", "kind": ind["kind"],
             "time": ind.get("time"), "time_basis": "exact" if ind.get("time") else "order_only",
             "source_file": ind.get("path"), "collection_file": False}
        r = emit.record(e, ind["observation"], {"indicator": ind["kind"], "observation": ind["observation"],
                                                "legitimate_explanations": ind.get("legitimate_explanations"),
                                                "confidence": ind.get("confidence"),
                                                "independent_evidence": ind.get("independent_evidence"),
                                                "not_confirmed_tampering": True, "_loc": f"ind|{i}|{ind['kind']}"},
                        artifact_type="deletion_indicator",
                        notes="Possible retention or integrity indicator; not confirmed tampering")
        new.append(r)
    records.extend(new)
    stats["records_added"] = len(new)
    return {"executions_events": len(events), "downloads": dl_summary, "agent_activity_no_chat": no_chat,
            "agent_processes": [{"agent": p["app"], "pid": k[1], "boot_id": k[0], "first_utc": iso(p["first"]),
                                 "last_utc": iso(p["last"]), "uid": p.get("uid"), "comm": p.get("comm"),
                                 "sources": sorted(p["sources"])} for k, p in list(agents.procs.items())[:100]],
            "resources": resources, "network": network, "executables": executables, "filesystem": filesystem,
            "tampering": indicators, "stats": dict(stats), "_new_records": new}


def _all_sudo(call: Record) -> bool:
    cmd = call_commands(call)
    texts = []
    for k in fc.SHELL_ARG_KEYS:
        v = _args(call).get(k)
        if isinstance(v, str):
            texts.append(v)
    argvs = [a for t in texts for a in _simple_commands(t)]
    return bool(argvs) and all(a and posixpath.basename(a[0]) in ("sudo", "doas") for a in argvs) and bool(cmd["commands"])


def _indeterminate(cov: dict, ev, item: dict) -> str:
    parts = []
    a = cov.get("audit", {})
    p = cov.get("pacct", {})
    for key, s in (("audit", a), ("pacct", p)):
        label = cov_mod.SOURCES[key][0]
        if s.get("status") == "found":
            o = ev.obs.get(key)
            if key == "audit" and not s.get("execve_records_seen"):
                parts.append("auditd ran but recorded no EXECVE (no execve rule)")
            elif o and o["first"] is not None and (o["first"] > item["a"] or o["last"] < item["b"]):
                parts.append(f"{label} does not cover this window ({iso(o['first'])} .. {iso(o['last'])})")
        else:
            parts.append(f"{label} {s.get('status', 'unknown').replace('_', ' ')}")
    j = cov.get("journal", {})
    if j.get("status") == "found":
        parts.append("the journal/syslog only hold processes that log, so their silence does not mean nothing ran")
    return "no source that records every execution covers this call: " + "; ".join(parts)


def _content(e: dict) -> str:
    k = e["kind"]
    if k in ("sudo", "pkexec"):
        return f"{k} ({e.get('user')} as {e.get('run_as')}): {e.get('cmdline')}"
    if k == "audit_exec":
        return f"exec{'' if e.get('success') is not False else ' (failed)'}: {e.get('cmdline') or e.get('exe')}"
    if k == "process_end":
        return f"{e.get('comm')} ran {e.get('elapsed_s')} s (exit {e.get('exit_status')})"
    if k == "running_process":
        return f"running at collection: {e.get('cmdline')}"
    if k == "shell_command":
        return f"shell history: {e.get('cmdline')}"
    return (e.get("cmdline") or e.get("message") or f"{e.get('comm')} [{e.get('pid')}]")[:500]


def _agent_of(e: dict) -> Optional[str]:
    if e.get("kind") in ("sudo", "pkexec", "shell_command", "session", "cron_cmd"):
        return None
    for k in ("comm", "exe", "unit", "subject_unit", "syslog_identifier"):
        v = e.get(k)
        if v:
            app = winexec.agent_app(str(v))
            if app:
                return app
    if e.get("kind") == "app_request" and (e.get("comm") or "").lower().startswith("ollama"):
        return "ollama"
    return None


def _brief(ident: dict) -> dict:
    keep = ("path", "file_type", "present_at_collection", "content_collected")
    out = {k: ident.get(k) for k in keep if ident.get(k) is not None}
    if ident.get("elf"):
        out["elf"] = {k: ident["elf"].get(k) for k in ("class", "machine", "type", "build_id", "interpreter") if
                      ident["elf"].get(k)}
    if ident.get("script"):
        out["interpreter"] = ident["script"].get("interpreter")
    out["ownership"] = ident.get("package", {}).get("ownership")
    if ident.get("package", {}).get("package"):
        out["package"] = ident["package"]["package"]
    return out


def _fallback_atime(item: dict, bodyfile: dict, cfg: dict, call: Record) -> list:
    """Weak fallback: access times of the program files a call names (or files in its working dirs) inside the
    window. relatime/noatime limits are stated; an access time is possible access, never execution."""
    if not bodyfile:
        return []
    out = []
    home = fc.home_of(call.source_original_path)
    cands = set()
    for p in item["cmd"]["paths"]:
        rp, _ = fc.resolve(p, home, None)
        if rp:
            cands.add(rp)
    for prog in item["cmd"]["programs"]:
        if "/" in prog:
            continue
        for d in ("/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin") + ((home + "/.local/bin",) if home else ()):
            if d + "/" + prog in bodyfile:
                cands.add(d + "/" + prog)
                break
    for path in sorted(cands)[:20]:
        b = bodyfile.get(path)
        if not b or not b.get("atime"):
            continue
        if item["a"] - 1 <= b["atime"] <= item["b"] + 1:
            pol = cov_mod.atime_policy(cfg["mounts"], path)
            out.append({"path": path, "atime_utc": iso(b["atime"]), "claim": "possible_access",
                        "atime_policy": pol["policy"],
                        "means": cov_mod.ATIME_MEANS.get(pol["policy"].split(" ")[0], pol["policy"]),
                        "strength": "weak"})
    return out


def _resources(events, agents, emit, new, stats, calls) -> dict:
    """Service accounting, service runtimes, process counters and system/interface context."""
    services = []
    seen = set()
    for e in events:
        if e.get("kind") != "resource_accounting":
            continue
        unit = e.get("subject_unit") or e.get("unit")
        key = (unit, e.get("invocation_id") or int(e["time"] or 0))
        if key in seen:
            continue
        seen.add(key)
        agent = winexec.agent_app(unit or "")
        m = dict(e.get("metrics") or {})
        meas = {"scope": "service", "subject": unit, "metric": "unit_resource_accounting",
                **{k: m.get(k) for k in ("cpu_seconds", "memory_peak_bytes", "swap_peak_bytes", "io_read_bytes",
                                         "io_write_bytes", "ip_ingress_bytes", "ip_egress_bytes")},
                "unit": "seconds / bytes", "interval_end": iso(e.get("time")), "cumulative": True,
                "cumulative_meaning": "totals for one run of the unit, reported when it stopped",
                "observation": "historical", "invocation_id": e.get("invocation_id"),
                "metrics_source": e.get("metrics_source", "systemd 'Consumed' message text")}
        entry = {"time_utc": iso(e.get("time")), "source": e["source"], **meas,
                 "attribution": {"agent": agent, "basis": "unit name"} if agent else None}
        services.append(entry)
        if agent:
            r = emit.record(e, f"{unit}: resources used by one run", {"measurement": meas, "agent_program": agent,
                                                                      "_loc": f"res|{key}"},
                            notes="Resource accounting of an agent service run (null = not reported, not zero)")
            new.append(r)
            stats["agent_service_measurements"] += 1
    runtimes = []
    open_runs: dict = {}
    for e in sorted((e for e in events if e.get("kind") in ("unit_started", "unit_stop", "unit_stopped") and e.get("time")),
                    key=lambda e: e["time"]):
        unit = e.get("subject_unit") or e.get("unit")
        if not unit or not winexec.agent_app(unit):
            continue
        if e["kind"] == "unit_started":
            open_runs[unit] = e
        else:
            s = open_runs.pop(unit, None)
            if s is None and e["kind"] == "unit_stopped":
                continue
            runtimes.append({"unit": unit, "start_utc": iso(s["time"]) if s else None, "stop_utc": iso(e["time"]),
                             "runtime_s": round(e["time"] - s["time"], 1) if s else None,
                             "result": e.get("result"), "invocation_id": e.get("invocation_id"), "source": e["source"]})
    for unit, s in open_runs.items():
        runtimes.append({"unit": unit, "start_utc": iso(s["time"]), "stop_utc": None, "runtime_s": None,
                         "note": "no stop recorded: still running at collection, or the stop was not logged"})
    context = []
    process_live = []
    for e in events:
        m = e.get("measurement")
        if not m:
            continue
        if m["scope"] in ("system", "interface"):
            context.append({"time_utc": iso(e.get("time")), "source": e["source"], **{k: (iso(v) if k in (
                "interval_start", "interval_end", "since") and isinstance(v, (int, float)) else v) for k, v in m.items()},
                "attribution": None})
        elif m["scope"] == "process":
            agent = winexec.agent_app(e.get("comm") or "")
            entry = {"time_utc": iso(e.get("time")), "source": e["source"], "pid": e.get("pid"), **{
                k: (iso(v) if k in ("interval_end",) and isinstance(v, (int, float)) else v) for k, v in m.items()},
                "attribution": {"agent": agent, "basis": "process name"} if agent else None}
            process_live.append(entry)
            if agent:
                r = emit.record(e, f"{e.get('comm')} (pid {e.get('pid')}): counters at collection",
                                {"measurement": dict(entry), "agent_program": agent, "_loc": f"proc|{e.get('pid')}"},
                                notes="Cumulative counters of a running agent process at collection (a snapshot)")
                new.append(r)
    # system/interface context only around the agent's activity, never attributed
    spans = [(x["a"] - 1800, x["b"] + 1800) for x in calls.items]
    if spans:
        context = [c for c in context if c.get("source") == "live" or any(
            a <= (parse_epoch_iso(c["time_utc"]) or 0) <= b for a, b in spans)]
    return {"services": services[-500:], "agent_service_runtimes": runtimes[-200:], "processes_live": process_live,
            "system_and_interface": context[:500],
            "rules": ["unavailable measurements are null, never 0",
                      "system-wide and interface traffic is never attributed to one application",
                      "cumulative counters are not summed with each other or with interval measurements",
                      "a connection or command does not establish a successful transfer"]}


def _network(events, agents) -> dict:
    out = {"remote_logins": [], "failed_logins": 0, "firewall": [], "interfaces": [], "agent_sockets_live": [],
           "agent_requests": 0}
    for e in events:
        k = e.get("kind")
        if k == "ssh_login":
            out["remote_logins"].append({"time_utc": iso(e.get("time")), "user": e.get("user"),
                                         "remote_addr": e.get("remote_addr"), "remote_port": e.get("remote_port"),
                                         "method": e.get("method"), "source": e["source"]})
        elif k == "ssh_failed":
            out["failed_logins"] += 1
        elif k == "firewall" and len(out["firewall"]) < 300:
            out["firewall"].append({"time_utc": iso(e.get("time")), **{x: e.get(x) for x in (
                "action", "src", "dst", "proto", "src_port", "dst_port", "in_iface", "out_iface")}})
        elif k == "network_iface" and len(out["interfaces"]) < 300:
            out["interfaces"].append({"time_utc": iso(e.get("time")), "interface": e.get("interface"),
                                      "change": f"{e.get('from_state') or ''} -> {e.get('to_state') or e.get('activation')}"})
        elif k == "socket" and (winexec.agent_app(e.get("comm") or "") or re.search(r":(11434|18789)\b", (
                e.get("local_addr") or "") + " " + (e.get("remote_addr") or ""))):
            out["agent_sockets_live"].append({"state": e.get("state"), "local": e.get("local_addr"),
                                              "remote": e.get("remote_addr"), "comm": e.get("comm"), "pid": e.get("pid"),
                                              "observation": "live_snapshot"})
        elif k == "app_request":
            out["agent_requests"] += 1
    out["note"] = ("connections and requests show communication, not a completed transfer; per-application byte "
                   "counts exist only where a service's own accounting or a live process counter reports them")
    return out


def _executables(events, evidence_events, downloads, src, pkgdb, caps, desktop, bodyfile, records) -> list:
    paths: dict = {}
    for e in evidence_events:
        exe = e.get("exe")
        if exe and exe.startswith("/"):
            paths.setdefault(exe, set()).add("executed (matched to a tool call)")
        if e.get("kind") in ("sudo", "pkexec") and e.get("cmdline"):
            p = e["cmdline"].split(" ", 1)[0]
            if p.startswith("/"):
                paths.setdefault(p, set()).add("privileged command of a matched call")
    for p in downloads:
        paths.setdefault(p, set()).add("written by the agent")
    for e in events:
        exe = e.get("exe") or ""
        if exe.startswith("/") and (winexec.agent_app(exe) or winexec.agent_app(e.get("comm") or "")):
            paths.setdefault(exe, set()).add("agent program")
    for r in records:
        if r.app == "system" and r.extra.get("launcher") and r.source_original_path:
            paths.setdefault(r.source_original_path, set()).add("agent launcher")
    out = []
    for p in sorted(paths)[:200]:
        ident = exeinfo.identify(src, p, pkgdb, caps, desktop, bodyfile)
        ident["why_listed"] = sorted(paths[p])
        refs = [e for e in events if e.get("exe") == p or (e.get("cmdline") or "").startswith(p + " ")
                or e.get("cmdline") == p]
        claims = {e.get("claim") for e in refs if e.get("claim")}
        ident["claims"] = {"presence": bool(ident.get("present_at_collection")),
                           "executed": bool(claims & set(EXEC_CLAIMS)),
                           "privileged_invocation": "privileged_invocation" in claims,
                           "recorded_command": "recorded_command" in claims,
                           "observations": len({e.get("execution_id") or id(e) for e in refs})}
        if not ident.get("present_at_collection"):
            ident["historical_only"] = True
            ident["historical_note"] = ("named in logs, but neither the bodyfile nor the collection holds it: removed, "
                                        "renamed, or outside what was stat-ed/collected")
        out.append(ident)
    return out


def _filesystem(records, downloads, executables, bodyfile, cfg, events) -> dict:
    """MACB timeline of agent-related paths, link relationships, setuid files and the limits of the data."""
    paths = set(downloads) | {x["path"] for x in executables}
    for f in records:
        if f.artifact_type == "file_operation" and f.extra.get("on_disk") == "present":
            p = f.extra.get("resolved_path") or f.extra.get("path")
            if p and p.startswith("/") and not f.extra.get("group_count"):
                paths.add(p)
    timeline = []
    meaning = {"mtime": ("M", "content modified"), "atime": ("A", "accessed (read, run, scanned or copied)"),
               "ctime": ("C", "inode changed (metadata or content; NOT creation)"), "crtime": ("B", "born (created)")}
    links = {}
    for k in bodyfile:
        if " -> " in k:
            a, b = k.split(" -> ", 1)
            links[a] = b
    inode_of = {p: (bodyfile.get(p) or {}).get("inode") for p in paths}
    wanted = {i for i in inode_of.values() if i}
    by_inode = defaultdict(list)
    if wanted:
        for k, v in bodyfile.items():
            if v.get("inode") in wanted:
                by_inode[v["inode"]].append(k.split(" -> ", 1)[0])
    born_known = sum(1 for v in bodyfile.values() if (v.get("crtime") or 0) > 0)
    hard = []
    for p in sorted(paths):
        b = bodyfile.get(p)
        if not b:
            continue
        for key, (letter, what) in meaning.items():
            t = b.get(key)
            if t:
                timeline.append({"time_utc": iso(t), "path": p, "macb": letter, "meaning": what,
                                 "source": "bodyfile (stat at collection)"})
        others = [o for o in by_inode.get(b.get("inode"), []) if o != p]
        if others:
            mp = cov_mod.atime_policy(cfg["mounts"], p).get("mount_point")
            same_fs = [o for o in others if mp and cov_mod.atime_policy(cfg["mounts"], o).get("mount_point") == mp]
            if same_fs:
                hard.append({"path": p, "inode": b["inode"], "same_inode_same_mount": same_fs[:5],
                             "note": "candidate hard links: same inode on the same mounted filesystem"})
    timeline.sort(key=lambda x: x["time_utc"])
    setuid = []
    for k, v in bodyfile.items():
        if k.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/")):
            fl = exeinfo.mode_flags(v.get("mode"))
            if fl.get("setuid") or fl.get("setgid"):
                setuid.append({"path": k, "mode": v.get("mode"), "uid": v.get("uid")})
    deleted = []
    for f in records:
        if f.artifact_type == "file_operation" and f.extra.get("disk_verdict") in ("deleted", "missing"):
            deleted.append({"path": f.extra.get("resolved_path") or f.extra.get("path"),
                            "verdict": f.extra.get("disk_verdict"), "tool_name": f.tool_name,
                            "timestamp_utc": f.timestamp_utc})
    for e in events:
        if e.get("kind") == "trashed_file":
            deleted.append({"path": e.get("original_path"), "verdict": "in trash", "deleted_utc": iso(e.get("time")),
                            "content_present": e.get("content_present")})
    return {"timeline": timeline[:800], "timeline_paths": len(paths), "symlinks": {p: links[p] for p in paths if p in links},
            "hard_link_candidates": hard, "setuid_in_writable_dirs": setuid[:100], "deleted_or_missing": deleted[:300],
            "birth_time_available": f"{born_known} of {len(bodyfile)} bodyfile entries have a birth time" if bodyfile
            else "no bodyfile", "mounts": cfg["mounts"],
            "limitations": [
                "ctime is the inode status change time, not the creation time",
                "a missing birth time stays unknown (0 in the bodyfile means not recorded)",
                "atime is not proof of execution: reads, scans and copies move it; relatime updates it at most once "
                "a day unless the file changed, noatime never",
                "times are the endpoint's stat values from the bodyfile, never the extracted copy's own times",
                "hard links are only suggested for the same inode on the same mounted filesystem",
                "a bodyfile is one snapshot: it is not a change journal and does not recover deleted files",
                "file capabilities come only from getcap output when collected",
            ]}
