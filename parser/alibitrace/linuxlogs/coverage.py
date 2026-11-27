"""Logging coverage and integrity indicators.

Per source, one status:

- ``found``         collected and parsed (``parsing`` says ``complete``, ``partial_fields`` or ``partial``);
- ``empty``         collected, holds nothing;
- ``not_collected`` the host had it (the bodyfile lists the file) but the collection does not;
- ``not_enabled``   evidence says the host did not log this (package absent, ``Storage=volatile`` ...). That
                    evidence is *current* configuration: it does not prove the historical configuration, and
                    ``basis`` says so;
- ``rotated_out``   present, but it starts after the activity and rotation/retention is shown to be the reason
                    (rotated files at the logrotate limit, journal archives deleted at the start of the sequence);
- ``unreadable``    collected but cannot be decoded (with the reason);
- ``unknown``       nothing collected and the evidence cannot tell disabled logging, incomplete collection,
                    deletion and retention loss apart.

Temporal coverage (first/last event, whether it spans each agent session) is kept apart from event-type
coverage (whether the source could record the activity at all: a journal spanning a tool call does not
mean every process the call started wrote to it).

Integrity indicators are observations with possible legitimate explanations and a confidence; none of them
is treated as confirmed tampering, and none is attributed to the agent without independent evidence.
"""

from __future__ import annotations

import posixpath
import re
from typing import Optional

from .common import iso

SOURCES = {
    # key: (label, files it covers (bodyfile prefixes), what it would show, records process execution?)
    "auth": ("auth.log / secure", ("/var/log/auth.log", "/var/log/secure"),
             "sudo/su/pkexec commands with user, TTY and working directory; SSH and console logins; sessions",
             "sudo and pkexec invocations only"),
    "syslog": ("syslog / messages", ("/var/log/syslog", "/var/log/messages"),
               "cron commands, service starts/stops and resource accounting, firewall and network events",
               "cron commands and processes that log; not every execution"),
    "kern": ("kern.log", ("/var/log/kern.log",), "kernel messages: OOM kills, USB devices, firewall (UFW) blocks",
             "no"),
    "journal": ("systemd journal", ("/var/log/journal/", "/run/log/journal/"),
                "everything sent to syslog plus _COMM, _PID, _UID, _CMDLINE, _EXE and unit of each logging process",
                "only processes that wrote a log record (temporal coverage is not execution coverage)"),
    "audit": ("auditd", ("/var/log/audit/",), "EXECVE with full argv, pid/ppid/uid/auid, cwd and exit status",
              "every execve when an execve rule is loaded"),
    "pacct": ("process accounting", ("/var/log/account/", "/var/account/"),
              "every finished process: 15-character name, start, elapsed, uid, ppid, exit, CPU and memory",
              "every process that ended before collection (no arguments)"),
    "wtmp": ("wtmp", ("/var/log/wtmp",), "logins, logouts, reboots and shutdowns", "no"),
    "btmp": ("btmp", ("/var/log/btmp",), "failed logins", "no"),
    "lastlog": ("lastlog", ("/var/log/lastlog",), "last login per user", "no"),
    "shell_history": ("shell history", (), "commands typed in interactive shells (times only with HISTTIMEFORMAT "
                                           "or zsh extended history)",
                      "interactive shells only; an agent's non-interactive `bash -c` is normally not recorded"),
    "user_histories": ("other user histories", (), "python/sqlite/mysql/psql/node/less/vim histories, wget HSTS, "
                                                   "recently used files, known hosts, trash", "no"),
    "sysstat": ("sysstat (sar)", ("/var/log/sysstat/", "/var/log/sa/"),
                "system-wide CPU and per-interface network rates per interval", "no"),
    "live": ("live response", (), "processes, sockets and counters at collection time", "running processes only"),
}
ROTATION_FAMILIES = {"auth": ("auth.log", "secure"), "syslog": ("syslog", "messages"), "kern": ("kern.log",),
                     "audit": ("audit.log",), "pacct": ("pacct",), "wtmp": ("wtmp",), "btmp": ("btmp",)}


# ---------------------------------------------------------------- configuration
def _read(src, path: str) -> str:
    return src.read_text(path, 1 << 20) if src.isfile(path) else ""


def _kv(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" in line and not line.startswith("["):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip('"')
    return out


def _collection_text(src, suffix: str) -> Optional[str]:
    for rel in src.collection_files(""):
        if rel.endswith(suffix):
            with open(src.collection_local(rel), "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(1 << 20)
    return None


def logging_config(src, homes: list) -> dict:
    cfg: dict = {}
    # journald
    jd = {}
    for d in ("/usr/lib/systemd/journald.conf.d", "/etc/systemd/journald.conf.d", "/run/systemd/journald.conf.d"):
        for name in src.listdir(d):
            if name.endswith(".conf"):
                jd.update(_kv(_read(src, posixpath.join(d, name))))
    main = _kv(_read(src, "/etc/systemd/journald.conf"))
    merged = {**main, **jd}
    effective = _collection_text(src, "journald_effective.conf")
    if effective:
        merged.update(_kv(effective))
    bf = src.bodyfile()
    persistent_dir = src.isdir("/var/log/journal") or any(k.startswith("/var/log/journal/") or k == "/var/log/journal"
                                                         for k in bf)
    storage = merged.get("Storage")
    cfg["journald"] = {"Storage": storage or "auto (default)", "SystemMaxUse": merged.get("SystemMaxUse"),
                       "MaxRetentionSec": merged.get("MaxRetentionSec"), "ForwardToSyslog": merged.get("ForwardToSyslog"),
                       "persistent_dir": persistent_dir,
                       "config_collected": src.isfile("/etc/systemd/journald.conf") or bool(effective),
                       "keeps_logs_on_disk": (storage == "persistent") or (storage in (None, "auto") and persistent_dir)
                       if (storage or persistent_dir or src.isfile("/etc/systemd/journald.conf")) else None}
    # packages
    status = _read(src, "/var/lib/dpkg/status")
    installed = set(re.findall(r"^Package: (\S+)\nStatus: install ok installed", status, re.M))
    pkg_known = bool(status)
    cfg["packages_known"] = pkg_known

    system_bodyfile = any(k.startswith("/usr/bin/") for k in bf)
    binaries = {"auditd": ("/usr/sbin/auditd", "/sbin/auditd"), "acct": ("/usr/sbin/accton", "/sbin/accton"),
                "rsyslog": ("/usr/sbin/rsyslogd",), "sysstat": ("/usr/lib/sysstat/sadc", "/usr/lib64/sa/sadc",
                                                                 "/usr/libexec/sysstat/sadc")}

    def pkg(name):
        """Installed now? dpkg status first, else the system-wide bodyfile (the daemon's binary present or not)."""
        if pkg_known:
            return name in installed
        if system_bodyfile and name in binaries:
            return any(b in bf for b in binaries[name])
        return None
    cfg["installed_basis"] = ("dpkg status" if pkg_known else
                              "program files in the system-wide bodyfile" if system_bodyfile else None)
    cfg["rsyslog"] = {"installed": pkg("rsyslog"), "config_present": src.isfile("/etc/rsyslog.conf")}
    # auditd
    rules_text = ""
    for d in ("/etc/audit/rules.d",):
        for name in src.listdir(d):
            if name.endswith(".rules"):
                rules_text += _read(src, posixpath.join(d, name)) + "\n"
    rules_text += _read(src, "/etc/audit/audit.rules")
    live_rules = _collection_text(src, "auditctl_-l.txt")
    live_status = _collection_text(src, "auditctl_-s.txt")
    enabled = None
    if live_status:
        m = re.search(r"enabled\s+(\d)", live_status)
        enabled = (m.group(1) != "0") if m else None
    exec_rule_cfg = bool(re.search(r"^-a\s+\S*always,exit.*-S\s+\S*execve", rules_text, re.M))
    exec_rule_live = bool(live_rules and re.search(r"execve", live_rules))
    cfg["auditd"] = {"installed": pkg("auditd"), "config_present": src.isfile("/etc/audit/auditd.conf"),
                     "execve_rule_in_config": exec_rule_cfg if rules_text.strip() else None,
                     "execve_rule_loaded": exec_rule_live if live_rules is not None else None,
                     "enabled": enabled, "live_rules_collected": live_rules is not None}
    # process accounting
    acct_default = _kv(_read(src, "/etc/default/acct"))
    cfg["acct"] = {"installed": pkg("acct"), "ACCT_ENABLE": acct_default.get("ACCT_ENABLE"),
                   "dir_on_host": any(k.startswith(("/var/log/account/", "/var/account/")) for k in bf) or None}
    # sysstat
    ss = _kv(_read(src, "/etc/default/sysstat"))
    cfg["sysstat"] = {"installed": pkg("sysstat"), "ENABLED": ss.get("ENABLED")}
    # snoopy
    preload = _read(src, "/etc/ld.so.preload")
    cfg["snoopy"] = {"preloaded": "snoopy" in preload if src.isfile("/etc/ld.so.preload") else None}
    # logrotate
    lr = {}
    for path in ["/etc/logrotate.conf"] + [posixpath.join("/etc/logrotate.d", n) for n in src.listdir("/etc/logrotate.d")]:
        text = _read(src, path)
        if not text:
            continue
        for block in re.finditer(r"((?:^[^\s{#][^{\n]*\n?)+)\{([^}]*)\}", text, re.M):
            names = block.group(1).split()
            m = re.search(r"^\s*rotate\s+(\d+)", block.group(2), re.M)
            freq = re.search(r"^\s*(daily|weekly|monthly|yearly)\b", block.group(2), re.M)
            for n in names:
                lr[n] = {"rotate": int(m.group(1)) if m else None, "frequency": freq.group(1) if freq else None,
                         "config": path}
        g = re.search(r"^rotate\s+(\d+)", text, re.M)
        if path == "/etc/logrotate.conf" and g:
            lr["(default)"] = {"rotate": int(g.group(1)), "config": path}
    cfg["logrotate"] = lr
    # shell history settings
    shells = {}
    system_rc = _read(src, "/etc/bash.bashrc") + _read(src, "/etc/profile")
    for home in homes:
        text = system_rc + "".join(_read(src, posixpath.join(home, f)) for f in (".bashrc", ".bash_profile", ".profile",
                                                                                 ".zshrc", ".bash_login"))
        if not text.strip():
            continue
        s = {}
        for var in ("HISTFILE", "HISTSIZE", "HISTFILESIZE", "HISTCONTROL", "HISTTIMEFORMAT", "SAVEHIST"):
            m = list(re.finditer(rf"^\s*(?:export\s+)?{var}=(\S*)", text, re.M))
            if m:
                s[var] = m[-1].group(1).strip("'\"")
        if re.search(r"^\s*unset\s+HISTFILE", text, re.M):
            s["unset_HISTFILE"] = True
        if re.search(r"setopt\s+.*EXTENDED_HISTORY", text):
            s["zsh_extended_history"] = True
        shells[home] = s
    cfg["shell"] = shells
    cfg["mounts"] = mount_options(src)
    return cfg


def mount_options(src) -> list:
    """Mount points with their atime policy, from live mount/findmnt output (preferred) or /etc/fstab."""
    out = []
    live = _collection_text(src, "live_response/storage/mount.txt") or _collection_text(src, "mount.txt")
    if live:
        for line in live.splitlines():
            m = re.match(r"^(\S+) on (\S+) type (\S+) \(([^)]*)\)", line)
            if m and m.group(3) not in ("proc", "sysfs", "cgroup2", "devpts", "securityfs", "debugfs", "tracefs",
                                        "bpf", "fusectl", "configfs", "pstore", "mqueue", "hugetlbfs", "autofs"):
                out.append({"device": m.group(1), "mount_point": m.group(2), "fs": m.group(3),
                            "options": m.group(4).split(","), "source": "live mount output"})
    if not out and src.isfile("/etc/fstab"):
        for line in src.read_text("/etc/fstab").splitlines():
            parts = line.split()
            if len(parts) >= 4 and not line.lstrip().startswith("#") and parts[2] not in ("swap", "proc"):
                out.append({"device": parts[0], "mount_point": parts[1], "fs": parts[2], "options": parts[3].split(","),
                            "source": "/etc/fstab (configuration; the mount in effect may differ)"})
    for m in out:
        opts = set(m["options"])
        m["atime_policy"] = ("noatime" if "noatime" in opts else "strictatime" if "strictatime" in opts else
                             "relatime" if "relatime" in opts else
                             "relatime (kernel default; not stated)" if m["source"].startswith("/etc") else "relatime")
    return out


def atime_policy(mounts: list, path: str) -> dict:
    best = None
    for m in mounts:
        mp = m["mount_point"].rstrip("/") or "/"
        if path == mp or path.startswith(mp.rstrip("/") + "/") or mp == "/":
            if best is None or len(mp) > len(best["mount_point"].rstrip("/") or "/"):
                best = m
    if best is None:
        return {"policy": "unknown (mount options not collected; Linux defaults to relatime)", "mount_point": None}
    return {"policy": best["atime_policy"], "mount_point": best["mount_point"], "source": best["source"]}


ATIME_MEANS = {
    "noatime": "access times are never updated: atime says nothing about later reads or runs",
    "relatime": "access time moves only when it is older than mtime/ctime or more than 24 h old: repeated "
                "reads or runs within a day leave no trace, and any read (scan, copy, backup) moves it too",
    "strictatime": "every read moves the access time; a read is not an execution",
}


# ---------------------------------------------------------------- statuses
def _activity_cover(first, last, spans) -> tuple[str, list]:
    if not spans:
        return "no_activity", []
    per = []
    for app, sid, a, b in spans:
        if first is None:
            c = "unknown"
        elif first <= a and last >= b:
            c = "yes"
        elif last < a or first > b:
            c = "no"
        else:
            c = "partly"
        per.append({"app": app, "session_id": sid, "covers": c})
    states = {p["covers"] for p in per}
    overall = "yes" if states == {"yes"} else "no" if states == {"no"} else "unknown" if states == {"unknown"} else "partly"
    return overall, per


def _bodyfile_has(bf: dict, prefixes: tuple) -> list:
    out = []
    for k, v in bf.items():
        if any(k == p.rstrip("/") or k.startswith(p) for p in prefixes):
            if not str(v.get("mode") or "").split("/")[-1].startswith("d"):
                out.append({"path": k, "size": v.get("size"), "mtime": iso(v.get("mtime"))})
    return out


def assess(ev, cfg: dict, spans: list, earliest: Optional[float]) -> dict:
    """{source: {...}} statuses with evidence, plus integrity indicators."""
    src = ev.src
    bf = src.bodyfile()
    out = {}
    files_by = {}
    for (source, path), info in ev.files.items():
        files_by.setdefault(source, []).append(info)
    for key, (label, prefixes, shows, records_exec) in SOURCES.items():
        files = files_by.get(key, [])
        o = ev.obs.get(key)
        s = {"label": label, "would_show": shows, "records_execution": records_exec,
             "files": [{k: v for k, v in f.items() if k not in ("source", "header")} for f in files][:40]}
        readable = [f for f in files if f.get("status") in ("found", "empty")]
        if o and o["events"]:
            s["status"] = "found"
            s["events"] = o["events"]
            s["first_utc"], s["last_utc"] = iso(o["first"]), iso(o["last"])
            s["kinds"] = dict(o["kinds"].most_common(12))
            s["time_bases"] = dict(o["time_bases"])
            partial = [f for f in files if f.get("parsing") in ("partial", "partial_fields") or f.get("status") == "unreadable"
                       or f.get("truncated") or f.get("unparsed_lines")]
            s["parsing"] = ("partial" if any(f.get("parsing") == "partial" or f.get("status") == "unreadable" for f in partial)
                            else "partial_fields" if partial else "complete")
            if partial:
                s["parsing_notes"] = sorted({f.get("reason") or f.get("stop_reason") or
                                             ("unreadable fields: " + ", ".join(f.get("unreadable_fields", {})))
                                             if f.get("unreadable_fields") else (f.get("truncated") or
                                             f"{f.get('unparsed_lines')} line(s) in no known format")
                                             for f in partial} - {None, ""})[:6]
        elif readable:
            s["status"] = "empty"
        elif files:
            s["status"] = "unreadable"
            s["reason"] = "; ".join(sorted({f.get("reason") or "" for f in files}))[:400]
        else:
            s.update(_absent(key, cfg, bf, prefixes, src))
        if s["status"] == "found":
            first = ev.obs[key]["first"]
            last = ev.obs[key]["last"]
            # Sparse logs (btmp, wtmp, auth) can exist long before their first event: the birth time of the
            # oldest collected file is the earliest the source could have recorded something.
            births = [bf.get(f["path"], {}).get("crtime") for f in files if f.get("path", "").startswith("/")]
            births = [b for b in births if b]
            if births and first is not None and min(births) < first:
                s["recording_since_utc"] = iso(min(births))
                s["recording_since_basis"] = "birth time of the oldest collected file (bodyfile)"
                first = min(births)
            if key == "shell_history" and not ev.obs[key]["timed"]:
                s["covers_activity"], s["per_session"] = "unknown", []
                s["coverage_note"] = "no timestamps: whether the history spans the activity cannot be told"
            elif key == "live":
                s["covers_activity"] = "snapshot"
            else:
                s["covers_activity"], s["per_session"] = _activity_cover(first, last, spans)
            if earliest is not None and first is not None and first > earliest and key not in ("live",):
                rot = _rotation_evidence(key, files, cfg, ev)
                if rot:
                    s["status"] = "rotated_out" if s["covers_activity"] == "no" else "found"
                    s["rotation_evidence"] = rot
                s["starts_after_activity"] = True
        out[key] = s
    _audit_scope(out, cfg, ev)
    return out


def _absent(key, cfg, bf, prefixes, src) -> dict:
    on_host = _bodyfile_has(bf, prefixes) if prefixes else []
    if on_host:
        return {"status": "not_collected", "reason": f"the host had {len(on_host)} file(s) (bodyfile) but the collection "
                                                     f"does not hold them", "host_files": on_host[:10]}
    j, a, ac, rs, ss = cfg["journald"], cfg["auditd"], cfg["acct"], cfg["rsyslog"], cfg["sysstat"]
    basis = (f"current state at collection ({cfg.get('installed_basis') or 'configuration files'}); it does not prove "
             f"how the host was configured at the time of the activity")
    if key == "journal":
        if j.get("Storage") == "volatile" or j.get("Storage") == "none":
            return {"status": "not_enabled", "reason": f"journald Storage={j['Storage']}: the journal is not kept on "
                                                       f"disk (lost at reboot)", "basis": basis}
        if j.get("keeps_logs_on_disk") is False:
            return {"status": "not_enabled", "reason": "no /var/log/journal and Storage=auto: journal kept in /run only",
                    "basis": basis}
    if key == "audit" and (a.get("installed") is False or (a.get("installed") is None and not a.get("config_present")
                                                            and cfg.get("packages_known"))):
        return {"status": "not_enabled", "reason": "auditd is not installed (no auditd package or program, no /etc/audit/auditd.conf)",
                "basis": basis}
    if key == "audit" and a.get("enabled") is False:
        return {"status": "not_enabled", "reason": "auditctl -s reports auditing disabled at collection", "basis": basis}
    if key == "pacct" and (ac.get("installed") is False or str(ac.get("ACCT_ENABLE")) == "0"):
        return {"status": "not_enabled", "reason": "process accounting (acct) is not installed or not enabled",
                "basis": basis}
    if key in ("auth", "syslog", "kern") and rs.get("installed") is False and not rs.get("config_present"):
        return {"status": "not_enabled", "reason": "rsyslog is not installed: text logs are not written "
                                                   "(the journal may hold the same messages)", "basis": basis}
    if key == "sysstat" and (ss.get("installed") is False or str(ss.get("ENABLED")).lower() == "false"):
        return {"status": "not_enabled", "reason": "sysstat is not installed or not enabled", "basis": basis}
    if key == "shell_history":
        disabled = [h for h, s in cfg["shell"].items() if s.get("unset_HISTFILE") or s.get("HISTSIZE") == "0"
                    or s.get("HISTFILE") == "/dev/null"]
        if disabled:
            return {"status": "not_enabled", "reason": "history disabled in shell startup files for " + ", ".join(disabled),
                    "basis": basis}
    if key in ("live",) and src.kind != "uac":
        return {"status": "not_collected", "reason": "not a live (UAC) collection"}
    return {"status": "unknown", "reason": "nothing collected, and the evidence cannot tell disabled logging, incomplete "
                                           "collection, deletion and retention loss apart"}


def _rotation_evidence(key, files, cfg, ev) -> Optional[str]:
    if key == "journal":
        archived = [f for f in ev.journal_files if f.get("state") == "ARCHIVED"]
        heads = sorted(f["head_seqnum"] for f in ev.journal_files if f.get("head_seqnum"))
        if archived and heads and heads[0] > 1:
            return (f"oldest journal file starts at sequence number {heads[0]}: earlier archives were removed "
                    f"(vacuum by SystemMaxUse/MaxRetentionSec, or deletion)")
        return None
    names = ROTATION_FAMILIES.get(key)
    if not names:
        return None
    rotated = [f for f in files if re.search(r"\.\d+(\.\w+)?$", f["path"])]
    for n in names:
        rule = cfg["logrotate"].get(f"/var/log/{n}") or cfg["logrotate"].get("(default)")
        if rule and rule.get("rotate") and len(rotated) >= rule["rotate"]:
            return (f"{len(rotated)} rotated file(s) kept, logrotate keeps {rule['rotate']} ({rule['config']}): older "
                    f"lines were rotated away")
    return None


def _audit_scope(out: dict, cfg: dict, ev) -> None:
    a = out.get("audit")
    if not a or a["status"] != "found":
        return
    execs = ev.obs["audit"]["kinds"].get("audit_record", 0)
    has_exec = any(e.get("kind") == "audit_exec" for e in ev.events if e.get("source") == "audit")
    a["execve_records_seen"] = has_exec
    a["execve_rule"] = cfg["auditd"].get("execve_rule_loaded") or cfg["auditd"].get("execve_rule_in_config")
    if not has_exec:
        a["records_execution"] = ("no EXECVE records: no execve rule appears to have been loaded, so audit.log does "
                                  "not record command executions")
    a["records"] = execs


# ---------------------------------------------------------------- integrity indicators
EXPLAIN = {
    "zeroed_records": "an unclean shutdown or a crash while writing; deliberate editing (utmpdump) leaves the same trace",
    "time_backwards": "a clock correction (NTP, manual change, VM resume)",
    "anti_forensic_command": "a user or administrator clearing history or logs for ordinary housekeeping",
    "dirty_journal": "unclean shutdown, power loss or journald crash (journald renames a file it cannot trust to *.journal~)",
    "seqnum_gap": "journal files rotated and later removed by vacuum (SystemMaxUse, MaxRetentionSec) or a collection "
                  "that did not include every file",
    "log_written_after_last_line": "the file was truncated or rewritten; logrotate copytruncate or a log daemon "
                                   "writing a header also move mtime",
    "empty_log_recent": "logrotate created a new empty file that nothing has written to yet",
    "rotation_gap": "the host was off or idle, or a rotated file is missing from the collection",
    "audit_stopped": "an administrator or package upgrade restarting auditd",
    "journal_vacuum": "routine journal size/retention management",
    "logging_command_in_activity": "routine administration",
}


def integrity(ev, cfg: dict, agent_commands: list) -> list:
    """Indicators: [{kind, source, path, observation, legitimate_explanations, confidence,
    independent_evidence, time}]."""
    src = ev.src
    bf = src.bodyfile()
    out = []
    for ind in ev.indicators:
        k = ind["kind"]
        out.append({**ind, "legitimate_explanations": EXPLAIN.get(k), "confidence": "medium" if k == "anti_forensic_command"
                    else "low", "independent_evidence": None})
    for f in ev.journal_files:
        if f["path"].endswith("~") or not f.get("complete", True):
            out.append({"kind": "dirty_journal", "source": "journal", "path": f["path"],
                        "observation": f"journal file {'is a *.journal~ file' if f['path'].endswith('~') else 'is incomplete'}"
                                       f" (state {f['state']}, read {f['entries_read']} of {f['n_entries']} entries; "
                                       f"{f.get('stop_reason')})",
                        "legitimate_explanations": EXPLAIN["dirty_journal"], "confidence": "low",
                        "independent_evidence": None})
    for sid, items in ev.seqnums.items():
        items.sort()
        gaps = []
        for (a, ta, fa), (b, tb, fb) in zip(items, items[1:]):
            if b - a > 1:
                gaps.append((a, b, ta, tb, fa, fb))
        if gaps:
            big = sorted(gaps, key=lambda g: g[1] - g[0], reverse=True)[:5]
            missing = sum(b - a - 1 for a, b, *_ in gaps)
            out.append({"kind": "seqnum_gap", "source": "journal", "path": None,
                        "observation": f"{missing} journal sequence number(s) missing in {len(gaps)} gap(s) across the "
                                       f"collected files (seqnum id {sid[:8]}...); largest: " +
                                       "; ".join(f"{a}->{b} ({iso(ta)} .. {iso(tb)})" for a, b, ta, tb, *_ in big[:3]),
                        "legitimate_explanations": EXPLAIN["seqnum_gap"] + "; per-user journals collected only in part "
                                                                           "also leave gaps",
                        "confidence": "low", "independent_evidence": None, "gaps": len(gaps), "missing": missing})
    # text logs: modified after their last surviving line, empty with recent ctime
    for (source, path), info in ev.files.items():
        if source not in ("auth", "syslog", "kern", "audit") or re.search(r"\.\d+(\.\w+)?$", path):
            continue
        b = bf.get(path)
        if not b:
            continue
        last = ev.file_last.get(path)
        if b.get("size") == 0 and b.get("mtime"):
            out.append({"kind": "empty_log_recent", "source": source, "path": path, "time": b["mtime"],
                        "observation": f"{path} is empty; last modified {iso(b['mtime'])}",
                        "legitimate_explanations": EXPLAIN["empty_log_recent"], "confidence": "low",
                        "independent_evidence": None})
        elif last and b.get("mtime") and b["mtime"] - last > 6 * 3600 and source != "audit":
            out.append({"kind": "log_written_after_last_line", "source": source, "path": path, "time": b["mtime"],
                        "observation": f"{path} was last modified {iso(b['mtime'])}, {int((b['mtime'] - last) / 3600)} h "
                                       f"after its last surviving line ({iso(last)})",
                        "legitimate_explanations": EXPLAIN["log_written_after_last_line"], "confidence": "low",
                        "independent_evidence": None})
    # audit daemon stopped / rules changed; journal vacuum messages
    for e in ev.events:
        k = e.get("kind")
        if k in ("audit_config_change", "audit_daemon_end", "audit_daemon_abort") or (
                k == "audit_service_stop" and (e.get("unit") or "").startswith("auditd")):
            out.append({"kind": "audit_stopped", "source": e["source"], "path": e["source_file"], "time": e.get("time"),
                        "observation": f"{k.replace('audit_', '').replace('_', ' ')} at {iso(e.get('time'))}: {e.get('message', '')[:160]}",
                        "legitimate_explanations": EXPLAIN["audit_stopped"], "confidence": "low",
                        "independent_evidence": None})
        elif e.get("comm") == "systemd-journald" and re.search(r"(?i)deleted archived journal|vacuuming done",
                                                                e.get("message") or ""):
            out.append({"kind": "journal_vacuum", "source": e["source"], "path": e["source_file"], "time": e.get("time"),
                        "observation": e.get("message", "")[:200], "legitimate_explanations": EXPLAIN["journal_vacuum"],
                        "confidence": "low", "independent_evidence": None})
    # commands that clear logs, in sudo records or in the agent's own tool calls
    from .user_histories import ANTI_FORENSIC
    for e in ev.events:
        if e.get("kind") in ("sudo", "pkexec", "audit_exec", "snoopy_exec") and e.get("cmdline") and \
                ANTI_FORENSIC.search(e["cmdline"]):
            out.append({"kind": "logging_command_in_activity", "source": e["source"], "path": e["source_file"],
                        "time": e.get("time"), "observation": f"{e['kind']} by {e.get('user') or e.get('uid')}: "
                                                              f"{e['cmdline'][:200]}",
                        "legitimate_explanations": EXPLAIN["logging_command_in_activity"], "confidence": "medium",
                        "independent_evidence": f"{e['kind']} record in {e['source_file']}"})
    for c in agent_commands:
        if ANTI_FORENSIC.search(c["command"]):
            out.append({"kind": "logging_command_in_activity", "source": "agent tool call", "path": c.get("source_file"),
                        "time": c.get("time"), "observation": f"the agent's {c['tool_name']} call ran: {c['command'][:200]}",
                        "legitimate_explanations": "a task that legitimately asked for cleanup",
                        "confidence": "medium", "independent_evidence": f"tool call record {c['record_id']}",
                        "call_record_id": c["record_id"]})
    out.sort(key=lambda i: (i.get("time") is None, i.get("time") or 0))
    return out
