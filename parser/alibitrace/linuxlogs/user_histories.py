"""Shell and other per-user histories, with honest time semantics.

Shell histories (bash, zsh, fish) are read with the existing ``system.shell_history`` parser. Entries keep
their own time only when the shell stored one (bash ``HISTTIMEFORMAT`` ``#<epoch>`` lines, zsh extended
history, fish ``when:``). Otherwise the entry is ``order_only``: no time is manufactured; the file's mtime
is recorded once per file as an upper bound for its last write (``time_upper_bound``), and the entry's
position as ``line_no``. A history entry is a *recorded command*: it says nothing about the outcome.

Other histories: .python_history, .sqlite_history, .mysql_history, .psql_history, .node_repl_history
(no times); .lesshst (searches and shell escapes, no times); .viminfo (command-line history with epoch
times in ``|2,...`` lines); .wget-hsts (host and the epoch it was first recorded); recently-used.xbel
(files opened, with added/modified/visited ISO times and the application); ~/.ssh/known_hosts (hosts
connected to, unhashed only, no times); Trash ``*.trashinfo`` (original path and deletion time).
"""

from __future__ import annotations

import posixpath
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import unquote

from ..system.shell_history import HISTORY_FILES, _parse as parse_shell_history
from .common import event, parse_rfc3339, read_evidence, text_lines

ANTI_FORENSIC = re.compile(
    r"(?i)(\bhistory\s+-[cw]\b|\bunset\s+HISTFILE\b|\bHISTSIZE=0\b|\bHISTFILESIZE=0\b|HISTFILE=/dev/null|"
    r"\bset\s+\+o\s+history\b|>\s*~?/?[\w./-]*\.(?:bash|zsh)_history\b|\bshred\b.*_history|\brm\b.*_history|"
    r"\bjournalctl\s+--(?:vacuum-\w+|rotate)|\btruncate\b.*(?:/var/log|_history)|\brm\s+(?:-\w+\s+)*/var/log/|"
    r"\bauditctl\s+-(?:D|e\s*0)|\bsystemctl\s+(?:stop|disable|mask)\s+(?:rsyslog|auditd|systemd-journald)|"
    r"\b(?:wipe|srm)\b|\bunlink\b.*_history)")
OTHER = {
    ".python_history": "python", ".sqlite_history": "sqlite", ".mysql_history": "mysql", ".psql_history": "psql",
    ".node_repl_history": "node", ".lesshst": "less", ".local/state/lesshst": "less", ".viminfo": "vim",
    ".wget-hsts": "wget_hsts", ".local/share/recently-used.xbel": "recently_used", ".ssh/known_hosts": "known_hosts",
}


def _times(src, path):
    t = src.file_times(path)
    return t.get("mtime"), t.get("origin")


def read_shell(src, sink, users_home: list) -> None:
    for home in users_home:
        user = posixpath.basename(home) if home != "/root" else "root"
        for rel in HISTORY_FILES:
            base = posixpath.join(home, rel)
            folder, name = posixpath.split(base)
            for n in src.listdir(folder):
                if not (n == name or n.startswith(name + "-") or n.startswith(name + ".") or n == name + "~"):
                    continue
                path = posixpath.join(folder, n)
                if not src.isfile(path):
                    continue
                res = read_evidence(src, path)
                info = sink.file("shell_history", path)
                if res.error:
                    info.update(status="unreadable", reason=res.error)
                    continue
                text = res.data.decode("utf-8", errors="replace")
                entries = parse_shell_history(path, text)
                mtime, origin = _times(src, path)
                timed = sum(1 for e in entries if e[0])
                info.update(status="found" if entries else "empty", entries=len(entries), timestamped=timed,
                            user=user, time_upper_bound=mtime, time_upper_bound_origin=origin,
                            size=src.size(path))
                for n_entry, (ep, cmd, line_no) in enumerate(entries, 1):
                    e = event("shell_history", "shell_command", float(ep) if ep else None,
                              "exact" if ep else "order_only", path, line_no=line_no, user=user, cmdline=cmd,
                              position=n_entry, claim="recorded_command",
                              time_note=None if ep else "no timestamp (HISTTIMEFORMAT/extended history not set); "
                                                        "order only, last write no later than the file mtime")
                    sink.observe("shell_history", e)
                    sink.add(e)
                    if ANTI_FORENSIC.search(cmd):
                        sink.indicator("shell_history", path, {
                            "kind": "anti_forensic_command", "line_no": line_no, "command": cmd[:300],
                            "time": float(ep) if ep else None,
                            "observation": f"history line {line_no} clears or disables logging/history: {cmd[:200]}"})


def _plain_lines(name: str, text: str) -> list:
    lines = text.splitlines()
    if name == "mysql":
        lines = [l.replace("\\040", " ") for l in lines if not l.startswith("_HiStOrY_V2_")]
    if name == "node":
        lines = list(reversed(lines))  # newest first in the file
    return [l for l in lines if l.strip()]


def read_other(src, sink, users_home: list) -> None:
    for home in users_home:
        user = posixpath.basename(home) if home != "/root" else "root"
        for rel, kind in OTHER.items():
            path = posixpath.join(home, rel)
            if not src.isfile(path):
                continue
            res = read_evidence(src, path, limit=64 << 20)
            info = sink.file("user_histories", path)
            if res.error:
                info.update(status="unreadable", reason=res.error)
                continue
            text = res.data.decode("utf-8", errors="replace")
            mtime, origin = _times(src, path)
            events = list(_other_events(kind, text, path, user))
            info.update(status="found" if events else "empty", entries=len(events), kind=kind, user=user,
                        time_upper_bound=mtime, time_upper_bound_origin=origin)
            for e in events:
                sink.observe("user_histories", e)
                sink.add(e)
        trash = posixpath.join(home, ".local/share/Trash/info")
        for name in src.listdir(trash):
            if not name.endswith(".trashinfo"):
                continue
            path = posixpath.join(trash, name)
            text = src.read_text(path, 64 << 10)
            fields = dict(l.split("=", 1) for l in text.splitlines() if "=" in l)
            sink.file("user_histories", path).update(status="found", kind="trash", user=user)
            when = None
            if fields.get("DeletionDate"):
                try:
                    when = sink.local_epoch(datetime.strptime(fields["DeletionDate"], "%Y-%m-%dT%H:%M:%S"))
                except ValueError:
                    pass
            e = event("trash", "trashed_file", when, "local_no_zone" if when else "order_only", path, user=user,
                      original_path=unquote(fields.get("Path", "")), trash_name=name[:-len(".trashinfo")],
                      content_present=src.exists(posixpath.join(home, ".local/share/Trash/files",
                                                                name[:-len(".trashinfo")])))
            sink.observe("user_histories", e)
            sink.add(e)


def _other_events(kind: str, text: str, path: str, user: str):
    if kind in ("python", "sqlite", "mysql", "psql", "node"):
        for i, line in enumerate(_plain_lines(kind, text), 1):
            yield event("user_histories", f"{kind}_history", None, "order_only", path, line_no=i, user=user,
                        cmdline=line[:2000], claim="recorded_command")
    elif kind == "less":
        section = None
        for i, line in enumerate(text.splitlines(), 1):
            if line.startswith("."):
                section = line
            elif line.startswith('"') and section == ".shell":
                yield event("user_histories", "less_shell", None, "order_only", path, line_no=i, user=user,
                            cmdline=line[1:], claim="recorded_command")
            elif line.startswith('"') and section == ".search":
                yield event("user_histories", "less_search", None, "order_only", path, line_no=i, user=user,
                            message=line[1:])
    elif kind == "vim":
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            m = re.match(r"^\|2,0,(\d{9,11}),,\"(.*)\"$", line)
            if m:
                yield event("user_histories", "vim_command", float(m.group(1)), "exact", path, line_no=i, user=user,
                            cmdline=m.group(2), claim="recorded_command")
            m = re.match(r"^\|4,\d+,\d+,\d+,(\d{9,11}),\"(.*)\"$", line)
            if m:
                yield event("user_histories", "vim_file_mark", float(m.group(1)), "exact", path, line_no=i, user=user,
                            file_path=m.group(2))
    elif kind == "wget_hsts":
        for i, line in enumerate(text.splitlines(), 1):
            parts = line.split()
            if len(parts) >= 5 and not line.startswith("#") and parts[3].isdigit():
                yield event("user_histories", "wget_host", float(parts[3]), "exact", path, line_no=i, user=user,
                            remote_host=parts[0], time_note="time the host's HSTS policy was first recorded")
    elif kind == "recently_used":
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return
        for i, bm in enumerate(root.iter("bookmark"), 1):
            href = unquote(bm.get("href", ""))
            apps = [a.get("exec") or a.get("name") for a in bm.iter() if a.tag.endswith("application")]
            for attr in ("visited", "modified", "added"):
                t = parse_rfc3339(bm.get(attr, "")) if bm.get(attr) else None
                if t:
                    yield event("user_histories", f"recent_file_{attr}", t, "exact", path, line_no=i, user=user,
                                file_path=href.replace("file://", ""), applications=apps[:5] or None)
                    break
    elif kind == "known_hosts":
        for i, line in enumerate(text.splitlines(), 1):
            host = line.split(" ", 1)[0]
            if host and not host.startswith(("#", "|1|")):
                yield event("user_histories", "known_host", None, "order_only", path, line_no=i, user=user,
                            remote_host=host)
