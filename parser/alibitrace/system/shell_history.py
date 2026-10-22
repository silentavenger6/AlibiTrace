"""Shell history (bash, zsh, fish) lines that install or run LLM tools."""

from __future__ import annotations

import posixpath
import re

from ..context import ParseContext
from ..timeutil import epoch_to_iso

HISTORY_FILES = (".bash_history", ".zsh_history", ".history", ".sh_history", ".local/share/fish/fish_history")
_ZSH_EXT = re.compile(r"^: (\d{9,11}):\d+;(.*)$")
_BASH_TS = re.compile(r"^#(\d{9,11})$")
_FISH_CMD = re.compile(r"^- cmd: (.*)$")
_FISH_WHEN = re.compile(r"^\s+when: (\d{9,11})$")


def _parse(name: str, text: str) -> list:
    """[(epoch or None, command, line number)]"""
    out = []
    lines = text.splitlines()
    if name.endswith("fish_history"):
        cmd = None
        for i, line in enumerate(lines, 1):
            m = _FISH_CMD.match(line)
            if m:
                if cmd:
                    out.append((None, cmd[0], cmd[1]))
                cmd = (m.group(1), i)
                continue
            m = _FISH_WHEN.match(line)
            if m and cmd:
                out.append((int(m.group(1)), cmd[0], cmd[1]))
                cmd = None
        if cmd:
            out.append((None, cmd[0], cmd[1]))
        return out
    pending_ts = None
    for i, line in enumerate(lines, 1):
        m = _BASH_TS.match(line)
        if m:
            pending_ts = int(m.group(1))
            continue
        m = _ZSH_EXT.match(line)
        if m:
            out.append((int(m.group(1)), m.group(2), i))
        elif line.strip():
            out.append((pending_ts, line, i))
        pending_ts = None
    return out


def collect(ctx: ParseContext, keywords: re.Pattern, install_hint: re.Pattern) -> list:
    src = ctx.source
    records = []
    homes = getattr(src, "home_dirs", lambda: [])()
    matched = 0
    for home in homes:
        user = posixpath.basename(home)
        candidates = []
        for rel in HISTORY_FILES:
            base = posixpath.join(home, rel)
            folder, name = posixpath.split(base)
            for n in src.listdir(folder):
                if n == name or (n.startswith(name + "-") or n.startswith(name + ".")):
                    candidates.append(posixpath.join(folder, n))
        for path in candidates:
            if not src.isfile(path):
                continue
            text = src.read_text(path)
            for epoch, cmd, line_no in _parse(path, text):
                if not keywords.search(cmd):
                    continue
                matched += 1
                kind = "install" if install_hint.search(cmd) else "execution"
                records.append(ctx.record(
                    "system", kind, content=ctx.redactor.text(cmd), channel="shell",
                    timestamp_utc=epoch_to_iso(epoch) if epoch else None,
                    timestamp_origin="shell history timestamp" if epoch else None,
                    source_file=src.display_path(path), source_original_path=path, source_sha256=src.sha256(path),
                    extra={"user": user, "shell_history": posixpath.basename(path), "line": line_no,
                           "locator": f"line{line_no}"},
                    notes=None if epoch else "shell history has no timestamps (HISTTIMEFORMAT unset); order only",
                ))
    ctx.summary["shell_history_matches"] = matched
    return records
