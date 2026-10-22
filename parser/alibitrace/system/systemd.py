"""Service units and launchers that install or run LLM tools, and relocated Hermes homes."""

from __future__ import annotations

import posixpath
import re

from ..context import ParseContext
from ..timeutil import epoch_to_iso

UNIT_DIRS = ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system",
             "/usr/local/lib/systemd/system")
USER_UNIT_DIR = ".config/systemd/user"
LAUNCHER_DIRS = ("/usr/local/bin", "/usr/bin")
USER_LAUNCHER_DIR = ".local/bin"
_HERMES_HOME = re.compile(r"HERMES_HOME=[\"']?([^\s\"']+)")


def _unit_files(ctx: ParseContext) -> list:
    src = ctx.source
    dirs = list(UNIT_DIRS) + [posixpath.join(h, USER_UNIT_DIR) for h in getattr(src, "home_dirs", lambda: [])()]
    out = []
    for d in dirs:
        for path in src.walk(d):
            if path.endswith((".service", ".timer", ".socket")):
                out.append(path)
    return out


def find_hermes_homes(ctx: ParseContext) -> None:
    """HERMES_HOME values in unit files and in the collected override search."""
    homes = set()
    for path in _unit_files(ctx):
        for m in _HERMES_HOME.finditer(ctx.source.read_text(path)):
            homes.add(m.group(1).rstrip("/"))
    for rel in ctx.source.collection_files("alibitrace/hermes/"):
        if rel.endswith("hermes_home_overrides.txt"):
            local = ctx.source.collection_local(rel)
            with open(local, "r", encoding="utf-8", errors="replace") as fh:
                for m in _HERMES_HOME.finditer(fh.read()):
                    homes.add(m.group(1).rstrip("/"))
    for h in sorted(homes):
        if "$" not in h and "%" not in h and h not in ctx.extra_hermes_homes:
            ctx.extra_hermes_homes.append(h)


def collect(ctx: ParseContext, keywords: re.Pattern) -> list:
    src = ctx.source
    records = []
    for path in _unit_files(ctx):
        text = src.read_text(path)
        if not (keywords.search(posixpath.basename(path)) or keywords.search(text)):
            continue
        fields = {}
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep and key.strip() in ("ExecStart", "ExecStartPre", "Environment", "EnvironmentFile",
                                       "WorkingDirectory", "User", "Description", "WantedBy", "Restart"):
                fields.setdefault(key.strip(), []).append(ctx.redactor.text(value.strip()))
        t = src.file_times(path)
        records.append(ctx.record(
            "system", "install", channel="systemd",
            content=f"service unit {posixpath.basename(path)}: " + " ".join(fields.get("ExecStart", [])),
            timestamp_utc=epoch_to_iso(t.get("mtime")) if t.get("mtime") else None,
            timestamp_origin=f"unit file mtime ({t.get('origin')})" if t.get("mtime") else None,
            source_file=src.display_path(path), source_original_path=path, source_sha256=src.sha256(path),
            extra={"unit": posixpath.basename(path), "fields": fields,
                   "scope": "user" if USER_UNIT_DIR in path else "system"},
        ))
    launcher_dirs = list(LAUNCHER_DIRS) + [posixpath.join(h, USER_LAUNCHER_DIR)
                                           for h in getattr(src, "home_dirs", lambda: [])()]
    for d in launcher_dirs:
        for name in src.listdir(d):
            if not keywords.search(name):
                continue
            path = posixpath.join(d, name)
            if not src.isfile(path):
                continue
            head = src.read_bytes(path, 4096)
            text = head.decode("utf-8", errors="replace") if b"\x00" not in head else "(binary)"
            t = src.file_times(path)
            records.append(ctx.record(
                "system", "install", channel="launcher",
                content=f"launcher {path}: " + " ".join(text.split())[:500],
                timestamp_utc=epoch_to_iso(t.get("mtime")) if t.get("mtime") else None,
                timestamp_origin=f"launcher mtime ({t.get('origin')})" if t.get("mtime") else None,
                source_file=src.display_path(path), source_original_path=path, source_sha256=src.sha256(path),
                extra={"launcher": name, "times": {k: epoch_to_iso(v) for k, v in t.items()
                                                   if k in ("atime", "mtime", "ctime", "crtime") and v}},
            ))
    return records
