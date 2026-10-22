"""Package manager logs: apt history (every transaction) and dpkg (LLM-related lines)."""

from __future__ import annotations

import gzip
import io
import posixpath
import re
from datetime import datetime

from ..context import ParseContext
from ..timeutil import iso

APT_DIR = "/var/log/apt"
DPKG_DIR = "/var/log"
_DPKG_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)")


def _read(ctx: ParseContext, path: str) -> str:
    data = ctx.source.read_bytes(path)
    if path.endswith(".gz"):
        try:
            data = gzip.GzipFile(fileobj=io.BytesIO(data)).read()
        except OSError:
            return ""
    return data.decode("utf-8", errors="replace")


def _rotated(ctx: ParseContext, folder: str, base: str) -> list:
    names = ctx.source.listdir(folder)
    def order(n: str) -> int:
        m = re.match(re.escape(base) + r"\.(\d+)", n)
        return -int(m.group(1)) if m else 0
    picked = [n for n in names if n == base or re.match(re.escape(base) + r"\.\d+(\.gz)?$", n)]
    return [posixpath.join(folder, n) for n in sorted(picked, key=order)]


def collect(ctx: ParseContext, keywords: re.Pattern) -> list:
    src = ctx.source
    tz = ctx.local_tz()
    records = []
    for path in _rotated(ctx, APT_DIR, "history.log"):
        text = _read(ctx, path)
        for block in re.split(r"\n\s*\n", text):
            fields = {}
            for line in block.splitlines():
                key, sep, value = line.partition(": ")
                if sep:
                    fields[key.strip()] = value.strip()
            start = fields.get("Start-Date")
            if not start:
                continue
            try:
                when = iso(tz.to_utc(datetime.strptime(re.sub(r"\s+", " ", start), "%Y-%m-%d %H:%M:%S")))
            except ValueError:
                when = None
            changes = {k: fields[k] for k in ("Install", "Upgrade", "Remove", "Purge") if k in fields}
            related = bool(keywords.search(block))
            records.append(ctx.record(
                "system", "install", channel="apt",
                content=fields.get("Commandline") or ", ".join(changes),
                timestamp_utc=when, timestamp_origin=f"apt history Start-Date (local time, {tz.description})",
                source_file=src.display_path(path), source_original_path=path, source_sha256=src.sha256(path),
                extra={"requested_by": fields.get("Requested-By"), "changes": changes, "llm_related": related,
                       "locator": start},
            ))
    for path in _rotated(ctx, DPKG_DIR, "dpkg.log"):
        for line in _read(ctx, path).splitlines():
            m = _DPKG_LINE.match(line)
            if not m or not keywords.search(m.group(3)):
                continue
            when = iso(tz.to_utc(datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")))
            records.append(ctx.record(
                "system", "install", channel="dpkg", content=line, timestamp_utc=when,
                timestamp_origin=f"dpkg.log (local time, {tz.description})",
                source_file=src.display_path(path), source_original_path=path,
                extra={"action": m.group(2), "package": m.group(3), "locator": line},
            ))
    return records
