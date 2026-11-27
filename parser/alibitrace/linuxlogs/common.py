"""Shared helpers for the Linux log readers: events, safe reading, rotation and time.

Every reader returns plain dict events::

    {time, time_basis, time_note, host, source, source_file, line_no | offset, user, uid, pid, ppid,
     comm, exe, cmdline, cwd, tty, unit, message, kind, claim, boot_id, fields}

``time`` is a UTC epoch (float) or None. ``time_basis`` says how exact it is:

- ``exact``           the source stores an absolute instant (journal realtime, audit epoch, RFC 3339 with offset)
- ``syslog_no_year``  traditional syslog: no year, no zone; year taken from the file's mtime, zone from the host
- ``local_no_zone``   a full local date and time without an offset (apt, dpkg, sar, ps lstart); host zone applied
- ``collection_time`` a live snapshot taken when UAC ran
- ``order_only``      no time at all; only the order within the file is known

``claim`` is the strongest thing the record can say about a program (supplementary handoff §6):
presence < possible_access < recorded_command < privileged_invocation < exec_attempt < exec_success
< completion. A reader never sets a stronger claim than its record semantics allow.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import posixpath
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

MAX_DECOMPRESSED = 512 << 20   # bounded decompression per file
MAX_READ = 1 << 30             # never read more than this from one evidence file

CLAIM_ORDER = ("presence", "possible_access", "recorded_command", "privileged_invocation", "exec_attempt",
               "exec_success", "completion")
CLAIM_RANK = {c: i for i, c in enumerate(CLAIM_ORDER)}
EXEC_CLAIMS = ("exec_attempt", "exec_success", "completion")
CLAIM_MEANS = {
    "presence": "the program file exists (application presence only)",
    "possible_access": "a file time changed; reads, scans and copies change it too, so this is possible access, not execution",
    "recorded_command": "a command line was recorded; whether it ran and how it ended is unknown",
    "privileged_invocation": "sudo/pkexec recorded the privileged command it was asked to run",
    "exec_attempt": "an exec of the program was recorded; check success= for the outcome",
    "exec_success": "the program was running (a successful exec, or a record written by the running process)",
    "completion": "the process ended and its end was recorded (exit status where kept)",
}


def stronger(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if a is None:
        return b
    if b is None:
        return a
    return a if CLAIM_RANK.get(a, -1) >= CLAIM_RANK.get(b, -1) else b


def event(source: str, kind: str, time: Optional[float], time_basis: str, source_file: str, **fields) -> dict:
    e = {"source": source, "kind": kind, "time": time, "time_basis": time_basis, "source_file": source_file}
    for k, v in fields.items():
        if v is not None and v != "":
            e[k] = v
    return e


# ---------------------------------------------------------------- reading evidence safely
class ReadResult:
    __slots__ = ("data", "error", "truncated", "compression")

    def __init__(self, data: bytes = b"", error: Optional[str] = None, truncated: bool = False,
                 compression: Optional[str] = None):
        self.data, self.error, self.truncated, self.compression = data, error, truncated, compression


def _bounded(stream, limit: int) -> tuple[bytes, bool]:
    out = io.BytesIO()
    while out.tell() <= limit:
        chunk = stream.read(1 << 20)
        if not chunk:
            return out.getvalue(), False
        out.write(chunk)
    return out.getvalue()[:limit], True


def read_evidence(src, path: str, limit: int = MAX_DECOMPRESSED) -> ReadResult:
    """Bytes of an evidence file, decompressed (gz, xz, bz2) with a size bound. zstd/lz4 rotations are
    reported as unreadable, never silently skipped."""
    try:
        with src.open(path) as fh:
            raw = fh.read(MAX_READ)
    except OSError as exc:
        return ReadResult(error=f"cannot read: {exc}")
    name = path.lower()
    try:
        if name.endswith(".gz") or raw[:2] == b"\x1f\x8b":
            data, cut = _bounded(gzip.GzipFile(fileobj=io.BytesIO(raw)), limit)
            return ReadResult(data, truncated=cut, compression="gzip")
        if name.endswith(".xz") or raw[:6] == b"\xfd7zXZ\x00":
            data, cut = _bounded(lzma.LZMAFile(io.BytesIO(raw)), limit)
            return ReadResult(data, truncated=cut, compression="xz")
        if name.endswith(".bz2") or raw[:3] == b"BZh":
            data, cut = _bounded(bz2.BZ2File(io.BytesIO(raw)), limit)
            return ReadResult(data, truncated=cut, compression="bz2")
        if name.endswith(".zst") or raw[:4] == b"\x28\xb5\x2f\xfd":
            return ReadResult(error="zstd-compressed rotation: no zstd decoder in the Python standard library",
                              compression="zstd")
        if name.endswith(".lz4") or raw[:4] == b"\x04\x22\x4d\x18":
            return ReadResult(error="lz4-compressed rotation: no lz4 decoder in the Python standard library",
                              compression="lz4")
    except (OSError, EOFError, lzma.LZMAError, ValueError) as exc:
        return ReadResult(error=f"corrupt or truncated compressed file: {exc}")
    return ReadResult(raw[:limit], truncated=len(raw) > limit)


def text_lines(data: bytes) -> list:
    return data.decode("utf-8", errors="replace").splitlines()


_ROT = re.compile(r"^(?P<base>.+?)(?:[.-](?P<n>\d{1,8}))?(?P<ext>\.(?:gz|xz|bz2|zst|lz4))?$")


def rotated(src, folder: str, bases: tuple) -> list:
    """Files of a rotated log family in FOLDER, oldest first: base.N.gz ... base.1, base (also
    dateext rotations base-20261101). Returns original paths."""
    out = []
    for name in src.listdir(folder):
        m = _ROT.match(name)
        if not m or m.group("base") not in bases:
            continue
        path = posixpath.join(folder, name)
        if not src.isfile(path):
            continue
        n = m.group("n")
        if n is None:
            order = (1, 0)                       # the live file is the newest
        elif len(n) >= 8:
            order = (0, int(n))                  # dateext: larger date is newer
        else:
            order = (0, 10 ** 9 - int(n))        # numeric: .1 is newer than .2
        out.append((m.group("base"), order, path))
    out.sort(key=lambda x: (x[0], x[1]))
    return [p for _, _, p in out]


# ---------------------------------------------------------------- time
UTC = timezone.utc


def epoch(dt: datetime) -> float:
    return dt.timestamp()


def iso(t: Optional[float]) -> Optional[str]:
    if t is None:
        return None
    try:
        return datetime.fromtimestamp(t, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (OverflowError, OSError, ValueError):
        return None


def parse_epoch_iso(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(ts, fmt).replace(tzinfo=UTC).timestamp()
        except ValueError:
            continue
    return None


_RFC3339 = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})$")


def parse_rfc3339(text: str) -> Optional[float]:
    m = _RFC3339.match(text)
    if not m:
        return None
    y, mo, d, hh, mm, ss = (int(m.group(i)) for i in range(1, 7))
    frac = float(m.group(7)) if m.group(7) else 0.0
    z = m.group(8)
    if z == "Z":
        off = timedelta(0)
    else:
        sign = 1 if z[0] == "+" else -1
        z = z[1:].replace(":", "")
        off = sign * timedelta(hours=int(z[:2]), minutes=int(z[2:]))
    try:
        return datetime(y, mo, d, hh, mm, ss, tzinfo=timezone(off)).timestamp() + frac
    except ValueError:
        return None


MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                                       "Nov", "Dec"), 1)}


class YearlessClock:
    """Turns 'Nov 25 13:16:34' into UTC. The year comes from the file's mtime (the last line was
    written no later than that); a line that would fall more than a day after the mtime belongs to the
    previous year (the file spans New Year). The host's zone is applied; DST ambiguity is not resolved."""

    def __init__(self, tz, mtime: Optional[float], mtime_origin: str):
        self.tz = tz
        self.mtime = mtime
        self.origin = mtime_origin
        self.ref = datetime.fromtimestamp(mtime, tz=UTC).astimezone(tz.tz).replace(tzinfo=None) if mtime else None

    def convert(self, mon: str, day: int, hh: int, mm: int, ss: int) -> tuple[Optional[float], str]:
        month = MONTHS.get(mon)
        if not month or self.ref is None:
            return None, "no year: the file's modification time is unknown"
        year = self.ref.year
        try:
            naive = datetime(year, month, day, hh, mm, ss)
            if naive - self.ref > timedelta(days=1):
                naive = datetime(year - 1, month, day, hh, mm, ss)
        except ValueError:
            return None, "invalid date"
        return self.tz.to_utc(naive).timestamp(), (f"year {naive.year} inferred from the file's mtime ({self.origin}); "
                                                  f"zone {self.tz.description}")


def local_to_utc(tz, naive: datetime) -> float:
    return tz.to_utc(naive).timestamp()


def hostname_of(src) -> Optional[str]:
    return getattr(src, "host", None)
