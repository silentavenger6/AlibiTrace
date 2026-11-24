"""NTFS file system evidence for Windows collections: MFTECmd CSV output of $MFT and $J.

The parser does not read raw NTFS itself. KAPE collects ``$MFT`` and ``$Extend\\$UsnJrnl:$J``
and Eric Zimmerman's MFTECmd turns them into CSV; this module reads that CSV. The files are
recognised by their header row, wherever they sit (KAPE's module output, a folder given with
``--fs-evidence``, or ``alibitrace/fs/`` inside an uploaded zip).

Only what the file check needs is kept, so a 1 GB $MFT does not have to fit in memory:

- every $MFT entry and $J change for a path the agent's tool calls name (``wanted``);
- other non-noise entries and changes only when they fall inside a call's run (``spans``),
  for the "changed while the call ran" detection.

The $MFT gives the state at collection (like the Linux bodyfile, from the
$STANDARD_INFORMATION times). The $J gives the history: every create, write, rename and
delete it still holds, and its first entry says how far back that history reaches.
"""

from __future__ import annotations

import bisect
import csv
import os
import posixpath
import re
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

csv.field_size_limit(1 << 24)

MFT_COLUMNS = {"EntryNumber", "SequenceNumber", "ParentPath", "FileName", "Created0x10", "LastModified0x10"}
USN_COLUMNS = {"Name", "UpdateTimestamp", "UpdateReasons", "ParentEntryNumber"}

# $J update reasons, grouped by what they mean for a file check.
CREATE_REASONS = {"FileCreate"}
DATA_REASONS = {"DataOverwrite", "DataExtend", "DataTruncation"}
DELETE_REASONS = {"FileDelete"}
RENAME_OLD = {"RenameOldName"}
RENAME_NEW = {"RenameNewName"}
WRITE_REASONS = CREATE_REASONS | DATA_REASONS | RENAME_NEW
PERMISSION_REASONS = {"SecurityChange", "BasicInfoChange"}  # ACL or attribute change, no data written
CHANGE_REASONS = WRITE_REASONS | DELETE_REASONS | RENAME_OLD


def parse_time(value: Optional[str]) -> Optional[float]:
    """MFTECmd times ('2026-11-18 14:06:25.8082174', UTC) to epoch seconds."""
    if not value:
        return None
    value = value.strip()
    base, _, frac = value.partition(".")
    try:
        dt = datetime.strptime(base, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    t = dt.timestamp()
    digits = re.match(r"\d+", frac or "")
    if digits:
        t += int(digits.group(0)) / (10 ** len(digits.group(0)))
    return t


def iso(t: Optional[float]) -> Optional[str]:
    if t is None:
        return None
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def path_key(path: str) -> str:
    """Case-insensitive lookup key for a 'C:/dir/file' path."""
    return path.casefold()


_SOURCE_DRIVE = re.compile(r"(?:^|[\\/])([A-Za-z]):?[\\/](?:\$Extend[\\/])?\$(?:MFT|J|UsnJrnl)", re.I)


def drive_of_source(source_file: Optional[str]) -> Optional[str]:
    """'E:\\Case\\C\\$MFT' or 'C:\\$Extend\\$J' -> 'C' (the volume the file came from)."""
    m = _SOURCE_DRIVE.search(source_file or "")
    return m.group(1).upper() if m else None


def join_volume_path(drive: str, parent: Optional[str], name: str) -> Optional[str]:
    """MFTECmd ParentPath ('.\\Users\\bob' or '.') plus a file name -> 'C:/Users/bob/name'."""
    if parent is None or not name:
        return None
    rel = parent.replace("\\", "/").strip()
    if rel.startswith("."):
        rel = rel[1:]
    rel = rel.strip("/")
    full = f"{drive}:/" + (rel + "/" if rel else "") + name
    return posixpath.normpath(full)


def _header(path: str) -> set:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            return set(next(csv.reader(fh), []))
    except OSError:
        return set()


def find_csvs(dirs: Iterable[str]) -> dict:
    """{'mft': [...], 'usn': [...]}: MFTECmd CSVs found below DIRS, recognised by their header."""
    found = {"mft": [], "usn": []}
    seen = set()
    for d in dirs:
        if not d or not os.path.isdir(d):
            continue
        for dirpath, _dirnames, filenames in os.walk(d):
            for name in sorted(filenames):
                if not name.lower().endswith(".csv"):
                    continue
                path = os.path.join(dirpath, name)
                real = os.path.realpath(path)
                if real in seen:
                    continue
                seen.add(real)
                cols = _header(path)
                if MFT_COLUMNS <= cols:
                    found["mft"].append(path)
                elif USN_COLUMNS <= cols:
                    found["usn"].append(path)
    return found


class Spans:
    """Merged time ranges (epoch seconds) with a fast 'is T inside any of them'."""

    def __init__(self, ranges: Iterable[tuple]):
        merged: list = []
        for a, b in sorted(r for r in ranges if r):
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        self.starts = [a for a, _ in merged]
        self.ranges = merged

    def contains(self, t: Optional[float]) -> bool:
        if t is None or not self.ranges:
            return False
        i = bisect.bisect_right(self.starts, t) - 1
        return i >= 0 and t <= self.ranges[i][1]


class NtfsEvidence:
    def __init__(self):
        self.entries: dict = {}      # key -> bodyfile-like entry of a file present at collection
        self.deleted: dict = {}      # key -> entry the $MFT still holds for a deleted file
        self.journal: dict = {}      # key -> [(epoch, reasons tuple)] in time order
        self.display: dict = {}      # key -> the path as NTFS spells it
        self.coverage: dict = {}     # drive -> [first, last] $J time
        self.sources: list = []      # CSVs read
        self.warnings: list = []
        self.stats = {"mft_rows": 0, "usn_rows": 0, "entries_kept": 0, "usn_kept": 0, "usn_unresolved": 0}

    def __bool__(self) -> bool:
        return bool(self.sources)

    def drive_coverage(self, key: str) -> Optional[list]:
        return self.coverage.get(key[:1].upper()) if key else None

    def summary(self) -> dict:
        return {"sources": [os.path.basename(s) for s in self.sources],
                "journal_coverage_utc": {d: [iso(a), iso(b)] for d, (a, b) in sorted(self.coverage.items())},
                **self.stats}


def _int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _true(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


def load(csvs: dict, wanted: set, spans: Spans, is_noise: Callable[[str], bool],
         default_drive: Optional[str] = None) -> NtfsEvidence:
    """Read MFTECmd CSVs, keeping WANTED keys fully and everything else only inside SPANS."""
    ev = NtfsEvidence()
    dirs: dict = {}  # (drive, entry, sequence) -> directory path, to resolve $J parents without -m

    def drive_for(source: Optional[str], csv_path: str) -> str:
        d = drive_of_source(source) or drive_of_source(csv_path) or default_drive
        if d is None:
            d = "C"
            msg = f"{os.path.basename(csv_path)}: volume not identifiable from SourceFile; assumed C:"
            if msg not in ev.warnings:
                ev.warnings.append(msg)
        return d

    for path in csvs.get("mft", []):
        ev.sources.append(path)
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                ev.stats["mft_rows"] += 1
                if _true(row.get("IsAds")):
                    continue
                drive = drive_for(row.get("SourceFile"), path)
                full = join_volume_path(drive, row.get("ParentPath"), row.get("FileName") or "")
                if not full:
                    continue
                is_dir = _true(row.get("IsDirectory"))
                in_use = row.get("InUse") is None or _true(row.get("InUse"))
                if is_dir and in_use:
                    n, s = _int(row.get("EntryNumber")), _int(row.get("SequenceNumber"))
                    if n is not None:
                        dirs[(drive, n, s)] = full
                key = path_key(full)
                cr, mt = parse_time(row.get("Created0x10")), parse_time(row.get("LastModified0x10"))
                if key not in wanted and (is_noise(key) or not (spans.contains(cr) or spans.contains(mt))):
                    continue
                fn_cr = parse_time(row.get("Created0x30"))
                flags = []
                if _true(row.get("SI<FN")) or (cr is not None and fn_cr is not None and cr + 1 < fn_cr):
                    flags.append("si_before_fn")
                if _true(row.get("uSecZeros")):
                    flags.append("usec_zeros")
                entry = {
                    "mode": "d/d---------" if is_dir else "r/----------",
                    "size": _int(row.get("FileSize")),
                    "atime": _floor(parse_time(row.get("LastAccess0x10"))),
                    "mtime": _floor(mt), "ctime": _floor(parse_time(row.get("LastRecordChange0x10"))),
                    "crtime": _floor(cr), "display": full, "flags": flags,
                    "times_exact": {k: iso(v) for k, v in (("crtime", cr), ("mtime", mt), ("fn_crtime", fn_cr)) if v},
                }
                ev.display.setdefault(key, full)
                if in_use:
                    ev.entries[key] = entry
                elif key in wanted:
                    ev.deleted[key] = entry
    ev.stats["entries_kept"] = len(ev.entries)

    for path in csvs.get("usn", []):
        ev.sources.append(path)
        with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                ev.stats["usn_rows"] += 1
                t = parse_time(row.get("UpdateTimestamp"))
                if t is None:
                    continue
                drive = drive_for(row.get("SourceFile"), path)
                cov = ev.coverage.setdefault(drive, [t, t])
                cov[0], cov[1] = min(cov[0], t), max(cov[1], t)
                name = row.get("Name") or ""
                parent = row.get("ParentPath") or None
                if parent:
                    full = join_volume_path(drive, parent, name)
                else:
                    pdir = dirs.get((drive, _int(row.get("ParentEntryNumber")), _int(row.get("ParentSequenceNumber"))))
                    full = posixpath.join(pdir, name) if pdir and name else None
                if not full:
                    ev.stats["usn_unresolved"] += 1
                    continue
                key = path_key(full)
                reasons = tuple(sorted(r.strip() for r in (row.get("UpdateReasons") or "").split("|") if r.strip()))
                if key not in wanted and (is_noise(key) or not spans.contains(t)
                                          or not CHANGE_REASONS.intersection(reasons)):
                    continue
                ev.display.setdefault(key, full)
                ev.journal.setdefault(key, []).append((t, reasons))
                ev.stats["usn_kept"] += 1
    for events in ev.journal.values():
        events.sort()
    if ev.stats["usn_unresolved"]:
        ev.warnings.append(f"{ev.stats['usn_unresolved']} $J change(s) with no resolvable folder (run MFTECmd on "
                           f"$J with -m $MFT, or include the $MFT CSV)")
    return ev


def _floor(t: Optional[float]) -> Optional[int]:
    return int(t) if t is not None else None
