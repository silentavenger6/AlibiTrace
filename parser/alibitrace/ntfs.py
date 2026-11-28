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

Two additions for paths the CSV alone cannot answer:

- Recycle Bin: a file deleted to the Recycle Bin is renamed to ``$Recycle.Bin\\<SID>\\$R<id>``
  (a folder keeps its contents below that name), and a small ``$I<id>`` file holds the
  original path and the deletion time. MFTECmd does not output file contents, so the ``$I``
  data is read from the raw ``$MFT`` record (it is small enough to be resident). Each
  ``$R`` path is then also known under its original path (``recycled``).
- Index words: tool calls rebuilt from a SQLite full-text index keep only the words of their
  arguments (``c lab work hello txt``). ``word_queries`` are matched against every $MFT path
  split into words the same way; matches are kept (``word_hits``) for the file check.
"""

from __future__ import annotations

import bisect
import csv
import os
import posixpath
import re
import struct
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Optional

csv.field_size_limit(1 << 24)

# '$Recycle.Bin/<SID>/$R<id>[.ext][/rest]' and its '$I<id>[.ext]' partner
_RECYCLE = re.compile(r"^([A-Za-z]:/\$Recycle\.Bin/[^/]+)/\$([RrIi])([^/]+?)(/.*)?$")
MIN_PATH_WORDS = 3   # drive + two components: shorter paths match index words by chance
GAP = "░"       # sqlite.fts5.GAP: a word with no surviving posting breaks a match
_WORD = re.compile(r"[^\W_]+|" + GAP)


def index_words(text: Optional[str]) -> list:
    """TEXT split the way SQLite FTS5's default unicode61 tokenizer does: runs of letters and
    digits, case-folded, diacritics removed. '_' and every other symbol separate words."""
    if not text:
        return []
    t = text.casefold()
    if not t.isascii():
        t = "".join(c for c in unicodedata.normalize("NFKD", t) if not unicodedata.combining(c))
    return _WORD.findall(t)


def find_run(hay: list, needle: list) -> Optional[int]:
    """Start of the first run of NEEDLE inside HAY, or None."""
    n = len(needle)
    if not n or n > len(hay):
        return None
    first = needle[0]
    for i in range(len(hay) - n + 1):
        if hay[i] == first and hay[i:i + n] == needle:
            return i
    return None


class WordQueries:
    """Word lists of tool-call arguments; match() names the queries a path's words sit inside."""

    def __init__(self, queries: dict):
        self.queries = {q: w for q, w in queries.items() if w}
        self.vocab = set().union(*self.queries.values()) if self.queries else set()

    def __bool__(self) -> bool:
        return bool(self.queries)

    def match(self, path: str) -> list:
        name = path.rsplit("/", 1)[-1]
        nw = index_words(name)
        if not nw or any(w not in self.vocab for w in nw):
            return []
        pw = index_words(path)
        if len(pw) < MIN_PATH_WORDS or any(w not in self.vocab for w in pw):
            return []
        return [q for q, w in self.queries.items() if find_run(w, pw) is not None]


def parse_i_file(data: bytes) -> Optional[dict]:
    """A Recycle Bin $I file: {'original_path', 'deleted_utc', 'size'}. Version 1 (Vista to 8.1)
    holds a fixed 260-character path, version 2 (Windows 10+) a length-prefixed one."""
    if len(data) < 28:
        return None
    version, size, ft = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        raw = data[24:24 + 520]
    elif version == 2 and len(data) >= 28:
        n = struct.unpack_from("<I", data, 24)[0]
        raw = data[28:28 + n * 2]
    else:
        return None
    path = raw.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    if not re.match(r"^[A-Za-z]:\\", path):
        return None
    deleted = None
    if ft:
        try:
            deleted = (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)).timestamp()
        except OverflowError:
            deleted = None
    return {"original_path": path, "deleted": deleted, "size": size}


def resident_data(mft_path: str, entry: int, sequence: Optional[int], handles: dict) -> Optional[bytes]:
    """The unnamed resident $DATA of $MFT record ENTRY, if its sequence number matches."""
    fh = handles.get(mft_path)
    if fh is None:
        try:
            fh = handles[mft_path] = open(mft_path, "rb")
        except OSError:
            handles[mft_path] = False
            return None
    if fh is False:
        return None
    try:
        fh.seek(0)
        head = fh.read(64)
        size = struct.unpack_from("<I", head, 28)[0] if head[:4] == b"FILE" else 1024
        size = size if size in (1024, 4096) else 1024
        fh.seek(entry * size)
        rec = bytearray(fh.read(size))
    except (OSError, struct.error):
        return None
    if len(rec) < 48 or rec[:4] != b"FILE":
        return None
    usa, count = struct.unpack_from("<HH", rec, 4)
    for i in range(1, count):
        end = i * 512
        if end > len(rec) or usa + 2 * i + 2 > len(rec):
            break
        rec[end - 2:end] = rec[usa + 2 * i:usa + 2 * i + 2]
    if sequence is not None and struct.unpack_from("<H", rec, 16)[0] != sequence:
        return None  # the record was reused since the CSV was made
    off = struct.unpack_from("<H", rec, 20)[0]
    while off + 24 <= len(rec):
        kind, length = struct.unpack_from("<II", rec, off)
        if kind == 0xFFFFFFFF or length == 0:
            break
        if kind == 0x80 and rec[off + 8] == 0 and rec[off + 9] == 0:  # $DATA, resident, unnamed
            n, at = struct.unpack_from("<IH", rec, off + 16)
            return bytes(rec[off + at:off + at + n])
        off += length
    return None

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
        self.recycled: dict = {}     # original key -> {entry, recycle_path, original_path, deleted_utc, i_file}
        self.word_hits: dict = {}    # word query id -> {key, ...} of paths whose words it contains
        self.sources: list = []      # CSVs read
        self.warnings: list = []
        self.stats = {"mft_rows": 0, "usn_rows": 0, "entries_kept": 0, "usn_kept": 0, "usn_unresolved": 0,
                      "recycle_bin_items": 0, "recycle_bin_mapped": 0}

    def __bool__(self) -> bool:
        return bool(self.sources)

    def drive_coverage(self, key: str) -> Optional[list]:
        return self.coverage.get(key[:1].upper()) if key else None

    def summary(self) -> dict:
        return {"sources": [os.path.basename(s) for s in self.sources],
                "journal_coverage_utc": {d: [iso(a), iso(b)] for d, (a, b) in sorted(self.coverage.items())},
                **self.stats, "recycled_paths_kept": len(self.recycled)}


def _int(v) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _true(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


def _entry(row: dict, full: str, is_dir: bool) -> dict:
    cr, mt = parse_time(row.get("Created0x10")), parse_time(row.get("LastModified0x10"))
    fn_cr = parse_time(row.get("Created0x30"))
    flags = []
    if _true(row.get("SI<FN")) or (cr is not None and fn_cr is not None and cr + 1 < fn_cr):
        flags.append("si_before_fn")
    if _true(row.get("uSecZeros")):
        flags.append("usec_zeros")
    return {
        "mode": "d/d---------" if is_dir else "r/----------",
        "size": _int(row.get("FileSize")),
        "atime": _floor(parse_time(row.get("LastAccess0x10"))),
        "mtime": _floor(mt), "ctime": _floor(parse_time(row.get("LastRecordChange0x10"))),
        "crtime": _floor(cr), "display": full, "flags": flags,
        "times_exact": {k: iso(v) for k, v in (("crtime", cr), ("mtime", mt), ("fn_crtime", fn_cr)) if v},
    }


def load(csvs: dict, wanted: set, spans: Spans, is_noise: Callable[[str], bool],
         default_drive: Optional[str] = None, word_queries: Optional[dict] = None,
         raw_mfts: Optional[dict] = None) -> NtfsEvidence:
    """Read MFTECmd CSVs, keeping WANTED keys fully and everything else only inside SPANS.

    WORD_QUERIES ({id: [words]}) keeps every path whose words one of them contains (see
    WordQueries). RAW_MFTS ({drive: path to the raw $MFT}) is where Recycle Bin $I data is read
    when the CSV's SourceFile is not at hand."""
    ev = NtfsEvidence()
    dirs: dict = {}  # (drive, entry, sequence) -> directory path, to resolve $J parents without -m
    words = WordQueries(word_queries or {})
    wanted = set(wanted)
    i_rows: dict = {}     # (bin folder key, id key) -> (drive, entry, sequence, source file, $I path)
    r_rows: list = []     # ((bin folder key, id key), rest below $R, $R path, row, is_dir, in_use)

    def word_match(key: str, full: str) -> bool:
        hits = words.match(full) if words else []
        for q in hits:
            ev.word_hits.setdefault(q, set()).add(key)
        return bool(hits)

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
                rb = _RECYCLE.match(full)
                if rb and in_use:
                    bin_id = (rb.group(1).casefold(), rb.group(3).casefold())
                    if rb.group(2) in "Ii" and not rb.group(4):
                        i_rows[bin_id] = (drive, _int(row.get("EntryNumber")), _int(row.get("SequenceNumber")),
                                          row.get("SourceFile"), full)
                    elif rb.group(2) in "Rr":
                        r_rows.append((bin_id, rb.group(4) or "", full, row, is_dir))
                cr, mt = parse_time(row.get("Created0x10")), parse_time(row.get("LastModified0x10"))
                hit = word_match(key, full)
                if hit:
                    wanted.add(key)
                if key not in wanted and (is_noise(key) or not (spans.contains(cr) or spans.contains(mt))):
                    continue
                entry = _entry(row, full, is_dir)
                ev.display.setdefault(key, full)
                if in_use:
                    ev.entries[key] = entry
                elif key in wanted:
                    ev.deleted[key] = entry
    _map_recycle_bin(ev, i_rows, r_rows, wanted, word_match, raw_mfts or {})
    # the $J names a recycled file by the path it had when each change happened: before the
    # deletion its original path, after it the $R path. Both are kept under the original key.
    alias = {path_key(v["recycle_path"]): k for k, v in ev.recycled.items()}
    wanted |= set(alias)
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
                key = alias.get(key, key)
                ev.display.setdefault(key, full)
                ev.journal.setdefault(key, []).append((t, reasons))
                ev.stats["usn_kept"] += 1
    for events in ev.journal.values():
        events.sort()
    if ev.stats["usn_unresolved"]:
        ev.warnings.append(f"{ev.stats['usn_unresolved']} $J change(s) with no resolvable folder (run MFTECmd on "
                           f"$J with -m $MFT, or include the $MFT CSV)")
    return ev


def _map_recycle_bin(ev: NtfsEvidence, i_rows: dict, r_rows: list, wanted: set, word_match, raw_mfts: dict) -> None:
    """Know every $R item (and what a recycled folder holds) under its original path, from the
    $I partner's resident data. Kept only for wanted paths and word-query hits."""
    ev.stats["recycle_bin_items"] = len(i_rows)
    if not r_rows:
        return
    handles: dict = {}
    info: dict = {}
    unread = 0
    try:
        for bin_id, (drive, n, seq, source, ipath) in i_rows.items():
            if n is None:
                continue
            data = None
            for mft in (source, raw_mfts.get(drive)):
                if mft and os.path.isfile(mft):
                    data = resident_data(mft, n, seq, handles)
                    if data is not None:
                        break
            parsed = parse_i_file(data) if data else None
            if parsed is None:
                unread += 1
                continue
            parsed["i_file"] = ipath
            info[bin_id] = parsed
    finally:
        for fh in handles.values():
            if fh:
                fh.close()
    ev.stats["recycle_bin_mapped"] = len(info)
    if unread:
        ev.warnings.append(f"{unread} Recycle Bin $I file(s) could not be read from the raw $MFT: their items "
                           f"are known only by their $R names")
    for bin_id, rest, full, row, is_dir in r_rows:
        i = info.get(bin_id)
        if i is None:
            continue
        orig = posixpath.normpath(i["original_path"].replace("\\", "/") + rest)
        key = path_key(orig)
        hit = word_match(key, orig)
        if key not in wanted and not hit:
            continue
        wanted.add(key)
        ev.display.setdefault(key, orig)
        ev.recycled[key] = {"entry": _entry(row, full, is_dir), "recycle_path": full, "original_path": orig,
                            "deleted_utc": iso(i["deleted"]), "i_file": i["i_file"],
                            "recycled_item": i["original_path"].replace("\\", "/")}


def _floor(t: Optional[float]) -> Optional[int]:
    return int(t) if t is not None else None
