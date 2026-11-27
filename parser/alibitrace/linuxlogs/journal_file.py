"""systemd journal files (``*.journal``, ``*.journal~``), read directly from the binary format.

Format reference: https://systemd.io/JOURNAL_FILE_FORMAT/ . No host tool (journalctl) is run; the analysis
workstation may be Windows.

How the reader works and what it tolerates:

- The header is validated: signature ``LPKSHHRH``, header size, the incompatible flags it understands
  (XZ/LZ4/ZSTD compression, keyed hash, compact mode). An unknown incompatible flag makes the file
  ``unreadable`` with the reason, rather than guessing.
- Objects are walked in file order from the end of the header. Each object's type, size and alignment
  are checked against the file size; the walk stops at the first invalid object (a truncated or dirty
  ``.journal~`` / ONLINE file) and reports how far it got (``stopped_at`` vs ``file_size``). Entries read
  before that point are kept: partial parsing is reported separately from a completely unreadable file.
- ENTRY objects are resolved to their DATA objects (``FIELD=value``). Compact files (systemd 252+,
  ``HEADER_INCOMPATIBLE_COMPACT``) use 32-bit item offsets and a longer DATA header.
- XZ-compressed payloads are decompressed with ``lzma``. ZSTD uses ``compression.zstd`` when the Python
  build has it (3.14+); LZ4, and ZSTD on older Pythons, cannot be decoded with the standard library:
  that one field is marked unreadable with the reason and the entry's other fields are kept (journald
  only compresses payloads above a threshold, 512 bytes by default, so _COMM, _PID, _CMDLINE and short
  MESSAGEs normally survive).
- Decompression is bounded (``MAX_FIELD``) and the file size is capped (``MAX_FILE``).
"""

from __future__ import annotations

import lzma
import struct
from typing import Optional

SIGNATURE = b"LPKSHHRH"
INCOMPAT_XZ, INCOMPAT_LZ4, INCOMPAT_KEYED_HASH, INCOMPAT_ZSTD, INCOMPAT_COMPACT = 1, 2, 4, 8, 16
KNOWN_INCOMPAT = 0x1F
OBJ_DATA, OBJ_FIELD, OBJ_ENTRY, OBJ_DATA_HT, OBJ_FIELD_HT, OBJ_ENTRY_ARRAY, OBJ_TAG = 1, 2, 3, 4, 5, 6, 7
OBJ_COMPRESSED_XZ, OBJ_COMPRESSED_LZ4, OBJ_COMPRESSED_ZSTD = 1, 2, 4
STATE = {0: "OFFLINE", 1: "ONLINE", 2: "ARCHIVED"}
MAX_FILE = 1 << 30
MAX_FIELD = 4 << 20
MIN_SIZE = {OBJ_DATA: 64, OBJ_FIELD: 40, OBJ_ENTRY: 64, OBJ_DATA_HT: 16, OBJ_FIELD_HT: 16, OBJ_ENTRY_ARRAY: 24,
            OBJ_TAG: 64}

try:  # Python 3.14+: zstd is in the standard library
    from compression import zstd as _zstd  # type: ignore
except ImportError:  # pragma: no cover - depends on the Python build
    _zstd = None

# Fields kept per entry (others are dropped to bound memory).
KEEP_FIELDS = {
    "MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER", "SYSLOG_PID", "SYSLOG_FACILITY", "_PID", "_UID", "_GID", "_COMM",
    "_EXE", "_CMDLINE", "_SYSTEMD_UNIT", "_SYSTEMD_USER_UNIT", "_SYSTEMD_INVOCATION_ID", "_SYSTEMD_CGROUP",
    "_SYSTEMD_SLICE", "UNIT", "USER_UNIT", "INVOCATION_ID", "USER_INVOCATION_ID", "_BOOT_ID", "_HOSTNAME",
    "_TRANSPORT", "_SOURCE_REALTIME_TIMESTAMP", "_AUDIT_SESSION", "_AUDIT_LOGINUID", "_AUDIT_TYPE_NAME",
    "_AUDIT_TYPE", "_AUDIT_ID", "MESSAGE_ID", "CPU_USAGE_NSEC", "MEMORY_PEAK", "MEMORY_SWAP_PEAK",
    "IO_METRIC_READ_BYTES", "IO_METRIC_WRITE_BYTES", "IP_METRIC_INGRESS_BYTES", "IP_METRIC_EGRESS_BYTES",
    "EXIT_CODE", "EXIT_STATUS", "JOB_RESULT", "JOB_TYPE", "_MACHINE_ID", "CODE_FUNC", "_KERNEL_SUBSYSTEM",
}


class JournalError(Exception):
    pass


class JournalFile:
    """One journal file. ``entries()`` yields dicts {seqnum, realtime, monotonic, boot_id, offset, fields,
    unreadable}; afterwards ``stats`` says how far the walk got and what could not be decoded."""

    def __init__(self, data: bytes, name: str = ""):
        self.name = name
        self.data = data
        self.size = len(data)
        self.stats = {"entries": 0, "unreadable_fields": {}, "stopped_at": None, "stop_reason": None,
                      "file_size": self.size}
        self._cache: dict = {}
        self._parse_header()

    # ---------------------------------------------------------------- header
    def _parse_header(self) -> None:
        d = self.data
        if len(d) < 208 or d[:8] != SIGNATURE:
            raise JournalError("not a journal file (no LPKSHHRH signature)" if d[:8] != SIGNATURE
                               else "header truncated")
        compat, incompat = struct.unpack_from("<II", d, 8)
        self.state = STATE.get(d[16], f"unknown({d[16]})")
        self.file_id = d[24:40].hex()
        self.machine_id = d[40:56].hex()
        self.tail_boot_id = d[56:72].hex()
        self.seqnum_id = d[72:88].hex()
        (self.header_size, self.arena_size, _dht_off, _dht_size, _fht_off, _fht_size, self.tail_object_offset,
         self.n_objects, self.n_entries, self.tail_entry_seqnum, self.head_entry_seqnum, self.entry_array_offset,
         self.head_entry_realtime, self.tail_entry_realtime, self.tail_entry_monotonic) = struct.unpack_from("<15Q", d, 88)
        if incompat & ~KNOWN_INCOMPAT:
            raise JournalError(f"unknown incompatible header flags 0x{incompat:x}: format newer than this reader")
        if self.header_size < 208 or self.header_size > self.size:
            raise JournalError(f"invalid header size {self.header_size}")
        self.compat_flags, self.incompat_flags = compat, incompat
        self.compact = bool(incompat & INCOMPAT_COMPACT)
        self.compression = [n for f, n in ((INCOMPAT_XZ, "xz"), (INCOMPAT_LZ4, "lz4"), (INCOMPAT_ZSTD, "zstd"))
                            if incompat & f]

    def header(self) -> dict:
        return {"file_id": self.file_id, "machine_id": self.machine_id, "seqnum_id": self.seqnum_id,
                "state": self.state, "compact": self.compact, "compression": self.compression,
                "keyed_hash": bool(self.incompat_flags & INCOMPAT_KEYED_HASH),
                "n_entries": self.n_entries, "head_seqnum": self.head_entry_seqnum,
                "tail_seqnum": self.tail_entry_seqnum, "head_realtime_us": self.head_entry_realtime,
                "tail_realtime_us": self.tail_entry_realtime, "tail_boot_id": self.tail_boot_id,
                "header_size": self.header_size, "file_size": self.size}

    # ---------------------------------------------------------------- objects
    def _object(self, off: int) -> tuple[int, int, int]:
        """(type, flags, size) of the object at OFF, validated; raises JournalError."""
        if off % 8 or off < self.header_size or off + 16 > self.size:
            raise JournalError(f"object offset {off} out of bounds or misaligned")
        typ, flags = self.data[off], self.data[off + 1]
        size = struct.unpack_from("<Q", self.data, off + 8)[0]
        if typ not in MIN_SIZE:
            raise JournalError(f"invalid object type {typ} at {off}")
        if size < MIN_SIZE[typ] or off + size > self.size:
            raise JournalError(f"object at {off} has invalid size {size}")
        return typ, flags, size

    def _data(self, off: int) -> tuple[Optional[str], Optional[bytes], Optional[str]]:
        """(field, value, unreadable reason) of the DATA object at OFF."""
        hit = self._cache.get(off)
        if hit is not None:
            return hit
        try:
            typ, flags, size = self._object(off)
        except JournalError as exc:
            out = (None, None, str(exc))
            self._cache[off] = out
            return out
        if typ != OBJ_DATA:
            out = (None, None, f"entry item points to object type {typ}, not DATA")
            self._cache[off] = out
            return out
        start = off + (72 if self.compact else 64)
        payload = self.data[start:off + size]
        reason = None
        field = None
        if flags & OBJ_COMPRESSED_XZ:
            try:
                dec = lzma.LZMADecompressor()
                payload = dec.decompress(payload, MAX_FIELD)
            except lzma.LZMAError as exc:
                reason = f"xz payload corrupt: {exc}"
        elif flags & OBJ_COMPRESSED_ZSTD:
            if _zstd is None:
                reason = "zstd-compressed field: no zstd decoder in this Python's standard library"
            else:
                try:
                    payload = _zstd.decompress(payload)[:MAX_FIELD]
                except Exception as exc:  # noqa: BLE001 - any decoder error makes only this field unreadable
                    reason = f"zstd payload corrupt: {exc}"
        elif flags & OBJ_COMPRESSED_LZ4:
            reason = "lz4-compressed field: no lz4 decoder in the Python standard library"
        if reason:
            # The field name is only inside the compressed payload; keep the reason.
            out = (None, None, reason)
        else:
            eq = payload.find(b"=")
            if eq <= 0:
                out = (None, None, "DATA payload without FIELD=")
            else:
                field = payload[:eq].decode("ascii", errors="replace")
                out = (field, payload[eq + 1:], None)
        if len(self._cache) > 200_000:
            self._cache.clear()
        self._cache[off] = out
        return out

    def _entry(self, off: int, size: int) -> dict:
        d = self.data
        seqnum, realtime, monotonic = struct.unpack_from("<QQQ", d, off + 16)
        boot = d[off + 40:off + 56].hex()
        items_start, end = off + 64, off + size
        width = 4 if self.compact else 16
        fields: dict = {}
        unreadable: list = []
        for p in range(items_start, end - width + 1, width):
            obj = struct.unpack_from("<I" if self.compact else "<Q", d, p)[0]
            if obj == 0:
                continue
            field, value, reason = self._data(obj)
            if reason:
                unreadable.append(reason)
                self.stats["unreadable_fields"][reason] = self.stats["unreadable_fields"].get(reason, 0) + 1
                continue
            if field in KEEP_FIELDS and field not in fields:
                fields[field] = value.decode("utf-8", errors="replace")
        return {"seqnum": seqnum, "realtime": realtime, "monotonic": monotonic, "boot_id": boot,
                "offset": off, "fields": fields, "unreadable": unreadable}

    def entries(self):
        off = self.header_size
        last_ok = off
        while off + 16 <= self.size:
            try:
                typ, _flags, size = self._object(off)
            except JournalError as exc:
                # Zero-filled tail of a pre-allocated file is the normal end, not damage.
                if not any(self.data[off:off + 64]):
                    self.stats["stop_reason"] = "end of written data (zero-filled space)"
                else:
                    self.stats["stop_reason"] = str(exc)
                break
            if typ == OBJ_ENTRY:
                e = self._entry(off, size)
                self.stats["entries"] += 1
                yield e
            last_ok = off + size
            if self.tail_object_offset and off >= self.tail_object_offset:
                off = (last_ok + 7) & ~7
                self.stats["stop_reason"] = "tail object reached"
                break
            off = (last_ok + 7) & ~7
        self.stats["stopped_at"] = off
        if self.stats["stop_reason"] is None:
            self.stats["stop_reason"] = "end of file"
        damaged = self.stats["stop_reason"] not in ("tail object reached", "end of file",
                                                     "end of written data (zero-filled space)")
        self.stats["complete"] = not damaged and self.stats["entries"] >= min(self.n_entries, self.stats["entries"])
        self.stats["header_entries"] = self.n_entries
        if damaged or self.stats["entries"] < self.n_entries:
            self.stats["complete"] = False


def open_journal(data: bytes, name: str = "") -> JournalFile:
    if len(data) > MAX_FILE:
        data = data[:MAX_FILE]
    return JournalFile(data, name)
