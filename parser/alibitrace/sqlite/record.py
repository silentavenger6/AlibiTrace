"""SQLite record format: varints, serial types, record decoding and table signatures."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


class RecordError(ValueError):
    pass


ENCODINGS = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}


def read_varint(buf, pos: int, end: Optional[int] = None) -> tuple[int, int]:
    """Decode the big-endian base-128 varint at POS. Returns (value, next_pos)."""
    if end is None or end > len(buf):
        end = len(buf)
    value = 0
    for i in range(8):
        p = pos + i
        if p >= end:
            raise RecordError("truncated varint")
        b = buf[p]
        value = (value << 7) | (b & 0x7F)
        if b < 0x80:
            return value, p + 1
    p = pos + 8
    if p >= end:
        raise RecordError("truncated varint")
    return (value << 8) | buf[p], p + 1


def encode_varint(value: int) -> bytes:
    """Inverse of read_varint (used by tests and fixtures)."""
    if value < 0:
        value += 1 << 64
    if value > 0x00FFFFFFFFFFFFFF:
        out = bytearray([value & 0xFF])
        value >>= 8
        for _ in range(8):
            out.insert(0, (value & 0x7F) | 0x80)
            value >>= 7
        return bytes(out)
    out = bytearray([value & 0x7F])
    value >>= 7
    while value:
        out.insert(0, (value & 0x7F) | 0x80)
        value >>= 7
    return bytes(out)


def to_signed64(value: int) -> int:
    return value - (1 << 64) if value >= 1 << 63 else value


def serial_size(t: int) -> int:
    if t <= 4:
        return t
    if t == 5:
        return 6
    if t in (6, 7):
        return 8
    if t in (8, 9):
        return 0
    if t in (10, 11):
        raise RecordError("reserved serial type")
    return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2


def is_text(t: int) -> bool:
    return t >= 13 and t % 2 == 1


def is_blob(t: int) -> bool:
    return t >= 12 and t % 2 == 0


def decode_value(t: int, raw: bytes, encoding: str):
    if t == 0:
        return None
    if 1 <= t <= 6:
        return int.from_bytes(raw, "big", signed=True)
    if t == 7:
        return struct.unpack(">d", raw)[0]
    if t == 8:
        return 0
    if t == 9:
        return 1
    if is_blob(t):
        return bytes(raw)
    return bytes(raw).decode(encoding, errors="replace")


@dataclass
class DecodedRecord:
    values: list
    types: list
    header_len: int
    length: int        # header + body size declared by the serial types
    complete: bool     # every declared byte was available
    valid_text: bool   # every text value decoded without replacement


def parse_header(buf, start: int = 0, end: Optional[int] = None, max_columns: int = 1000) -> tuple[int, list]:
    """Return (header_len, serial types) for a record header starting at START."""
    if end is None or end > len(buf):
        end = len(buf)
    hdr_len, p = read_varint(buf, start, end)
    if hdr_len < 1 or start + hdr_len > end:
        raise RecordError("bad header length")
    stop = start + hdr_len
    types = []
    while p < stop:
        t, p = read_varint(buf, p, stop)
        if t in (10, 11):
            raise RecordError("reserved serial type")
        types.append(t)
        if len(types) > max_columns:
            raise RecordError("too many columns")
    if p != stop:
        raise RecordError("header overrun")
    return hdr_len, types


def decode_record(payload, encoding: str = "utf-8", start: int = 0) -> DecodedRecord:
    """Decode a record; a short payload yields a partial (complete=False) record."""
    hdr_len, types = parse_header(payload, start)
    values: list = []
    q = start + hdr_len
    complete = True
    valid_text = True
    for t in types:
        n = serial_size(t)
        if q + n > len(payload):
            complete = False
            avail = bytes(payload[q:])
            if is_text(t):
                values.append(avail.decode(encoding, errors="replace"))
            elif is_blob(t):
                values.append(avail)
            else:
                values.append(None)
            values.extend([None] * (len(types) - len(values)))
            break
        raw = payload[q:q + n]
        if is_text(t):
            try:
                v = bytes(raw).decode(encoding)
            except UnicodeDecodeError:
                valid_text = False
                v = bytes(raw).decode(encoding, errors="replace")
            values.append(v)
        else:
            values.append(decode_value(t, raw, encoding))
        q += n
    length = hdr_len + sum(serial_size(t) for t in types)
    return DecodedRecord(values, types, hdr_len, length, complete, valid_text)


# -- table signatures ------------------------------------------------------------------

def affinity_of(declared: str) -> str:
    """Column affinity per https://www.sqlite.org/datatype3.html#determination_of_column_affinity"""
    d = (declared or "").upper()
    if "INT" in d:
        return "INTEGER"
    if "CHAR" in d or "CLOB" in d or "TEXT" in d:
        return "TEXT"
    if "BLOB" in d or not d:
        return "BLOB"
    if "REAL" in d or "FLOA" in d or "DOUB" in d:
        return "REAL"
    return "NUMERIC"


def type_fits(t: int, affinity: str, is_ipk: bool = False) -> bool:
    if is_ipk:
        return t == 0
    if t == 0:
        return True
    if affinity == "INTEGER":
        return 1 <= t <= 9
    if affinity == "REAL":
        return 1 <= t <= 9
    if affinity == "TEXT":
        return t >= 12
    return True


def parse_default(dflt: Optional[str]):
    """Best-effort value of a PRAGMA table_info dflt_value literal."""
    if dflt is None:
        return None
    s = dflt.strip()
    if s.upper() == "NULL":
        return None
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        return None


@dataclass
class TableSignature:
    """What a stored row of a table looks like, for recognising rows without the b-tree."""

    name: str
    columns: list
    affinities: list
    ipk_index: Optional[int] = None
    defaults: list = field(default_factory=list)
    min_columns: int = 1
    validator: Optional[Callable[[dict], bool]] = None

    def matches_types(self, types: list) -> bool:
        n = len(types)
        if n < self.min_columns or n > len(self.columns):
            return False
        return all(type_fits(t, self.affinities[i], i == self.ipk_index) for i, t in enumerate(types))

    def to_row(self, rec: DecodedRecord, rowid: Optional[int]) -> dict:
        vals = list(rec.values)
        while len(vals) < len(self.columns):
            i = len(vals)
            vals.append(self.defaults[i] if i < len(self.defaults) else None)
        row = {}
        for i, col in enumerate(self.columns):
            v = vals[i]
            if i == self.ipk_index:
                v = rowid
            elif self.affinities[i] == "REAL" and isinstance(v, int):
                v = float(v)
            row[col] = v
        return row

    def accepts(self, rec: DecodedRecord, rowid: Optional[int] = None) -> bool:
        if not self.matches_types(rec.types):
            return False
        if self.validator is None:
            return True
        try:
            return bool(self.validator(self.to_row(rec, rowid)))
        except Exception:
            return False


def normalise_row(row: dict, signature: TableSignature) -> tuple:
    """Comparable tuple of a row (REAL columns as float, as sqlite3 returns them)."""
    out = []
    for i, col in enumerate(signature.columns):
        v = row.get(col)
        if signature.affinities[i] == "REAL" and isinstance(v, int) and not isinstance(v, bool):
            v = float(v)
        out.append(v)
    return tuple(out)


Row = dict[str, Any]
