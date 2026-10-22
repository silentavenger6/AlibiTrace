"""Deleted and superseded row recovery for SQLite databases.

Sources examined, for every table the caller cares about:

* stale_page - the main database file. When a WAL exists, the main file still
  holds the last checkpointed version of each page, including rows deleted or
  changed since.
* wal        - every WAL frame: committed frames, uncommitted ones and frames
  left over from older WAL generations.
* freelist   - pages released by deletes (content stays unless secure_delete).
* freeblock  - free space inside pages, where deleted cells remain until
  overwritten (the first 4 bytes of a freed cell are overwritten).

Every row version found is compared with the live state, which SQLite itself
reads from a copy of the database. Copies identical to a live row are dropped.
Rows missing from the live state are reported as ``deleted``, and rows whose
content differs are reported as ``superseded``.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from .btree import (
    DbHeader, freeblocks, freelist, iter_table_leaf_cells, local_payload_size, parse_db_header,
    parse_page, read_overflow, u32, unallocated_region, walk_table_leaves,
)
from .record import (
    ENCODINGS, DecodedRecord, RecordError, TableSignature, affinity_of, decode_record, normalise_row,
    parse_default, parse_header, read_varint,
)
from .wal import Wal, WalFrame

SOURCE_PRIORITY = {"stale_page": 0, "wal": 1, "freelist": 2, "freeblock": 3}


@dataclass
class RowVersion:
    table: str
    rowid: Optional[int]
    values: dict
    source: str                  # stale_page | wal | freelist | freeblock
    pgno: Optional[int]
    wal_frame: Optional[int]
    wal_generation: Optional[str]
    file: str                    # "db" or "wal"
    file_offset: Optional[int]
    complete: bool
    status: Optional[str] = None  # deleted | superseded
    notes: list = field(default_factory=list)
    also_found: list = field(default_factory=list)

    def where(self) -> str:
        if self.file == "wal":
            return f"wal frame {self.wal_frame} ({self.wal_generation}) page {self.pgno} offset {self.file_offset}"
        return f"db page {self.pgno} offset {self.file_offset} ({self.source})"


# -- schema and live state ------------------------------------------------------------

def table_signature(conn: sqlite3.Connection, table: str, min_columns: int = 1,
                    validator: Optional[Callable[[dict], bool]] = None) -> Optional[TableSignature]:
    info = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    if not info:
        return None
    cols = [r[1] for r in info]
    pks = [r for r in info if r[5]]
    ipk = None
    if len(pks) == 1 and (pks[0][2] or "").strip().upper() == "INTEGER":
        ipk = pks[0][0]
    return TableSignature(
        name=table, columns=cols, affinities=[affinity_of(r[2] or "") for r in info], ipk_index=ipk,
        defaults=[parse_default(r[4]) for r in info], min_columns=min(min_columns, len(cols)),
        validator=validator,
    )


def live_rows(conn: sqlite3.Connection, sig: TableSignature) -> dict:
    """rowid -> normalised tuple of the table's current rows."""
    out = {}
    cols = ", ".join(f'"{c}"' for c in sig.columns)
    for row in conn.execute(f'SELECT rowid, {cols} FROM "{sig.name}"'):
        out[row[0]] = normalise_row(dict(zip(sig.columns, row[1:])), sig)
    return out


# -- helpers ---------------------------------------------------------------------------

def compatible(partial: tuple, full: tuple) -> bool:
    """True if PARTIAL (None = unknown, text possibly truncated) is consistent with FULL."""
    for p, f in zip(partial, full):
        if p is None:
            continue
        if isinstance(p, str) and isinstance(f, str):
            if not f.startswith(p.rstrip("�")):
                return False
        elif isinstance(p, bytes) and isinstance(f, bytes):
            if not f.startswith(p):
                return False
        elif p != f:
            return False
    return True


def infer_rowid(buf, header_start: int, payload_len: int) -> Optional[int]:
    """Recover a carved record's rowid from its cell prefix (payload length, rowid varints)."""
    for q in range(max(0, header_start - 18), header_start):
        try:
            plen, q2 = read_varint(buf, q, header_start)
            if plen != payload_len:
                continue
            rowid, q3 = read_varint(buf, q2, header_start)
        except RecordError:
            continue
        if q3 == header_start and rowid > 0:
            return rowid
    return None


class _Prefilter:
    """Cheap first-two-byte test that rejects most offsets before a full header parse."""

    def __init__(self, signatures: dict):
        sigs = list(signatures.values())
        self.min_h = 1 + min(s.min_columns for s in sigs)
        self.max_h = 2 + 9 * max(len(s.columns) for s in sigs)
        self.checks = []
        for s in sigs:
            if s.ipk_index == 0:
                self.checks.append(lambda b: b == 0)
            elif s.affinities and s.affinities[0] == "TEXT":
                self.checks.append(lambda b: b == 0 or b >= 0x80 or (b >= 13 and b % 2 == 1))
            else:
                self.checks.append(lambda b: True)

    def plausible(self, view, s: int) -> bool:
        b = view[s]
        if b < 0x80:
            if b < self.min_h or b > self.max_h:
                return False
            t0 = view[s + 1]
        else:
            if self.max_h < 128 or s + 2 >= len(view):
                return False
            t0 = view[s + 2]
        return any(chk(t0) for chk in self.checks)


def decode_at(view, s: int, end: int, encoding: str, usable: int, getter=None, max_pgno: int = 0,
              prefix: bytes = b"", stop_pages: frozenset = frozenset()) -> DecodedRecord:
    """Decode the record whose header starts at S, completing it from overflow pages.

    PREFIX replaces the first bytes of the record (used when they were overwritten
    and have been reconstructed). A record longer than the bytes available is
    completed from its overflow chain when the pointer after its local part survives.
    """
    local_view = prefix + bytes(view[s + len(prefix):end])
    rec = decode_record(local_view, encoding)
    if rec.complete:
        return rec
    local = local_payload_size(rec.length, usable)
    if local >= rec.length:
        return rec
    # The record continued on overflow pages: only the first LOCAL bytes are its own;
    # what follows on the page is the overflow pointer and unrelated data.
    rest, ok = b"", False
    if getter is not None and local + 4 <= len(local_view):
        rest, ok = read_overflow(u32(local_view, local), rec.length - local, getter, usable, max_pgno,
                                 stop_pages)
    try:
        full = decode_record(local_view[:local] + rest, encoding)
    except RecordError:
        return rec
    full.complete = full.complete and ok
    return full


def carve_records(buf, start: int, end: int, signatures: dict, encoding: str, usable: int,
                  getter=None, max_pgno: int = 0, prefilter: Optional[_Prefilter] = None,
                  stop_pages: frozenset = frozenset()) -> list:
    """Records whose header starts inside buf[start:end] and match one of SIGNATURES.

    Returns (table, header_offset, DecodedRecord, rowid or None). A record that
    ran onto overflow pages is completed from GETTER when its overflow pointer
    survives; otherwise it is returned partial (complete=False).
    """
    out = []
    view = buf[:end]
    pf = prefilter or _Prefilter(signatures)
    s = start
    while s < end - 2:
        if not pf.plausible(view, s):
            s += 1
            continue
        try:
            _hdr_len, types = parse_header(view, s)
        except RecordError:
            s += 1
            continue
        tables = [t for t, sig in signatures.items() if sig.matches_types(types)]
        if not tables:
            s += 1
            continue
        try:
            rec = decode_at(view, s, end, encoding, usable, getter, max_pgno, stop_pages=stop_pages)
        except RecordError:
            s += 1
            continue
        rowid = infer_rowid(buf, s, rec.length)
        table = next((t for t in tables if signatures[t].accepts(rec, rowid)), None)
        if table and (rec.valid_text or not rec.complete):
            out.append((table, s, rec, rowid))
            s += max(min(rec.length, end - s), 1)
        else:
            s += 1
    return out


def reconstruct_freeblock(buf, offset: int, size: int, signatures: dict, encoding: str, usable: int,
                          getter=None, max_pgno: int = 0, stop_pages: frozenset = frozenset()) -> list:
    """Rebuild a deleted cell whose start was overwritten by the freeblock header.

    Freeing a cell overwrites its first 4 bytes (next-freeblock pointer and size),
    which covers the payload length and rowid varints and often the header-length
    byte and first serial type. For tables whose first column is the INTEGER
    PRIMARY KEY alias, that first serial type is always 0 (NULL), so the header
    can be rebuilt from the surviving serial types. The rowid itself is lost.
    """
    end = offset + size
    view = buf[:end]
    for table, sig in signatures.items():
        if sig.ipk_index != 0:
            continue
        # header start = offset + len(payload-length varint) + len(rowid varint)
        for hs in (offset + 2, offset + 3, offset + 4, offset + 5):
            for n in range(len(sig.columns), sig.min_columns - 1, -1):
                p = hs + 2
                types = [0]
                try:
                    while len(types) < n:
                        t, p = read_varint(view, p, end)
                        if t in (10, 11):
                            raise RecordError("reserved")
                        types.append(t)
                except RecordError:
                    continue
                h = p - hs
                if h >= 0x80 or not sig.matches_types(types):
                    continue
                try:
                    rec = decode_at(view, hs, end, encoding, usable, getter, max_pgno, prefix=bytes([h, 0]),
                                    stop_pages=stop_pages)
                except RecordError:
                    continue
                if len(rec.types) == n and rec.valid_text and sig.accepts(rec, None):
                    return [(table, hs, rec, None)]
    return []


class SqliteRecovery:
    def __init__(self, db_bytes: bytes, wal_bytes: Optional[bytes], signatures: dict, live: dict):
        self.db = db_bytes
        self.header: DbHeader = parse_db_header(db_bytes)
        self.ps = self.header.page_size
        self.usable = self.header.usable
        self.encoding = ENCODINGS.get(self.header.text_encoding, "utf-8")
        self.wal = Wal(wal_bytes) if wal_bytes else None
        if self.wal and (not self.wal.header or self.wal.page_size != self.ps):
            self.wal = None
        self.latest = self.wal.latest_committed() if self.wal else {}
        db_pages = len(db_bytes) // self.ps
        wal_max = max((f.pgno for f in self.wal.frames), default=0) if self.wal else 0
        self.max_pgno = max(db_pages, wal_max, self.header.page_count)
        self.signatures: dict = signatures
        self.prefilter = _Prefilter(signatures)
        self.trunks = frozenset(self._trunk_pages())
        self.live: dict = live
        self.stats: dict = {"pages_scanned": 0, "found": {}, "recovered": {}}

    # -- page views ----------------------------------------------------------------------
    def main_page(self, pgno: int) -> Optional[bytes]:
        start = (pgno - 1) * self.ps
        if pgno < 1 or start + self.ps > len(self.db):
            return None
        return self.db[start:start + self.ps]

    def live_page(self, pgno: int) -> Optional[bytes]:
        return self.latest.get(pgno) or self.main_page(pgno)

    def _live_location(self, pgno: int) -> tuple[str, Optional[int]]:
        if pgno in self.latest and self.wal:
            for f in reversed(self.wal.frames):
                if f.committed and f.pgno == pgno:
                    return "wal", f.page_offset
        return "db", (pgno - 1) * self.ps

    def _trunk_pages(self) -> set:
        """Freelist trunk pages of the checkpointed and live views. Their first bytes are
        freelist metadata, so an overflow chain that runs through one is broken there."""
        out = set()
        for getter in (self.main_page, self.live_page):
            page1 = getter(1)
            try:
                header = parse_db_header(page1) if page1 else None
            except ValueError:
                header = None
            if header:
                out.update(freelist(header, getter, self.max_pgno)[0])
        return out

    def schema_roots(self, get_page) -> dict:
        """table name -> root page, from the sqlite_schema b-tree (page 1) of a view."""
        roots = {}
        for _pg, hdr, data in walk_table_leaves(1, get_page, self.usable, self.max_pgno):
            for cell in iter_table_leaf_cells(data, hdr, self.usable, get_page, self.max_pgno):
                try:
                    v = decode_record(cell.payload, self.encoding).values
                except RecordError:
                    continue
                if len(v) >= 4 and v[0] == "table" and isinstance(v[3], int):
                    roots[v[1]] = v[3]
        return roots

    # -- extraction ------------------------------------------------------------------------
    def _cells(self, data: bytes, hdr, getter, prefer: Optional[str]) -> Iterable:
        order = ([prefer] if prefer in self.signatures else []) + [t for t in self.signatures if t != prefer]
        for cell in iter_table_leaf_cells(data, hdr, self.usable, getter, self.max_pgno, self.trunks):
            try:
                rec = decode_record(cell.payload, self.encoding)
            except RecordError:
                continue
            t = next((t for t in order if self.signatures[t].accepts(rec, cell.rowid)), None)
            if t:
                yield t, cell, rec

    def _free_space(self, page: bytes, hdr) -> list:
        """(start, end, is_freeblock) regions of free space in a b-tree page."""
        regions = [(o, o + n, True) for o, n in freeblocks(page, hdr, self.usable)]
        a, b = unallocated_region(hdr)
        if b > a:
            regions.append((a, min(b, self.usable), False))
        return regions

    def _carve(self, page: bytes, a: int, b: int, getter, is_freeblock: bool = False) -> list:
        found = carve_records(page, a, b, self.signatures, self.encoding, self.usable, getter,
                              self.max_pgno, self.prefilter, self.trunks)
        if is_freeblock and not any(s < a + 8 for _t, s, _r, _id in found):
            found = reconstruct_freeblock(page, a, b - a, self.signatures, self.encoding, self.usable,
                                          getter, self.max_pgno, self.trunks) + found
        return found

    def _add(self, versions: list, table: str, rowid, rec: DecodedRecord, source: str, pgno,
             frame: Optional[WalFrame], file: str, file_offset, complete: bool) -> None:
        notes = []
        if frame is not None and not frame.current:
            notes.append("older WAL generation")
        elif frame is not None and not frame.committed:
            notes.append("uncommitted WAL transaction")
        if source == "freeblock":
            notes.append("carved from free space inside a page")
        versions.append(RowVersion(
            table=table, rowid=rowid, values=self.signatures[table].to_row(rec, rowid), source=source,
            pgno=pgno, wal_frame=frame.index if frame else None,
            wal_generation=frame.generation if frame else None, file=file, file_offset=file_offset,
            complete=complete, notes=notes,
        ))
        self.stats["found"][source] = self.stats["found"].get(source, 0) + 1

    # -- scanning ------------------------------------------------------------------------
    def run(self) -> list:
        versions: list = []
        main_roots = self.schema_roots(self.main_page)
        live_roots = self.schema_roots(self.live_page)
        main_owner, live_owner = {}, {}
        views = [("db", self.main_page)] + ([("live", self.live_page)] if self.latest else [])
        freelists = {view: self._freelist(getter) for view, getter in views}

        def only_free(getter, view):
            # A deleted row's overflow pages were freed with it. In the same view, any
            # chain page that is no longer a free leaf has been reused: stop there.
            leaves = set(freelists.get(view, ([], []))[1])
            return lambda pg: getter(pg) if pg in leaves else None

        main_free_getter = only_free(self.main_page, "db")

        # 1. main database file: stale versions (when a WAL is in use) and free space
        for table in self.signatures:
            root = main_roots.get(table)
            if not root:
                continue
            for pg, hdr, data in walk_table_leaves(root, self.main_page, self.usable, self.max_pgno):
                main_owner[pg] = table
                self.stats["pages_scanned"] += 1
                if self.latest:
                    for t, cell, rec in self._cells(data, hdr, self.main_page, table):
                        self._add(versions, t, cell.rowid, rec, "stale_page", pg, None, "db",
                                  (pg - 1) * self.ps + cell.offset, rec.complete and cell.complete)
                for a, b, fb in self._free_space(data, hdr):
                    for t, s, rec, rowid in self._carve(data, a, b, main_free_getter, fb):
                        self._add(versions, t, rowid, rec, "freeblock", pg, None, "db",
                                  (pg - 1) * self.ps + s, rec.complete)
        for table in self.signatures:
            root = live_roots.get(table)
            if root:
                for pg, _h, _d in walk_table_leaves(root, self.live_page, self.usable, self.max_pgno):
                    live_owner[pg] = table

        # 2. every WAL frame (current, uncommitted and older generations)
        if self.wal:
            for fr in self.wal.frames:
                hdr = parse_page(fr.data, fr.pgno, self.usable)
                if hdr is None or not hdr.is_table_leaf:
                    continue
                self.stats["pages_scanned"] += 1

                def getter(pg, fr=fr):
                    return self.wal.page_version_for(fr, pg) or self.main_page(pg)

                prefer = live_owner.get(fr.pgno) or main_owner.get(fr.pgno)
                for t, cell, rec in self._cells(fr.data, hdr, getter, prefer):
                    self._add(versions, t, cell.rowid, rec, "wal", fr.pgno, fr, "wal",
                              fr.page_offset + cell.offset, rec.complete and cell.complete)
                for a, b, fb in self._free_space(fr.data, hdr):
                    for t, s, rec, rowid in self._carve(fr.data, a, b, getter, fb):
                        self._add(versions, t, rowid, rec, "freeblock", fr.pgno, fr, "wal",
                                  fr.page_offset + s, rec.complete)

        # 3. freelist pages, as listed by the checkpointed and by the live database header
        seen = set()
        for view, getter in views:
            trunks, leaves = freelists[view]
            self.stats.setdefault("freelist_pages", {})[view] = len(trunks) + len(leaves)
            free_getter = only_free(getter, view)
            for pg in leaves + trunks:
                data = getter(pg)
                if not data or (pg, hash(data)) in seen:
                    continue
                seen.add((pg, hash(data)))
                self.stats["pages_scanned"] += 1
                file, base = ("db", (pg - 1) * self.ps) if view == "db" else self._live_location(pg)
                hdr = parse_page(data, pg, self.usable)
                if hdr is not None and hdr.is_table_leaf:
                    for t, cell, rec in self._cells(data, hdr, free_getter, None):
                        self._add(versions, t, cell.rowid, rec, "freelist", pg, None, file,
                                  base + cell.offset, rec.complete and cell.complete)
                    regions = self._free_space(data, hdr)
                else:
                    regions = [(8, self.usable, False)]
                for a, b, fb in regions:
                    for t, s, rec, rowid in self._carve(data, a, b, free_getter, fb):
                        self._add(versions, t, rowid, rec, "freelist", pg, None, file, base + s, rec.complete)

        return self._classify(versions)

    def _freelist(self, getter) -> tuple[list, list]:
        page1 = getter(1)
        try:
            header = parse_db_header(page1) if page1 else None
        except ValueError:
            header = None
        return freelist(header, getter, self.max_pgno) if header else ([], [])

    # -- classification ------------------------------------------------------------------
    def _classify(self, versions: list) -> list:
        live_index: dict = {}
        for table, rows in self.live.items():
            sig = self.signatures[table]
            first = next((i for i in range(len(sig.columns)) if i != sig.ipk_index), None)
            idx: dict = {}
            for rowid, tup in rows.items():
                idx.setdefault(tup[first] if first is not None else None, []).append(tup)
            live_index[table] = (first, idx)

        def rank(v: RowVersion):
            return (not v.complete, v.rowid is None, SOURCE_PRIORITY.get(v.source, 9),
                    0 if (v.wal_generation or "current").startswith("current") else 1)

        kept: list = []
        by_rowid: dict = {}
        by_table: dict = {}
        for v in sorted(versions, key=rank):
            sig = self.signatures[v.table]
            norm = normalise_row(v.values, sig)
            masked = tuple(None if (i == sig.ipk_index and v.rowid is None) else x for i, x in enumerate(norm))
            loose = (not v.complete) or v.rowid is None
            live = self.live.get(v.table, {})

            # identical to (or a fragment of) a live row: not recovered data
            if v.rowid is not None and v.rowid in live:
                cur = live[v.rowid]
                if cur == norm or (not v.complete and compatible(norm, cur)):
                    continue
                status = "superseded"
            elif v.rowid is None:
                first, idx = live_index.get(v.table, (None, {}))
                cands = idx.get(norm[first], []) if first is not None else []
                if any(compatible(masked, tup) for tup in cands):
                    continue
                status = "deleted"
            else:
                status = "deleted"

            # the same row version already kept from a better source
            pool = by_rowid.get((v.table, v.rowid), []) if v.rowid is not None else by_table.get(v.table, [])
            target = None
            for k in pool:
                knorm = normalise_row(k.values, sig)
                if knorm == norm or (loose and compatible(masked, knorm)):
                    target = k
                    break
            if target is not None:
                target.also_found.append(v.where())
                continue

            v.status = status
            kept.append(v)
            by_rowid.setdefault((v.table, v.rowid), []).append(v)
            by_table.setdefault(v.table, []).append(v)
            st = self.stats["recovered"].setdefault(v.table, {})
            label = f"{status}:{v.source}"
            st[label] = st.get(label, 0) + 1
        kept.sort(key=lambda v: (v.table, v.rowid if v.rowid is not None else 1 << 62, v.source))
        return kept


def recover(db_bytes: bytes, wal_bytes: Optional[bytes], live_conn: sqlite3.Connection,
            tables: dict) -> tuple[list, dict]:
    """Recover rows of TABLES ({name: (min_columns, validator)}) using LIVE_CONN for the
    current state. Returns (row versions, statistics)."""
    sigs, live = {}, {}
    for name, (min_cols, validator) in tables.items():
        sig = table_signature(live_conn, name, min_cols, validator)
        if sig is None:
            continue
        sigs[name] = sig
        live[name] = live_rows(live_conn, sig)
    if not sigs:
        return [], {}
    rec = SqliteRecovery(db_bytes, wal_bytes, sigs, live)
    versions = rec.run()
    stats = dict(rec.stats)
    stats["wal"] = rec.wal.summary() if rec.wal else {"present": bool(wal_bytes)}
    stats["page_size"] = rec.ps
    stats["freelist_count_header"] = rec.header.freelist_count
    return versions, stats
