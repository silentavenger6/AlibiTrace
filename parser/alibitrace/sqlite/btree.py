"""Database header, b-tree page and cell parsing, overflow chains, freeblocks and the freelist."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

from .record import RecordError, read_varint, to_signed64

MAGIC = b"SQLite format 3\x00"
INDEX_INTERIOR, TABLE_INTERIOR, INDEX_LEAF, TABLE_LEAF = 0x02, 0x05, 0x0A, 0x0D

PageGetter = Callable[[int], Optional[bytes]]


def u16(b, o: int) -> int:
    return (b[o] << 8) | b[o + 1]


def u32(b, o: int) -> int:
    return struct.unpack_from(">I", b, o)[0]


@dataclass
class DbHeader:
    page_size: int
    reserved: int
    usable: int
    write_version: int
    read_version: int
    page_count: int
    freelist_trunk: int
    freelist_count: int
    text_encoding: int


def parse_db_header(buf: bytes) -> DbHeader:
    if len(buf) < 100 or buf[:16] != MAGIC:
        raise ValueError("not a SQLite 3 database")
    ps = u16(buf, 16)
    ps = 65536 if ps == 1 else ps
    reserved = buf[20]
    return DbHeader(
        page_size=ps, reserved=reserved, usable=ps - reserved,
        write_version=buf[18], read_version=buf[19],
        page_count=u32(buf, 28), freelist_trunk=u32(buf, 32), freelist_count=u32(buf, 36),
        text_encoding=u32(buf, 56) or 1,
    )


@dataclass
class PageHeader:
    pgno: int
    kind: int
    offset: int          # 100 on page 1 (after the database header), else 0
    first_freeblock: int
    cell_count: int
    content_start: int
    fragmented: int
    right_child: Optional[int]
    pointers: list

    @property
    def is_table_leaf(self) -> bool:
        return self.kind == TABLE_LEAF

    @property
    def is_table_interior(self) -> bool:
        return self.kind == TABLE_INTERIOR

    @property
    def header_size(self) -> int:
        return 12 if self.kind in (INDEX_INTERIOR, TABLE_INTERIOR) else 8

    @property
    def pointer_array_end(self) -> int:
        return self.offset + self.header_size + 2 * self.cell_count


def parse_page(page: bytes, pgno: int, usable: int) -> Optional[PageHeader]:
    """Parse a b-tree page header; None if PAGE is not a plausible b-tree page."""
    off = 100 if pgno == 1 else 0
    if len(page) < off + 8:
        return None
    kind = page[off]
    if kind not in (INDEX_INTERIOR, TABLE_INTERIOR, INDEX_LEAF, TABLE_LEAF):
        return None
    first_fb, ncells, content_start = struct.unpack_from(">HHH", page, off + 1)
    frag = page[off + 7]
    if content_start == 0:
        content_start = 65536
    interior = kind in (INDEX_INTERIOR, TABLE_INTERIOR)
    hdr = 12 if interior else 8
    right = u32(page, off + 8) if interior else None
    ptr_end = off + hdr + 2 * ncells
    if ptr_end > usable or (ncells and content_start < ptr_end) or content_start > max(usable, len(page)):
        return None
    pointers = list(struct.unpack_from(f">{ncells}H", page, off + hdr)) if ncells else []
    if any(p < ptr_end or p >= usable for p in pointers):
        return None
    if first_fb and (first_fb < ptr_end or first_fb + 4 > usable):
        first_fb = 0
    return PageHeader(pgno, kind, off, first_fb, ncells, content_start, frag, right, pointers)


def local_payload_size(payload_len: int, usable: int) -> int:
    """Bytes of a table-leaf payload stored on the page itself (rest goes to overflow pages)."""
    x = usable - 35
    if payload_len <= x:
        return payload_len
    m = ((usable - 12) * 32 // 255) - 23
    k = m + ((payload_len - m) % (usable - 4))
    return k if k <= x else m


def read_overflow(first: int, needed: int, get_page: Optional[PageGetter], usable: int,
                  max_pgno: int, stop_pages: frozenset = frozenset()) -> tuple[bytes, bool]:
    """Follow an overflow chain. STOP_PAGES are pages known to have been reused (freelist
    trunks): their link and first bytes no longer belong to the chain."""
    if not get_page:
        return b"", False
    out = bytearray()
    pg = first
    seen = set()
    while pg and len(out) < needed:
        if pg in seen or pg > max_pgno or pg in stop_pages:
            return bytes(out), False
        seen.add(pg)
        data = get_page(pg)
        if not data or len(data) < 4:
            return bytes(out), False
        # A real overflow page starts with the next page number (first byte 0 below
        # 2^24 pages). A page that parses as a b-tree page has been reused since.
        if data[0] in (INDEX_INTERIOR, TABLE_INTERIOR, INDEX_LEAF, TABLE_LEAF) and parse_page(data, pg, usable):
            return bytes(out), False
        nxt = u32(data, 0)
        out += data[4:usable][: needed - len(out)]
        pg = nxt
    return bytes(out), len(out) >= needed


@dataclass
class Cell:
    rowid: int
    payload: bytes
    payload_len: int
    offset: int
    overflow_pgno: int
    complete: bool


def parse_table_leaf_cell(page: bytes, ptr: int, usable: int, get_page: Optional[PageGetter],
                          max_pgno: int, stop_pages: frozenset = frozenset()) -> Cell:
    end = min(len(page), usable)
    plen, p = read_varint(page, ptr, end)
    rowid, p = read_varint(page, p, end)
    local = local_payload_size(plen, usable)
    if local < plen:
        body = bytes(page[p:p + local])
        if p + local + 4 > end:
            raise RecordError("overflow pointer beyond page")
        ov = u32(page, p + local)
        rest, ok = read_overflow(ov, plen - local, get_page, usable, max_pgno, stop_pages)
        return Cell(to_signed64(rowid), body + rest, plen, ptr, ov, ok and len(body) == local)
    body = bytes(page[p:p + plen])
    return Cell(to_signed64(rowid), body, plen, ptr, 0, len(body) == plen)


def iter_table_leaf_cells(page: bytes, hdr: PageHeader, usable: int, get_page: Optional[PageGetter],
                          max_pgno: int, stop_pages: frozenset = frozenset()) -> Iterator[Cell]:
    for ptr in hdr.pointers:
        try:
            yield parse_table_leaf_cell(page, ptr, usable, get_page, max_pgno, stop_pages)
        except (RecordError, struct.error, IndexError):
            continue


def interior_children(page: bytes, hdr: PageHeader) -> list:
    kids = [u32(page, ptr) for ptr in hdr.pointers if ptr + 4 <= len(page)]
    if hdr.right_child:
        kids.append(hdr.right_child)
    return kids


def walk_table_leaves(root: int, get_page: PageGetter, usable: int, max_pgno: int) -> Iterator[tuple]:
    """Yield (pgno, PageHeader, page bytes) for every leaf of the table b-tree at ROOT."""
    stack = [root]
    seen = set()
    while stack:
        pg = stack.pop()
        if not pg or pg in seen or pg > max_pgno:
            continue
        seen.add(pg)
        data = get_page(pg)
        if not data:
            continue
        hdr = parse_page(data, pg, usable)
        if hdr is None:
            continue
        if hdr.is_table_leaf:
            yield pg, hdr, data
        elif hdr.is_table_interior:
            stack.extend(reversed(interior_children(data, hdr)))


def freeblocks(page: bytes, hdr: PageHeader, usable: int) -> list:
    """(offset, size) of the freeblock chain inside a page."""
    out = []
    fb = hdr.first_freeblock
    seen = set()
    while fb and fb not in seen and fb + 4 <= usable:
        seen.add(fb)
        nxt, size = struct.unpack_from(">HH", page, fb)
        if size < 4 or fb + size > usable:
            break
        out.append((fb, size))
        if nxt and nxt <= fb:
            break
        fb = nxt
    return out


def unallocated_region(hdr: PageHeader) -> tuple[int, int]:
    """The gap between the cell pointer array and the cell content area."""
    return hdr.pointer_array_end, hdr.content_start


def freelist(header: DbHeader, get_page: PageGetter, max_pgno: int) -> tuple[list, list]:
    """(trunk pages, leaf pages) of the freelist rooted in HEADER."""
    trunks, leaves = [], []
    trunk = header.freelist_trunk
    seen = set()
    per_trunk = (header.usable - 8) // 4
    while trunk and trunk not in seen and trunk <= max_pgno:
        seen.add(trunk)
        data = get_page(trunk)
        if not data:
            break
        trunks.append(trunk)
        nxt, n = u32(data, 0), u32(data, 4)
        for i in range(min(n, per_trunk)):
            leaf = u32(data, 8 + 4 * i)
            if 0 < leaf <= max_pgno:
                leaves.append(leaf)
        trunk = nxt
    return trunks, leaves
