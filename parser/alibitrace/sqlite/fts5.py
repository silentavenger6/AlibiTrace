"""Text of deleted rows rebuilt from the postings of an SQLite FTS5 full-text index.

An FTS5 index with external content (``content='...'``) keeps its own copy of every
indexed token with its position. Deleting the source row does not remove those
postings at once: the delete adds a tombstone entry, carrying the same terms and
positions, to a new segment, and both stay in ``<name>_data`` until segments are
merged. Merged-away blocks can then survive in WAL frames and freed pages, which
the SQLite recovery engine returns as row versions of ``<name>_data``.

From the postings a row's text is rebuilt:

* trigram tokenizer: one token per character position, so the text comes back
  character for character (lower-cased unless the index is case sensitive);
* other tokenizers (unicode61, porter, ascii): the indexed words in order, without
  punctuation and case (porter: word stems).

Leaf format implemented from SQLite's fts5_index.c (``FTS5_SEGMENT_ROWID``, leaf
header and page footer, prefix-compressed terms, delta-coded doclists, poslists).
Only full-detail indexes carry positions; detail=column/none are reported and skipped.
"""

from __future__ import annotations

import re
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .record import RecordError, read_varint

PAGE_BITS = 31            # FTS5_DATA_PAGE_B
HEIGHT_DLI_BITS = 6       # FTS5_DATA_HEIGHT_B + FTS5_DATA_DLI_B
SEGID_SHIFT = PAGE_BITS + HEIGHT_DLI_BITS
MAIN_PREFIX = ord("0")    # FTS5_MAIN_PREFIX: terms of the main index (others are prefix indexes)
MAX_POSITION = 1 << 22    # sanity bound for decoded positions
GAP = "░"            # marks characters or words with no surviving posting

_USING_RE = re.compile(r"USING\s+fts5\s*\((?P<args>.*)\)\s*$", re.I | re.S)


@dataclass
class Fts5Table:
    name: str
    columns: list
    tokenizer: str               # first word of tokenize=, default unicode61
    case_sensitive: bool = False
    detail: str = "full"
    content: Optional[str] = None
    content_rowid: Optional[str] = None

    @property
    def data_table(self) -> str:
        return f"{self.name}_data"

    @property
    def per_character(self) -> bool:
        return self.tokenizer == "trigram"


@dataclass
class RowText:
    """Rebuilt text of one source row in one FTS5 index."""
    table: str
    rowid: int
    columns: dict = field(default_factory=dict)    # column name -> text (GAP where missing)
    coverage: dict = field(default_factory=dict)   # column name -> (positions found, positions spanned)
    sources: set = field(default_factory=set)      # live | wal | stale_page | freelist | freeblock
    tombstone: bool = False                        # a delete entry for this row was seen
    conflicts: dict = field(default_factory=dict)  # column name -> positions holding different tokens
                                                   # (postings of more than one version of the row)

    def complete(self, column: str) -> bool:
        found, span = self.coverage.get(column, (0, 1))
        return found == span


def _split_args(text: str) -> list:
    out, depth, quote, cur = [], 0, None, []
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in "'\"`[":
            quote = "]" if ch == "[" else ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] in "'\"`[" and v[-1] in "'\"`]":
        return v[1:-1]
    return v


def fts5_tables(conn: sqlite3.Connection) -> list:
    """FTS5 tables declared in the schema, parsed from their CREATE VIRTUAL TABLE text."""
    out = []
    try:
        rows = conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND sql LIKE '%fts5%'").fetchall()
    except sqlite3.DatabaseError:
        return out
    for name, sql in rows:
        m = _USING_RE.search(sql or "")
        if not m:
            continue
        cols, opts = [], {}
        for arg in _split_args(m.group("args")):
            if "=" in arg and not arg.split("=", 1)[0].strip().startswith(("'", '"')):
                k, v = arg.split("=", 1)
                opts[k.strip().lower()] = _unquote(v)
            else:
                cols.append(_unquote(arg.split()[0]) if arg.split() else arg)
        tok = (opts.get("tokenize") or "unicode61").split()
        tok_name = _unquote(tok[0]).lower() if tok else "unicode61"
        case = False
        if tok_name == "trigram":
            words = [_unquote(w) for w in tok[1:]]
            for i, w in enumerate(words[:-1]):
                if w.lower() == "case_sensitive":
                    case = words[i + 1] == "1"
        out.append(Fts5Table(name=name, columns=cols, tokenizer=tok_name, case_sensitive=case,
                             detail=(opts.get("detail") or "full").lower(), content=opts.get("content"),
                             content_rowid=opts.get("content_rowid")))
    return out


# -- leaf pages ---------------------------------------------------------------------------

def segment_page(block_id: int) -> Optional[tuple]:
    """(segid, pgno) of a segment leaf block; None for structure, averages, doclist-index
    and b-tree blocks."""
    if block_id is None or block_id < (1 << SEGID_SHIFT):
        return None
    if (block_id >> PAGE_BITS) & ((1 << HEIGHT_DLI_BITS) - 1):
        return None
    return block_id >> SEGID_SHIFT, block_id & ((1 << PAGE_BITS) - 1)


class _Carry:
    """Doclist state carried from one leaf page to the next of the same segment."""
    __slots__ = ("term", "rowid", "remaining", "col", "pos", "bdel")

    def __init__(self):
        self.term: Optional[bytes] = None
        self.rowid: Optional[int] = None
        self.remaining = 0
        self.col = 0
        self.pos = 0
        self.bdel = 0


def _poslist(buf, i: int, end: int, col: int, pos: int, out: list) -> tuple:
    while i < end:
        v, i = read_varint(buf, i, end)
        if v == 1:
            col, i = read_varint(buf, i, end)
            pos = 0
            continue
        pos += v - 2
        if pos < 0 or pos > MAX_POSITION:
            raise RecordError("implausible position")
        out.append((col, pos))
    return col, pos


def parse_leaf(blob: bytes, carry: Optional[_Carry] = None) -> Iterable:
    """Yield (term, rowid, bdel, [(col, pos), ...]) postings on one leaf page.

    CARRY, from the previous page of the same segment, lets a doclist or poslist that
    began there continue here; without it such leading data is skipped. CARRY is
    updated in place for the next page."""
    if len(blob) < 4:
        raise RecordError("short leaf")
    first_rowid = int.from_bytes(blob[0:2], "big")
    szleaf = int.from_bytes(blob[2:4], "big")
    if not 4 <= szleaf <= len(blob) or (first_rowid and not 4 <= first_rowid < szleaf):
        raise RecordError("bad leaf header")
    offs, i, acc = [], szleaf, 0
    while i < len(blob):
        d, i = read_varint(blob, i)
        acc += d
        offs.append(acc)
    if any(not 4 <= o < szleaf for o in offs) or offs != sorted(set(offs)):
        raise RecordError("bad page footer")
    c = carry if carry is not None else _Carry()
    head_end = offs[0] if offs else szleaf

    # 1. the rest of a poslist cut at the previous page boundary
    i = 4
    lead_end = first_rowid or head_end
    if c.remaining and c.term is not None:
        stop = min(lead_end, i + c.remaining)
        pts: list = []
        c.col, c.pos = _poslist(blob, i, stop, c.col, c.pos, pts)
        c.remaining -= stop - i
        if pts:
            yield c.term, c.rowid, c.bdel, pts
    c.remaining = 0

    def doclist(term: bytes, i: int, end: int, rowid: Optional[int]):
        first = True
        while i < end:
            r, i = read_varint(blob, i, end)
            rowid = r if (first or rowid is None) else rowid + r
            first = False
            hdr, i = read_varint(blob, i, end)
            size, bdel = hdr >> 1, hdr & 1
            stop = min(end, i + size)
            pts: list = []
            col, pos = _poslist(blob, i, stop, 0, 0, pts)
            yield term, rowid, bdel, pts
            if i + size > end:     # continues on the next page
                c.term, c.rowid, c.remaining, c.col, c.pos, c.bdel = term, rowid, i + size - end, col, pos, bdel
            i += size
        c.term, c.rowid = term, rowid

    # 2. more rows of the previous page's last term, first rowid stored absolute
    if first_rowid:
        if c.term is not None:
            yield from doclist(c.term, first_rowid, head_end, None)
    # 3. terms that start on this page
    term = b""
    for n, o in enumerate(offs):
        end = offs[n + 1] if n + 1 < len(offs) else szleaf
        i = o
        if n == 0:
            ln, i = read_varint(blob, i, end)
            term = bytes(blob[i:i + ln])
        else:
            pre, i = read_varint(blob, i, end)
            ln, i = read_varint(blob, i, end)
            if pre > len(term):
                raise RecordError("bad prefix")
            term = term[:pre] + bytes(blob[i:i + ln])
        i += ln
        if i > end:
            raise RecordError("term overruns page")
        yield from doclist(term, i, end, None)


# -- collection ---------------------------------------------------------------------------

def _decode_token(term: bytes) -> Optional[str]:
    if not term or term[0] != MAIN_PREFIX:
        return None
    try:
        return term[1:].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _shape(tokens: list) -> Optional[str]:
    """'trigram' or 'words' from the tokens on one carved page; None when unsure."""
    if len(tokens) < 4:
        return None
    three = sum(1 for t in tokens if len(t) == 3)
    if three == len(tokens):
        return "trigram"
    return "words" if three < len(tokens) * 0.8 else None


class Fts5Recovery:
    """Postings of the wanted ROWIDS from every surviving copy of the FTS5 index blocks."""

    def __init__(self, tables: list, rowids):
        self.tables = {t.name: t for t in tables if t.detail == "full"}
        self.rowids = rowids
        self.postings: dict = defaultdict(lambda: defaultdict(set))   # table -> rowid -> {(col, pos, token)}
        self.tombstones: dict = defaultdict(set)
        self.sources: dict = defaultdict(lambda: defaultdict(set))
        self.stats = {"indexes": {t.name: {"tokenizer": t.tokenizer, "detail": t.detail} for t in tables},
                      "live_pages": 0, "recovered_pages": 0, "unparsed_pages": 0, "unassigned_pages": 0}
        self._seen: set = set()

    def _take(self, table: str, entries: Iterable, source: str) -> None:
        for term, rowid, bdel, pts in entries:
            if rowid not in self.rowids:
                continue
            tok = _decode_token(term)
            if tok is None:
                continue
            bucket = self.postings[table][rowid]
            for col, pos in pts:
                bucket.add((col, pos, tok))
            if bdel:
                self.tombstones[table].add(rowid)
            if pts:
                self.sources[table][rowid].add(source)

    def add_live(self, conn: sqlite3.Connection) -> None:
        for name in self.tables:
            try:
                rows = conn.execute(f'SELECT id, block FROM "{name}_data"').fetchall()
            except sqlite3.DatabaseError:
                continue
            pages = sorted((sp, bytes(b)) for i, b in rows if isinstance(b, (bytes, bytearray))
                           and (sp := segment_page(i)) is not None)
            carry, last = None, None
            for (segid, pgno), blob in pages:
                if last is None or last != (segid, pgno - 1):
                    carry = _Carry()
                last = (segid, pgno)
                self._seen.add(blob)
                try:
                    self._take(name, list(parse_leaf(blob, carry)), "live")
                    self.stats["live_pages"] += 1
                except (RecordError, IndexError):
                    carry = None
                    last = None
                    self.stats["unparsed_pages"] += 1

    def add_versions(self, versions: Iterable) -> None:
        """Row versions of ``<name>_data`` from the SQLite recovery engine. Pages are
        decoded on their own; each is assigned by the shape of its terms, because
        carved rows of identically declared _data tables cannot be told apart by schema."""
        by_shape: dict = {}
        for name, t in self.tables.items():
            by_shape.setdefault("trigram" if t.per_character else "words", []).append(name)
        for v in versions:
            name = v.table[:-5] if v.table.endswith("_data") else None
            blob = v.values.get("block") if isinstance(v.values, dict) else None
            if name not in self.tables or not isinstance(blob, (bytes, bytearray)):
                continue
            if segment_page(v.rowid) is None and v.rowid is not None:
                continue
            blob = bytes(blob)
            if blob in self._seen:
                continue
            self._seen.add(blob)
            try:
                entries = list(parse_leaf(blob))
            except (RecordError, IndexError):
                self.stats["unparsed_pages"] += 1
                continue
            shape = _shape([t for e in entries if (t := _decode_token(e[0])) is not None])
            targets = by_shape.get(shape, [])
            if len(targets) != 1:
                self.stats["unassigned_pages"] += 1
                continue
            self.stats["recovered_pages"] += 1
            self._take(targets[0], entries, v.source)

    def rebuild(self) -> dict:
        """{rowid: {table: RowText}} for every wanted row with surviving postings."""
        out: dict = defaultdict(dict)
        for name, rows in self.postings.items():
            t = self.tables[name]
            for rowid, posts in rows.items():
                rt = RowText(table=name, rowid=rowid, sources=set(self.sources[name][rowid]),
                             tombstone=rowid in self.tombstones[name])
                for ci, cname in enumerate(t.columns):
                    items = [(p, tok) for c, p, tok in posts if c == ci]
                    if not items:
                        continue
                    conflicts = 0
                    if t.per_character:
                        chars: dict = {}
                        for p, tok in sorted(items):
                            for k, ch in enumerate(tok):
                                if chars.setdefault(p + k, ch) != ch:
                                    conflicts += 1
                        span = max(chars) + 1
                        text = "".join(chars.get(k, GAP) for k in range(span))
                        found = len(chars)
                    else:
                        words: dict = {}
                        for p, tok in sorted(items):
                            if words.setdefault(p, tok) != tok:
                                conflicts += 1
                        span = max(words) + 1
                        text = " ".join(words.get(k, GAP) for k in range(span))
                        found = len(words)
                    rt.columns[cname] = text
                    rt.coverage[cname] = (found, span)
                    if conflicts:
                        rt.conflicts[cname] = conflicts
                if rt.columns:
                    out[rowid][name] = rt
        return dict(out)


class RowidFilter:
    """Row ids 1..TOP that are not in LIVE, as a container (the range is not materialised)."""

    def __init__(self, top: int, live: set):
        self.top, self.live = top, live

    def __contains__(self, rowid) -> bool:
        return isinstance(rowid, int) and 0 < rowid <= self.top and rowid not in self.live

    def __bool__(self) -> bool:
        return self.top > len(self.live)


def recover_fts5_text(conn: sqlite3.Connection, tables: list, rowids, versions: Iterable = ()) -> tuple:
    """Rebuild the text of ROWIDS (any container of ints) from the live index of each FTS5
    table in TABLES and from recovered ``_data`` row VERSIONS.
    Returns ({rowid: {table: RowText}}, stats)."""
    rec = Fts5Recovery(tables, rowids)
    if not rec.tables or not rowids:
        return {}, rec.stats
    rec.add_live(conn)
    rec.add_versions(versions)
    rows = rec.rebuild()
    rec.stats["rows_rebuilt"] = len(rows)
    return rows, rec.stats


def data_table_specs(tables: list) -> dict:
    """Recovery-engine table specs ({name: (min_columns, validator)}) for the _data tables."""
    def ok(r: dict) -> bool:
        b = r.get("block")
        return isinstance(b, (bytes, bytearray)) and plausible_leaf(bytes(b))
    return {t.data_table: (2, ok) for t in tables if t.detail == "full"}


def plausible_leaf(blob: bytes) -> bool:
    """Header and page footer of an FTS5 leaf are consistent (cheap; doclists not decoded)."""
    if len(blob) < 8:
        return False
    first_rowid = int.from_bytes(blob[0:2], "big")
    szleaf = int.from_bytes(blob[2:4], "big")
    if not 4 < szleaf <= len(blob) or (first_rowid and not 4 <= first_rowid < szleaf):
        return False
    i, acc, prev = szleaf, 0, -1
    try:
        while i < len(blob):
            d, i = read_varint(blob, i)
            acc += d
            if not 4 <= acc < szleaf or acc <= prev:
                return False
            prev = acc
    except RecordError:
        return False
    return bool(first_rowid) or prev >= 4
