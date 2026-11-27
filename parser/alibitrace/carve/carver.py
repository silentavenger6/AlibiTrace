"""Stream a raw image (swap file/partition, unallocated space) and carve agent artifacts.

What survives in these areas is page-sized fragments of memory or of deleted
files. The detectors look for things a Hermes run leaves behind:

* Hermes log lines with their [session_id] tag (deleted or rotated logs)
* .hermes_history blocks (deleted CLI prompt history)
* chat-completion JSON, as sent to the model backend on every API call
  (each request carries the whole conversation so far)
* tool-call JSON (function name and arguments)
* rows of the state.db messages table: the record body starts with
  "<session_id><role>", so the record header is searched for backwards from that anchor

Every hit becomes a record whose provenance names the image. Hits identical to
data already parsed from intact or recovered sources are counted, not repeated.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
from datetime import datetime
from typing import Optional

from .. import progress
from ..apps import hermes_formats as fmt
from ..context import ParseContext
from ..schema import Record
from ..sqlite.record import RecordError, TableSignature, decode_record, read_varint
from ..sqlite.recover import infer_rowid
from ..timeutil import epoch_to_iso, iso

CHUNK = 16 << 20
OVERLAP = 256 << 10
MAX_HITS_PER_KIND = 50000

SID = rb"\d{8}_\d{6}_[0-9a-f]{6,8}"
LOG_RE = re.compile(
    rb"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(\d{3}) (INFO|WARNING|ERROR|DEBUG|CRITICAL) \[(" + SID +
    rb")\] ([\w.\-]{1,80}): ([^\x00\r\n]{1,4000})"
)
HISTORY_RE = re.compile(rb"# (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{1,6})\n((?:\+[^\x00\n]{0,8000}\n){1,200})")
CHAT_RE = re.compile(
    rb'\{\s*"role"\s*:\s*"(user|assistant|tool|system)"\s*,\s*"content"\s*:\s*"((?:[^"\\\x00]|\\.){1,100000})"'
)
TOOL_RE = re.compile(
    rb'"function"\s*:\s*\{\s*"name"\s*:\s*"([\w.\-:]{1,80})"\s*,\s*"arguments"\s*:\s*"((?:[^"\\\x00]|\\.){0,20000})"'
)
ROW_ANCHOR_RE = re.compile(rb"(" + SID + rb")(user|assistant|tool|session_meta)")

# Patterns that start with \d are tried at every byte (~50 MiB/s). These literal-led
# prefilters find candidates at ~1.5 GiB/s; the fixed-width prefix is then checked in place.
LOG_FAST_RE = re.compile(rb" (?:INFO|WARNING|ERROR|DEBUG|CRITICAL) \[" + SID + rb"\] ")
LOG_TS_WIDTH = len(b"2026-10-18 20:12:01,070")
ROW_FAST_RE = re.compile(rb"_\d{6}_[0-9a-f]{6,8}(?:user|assistant|tool|session_meta)")
SID_DATE_WIDTH = 8


def _log_matches(w: bytes):
    for m in LOG_FAST_RE.finditer(w):
        full = LOG_RE.match(w, max(0, m.start() - LOG_TS_WIDTH))
        if full:
            yield full


def _row_anchors(w: bytes):
    for m in ROW_FAST_RE.finditer(w):
        full = ROW_ANCHOR_RE.match(w, max(0, m.start() - SID_DATE_WIDTH))
        if full:
            yield full

# Hermes messages columns (state.db schema_version 31), used when no live schema is available.
DEFAULT_MESSAGE_COLUMNS = (
    "id", "session_id", "role", "content", "tool_call_id", "tool_calls", "tool_name", "effect_disposition",
    "timestamp", "token_count", "finish_reason", "reasoning", "reasoning_content", "reasoning_details",
    "codex_reasoning_items", "codex_message_items", "platform_message_id", "observed", "_compressed_summary",
    "active", "compacted", "api_content", "display_kind", "display_metadata", "display_identity",
    "display_order", "message_uid", "absorbed_message_uids", "tool_call_uids", "tool_call_uid",
)
_AFFINITY = {"id": "INTEGER", "timestamp": "REAL", "token_count": "INTEGER", "observed": "INTEGER",
             "_compressed_summary": "INTEGER", "active": "INTEGER", "compacted": "INTEGER",
             "display_identity": "BLOB", "display_order": "INTEGER"}


def default_message_signature() -> TableSignature:
    from ..apps.hermes import _messages_ok
    cols = list(DEFAULT_MESSAGE_COLUMNS)
    return TableSignature(name="messages", columns=cols, affinities=[_AFFINITY.get(c, "TEXT") for c in cols],
                          ipk_index=0, defaults=[None] * len(cols), min_columns=9, validator=_messages_ok)


def _json_string(raw: bytes) -> Optional[str]:
    try:
        return json.loads(b'"' + raw + b'"')
    except ValueError:
        return None


def _norm(text: Optional[str]) -> str:
    return " ".join((text or "").split())


class Carver:
    def __init__(self, ctx: ParseContext, existing: list, signature: Optional[TableSignature] = None):
        self.ctx = ctx
        self.sig = signature or default_message_signature()
        self.seen_logs = {(r.timestamp_utc, r.session_id, (r.content or "")[:200]) for r in existing
                          if r.artifact_type == "log_event"}
        self.seen_history = {(r.timestamp_utc, _norm(r.content)) for r in existing if r.artifact_type == "prompt_history"}
        self.seen_messages = {(r.role, _norm(r.content)) for r in existing
                              if r.artifact_type == "message" and r.content}
        self.seen_results = {_norm(r.tool_result) for r in existing if r.artifact_type == "tool_result" and r.tool_result}
        self.seen_args = {(r.tool_name, _norm(r.tool_args)) for r in existing if r.artifact_type == "tool_call"}

    def carve(self, path: str, display: str, provenance: str, on_read=None) -> tuple[list, dict]:
        stats = {"file": display, "provenance": provenance, "bytes": 0, "hits": {}, "duplicates": 0,
                 "new_records": 0}
        records: list = []
        sha = hashlib.sha256()
        opener = gzip.open if path.endswith(".gz") else open
        tz = self.ctx.local_tz()
        base = 0
        tail = b""
        with opener(path, "rb") as fh:
            first = True
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                sha.update(chunk)
                if first:
                    stats["swap_signature"] = chunk[4086:4096] in (b"SWAPSPACE2", b"SWAP-SPACE")
                    first = False
                window = tail + chunk
                window_start = base - len(tail)
                last = len(chunk) < CHUNK
                limit = len(window) if last else len(window) - OVERLAP
                self._scan(window, window_start, limit, display, provenance, tz, records, stats)
                stats["bytes"] += len(chunk)
                base += len(chunk)
                tail = window[-OVERLAP:] if not last else b""
                if on_read:
                    # position in the file as stored, so a compressed image is measured too
                    on_read(getattr(fh, "fileobj", fh).tell())
                if last:
                    break
        stats["sha256"] = sha.hexdigest()
        for r in records:
            r.source_sha256 = stats["sha256"]
        stats["new_records"] = len(records)
        return records, stats

    def _count(self, stats: dict, kind: str) -> bool:
        n = stats["hits"].get(kind, 0)
        stats["hits"][kind] = n + 1
        return n < MAX_HITS_PER_KIND

    def _base(self, provenance: str, display: str, offset: int, artifact_type: str, **kw) -> Record:
        r = self.ctx.record("hermes", artifact_type, provenance=provenance, source_file=display,
                            source_offset=offset, **kw)
        return r

    def _scan(self, w: bytes, w0: int, limit: int, display: str, prov: str, tz, out: list, stats: dict) -> None:
        red = self.ctx.redactor
        for m in _log_matches(w):
            if m.start() >= limit:
                break
            if not self._count(stats, "log_line"):
                break
            line = m.group(0).decode("utf-8", errors="replace")
            ev = fmt.parse_log_line(line)
            if ev is None:
                continue
            ts = iso(tz.to_utc(ev["dt"]))
            content = red.text(ev["msg"])
            key = (ts, ev["sid"], content[:200])
            if key in self.seen_logs:
                stats["duplicates"] += 1
                continue
            self.seen_logs.add(key)
            extra = {"level": ev["level"], "logger": ev["logger"], "log_kind": ev["kind"], **ev["fields"]}
            r = self._base(prov, display, w0 + m.start(), "log_event", session_id=ev["sid"], timestamp_utc=ts,
                           timestamp_origin=f"carved log line, local time ({tz.description})", content=content,
                           extra=extra)
            if ev["kind"] == "turn_start":
                r.extra["preview"] = red.text(ev["fields"].get("preview"))
                r.channel = ev["fields"].get("platform")
            elif ev["kind"] == "tool":
                r.tool_name = ev["fields"].get("tool")
                r.tool_status = ev["fields"].get("status")
            out.append(r)

        for m in HISTORY_RE.finditer(w):
            if m.start() >= limit or not self._count(stats, "history_entry"):
                break
            dt = fmt.parse_history_timestamp(m.group(1).decode())
            text = "\n".join(l[1:] for l in m.group(2).decode("utf-8", "replace").splitlines())
            ts = iso(tz.to_utc(dt)) if dt else None
            key = (ts, _norm(red.text(text)))
            if key in self.seen_history:
                stats["duplicates"] += 1
                continue
            self.seen_history.add(key)
            out.append(self._base(prov, display, w0 + m.start(), "prompt_history", role="user", channel="cli",
                                  content=red.text(text), timestamp_utc=ts,
                                  timestamp_origin=f"carved .hermes_history entry, local time ({tz.description})"))

        for m in CHAT_RE.finditer(w):
            if m.start() >= limit or not self._count(stats, "chat_json"):
                break
            text = _json_string(m.group(2))
            if not text or len(text.strip()) < 2:
                continue
            role = m.group(1).decode()
            if role == "system":
                continue
            text = red.text(text)
            key = (role, _norm(text))
            if key in self.seen_messages or (role == "tool" and _norm(text) in self.seen_results):
                stats["duplicates"] += 1
                continue
            self.seen_messages.add(key)
            if role == "tool":
                out.append(self._base(prov, display, w0 + m.start(), "tool_result", role="tool", tool_result=text,
                                      notes="carved chat-completion JSON (request to the model backend)"))
            else:
                out.append(self._base(prov, display, w0 + m.start(), "message", role=role, content=text,
                                      notes="carved chat-completion JSON (request to the model backend); "
                                            "no session id or time in the fragment"))

        for m in TOOL_RE.finditer(w):
            if m.start() >= limit or not self._count(stats, "tool_call_json"):
                break
            name = m.group(1).decode()
            args = _json_string(m.group(2))
            if args is None:
                continue
            args = red.text(args)
            key = (name, _norm(args))
            if key in self.seen_args:
                stats["duplicates"] += 1
                continue
            self.seen_args.add(key)
            out.append(self._base(prov, display, w0 + m.start(), "tool_call", role="assistant", tool_name=name,
                                  tool_args=args, notes="carved tool-call JSON; no session id or time in the fragment"))

        for m in _row_anchors(w):
            if m.start() >= limit or not self._count(stats, "sqlite_row_anchor"):
                break
            row = self._row_at(w, m.start())
            if row is None:
                continue
            values, start, rowid, complete = row
            content = red.text(values.get("content"))
            role = values.get("role")
            if role == "tool":
                key_hit = _norm(content) in self.seen_results
            else:
                key_hit = (role, _norm(content)) in self.seen_messages
            if key_hit or not content:
                stats["duplicates"] += 1
                continue
            if role == "tool":
                self.seen_results.add(_norm(content))
            else:
                self.seen_messages.add((role, _norm(content)))
            stats["hits"]["sqlite_row"] = stats["hits"].get("sqlite_row", 0) + 1
            kw = dict(session_id=values.get("session_id"), sequence=rowid, sqlite_table="messages", sqlite_rowid=rowid,
                      timestamp_utc=epoch_to_iso(values.get("timestamp")),
                      timestamp_origin="carved messages row (timestamp column)", content_truncated=not complete,
                      notes="carved state.db messages row" + ("" if complete else " (partial)"))
            if role == "tool":
                out.append(self._base(prov, display, w0 + start, "tool_result", role="tool",
                                      tool_name=values.get("tool_name"), tool_call_id=values.get("tool_call_id"),
                                      tool_result=content, **kw))
            else:
                out.append(self._base(prov, display, w0 + start, "message", role=role, content=content, **kw))
                calls = None
                try:
                    calls = json.loads(values.get("tool_calls") or "null")
                except ValueError:
                    pass
                for idx, call in enumerate(calls if isinstance(calls, list) else []):
                    fn = (call or {}).get("function") or {}
                    out.append(self._base(prov, display, w0 + start, "tool_call", role="assistant",
                                          tool_name=fn.get("name"), tool_call_id=(call or {}).get("id"),
                                          tool_args=red.text(fn.get("arguments")),
                                          extra={"message_rowid": rowid, "call_index": idx, "locator": f"call{idx}"},
                                          **kw))

    def _row_at(self, w: bytes, body_start: int):
        """Find the record header that ends where a messages row body begins."""
        sig = self.sig
        for st in range(body_start - 1, max(0, body_start - 400) - 1, -1):
            try:
                hdr_len, p = read_varint(w, st, body_start)
            except RecordError:
                continue
            if st + hdr_len != body_start or hdr_len < 3:
                continue
            types = []
            try:
                while p < body_start:
                    t, p = read_varint(w, p, body_start)
                    types.append(t)
            except RecordError:
                continue
            if p != body_start or not sig.matches_types(types):
                continue
            try:
                rec = decode_record(w[st:st + 1_000_000], "utf-8")
            except RecordError:
                continue
            rowid = infer_rowid(w, st, rec.length)
            if not sig.accepts(rec, rowid):
                continue
            return sig.to_row(rec, rowid), st, rowid, rec.complete
        return None


def discover_images(ctx: ParseContext) -> list:
    """Swap images inside a UAC collection: (local path, display name)."""
    src = ctx.source
    out = []
    for original in ("/swap.img", "/swapfile"):
        if src.isfile(original):
            out.append((src.local_path(original), src.display_path(original)))
    for rel in src.collection_files("alibitrace/swap/"):
        name = rel.rsplit("/", 1)[-1]
        if name.startswith("swap_partition_"):
            out.append((src.collection_local(rel), rel))
    return out


def carve_all(ctx: ParseContext, records: list, swap: list, unallocated: list) -> list:
    """Carve every image; returns new records and stores statistics in the summary."""
    carver = Carver(ctx, records, ctx.signatures.get("hermes.messages"))
    images = [(p, d, "carved_swap") for p, d in discover_images(ctx)]
    images += [(p, os.path.basename(p), "carved_swap") for p in swap]
    images += [(p, os.path.basename(p), "carved_unallocated") for p in unallocated]
    new = []
    ctx.summary.setdefault("carving", [])
    sizes = [os.path.getsize(p) for p, _, _ in images]
    done = 0
    for (path, display, prov), size in zip(images, sizes):
        started = datetime.now()
        found, stats = carver.carve(path, display, prov,
                                    on_read=lambda pos, done=done: progress.step(done + pos, sum(sizes)))
        done += size
        stats["seconds"] = round((datetime.now() - started).total_seconds(), 1)
        ctx.summary["carving"].append(stats)
        new += found
    return new
