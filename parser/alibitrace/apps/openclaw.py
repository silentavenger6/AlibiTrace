"""Conservative OpenClaw session parsing; evidence is data, never runtime input.

Schema basis: openclaw/openclaw v2026.10.6, commit
fe06181dc5ecc01cf8904abbfc26925925efefbc, src/state/openclaw-agent-schema.sql.
Only current SQLite rows and legacy JSONL are interpreted. Archived JSONL is
retained separately and never joined to a current database by matching IDs.
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
import json
import os
import posixpath
import sqlite3

from .registry import Discovery
from .ollama import clean, read_bounded, text, where
from ..timeutil import epoch_to_iso, iso_from_aware_string

SOURCE_COMMIT = "fe06181dc5ecc01cf8904abbfc26925925efefbc"
MAX_FILE = 32 * 1024 * 1024
MAX_DATABASE = 256 * 1024 * 1024
MAX_EVENT = 4 * 1024 * 1024
MAX_ROWS = 100_000


def key(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]


def identity(value):
    return isinstance(value, str) and 0 < len(value) <= 2048


def timestamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return epoch_to_iso(value)
    return iso_from_aware_string(value) if isinstance(value, str) else None


def split_content(content):
    """A message's content as (text, thinking, block types).

    OpenClaw stores content either as a string or as a list of typed blocks:
    {"type": "text", "text": ...}, {"type": "thinking", "thinking": ...} and
    {"type": "toolCall", ...}. Text blocks are joined, thinking is kept apart,
    tool calls become their own records, and any other block stays visible as
    JSON so nothing is silently dropped."""
    if not isinstance(content, list):
        return content, None, None
    texts, thoughts, other, kinds = [], [], [], []
    for block in content:
        kind = block.get("type") if isinstance(block, dict) else type(block).__name__
        kinds.append(kind if isinstance(kind, str) else "unknown")
        if isinstance(block, str):
            texts.append(block)
        elif not isinstance(block, dict):
            other.append(block)
        elif kind == "text" and isinstance(block.get("text"), str):
            texts.append(block["text"])
        elif kind in ("thinking", "reasoning") and isinstance(block.get("thinking", block.get("text")), str):
            thoughts.append(block.get("thinking", block.get("text")))
        elif kind == "toolCall":
            continue
        elif kind == "image":
            texts.append(f"[image{': ' + block['mimeType'] if isinstance(block.get('mimeType'), str) else ''}]")
        else:
            other.append(block)
    if other:
        texts.append(json.dumps(other, ensure_ascii=False, default=str))
    body = "\n\n".join(t for t in texts if t) or None
    return body, "\n\n".join(t for t in thoughts if t) or None, kinds


def label(ctx, *sources):
    """Human session title; the full native row stays in extra.native_session."""
    for source in sources:
        if isinstance(source, dict):
            for name in ("label", "display_name", "displayName", "title"):
                if isinstance(source.get(name), str) and source[name].strip():
                    return text(ctx, source[name].strip())[0]
    return None


def discover(ctx):
    if hasattr(ctx, "_openclaw_discovery"):
        return ctx._openclaw_discovery
    src = ctx.source
    roots = list(ctx.openclaw_homes)
    for home in src.home_dirs():
        roots += [posixpath.join(home, n) for n in src.listdir(home)
                  if n == ".openclaw" or n.startswith(".openclaw-")]
    roots = sorted({p for p in roots if src.isdir(p)})
    paths, databases = set(), []
    for root in roots:
        # Inventory only scoped artifacts. No credentials, browser profiles,
        # dependencies, media, or arbitrary configured workspace traversal.
        for name in ("openclaw.json", "openclaw.json5"):
            if src.isfile(root + "/" + name):
                paths.add(root + "/" + name)
        for db in [root + "/state/openclaw.sqlite"] + [
                root + "/agents/" + agent + "/agent/openclaw-agent.sqlite"
                for agent in src.listdir(root + "/agents")]:
            if any(src.isfile(db + suffix) for suffix in ("", "-wal", "-shm", "-journal")):
                databases.append(db)
            for suffix in ("", "-wal", "-shm", "-journal"):
                if src.isfile(db + suffix):
                    paths.add(db + suffix)
        for agent in src.listdir(root + "/agents"):
            for path in src.walk(root + "/agents/" + agent + "/sessions"):
                name = posixpath.basename(path)
                if name == "sessions.json" or ".jsonl" in name:
                    paths.add(path)
        paths.update(src.walk(root + "/logs"))
    result = Discovery(sorted(paths), sorted(databases), roots)
    ctx._openclaw_discovery = result
    return result


class Parser:
    def __init__(self, ctx, path, agent, surface):
        self.ctx, self.path, self.agent, self.surface = ctx, path, agent, surface
        self.store = key(path)
        self.records = []
        self.location = where(ctx, path)

    def emit(self, kind, native_session=None, extra=None, **fields):
        scope = key(self.path + "\0" + native_session) if identity(native_session) else None
        details = {"agent_id": self.agent, "store_id": self.store,
                   "surface": self.surface, "native_session_id": native_session,
                   "history_status": "legacy_or_archive" if self.surface == "jsonl" else "stored",
                   **(extra or {})}
        r = self.ctx.record("openclaw", kind, session_id=scope,
                            extra=clean(self.ctx, details), **self.location, **fields)
        self.records.append(r)
        return r

    def event(self, event, session, sequence, locator):
        if not isinstance(event, dict):
            raise ValueError("event must be an object")
        native_id, parent = event.get("id"), event.get("parentId")
        details = {"native_event_id": native_id if identity(native_id) else None,
                   "native_parent_id": parent if identity(parent) else None,
                   "event_type": event.get("type"), **locator}
        common = {"sequence": sequence, "timestamp_utc": timestamp(event.get("timestamp")),
                  "timestamp_origin": "native event timestamp", **locator.get("fields", {})}
        details.pop("fields", None)
        message = event.get("message")
        if event.get("type") == "message" and isinstance(message, dict):
            role = message.get("role")
            content = message.get("content")
            body, thinking, kinds = split_content(content)
            content_text, truncated = text(self.ctx, clean(self.ctx, body))
            blocks = {}
            if kinds is not None:
                blocks["content_blocks"] = kinds
            if thinking:
                blocks["reasoning"], blocks["reasoning_truncated"] = text(self.ctx, clean(self.ctx, thinking))
            r = self.emit("tool_result" if role in ("toolResult", "tool") else "message", session,
                          extra={**details, **blocks, "content_origin": "tool_output" if role in ("toolResult", "tool")
                                 else "user_input" if role == "user" else "application_message"},
                          role=role if isinstance(role, str) else None, content=content_text,
                          content_truncated=truncated, model=message.get("model") if isinstance(message.get("model"), str) else None,
                          **common)
            if r.artifact_type == "tool_result":
                r.tool_call_id = message.get("toolCallId") if identity(message.get("toolCallId")) else None
                r.tool_name = message.get("toolName") if isinstance(message.get("toolName"), str) else None
                r.tool_result = content_text
                r.trigger_is_external_content = True
                r.attribution = "unattributed"
                r.extra["execution_status"] = "claimed_by_application"
            if isinstance(content, list):
                for index, block in enumerate(content):
                    if not isinstance(block, dict) or block.get("type") != "toolCall":
                        continue
                    args, cut = text(self.ctx, clean(self.ctx, block.get("arguments")))
                    self.emit("tool_call", session, extra={**details, "block_index": index,
                              "locator": f"{sequence}:tool:{index}", "execution_status": "claimed_by_application"},
                              role="assistant", tool_name=block.get("name") if isinstance(block.get("name"), str) else None,
                              tool_call_id=block.get("id") if identity(block.get("id")) else None,
                              tool_args=args, content_truncated=cut, attribution="unattributed", **common)
        else:
            value, cut = text(self.ctx, clean(self.ctx, event))
            self.emit("log_event", session, extra=details, content=value,
                      content_truncated=cut, **common)

    def jsonl(self):
        data = read_bounded(self.ctx, self.path, MAX_FILE)
        session = None
        offset = 0
        for seq, line in enumerate(data.splitlines(keepends=True)):
            if seq >= MAX_ROWS:
                self.ctx.warn(f"{self.path}: JSONL row limit reached")
                break
            try:
                if len(line) > MAX_EVENT:
                    raise ValueError("oversized event")
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("event must be an object")
                if event.get("type") == "session":
                    session = event.get("id") if identity(event.get("id")) else None
                    self.emit("session", session, content=label(self.ctx, event),
                              extra={"native_session": event},
                              source_offset=offset, sequence=seq,
                              timestamp_utc=timestamp(event.get("timestamp")), timestamp_origin="native session header")
                else:
                    self.event(event, session, seq, {"fields": {"source_offset": offset}})
            except (ValueError, TypeError, RecursionError):
                self.ctx.warn(f"{self.path}: unsupported/malformed JSONL event at byte {offset}")
            offset += len(line)

    def rows(self, conn, table, required):
        obj = conn.execute("SELECT type FROM sqlite_master WHERE name=?", (table,)).fetchone()
        columns = {r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')} if obj and obj[0] == "table" else set()
        if not required <= columns:
            self.ctx.warn(f"{self.path}: unsupported/missing {table} layout")
            return
        for index, row in enumerate(conn.execute(f'SELECT rowid AS _rowid, * FROM "{table}" ORDER BY rowid')):
            if index >= MAX_ROWS:
                self.ctx.warn(f"{self.path}: {table} row limit reached")
                break
            yield dict(row)

    def database(self):
        work = self.ctx.subdir("openclaw", self.store)
        copy = os.path.join(work, "agent.sqlite")
        for suffix in ("", "-wal", "-shm", "-journal"):
            if os.path.lexists(copy + suffix):
                os.unlink(copy + suffix)
        for suffix in ("", "-wal"):
            path = self.path + suffix
            if self.ctx.source.isfile(path):
                data = read_bounded(self.ctx, path, MAX_DATABASE)
                with open(copy + suffix, "wb") as fh:
                    fh.write(data)
        if self.ctx.source.isfile(self.path + "-journal"):
            self.ctx.warn(f"{self.path}: rollback journal inventoried; replay unsupported")
        if self.ctx.source.isfile(self.path + "-wal"):
            self.location = {**self.location}
            self.wal = {"path": self.path + "-wal", "sha256": self.ctx.source.sha256(self.path + "-wal")}
        else:
            self.wal = None
        conn = sqlite3.connect(copy)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA query_only=ON")
            budget = [0]
            def progress():
                budget[0] += 1
                return int(budget[0] > 100_000)
            conn.set_progress_handler(progress, 1000)
            nodes = {}
            for row in self.rows(conn, "session_nodes", {"session_key", "current_session_id", "entry_json"}):
                try:
                    row["entry_json"] = json.loads(row["entry_json"])
                except (ValueError, TypeError, RecursionError):
                    row["entry_json"] = None
                    self.ctx.warn(f"{self.path}: malformed session node metadata omitted")
                nodes[row["session_key"]] = row
            for row in self.rows(conn, "session_windows", {"session_id", "session_key"}):
                node = nodes.get(row["session_key"])
                self.emit("session", row["session_id"],
                          content=label(self.ctx, row, node, (node or {}).get("entry_json")),
                          timestamp_utc=timestamp(row.get("created_at")), timestamp_origin="session_windows.created_at",
                          sqlite_table="session_windows", sqlite_rowid=row["_rowid"],
                          extra={"native_session_key": row["session_key"], "committed_wal": self.wal,
                                 "native_session": {"window": row, "node": node}})
            for row in self.rows(conn, "transcript_events", {"session_id", "seq", "event_json"}):
                locator = {"committed_wal": self.wal, "fields": {"sqlite_table": "transcript_events", "sqlite_rowid": row["_rowid"]}}
                try:
                    value = row["event_json"]
                    if not isinstance(row["seq"], int):
                        raise ValueError("noninteger sequence")
                    if not isinstance(value, str) or len(value.encode("utf-8")) > MAX_EVENT:
                        raise ValueError("compressed or oversized payload")
                    self.event(json.loads(value), row["session_id"], row["seq"], locator)
                except (ValueError, TypeError, RecursionError):
                    self.ctx.warn(f"{self.path}: transcript seq {row['seq']} payload unsupported/malformed (compressed payloads require future decoding)")
                    self.emit("log_event", row["session_id"], sequence=row["seq"] if isinstance(row["seq"], int) else None,
                              sqlite_table="transcript_events", sqlite_rowid=row["_rowid"],
                              extra={"payload_status": "unsupported_or_malformed", "committed_wal": self.wal})
        finally:
            conn.close()


def collect(ctx):
    spec = discover(ctx)
    records = []
    ctx.summary["openclaw_source_basis"] = {"release": "v2026.10.6", "commit": SOURCE_COMMIT,
        "validation": "source-derived synthetic fixtures; native Windows validation pending",
        "recovery": "not implemented", "compressed_transcripts": "not decoded; explicit placeholders and warnings"}
    ctx.summary["openclaw"] = []
    for path in spec.files:
        parser = None
        agent = None
        for root in spec.roots:
            if path.startswith(root + "/agents/"):
                agent = path[len(root + "/agents/"):].split("/")[0]
                break
        if path.endswith("/agent/openclaw-agent.sqlite"):
            parser = Parser(ctx, path, agent, "sqlite")
            method = parser.database
        elif ".jsonl" in posixpath.basename(path) and agent:
            parser = Parser(ctx, path, agent, "jsonl")
            method = parser.jsonl
        if parser:
            try:
                method()
            except (OSError, ValueError, TypeError, sqlite3.DatabaseError, RecursionError):
                ctx.warn(f"{path}: OpenClaw parsing stopped; unsupported or damaged artifact")
            records += parser.records
            ctx.summary["openclaw"].append({"path": path, "agent_id": agent, "surface": parser.surface,
                                           "records": len(parser.records)})
        elif path.endswith(("openclaw-agent.sqlite-wal", "openclaw-agent.sqlite-shm")) and ctx.source.isfile(path.rsplit('-', 1)[0]):
            # WAL supplies the committed working snapshot; SHM is rebuilt there.
            continue
        else:
            ctx.warn(f"{path}: inventoried only; OpenClaw artifact format not interpreted")
    return records


def link_records(records):
    """Native graph edges are structural evidence, never proof of authorization."""
    events, calls = defaultdict(list), defaultdict(list)
    for r in records:
        scope = (r.extra.get("store_id"), r.session_id)
        if r.extra.get("native_event_id") and r.artifact_type != "tool_call":
            events[scope + (r.extra["native_event_id"],)].append(r)
        if r.artifact_type == "tool_call" and r.tool_call_id and r.session_id:
            calls[scope + (r.tool_call_id,)].append(r)
    links = 0
    for r in records:
        scope = (r.extra.get("store_id"), r.session_id)
        if not r.session_id:
            r.extra["native_parent_status"] = "missing_session_identity"
            continue
        native = r.extra.get("native_event_id") if r.artifact_type == "tool_call" else r.extra.get("native_parent_id")
        parents = events.get(scope + (native,), []) if native else []
        if len(parents) == 1 and parents[0] is not r:
            r.extra["native_parent_record_id"] = parents[0].record_id
            r.extra["native_parent_status"] = "native_id_link"
            links += 1
        elif native:
            r.extra["native_parent_status"] = "ambiguous" if len(parents) > 1 else "unresolved"
        if r.artifact_type == "tool_result" and r.tool_call_id:
            matches = calls.get(scope + (r.tool_call_id,), [])
            r.extra["tool_link_status"] = "native_id_link" if len(matches) == 1 else "ambiguous" if matches else "unresolved"
            if len(matches) == 1:
                r.proximate_trigger_id = matches[0].record_id
    return {"native_parent_links": links, "confirmed_instruction_links": 0,
            "policy": "physical_store_and_native_session_scoped_links_only"}
