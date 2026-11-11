"""Hermes Agent (Nous Research) artifacts.

A Hermes home is ~/.hermes (or $HERMES_HOME, plus one per profile under
~/.hermes/profiles/<name>/). Parsed here:

  state.db (+ -wal)             sessions, messages (tool calls, results, reasoning),
                                system prompts, housekeeping state; deleted rows recovered
  logs/agent.log*, gateway.log*, errors.log*
                                activity tagged [session_id]; turn starts carry the first
                                80 characters of the prompt
  .hermes_history               CLI prompt history (local time)
  memories/*.md, SOUL.md        persistent memory and persona
  config.yaml, backups/config/  model, endpoint and security settings over time
  .env, auth.json, shared/      credentials present (values redacted)
  sessions/sessions.json, channel_directory.json
                                messaging channels (e.g. which Telegram user drives a session)
  cron/, kanban.db              scheduled and queued autonomous work
  gateway_state.json, gateway-starts.log, state/, spawn-ledger.json, runtime/,
  terminal-sessions/            process and service execution
  logs/install.log, logs/update_receipts/
                                installation and updates
"""

from __future__ import annotations

import difflib
import gzip
import hashlib
import json
import os
import posixpath
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from ..context import ParseContext
from ..miniyaml import flatten
from ..schema import Record
from ..sqlite.fts5 import GAP, RowidFilter, data_table_specs, fts5_tables, recover_fts5_text
from ..sqlite.recover import recover, table_signature
from ..timeutil import (LocalTime, epoch_to_iso, format_offset, iso, iso_from_aware_string, majority_offset,
                        parse_iso)
from . import hermes_formats as fmt

APP = "hermes"
PROVENANCE = {"stale_page": "recovered_stale_page", "wal": "recovered_wal",
              "freelist": "recovered_freelist", "freeblock": "recovered_freeblock"}
CONTENT_LIMIT = 200_000
BACKUP_NAME_RE = re.compile(r"^config\.yaml\.(?P<kind>[\w-]+)\.(?P<ts>\d{8}-\d{6})$")
INSTALL_TS_RE = re.compile(r"\((\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\)")
LOG_CONTENT_LIMIT = 4000

# Settings worth reporting from config.yaml (dotted paths; [*] matches any list index).
CONFIG_SETTINGS = (
    "model.default", "model.provider", "model.base_url", "model.api_mode",
    "custom_providers[*].name", "custom_providers[*].base_url", "custom_providers[*].model",
    "terminal.backend", "terminal.cwd", "terminal.timeout",
    "agent.max_turns", "delegation.max_iterations", "delegation.enabled",
    "gateway.allow_all_users", "code_execution.enabled", "memory.enabled",
    "browser.enabled", "_config_version",
)

# Turns Hermes injects with role "user" to keep the agent going (agent/conversation_loop.py,
# conversation_compression.py, kanban_*.py). They are not instructions from the user: actions
# after them continue the user's previous request. ("[System note: ..." is prepended to a real
# user message, so it is not listed.)
SYNTHETIC_USER_PREFIXES = (
    "[System: Your previous response", "[System: The previous response", "[System: Your previous tool call",
    "[System: Your previous message ended", "[System: Continue now", "[System: the previous turn ended",
    "[System: You are a Hermes kanban worker", "[Your active task list was preserved",
)

FILE_PATH_ARGS = ("path", "file_path", "filepath", "filename", "target", "destination", "source", "dir", "directory")
FILE_TOOL_OPS = (("read", "read"), ("write", "write"), ("patch", "modify"), ("edit", "modify"),
                 ("delete", "delete"), ("remove", "delete"), ("move", "move"), ("copy", "copy"),
                 ("list", "list"), ("search_files", "search"))


def _messages_ok(r: dict) -> bool:
    ts = r.get("timestamp")
    sid = r.get("session_id")
    return (isinstance(sid, str) and 0 < len(sid) <= 128 and sid.isprintable()
            and r.get("role") in fmt.ROLES
            and (ts is None or (isinstance(ts, (int, float)) and 1.4e9 < ts < 4.2e9)))


def _sessions_ok(r: dict) -> bool:
    sid, src, ts = r.get("id"), r.get("source"), r.get("started_at")
    return (isinstance(sid, str) and 0 < len(sid) <= 128 and sid.isprintable()
            and isinstance(src, str) and 0 < len(src) <= 64 and src.isprintable()
            and (ts is None or (isinstance(ts, (int, float)) and 1.4e9 < ts < 4.2e9)))


# Tables recovered from state.db: name -> (fewest stored columns, validator).
RECOVERY_TABLES = {"messages": (9, _messages_ok), "sessions": (17, _sessions_ok)}


def channel_for(source: Optional[str], user_id: Optional[str], parent: Optional[str],
                model_config: Optional[str]) -> Optional[str]:
    delegate_from = None
    if model_config:
        try:
            cfg = json.loads(model_config)
            delegate_from = cfg.get("_delegate_from") if isinstance(cfg, dict) else None
        except ValueError:
            pass
    if parent or delegate_from or source == "subagent":
        return f"delegated:{parent or delegate_from or 'unknown'}"
    if not source:
        return None
    if source in ("cli", "tui", "acp", "api", "desktop", "cron", "batch"):
        return source
    return f"{source}:{user_id}" if user_id else source


def _json(text):
    try:
        return json.loads(text) if isinstance(text, str) and text.strip() else None
    except ValueError:
        return None


def _note(r: Record, text: str) -> None:
    r.notes = f"{r.notes}; {text}" if r.notes else text


_SLACK = timedelta(seconds=5)  # log/history times vs neighbouring stored message times


def _tool_status(result: Optional[str]) -> str:
    """Outcome reported inside a Hermes tool result (JSON with success/error/exit_code)."""
    data = _json(result)
    if not isinstance(data, dict):
        return "completed"
    if data.get("success") is False or data.get("status") == "error" or data.get("error"):
        return "error"
    code = data.get("exit_code")
    if isinstance(code, int) and code != 0:
        return "error" if code < 0 else "nonzero_exit"
    return "completed"


def discover_homes(ctx: ParseContext) -> list:
    """~/.hermes plus suffixed homes (HERMES_DATA_DIR_SUFFIX, e.g. ~/.hermes-dev), their
    profiles, and homes relocated with HERMES_HOME."""
    src = ctx.source
    homes = []
    candidates = []
    for h in getattr(src, "home_dirs", lambda: [])():
        if src.os == "windows":
            local = posixpath.join(h, "AppData/Local")
            candidates += [posixpath.join(local, n) for n in src.listdir(local)
                           if n.casefold() == "hermes" or n.casefold().startswith("hermes-")]
            continue
        candidates += [posixpath.join(h, n) for n in src.listdir(h) if n.startswith(".hermes")
                       and n != ".hermes_history"]
        if posixpath.join(h, ".hermes") not in candidates:
            candidates.append(posixpath.join(h, ".hermes"))
    if getattr(src, "hermes_root", None):
        candidates.insert(0, src.hermes_root)
    candidates += ctx.extra_hermes_homes
    for cand in candidates:
        if cand in homes or not src.isdir(cand):
            continue
        homes.append(cand)
        profiles = posixpath.join(cand, "profiles")
        for name in src.listdir(profiles):
            ph = posixpath.join(profiles, name)
            if src.isfile(posixpath.join(ph, "state.db")) or src.isfile(posixpath.join(ph, "config.yaml")):
                homes.append(ph)
    return homes


class HermesHome:
    def __init__(self, ctx: ParseContext, home: str):
        self.ctx = ctx
        self.src = ctx.source
        self.home = home.rstrip("/")
        self.red = ctx.redactor
        self.records: list = []
        self.summary: dict = {"home": self.home}
        self.sessions: dict = {}         # sid -> info
        self.db_user_msgs: list = []     # (sid, utc datetime, text)
        self.log_events: list = []
        self.history: list = []
        self.journal_samples: list = []  # timedelta local-minus-utc from journal entries
        self.log_seen: set = set()
        self.routing_sessions: dict = {}
        self.cron_jobs: dict = {}
        self.fts_rows: dict = {}         # message id -> {fts table: RowText}, rows missing from messages
        self.fts_tables: dict = {}       # fts table name -> Fts5Table
        self.db_path = self.p("state.db")
        self.wal_path = self.db_path + "-wal"
        self.tz: LocalTime = ctx.local_tz()
        self.workdir = ctx.subdir("hermes", hashlib.sha1(self.home.encode()).hexdigest()[:10])

    # -- helpers -----------------------------------------------------------------------
    def p(self, rel: str) -> str:
        return posixpath.join(self.home, rel)

    def add(self, artifact_type: str, **kw) -> Record:
        r = self.ctx.record(APP, artifact_type, **kw)
        self.records.append(r)
        return r

    def where(self, original: str, offset: Optional[int] = None) -> dict:
        return {"source_file": self.src.display_path(original), "source_original_path": original,
                "source_offset": offset, "source_sha256": self.src.sha256(original)}

    def file_ts(self, original: str) -> tuple[Optional[str], Optional[str]]:
        t = self.src.file_times(original)
        if t.get("mtime") is None:
            return None, None
        return epoch_to_iso(t["mtime"]), f"file mtime ({t.get('origin')})"

    def read_text(self, original: str) -> Optional[str]:
        if not self.src.isfile(original):
            return None
        return self.src.read_text(original)

    def clip(self, text: Optional[str], limit: int = CONTENT_LIMIT) -> tuple[Optional[str], bool]:
        if text is None:
            return None, False
        text = self.red.text(text)
        return (text[:limit], True) if len(text) > limit else (text, False)

    # -- entry point -------------------------------------------------------------------
    def parse(self) -> list:
        self._state_db()
        self._logs()
        self._journal()
        self._history()
        self._resolve_timezone()
        self._fts_messages()
        self._emit_logs()
        self._emit_history()
        self._missing_sessions()
        self._memories()
        self._config()
        self._credentials()
        self._channels()
        self._execution_state()
        self._install()
        self._cron()
        self._kanban()
        self.summary["records"] = len(self.records)
        return self.records

    # -- state.db ------------------------------------------------------------------------
    def _state_db(self) -> None:
        db_path = self.p("state.db")
        if not self.src.isfile(db_path):
            return
        wal_path = self.wal_path
        db_bytes = self.src.read_bytes(db_path)
        wal_bytes = self.src.read_bytes(wal_path) if self.src.isfile(wal_path) and self.src.size(wal_path) else None
        live_dir = os.path.join(self.workdir, "live")
        os.makedirs(live_dir, exist_ok=True)
        live_db = os.path.join(live_dir, "state.db")
        with open(live_db, "wb") as fh:
            fh.write(db_bytes)
        if wal_bytes:
            with open(live_db + "-wal", "wb") as fh:
                fh.write(wal_bytes)
        try:
            conn = sqlite3.connect(live_db)
            conn.row_factory = sqlite3.Row
            self._read_state(conn, db_path)
            if self.ctx.recover and not self.summary.get("unsupported_schema"):
                self._recover(conn, db_bytes, wal_bytes)
        except sqlite3.DatabaseError as exc:
            self.ctx.warn(f"{db_path}: cannot parse with SQLite ({exc}); database parsing stopped")
            self.summary["state_db_error"] = str(exc)
            return
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _read_state(self, conn: sqlite3.Connection, db_path: str) -> None:
        def scalar(sql, default=None):
            try:
                row = conn.execute(sql).fetchone()
                return row[0] if row else default
            except sqlite3.DatabaseError:
                return default

        self.summary["schema_version"] = scalar("SELECT max(version) FROM schema_version")
        version = self.summary["schema_version"]
        if version != 31:
            self.ctx.warn(f"{db_path}: untested Hermes schema version {version!r}; "
                          "only synthetic schema 31 is regression-tested")
        for table, required in (("sessions", {"id", "source", "started_at"}),
                                ("messages", {"id", "session_id", "role", "content", "timestamp"})):
            columns = {r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')}
            if not required <= columns:
                self.ctx.warn(f"{db_path}: unsupported {table} layout; missing {sorted(required - columns)}")
                self.summary["unsupported_schema"] = True
                return
        sig = table_signature(conn, "messages", *RECOVERY_TABLES["messages"])
        if sig is not None:
            self.ctx.signatures.setdefault("hermes.messages", sig)
        meta = {}
        try:
            meta = {r[0]: r[1] for r in conn.execute("SELECT key, value FROM state_meta")}
        except sqlite3.DatabaseError:
            pass
        self.summary["store_instance_id"] = meta.get("store_instance_id")

        # sessions
        try:
            rows = [dict(r) for r in conn.execute("SELECT rowid AS _rowid, * FROM sessions")]
        except sqlite3.DatabaseError:
            rows = []
        for d in rows:
            self._session_record(d, "intact", db_path)
        # messages
        msg_rows = []
        try:
            msg_rows = [dict(r) for r in conn.execute("SELECT * FROM messages ORDER BY id")]
        except sqlite3.DatabaseError:
            pass
        for d in msg_rows:
            self._message_records(d, "intact", db_path)
        self.summary["sessions"] = len(rows)
        self.summary["messages_live"] = len(msg_rows)

        # system prompts: the instructions the agent was running under
        try:
            for r in conn.execute("SELECT rowid, hash, prompt FROM system_prompts"):
                content, cut = self.clip(r["prompt"])
                self.add("config", content=content, content_truncated=cut, sqlite_table="system_prompts",
                         sqlite_rowid=r["rowid"], extra={"setting": "system_prompt", "hash": r["hash"]},
                         **self.where(db_path))
        except sqlite3.DatabaseError:
            pass

        # housekeeping that destroys deleted data, and store creation (installation evidence)
        if meta.get("last_auto_prune"):
            self.add("maintenance", timestamp_utc=epoch_to_iso(meta["last_auto_prune"]),
                     timestamp_origin="state_meta.last_auto_prune",
                     content="Hermes auto-maintenance (prune / FTS optimize / VACUUM) last ran; freed "
                             "database pages were reclaimed then, so deletions before this time survive "
                             "mainly in the WAL, logs, swap or unallocated space.",
                     sqlite_table="state_meta", extra={"key": "last_auto_prune"}, **self.where(db_path))
        if meta.get("store_created_at_utc"):
            self.add("install", timestamp_utc=iso_from_aware_string(meta["store_created_at_utc"]),
                     timestamp_origin="state_meta.store_created_at_utc",
                     content="Hermes state store created (first run of this Hermes home)",
                     sqlite_table="state_meta", extra={"key": "store_created_at_utc",
                                                       "db_file_generation": meta.get("db_file_generation")},
                     **self.where(db_path))

        # deletion indicators from the live state
        ids = [d["id"] for d in msg_rows if isinstance(d.get("id"), int)]
        seq = scalar("SELECT seq FROM sqlite_sequence WHERE name = 'messages'")
        if isinstance(seq, int) and ids and seq > max(ids):
            self.add("deletion_indicator", sqlite_table="messages",
                     content=f"messages AUTOINCREMENT sequence is {seq} but the highest stored id is {max(ids)}: "
                             f"the {seq - max(ids)} most recent message(s) were deleted",
                     extra={"missing_ids": [max(ids) + 1, seq]}, **self.where(db_path))
        elif isinstance(seq, int) and not ids and seq > 0:
            self.add("deletion_indicator", sqlite_table="messages",
                     content=f"messages table is empty but {seq} message ids were issued",
                     extra={"missing_ids": [1, seq]}, **self.where(db_path))
        gaps = []
        prev = 0
        for i in ids:
            if i - prev > 1:
                gaps.append([prev + 1, i - 1])
            prev = i
        if gaps:
            count = sum(b - a + 1 for a, b in gaps)
            self.add("deletion_indicator", sqlite_table="messages",
                     content=f"{count} message id(s) missing in {len(gaps)} gap(s) between stored messages",
                     extra={"gaps": gaps[:200]}, **self.where(db_path))
        per_session = {}
        for d in msg_rows:
            per_session[d["session_id"]] = per_session.get(d["session_id"], 0) + 1
        for sid, info in self.sessions.items():
            claimed = info.get("message_count")
            actual = per_session.get(sid, 0)
            if isinstance(claimed, int) and claimed > actual:
                self.add("deletion_indicator", session_id=sid, sqlite_table="sessions",
                         content=f"session {sid} records {claimed} messages but only {actual} are stored",
                         extra={"claimed": claimed, "stored": actual}, **self.where(db_path))
        try:
            for r in conn.execute("SELECT session_key, entry_json, updated_at FROM gateway_routing"):
                data = _json(r["entry_json"]) or {}
                sid = data.get("session_id") if isinstance(data, dict) else None
                if sid:
                    self.routing_sessions[sid] = r["session_key"]
        except sqlite3.DatabaseError:
            pass

    def _session_record(self, d: dict, provenance: str, db_path: str, meta: Optional[dict] = None) -> Record:
        sid = d.get("id")
        channel = channel_for(d.get("source"), d.get("user_id"), d.get("parent_session_id"), d.get("model_config"))
        info = {
            "source": d.get("source"), "user_id": d.get("user_id"), "channel": channel,
            "parent_session_id": d.get("parent_session_id"), "model": d.get("model"),
            "started_at": d.get("started_at"), "ended_at": d.get("ended_at"),
            "message_count": d.get("message_count"), "title": d.get("title"), "cwd": d.get("cwd"),
        }
        if provenance == "intact" or sid not in self.sessions:
            info["provenance"] = provenance
            self.sessions[sid] = info
        extra = {k: d.get(k) for k in (
            "source", "user_id", "chat_id", "chat_type", "display_name", "parent_session_id", "ended_at",
            "end_reason", "message_count", "tool_call_count", "api_call_count", "input_tokens", "output_tokens",
            "reasoning_tokens", "cwd", "git_repo_root", "git_branch", "title", "billing_provider",
            "billing_base_url", "estimated_cost_usd", "last_activity_description", "profile_name",
            "system_prompt_hash") if d.get(k) is not None}
        if d.get("ended_at"):
            extra["ended_utc"] = epoch_to_iso(d["ended_at"])
        if d.get("last_activity_at"):
            extra["last_activity_utc"] = epoch_to_iso(d["last_activity_at"])
        rec = self.add("session", provenance=provenance, session_id=sid, channel=channel, model=d.get("model"),
                       timestamp_utc=epoch_to_iso(d.get("started_at")), timestamp_origin="sessions.started_at",
                       content=self.red.text(d.get("title")), sqlite_table="sessions", sqlite_rowid=d.get("_rowid"),
                       extra=extra, **self.where(db_path))
        if meta:
            self._apply_recovery_meta(rec, meta)
        return rec

    def _message_records(self, d: dict, provenance: str, db_path: str, meta: Optional[dict] = None) -> list:
        sid = d.get("session_id")
        role = d.get("role")
        mid = d.get("id")
        info = self.sessions.get(sid, {})
        common = dict(
            provenance=provenance, session_id=sid, sequence=mid, sqlite_table="messages", sqlite_rowid=mid,
            timestamp_utc=epoch_to_iso(d.get("timestamp")), timestamp_origin="messages.timestamp",
            channel=info.get("channel"), model=info.get("model"),
        )
        out = []
        content, cut = self.clip(d.get("content"))
        extra = {"message_uid": d.get("message_uid")} if d.get("message_uid") else {}
        for k in ("finish_reason", "token_count", "display_kind"):
            if d.get(k) is not None:
                extra[k] = d.get(k)
        if d.get("active") == 0:
            extra["active"] = 0
        if d.get("compacted"):
            extra["compacted"] = d.get("compacted")
        if d.get("api_content") and d.get("api_content") != d.get("content"):
            extra["api_content"] = self.clip(d.get("api_content"), 20000)[0]
        reasoning = d.get("reasoning") or d.get("reasoning_content")
        if reasoning:
            extra["reasoning"] = self.clip(reasoning, 50000)[0]
        if role == "user" and (d.get("content") or "").lstrip().startswith(SYNTHETIC_USER_PREFIXES):
            extra["synthetic"] = "continuation prompt injected by Hermes, not typed by the user"

        if role == "tool":
            out.append(self.add("tool_result", role="tool", tool_name=d.get("tool_name"),
                                tool_call_id=d.get("tool_call_id"), tool_result=content, content_truncated=cut,
                                tool_status=_tool_status(d.get("content")), extra=extra, **common,
                                **self.where(db_path)))
        else:
            if role != "assistant" or content or reasoning or not d.get("tool_calls"):
                out.append(self.add("message", role=role, content=content, content_truncated=cut, extra=extra,
                                    **common, **self.where(db_path)))
            if role == "user" and d.get("content") and isinstance(common["timestamp_utc"], str):
                self.db_user_msgs.append((sid, d.get("timestamp"), d.get("content")))
            calls = _json(d.get("tool_calls"))
            if isinstance(calls, list):
                for idx, call in enumerate(calls):
                    if not isinstance(call, dict):
                        continue
                    fn = call.get("function") or {}
                    name = fn.get("name") or call.get("name")
                    args = fn.get("arguments") if isinstance(fn, dict) else call.get("arguments")
                    if not isinstance(args, str):
                        args = json.dumps(args) if args is not None else None
                    call_id = call.get("id") or call.get("call_id")
                    tc = self.add("tool_call", role="assistant", tool_name=name, tool_call_id=call_id,
                                  tool_args=self.red.text(args), extra={"message_rowid": mid, "call_index": idx},
                                  **common, **self.where(db_path))
                    out.append(tc)
                    out.extend(self._file_operations(tc, name, args))
        if meta:
            for r in out:
                self._apply_recovery_meta(r, meta)
        return out

    def _file_operations(self, call: Record, name: Optional[str], args: Optional[str]) -> list:
        data = _json(args)
        if not isinstance(data, dict) or not name:
            return []
        paths = [data[k] for k in FILE_PATH_ARGS if isinstance(data.get(k), str) and data.get(k)]
        if not paths:
            return []
        op = next((o for key, o in FILE_TOOL_OPS if key in name.lower()), "access")
        out = []
        for path in paths:
            times = self.src.bodyfile().get(path)
            extra = {"path": path, "operation": op}
            if times:
                extra["file_times"] = {k: epoch_to_iso(times[k]) for k in ("atime", "mtime", "ctime", "crtime")
                                       if times.get(k)}
            out.append(self.add("file_operation", provenance=call.provenance, session_id=call.session_id,
                                sequence=call.sequence, timestamp_utc=call.timestamp_utc,
                                timestamp_origin=call.timestamp_origin, tool_name=name,
                                tool_call_id=call.tool_call_id, channel=call.channel, content=path,
                                sqlite_table=call.sqlite_table, sqlite_rowid=call.sqlite_rowid, extra=extra,
                                source_file=call.source_file, source_original_path=call.source_original_path,
                                source_sha256=call.source_sha256))
        return out

    def _apply_recovery_meta(self, r: Record, meta: dict) -> None:
        r.content_truncated = r.content_truncated or not meta["complete"]
        r.sqlite_page = meta.get("pgno")
        r.wal_frame = meta.get("wal_frame")
        r.wal_salt_generation = meta.get("wal_generation")
        r.source_offset = meta.get("file_offset")
        if meta.get("file") == "wal":
            r.source_file = self.src.display_path(self.wal_path)
            r.source_original_path = self.wal_path
            r.source_sha256 = self.src.sha256(self.wal_path)
        notes = [f"{meta['status']} row recovered from {meta['where']}"] + meta.get("notes", [])
        if meta.get("also_found"):
            notes.append(f"also found in {len(meta['also_found'])} other location(s)")
        if not meta["complete"]:
            notes.append("partial: fields after the recovered bytes are missing")
        r.notes = "; ".join(notes)
        r.extra["recovery"] = {"status": meta["status"], "where": meta["where"],
                               "also_found": meta.get("also_found", [])[:20], "complete": meta["complete"]}
        if meta["status"] == "superseded":
            r.extra["version"] = "superseded"

    def _recover(self, conn: sqlite3.Connection, db_bytes: bytes, wal_bytes: Optional[bytes]) -> None:
        try:
            versions, stats = recover(db_bytes, wal_bytes, conn, RECOVERY_TABLES)
        except Exception as exc:  # recovery must never stop the intact parse
            self.ctx.warn(f"{self.db_path}: recovery failed: {exc}")
            return
        self.summary["recovery"] = {k: v for k, v in stats.items() if k != "wal"}
        self.summary["wal"] = stats.get("wal")
        self._fts_rebuild(conn, db_bytes, wal_bytes)
        prior_versions: dict = {}
        # deleted sessions first, so recovered messages pick up their channel and model
        versions = sorted(versions, key=lambda v: 0 if v.table == "sessions" else 1)
        for v in versions:
            meta = {"status": v.status, "where": v.where(), "notes": v.notes, "also_found": v.also_found,
                    "complete": v.complete, "pgno": v.pgno, "wal_frame": v.wal_frame,
                    "wal_generation": v.wal_generation, "file_offset": v.file_offset, "file": v.file}
            prov = PROVENANCE[v.source]
            if v.table == "messages":
                self._message_records(v.values, prov, self.db_path, meta)
            elif v.table == "sessions":
                if v.status == "deleted":
                    self._session_record(dict(v.values, _rowid=v.rowid), prov, self.db_path, meta)
                elif v.complete:
                    prior_versions.setdefault(v.values.get("id"), []).append(v)
        # Session rows are rewritten on every turn: summarise their history instead of
        # emitting each version, and flag message counts that went down.
        for sid, vs in prior_versions.items():
            counts = sorted({x.values.get("message_count") for x in vs if isinstance(x.values.get("message_count"), int)})
            current = self.sessions.get(sid, {})
            for r in self.records:
                if r.artifact_type == "session" and r.session_id == sid and r.provenance == "intact":
                    r.extra["prior_versions"] = {
                        "count": len(vs), "message_counts_seen": counts,
                        "titles_seen": sorted({x.values.get("title") for x in vs if x.values.get("title")}),
                    }
            cur = current.get("message_count")
            if counts and isinstance(cur, int) and max(counts) > cur:
                self.add("deletion_indicator", session_id=sid, sqlite_table="sessions",
                         content=f"an earlier version of session {sid} counted {max(counts)} messages; "
                                 f"it now counts {cur}",
                         extra={"earlier_counts": counts, "current": cur}, **self.where(self.db_path))

    # -- deleted messages rebuilt from the full-text index -------------------------------------
    def _fts_rebuild(self, conn: sqlite3.Connection, db_bytes: bytes, wal_bytes: Optional[bytes]) -> None:
        """Text of message ids absent from the messages table, from messages_fts and
        messages_fts_trigram postings (live segments, tombstones and recovered blocks).
        The index blocks get their own recovery pass: their two-column signature is so
        generic that carving it alongside messages would let it claim message bytes."""
        fts = fts5_tables(conn)
        if not fts:
            return
        try:
            live = {r[0] for r in conn.execute("SELECT id FROM messages") if isinstance(r[0], int)}
            seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'messages'").fetchone()
        except sqlite3.DatabaseError:
            return
        top = max([0, *live, *(seq[:1] if seq and isinstance(seq[0], int) else [])])
        try:
            versions, _ = recover(db_bytes, wal_bytes, conn, data_table_specs(fts))
            rows, stats = recover_fts5_text(conn, fts, RowidFilter(top, live), versions)
        except Exception as exc:  # never stop the parse
            self.ctx.warn(f"{self.db_path}: full-text index recovery failed: {exc}")
            return
        self.fts_tables = {t.name: t for t in fts}
        self.fts_rows = rows
        self.summary["fts_recovery"] = stats

    def _fts_pick(self, texts: dict, column: str) -> Optional[dict]:
        """Best rebuilt text of COLUMN: per-character (trigram) indexes before word indexes."""
        order = sorted(texts.items(), key=lambda kv: 0 if self.fts_tables[kv[0]].per_character else 1)
        for name, rt in order:
            text = rt.columns.get(column)
            if text and text.strip(GAP + " "):
                found, span = rt.coverage[column]
                return {"text": text, "table": name, "per_character": self.fts_tables[name].per_character,
                        "complete": found == span, "coverage": f"{found}/{span}",
                        "conflicts": rt.conflicts.get(column, 0)}
        return None

    def _fts_messages(self) -> None:
        """Emit messages whose rows are gone from state.db but whose text survives in the
        full-text index. The index keeps no session, role or time, so these are inferred:
        user prompts from agent.log turn starts and .hermes_history (which also restore the
        original case), the rest from neighbouring message ids."""
        if not self.fts_rows:
            return
        known: dict = {}
        for r in self.records:
            if (r.sqlite_table == "messages" and isinstance(r.sqlite_rowid, int)
                    and r.artifact_type in ("message", "tool_call", "tool_result")):
                known.setdefault(r.sqlite_rowid, []).append(r)
        stats = {"messages_rebuilt": 0, "matched_recovered_rows": 0, "without_session": 0,
                 "case_restored": 0, "partial": 0}

        cands: dict = {}
        for mid in sorted(self.fts_rows):
            texts = self.fts_rows[mid]
            content = self._fts_pick(texts, "content")
            if mid in known:  # the row itself was recovered: the index confirms or completes it
                stats["matched_recovered_rows"] += 1
                for r in known[mid]:
                    r.extra["fts_indexed_in"] = sorted(texts)
                    body = r.tool_result if r.artifact_type == "tool_result" else r.content
                    if r.artifact_type != "tool_call" and content and (r.content_truncated or not body):
                        r.extra["fts_text"] = self.clip(content["text"])[0]
                        _note(r, f"stored copy is partial; text rebuilt from {content['table']} is in extra.fts_text")
                continue
            c = {"id": mid, "content": content, "tool_name": self._fts_pick(texts, "tool_name"),
                 "tool_calls": self._fts_pick(texts, "tool_calls"), "role": None, "role_basis": None,
                 "sid": None, "sid_basis": None, "ts": None, "ts_origin": None, "restored": None,
                 "tables": sorted(texts), "sources": sorted(set().union(*(rt.sources for rt in texts.values())))}
            in_per_char = any(self.fts_tables[n].per_character for n in texts)
            if c["tool_calls"]:
                c["role"], c["role_basis"] = "assistant", "its tool calls are indexed"
            elif c["tool_name"] and not in_per_char:
                c["role"], c["role_basis"] = "tool", ("a tool name is indexed and the row is absent from the "
                                                      "trigram index, which leaves out tool output")
            cands[mid] = c
        if not cands:
            self.summary.setdefault("fts_recovery", {}).update(stats)
            return

        def kdt(rs):
            return next((d for r in rs if (d := parse_iso(r.timestamp_utc))), None)

        def ksid(rs):
            return next((r.session_id for r in rs if r.session_id), None)

        def krole(rs):
            if any(r.artifact_type == "tool_result" for r in rs):
                return "tool"
            return next((r.role for r in rs if r.artifact_type == "message" and r.role), "assistant")

        known_ids = sorted(known)
        known_dt = [(i, d) for i in known_ids if (d := kdt(known[i]))]

        # 1. user prompts, matched to agent.log turn starts and .hermes_history entries in the
        #    time window between the neighbouring stored messages
        starts = [ev for ev in self.log_events if ev["kind"] == "turn_start" and ev["sid"]]
        used_logs, used_hist = set(), set()
        for mid, c in cands.items():
            if c["role"] or not c["content"] or not c["content"]["per_character"]:
                continue
            text = fmt.normalise_for_preview(c["content"]["text"]).strip().lower()
            lo = max((d for i, d in known_dt if i < mid), default=None)
            hi = min((d for i, d in known_dt if i > mid), default=None)

            def in_window(d):
                return d is not None and (lo is None or d >= lo - _SLACK) and (hi is None or d <= hi + _SLACK)

            log_ev = None
            for n, ev in enumerate(starts):
                if n in used_logs:
                    continue
                preview = ev["fields"].get("preview") or ""
                prefix = fmt.normalise_for_preview(fmt.preview_prefix(preview)).strip().lower()
                exact = not fmt.preview_truncated(preview)
                if prefix and (text == prefix if exact else text.startswith(prefix)):
                    d = parse_iso(self._local_iso(ev["dt"]))
                    if in_window(d):
                        log_ev = (n, ev, d)
                        break
            hist = None
            for n, (hdt, prompt, _off) in enumerate(self.history):
                if n in used_hist or fmt.normalise_for_preview(prompt).strip().lower() != text:
                    continue
                d = parse_iso(self._local_iso(hdt)) if hdt else None
                if in_window(d) or (d is None and log_ev):
                    hist = (n, prompt, d)
                    break
            if not log_ev and not hist:
                continue
            c["role"] = "user"
            if log_ev:
                used_logs.add(log_ev[0])
                c["sid"], c["sid_basis"] = log_ev[1]["sid"], "agent.log turn start with the same prompt"
                c["ts"], c["ts_origin"] = log_ev[2], "time of the matching agent.log turn start"
                c["role_basis"] = "same text as an agent.log turn start"
                preview = log_ev[1]["fields"].get("preview") or ""
                if not fmt.preview_truncated(preview) and preview.lower() == c["content"]["text"]:
                    c["restored"] = (preview, "agent.log turn start")
            if hist:
                used_hist.add(hist[0])
                c["restored"] = (hist[1], ".hermes_history")
                if hist[2] is not None:
                    c["ts"], c["ts_origin"] = hist[2], "time of the matching .hermes_history entry"
                c["role_basis"] = c["role_basis"] or "same text as a .hermes_history entry"

        # 2. sessions from neighbouring ids: first where both neighbours agree, then by role
        def neighbours(mid):
            prev = nxt = None
            for i in range(mid - 1, 0, -1):
                if i in known and ksid(known[i]):
                    prev = (i, ksid(known[i]))
                    break
                if i in cands and cands[i]["sid"]:
                    prev = (i, cands[i]["sid"])
                    break
            top = max(max(known_ids, default=0), max(cands))
            for i in range(mid + 1, top + 1):
                if i in known and ksid(known[i]):
                    nxt = (i, ksid(known[i]))
                    break
                if i in cands and cands[i]["sid"]:
                    nxt = (i, cands[i]["sid"])
                    break
            return prev, nxt

        for strict in (True, False):
            changed = True
            while changed:
                changed = False
                for mid, c in cands.items():
                    if c["sid"]:
                        continue
                    prev, nxt = neighbours(mid)
                    if prev and nxt and prev[1] == nxt[1]:
                        c["sid"], c["sid_basis"] = prev[1], f"between messages {prev[0]} and {nxt[0]} of that session"
                    elif not strict and c["role"] == "user" and nxt:
                        c["sid"], c["sid_basis"] = nxt[1], f"user message just before message {nxt[0]} of that session"
                    elif not strict and c["role"] != "user" and prev:
                        c["sid"], c["sid_basis"] = prev[1], f"follows message {prev[0]} of that session"
                    else:
                        continue
                    changed = True

        # 3. remaining roles and times from the preceding message of the same session
        def preceding(mid, sid):
            for i in range(mid - 1, 0, -1):
                if i in cands and cands[i]["sid"] == sid:
                    return cands[i]["role"], cands[i]["ts"], i
                if i in known and ksid(known[i]) == sid:
                    return krole(known[i]), kdt(known[i]), i
            return None, None, None

        for mid, c in cands.items():
            prole, pts, pid = preceding(mid, c["sid"]) if c["sid"] else (None, None, None)
            if not c["role"]:
                if prole in ("user", "tool"):
                    c["role"] = "assistant"
                elif prole == "assistant":
                    c["role"] = "user"
                else:
                    c["role"] = "user"
                c["role_basis"] = (f"inferred: message {pid} before it is {prole}" if prole
                                   else "inferred: first message of its session")
            if c["ts"] is None:
                if pts is not None:
                    # offset by the id distance (microseconds) so that ties never reorder a
                    # call before the result it follows
                    c["ts"] = pts + timedelta(microseconds=mid - pid)
                    c["ts_origin"] = (f"estimated: the full-text index keeps no time; set just after the time "
                                      f"of the preceding message {pid} so it sorts in order")
                elif c["sid"]:
                    nd = next(((i, kdt(known[i])) for i in known_ids if i > mid and ksid(known[i]) == c["sid"]
                               and kdt(known[i])), None)
                    if nd:
                        c["ts"] = nd[1] - timedelta(microseconds=nd[0] - mid)
                        c["ts_origin"] = (f"estimated: the full-text index keeps no time; set just before the "
                                          f"time of the next message {nd[0]} so it sorts in order")
            self._emit_fts(c, stats)
        self.summary.setdefault("fts_recovery", {}).update(stats)

    def _emit_fts(self, c: dict, stats: dict) -> None:
        sid, role = c["sid"], c["role"]
        info = self.sessions.get(sid, {})
        content = c["content"]
        text = content["text"] if content else None
        case = None
        if c["restored"] and text:
            text, case = c["restored"][0], f"original case restored from {c['restored'][1]}"
            stats["case_restored"] += 1
        elif content and content["per_character"] and not self.fts_tables[content["table"]].case_sensitive:
            case = "lower-cased by the index"
        elif content:
            case = "indexed words only: punctuation and case are lost"
        complete = bool(content and content["complete"])
        parts = [f"deleted message rebuilt from the full-text search index ({', '.join(c['tables'])})"]
        if case:
            parts.append(case)
        if content and not complete:
            parts.append(f"partial: {content['coverage']} positions survive, {GAP} marks the gaps")
            stats["partial"] += 1
        if content and content["conflicts"]:
            parts.append("postings of more than one version of this row overlap; text may mix versions")
        parts.append(f"role: {c['role_basis']}")
        parts.append(f"session: {c['sid_basis'] or 'unknown'}")
        if not sid:
            stats["without_session"] += 1
        extra = {"fts": {"indexes": c["tables"], "sources": c["sources"], "role_basis": c["role_basis"],
                         "session_basis": c["sid_basis"], "case": case,
                         "coverage": content["coverage"] if content else None, "complete": complete}}
        if role == "user" and text and text.lstrip().lower().startswith(tuple(p.lower() for p in SYNTHETIC_USER_PREFIXES)):
            extra["synthetic"] = "continuation prompt injected by Hermes, not typed by the user"
        common = dict(provenance="recovered_fts", session_id=sid, sequence=c["id"], sqlite_table="messages",
                      sqlite_rowid=c["id"], timestamp_utc=iso(c["ts"]) if c["ts"] else None,
                      timestamp_origin=c["ts_origin"], channel=info.get("channel"), model=info.get("model"),
                      notes="; ".join(parts), **self.where(self.db_path))
        body, cut = self.clip(text)
        cut = cut or bool(content and not complete)
        if role == "tool":
            name, how = self._fts_tool_name(c["tool_name"]["text"] if c["tool_name"] else None)
            self.add("tool_result", role="tool", tool_name=name, tool_result=body, content_truncated=cut,
                     extra=extra, **dict(common, notes=common["notes"] + (f"; tool name {how}" if how else "")))
        else:
            if text or not c["tool_calls"]:
                self.add("message", role=role, content=body, content_truncated=cut, extra=extra, **common)
            if c["tool_calls"]:
                words = c["tool_calls"]["text"]
                m = re.search(r"\bfunction name (.+?) arguments\b", words)
                name, how = self._fts_tool_name(m.group(1) if m else None)
                args = words.split(" arguments ", 1)[1] if " arguments " in words else words
                self.add("tool_call", role="assistant", tool_name=name, tool_args=self.red.text(args),
                         extra=dict(extra, call_index=0, tool_calls_words=self.clip(words, 20000)[0]),
                         **dict(common, notes=common["notes"] + "; arguments are the indexed words (punctuation "
                                "lost); call id not recoverable" + (f"; tool name {how}" if how else "")))
        stats["messages_rebuilt"] += 1

    def _fts_tool_name(self, words: Optional[str]) -> tuple:
        """Tool name from index words, which split it at '_' and '-'. Returns (name, note)."""
        if not words or GAP in words:
            return None, None
        parts = words.split()
        if len(parts) == 1:
            return parts[0], None
        if not hasattr(self, "_tool_names"):
            self._tool_names = {r.tool_name for r in self.records if r.tool_name}
            self._tool_names |= {ev["fields"].get("tool") for ev in self.log_events if ev["fields"].get("tool")}
        for sep in ("_", "-", ""):
            if sep.join(parts) in self._tool_names:
                return sep.join(parts), "matched to a tool name used elsewhere in this Hermes home"
        return "_".join(parts), "rejoined with '_' (separator not stored in the index)"

    # -- logs ------------------------------------------------------------------------------
    def _log_files(self) -> list:
        logs = self.p("logs")
        names = set(self.src.listdir(logs))
        out = []
        for base in ("agent.log", "gateway.log", "errors.log"):
            rotated = sorted((n for n in names if n.startswith(base + ".") and n[len(base) + 1:].isdigit()),
                             key=lambda n: -int(n.rsplit(".", 1)[1]))
            out += [posixpath.join(logs, n) for n in rotated]
            if base in names:
                out.append(posixpath.join(logs, base))
        return out

    def _logs(self) -> None:
        seen = set()
        files = self._log_files()
        counts = {}
        for path in files:
            data = self.src.read_bytes(path)
            offset = 0
            last = None
            n = 0
            for raw in data.splitlines(keepends=True):
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                ev = fmt.parse_log_line(line)
                if ev is None:
                    if last is not None and line.strip():
                        last["continuation"].append(line)
                    offset += len(raw)
                    continue
                key = (ev["ts_text"], ev["level"], ev["sid"], ev["logger"], ev["msg"])
                if key in seen:
                    last = None
                    offset += len(raw)
                    continue
                seen.add(key)
                ev.update(file=path, offset=offset, continuation=[])
                self.log_events.append(ev)
                last = ev
                n += 1
                offset += len(raw)
            counts[posixpath.basename(path)] = n
        self.log_seen |= seen
        self.summary["log_lines"] = counts

    def _journal(self) -> None:
        """Hermes log lines that reached the systemd journal (gateway under systemd).
        They survive in the journal even if logs/ is deleted, and each one has a
        UTC timestamp that confirms the local-time offset."""
        for rel in self.src.collection_files("alibitrace/hermes_execution/"):
            if "journal" not in rel:
                continue
            local = self.src.collection_local(rel)
            opener = gzip.open if rel.endswith(".gz") else open
            try:
                with opener(local, "rt", encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()
            except OSError:
                continue
            for i, line in enumerate(lines):
                entry = _json(line)
                if not isinstance(entry, dict):
                    continue
                msg = entry.get("MESSAGE")
                if isinstance(msg, list):
                    msg = bytes(msg).decode("utf-8", errors="replace")
                if not isinstance(msg, str):
                    continue
                utc = epoch_to_iso(entry.get("__REALTIME_TIMESTAMP"))
                ev = fmt.parse_log_line(msg)
                if ev is None:
                    self.add("execution", timestamp_utc=utc, timestamp_origin="journal __REALTIME_TIMESTAMP",
                             content=self.red.text(msg[:LOG_CONTENT_LIMIT]),
                             extra={"unit": entry.get("_SYSTEMD_UNIT") or entry.get("_SYSTEMD_USER_UNIT"),
                                    "pid": entry.get("_PID"), "comm": entry.get("_COMM"),
                                    "uid": entry.get("_UID"), "journal_line": i},
                             source_file=rel, source_offset=None)
                    continue
                if entry.get("__REALTIME_TIMESTAMP"):
                    real = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1e6, tz=timezone.utc)
                    self.journal_samples.append(ev["dt"] - real.replace(tzinfo=None))
                key = (ev["ts_text"], ev["level"], ev["sid"], ev["logger"], ev["msg"])
                if key in self.log_seen:
                    continue
                self.log_seen.add(key)
                ev.update(file=None, journal=rel, offset=i, continuation=[], journal_utc=utc)
                self.log_events.append(ev)

    def _history(self) -> None:
        path = self.p(".hermes_history")
        text = self.read_text(path)
        if text is None:
            return
        self.history = [(dt, prompt, off) for dt, prompt, off in fmt.parse_history(text)]
        self.summary["history_entries"] = len(self.history)

    # -- time zone ---------------------------------------------------------------------------
    def _resolve_timezone(self) -> None:
        """Compare local log/history times with the UTC database times of the same prompts."""
        by_session: dict = {}
        for sid, ts, text in self.db_user_msgs:
            by_session.setdefault(sid, []).append((ts, fmt.normalise_for_preview(text)))
        samples = list(self.journal_samples)
        for ev in self.log_events:
            if ev["kind"] != "turn_start" or not ev["sid"]:
                continue
            prefix = fmt.preview_prefix(ev["fields"]["preview"])
            for ts, text in by_session.get(ev["sid"], []):
                if prefix and text.startswith(prefix):
                    utc = datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)
                    samples.append(ev["dt"] - utc)
        all_user = [(ts, fmt.normalise_for_preview(t)) for v in by_session.values() for ts, t in v]
        for dt, prompt, _off in self.history:
            if dt is None:
                continue
            norm = fmt.normalise_for_preview(prompt)
            for ts, text in all_user:
                if norm and text == norm:
                    samples.append(dt - datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None))
        offset, support, total = majority_offset(samples)
        info = {"configured": self.ctx.tz.description if self.ctx.tz else None,
                "configured_method": self.ctx.tz.method if self.ctx.tz else None,
                "aligned_offset": format_offset(offset) if offset is not None else None,
                "aligned_support": f"{support}/{total}"}
        tz = self.ctx.tz
        if offset is not None and support >= 1:
            if tz is None:
                tz = LocalTime(timezone(offset), format_offset(offset),
                               "aligned state.db UTC times with local log/history times")
                if self.ctx.tz is None and support >= 2:
                    self.ctx.tz = tz
            else:
                ref = next((ev["dt"] for ev in self.log_events), datetime(2026, 1, 1))
                agree = tz.offset_at(ref) == offset
                info["agreement"] = agree
                if not agree and support >= 3:
                    self.ctx.warn(f"{self.home}: configured time zone {tz.description} disagrees with the "
                                  f"offset {format_offset(offset)} observed in {support} prompt(s)")
        if tz is None:
            tz = self.ctx.local_tz()
            if self.log_events or self.history:
                self.ctx.warn(f"{self.home}: no time zone evidence; local log times treated as UTC")
        self.tz = tz
        info["used"] = tz.description
        info["method"] = tz.method
        self.summary["timezone"] = info

    def _local_iso(self, dt: Optional[datetime]) -> Optional[str]:
        return iso(self.tz.to_utc(dt)) if dt else None

    def _naive_or_aware(self, text) -> Optional[str]:
        """ISO text without an offset is Hermes local time; with one, it is absolute."""
        if not isinstance(text, str) or not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return iso(dt) if dt.tzinfo else self._local_iso(dt)

    # -- emit log and history records --------------------------------------------------------
    def _emit_logs(self) -> None:
        interesting_loggers = ("gateway.run", "cron.", "run_agent", "hermes_plugins.platforms", "plugins.platforms",
                               "hermes_cli.main", "agent.tool_executor", "tools.terminal_tool")
        emitted = 0
        for ev in self.log_events:
            if not (ev["sid"] or ev["kind"] != "other" or ev["logger"].startswith(interesting_loggers)
                    or ev["level"] in ("ERROR", "CRITICAL")):
                continue
            msg = ev["msg"]
            if ev["continuation"]:
                msg += "\n" + "\n".join(ev["continuation"][:50])
            content, cut = self.clip(msg, LOG_CONTENT_LIMIT)
            extra = {"level": ev["level"], "logger": ev["logger"], "log_kind": ev["kind"], **ev["fields"]}
            if ev.get("journal"):
                where = {"source_file": ev["journal"], "source_offset": ev["offset"]}
                origin = "systemd journal copy of Hermes log line (local time)"
                extra["journal_utc"] = ev.get("journal_utc")
            else:
                where = self.where(ev["file"], ev["offset"])
                origin = f"{posixpath.basename(ev['file'])} local time ({self.tz.description})"
            rec = self.add("log_event", session_id=ev["sid"], timestamp_utc=self._local_iso(ev["dt"]),
                           timestamp_origin=origin, content=content, content_truncated=cut, extra=extra, **where)
            if ev["kind"] == "turn_start":
                rec.channel = ev["fields"].get("platform")
                rec.model = ev["fields"].get("model")
                rec.extra["preview"] = self.red.text(ev["fields"].get("preview"))
            elif ev["kind"] == "tool":
                rec.tool_name = ev["fields"].get("tool")
                rec.tool_status = ev["fields"].get("status")
            elif ev["kind"] == "api_call":
                rec.model = ev["fields"].get("model")
            emitted += 1
        self.summary["log_events_emitted"] = emitted

    def _emit_history(self) -> None:
        path = self.p(".hermes_history")
        for dt, prompt, off in self.history:
            content, cut = self.clip(prompt)
            self.add("prompt_history", role="user", channel="cli", content=content, content_truncated=cut,
                     timestamp_utc=self._local_iso(dt),
                     timestamp_origin=f".hermes_history local time ({self.tz.description})",
                     **self.where(path, off))

    def _missing_sessions(self) -> None:
        """Sessions that left traces elsewhere but are gone from state.db."""
        known = {sid for sid, info in self.sessions.items() if info.get("provenance") == "intact"}
        recovered = {sid for sid, info in self.sessions.items() if info.get("provenance") != "intact"}
        traces: dict = {}
        for ev in self.log_events:
            if ev["sid"] and fmt.SESSION_ID_RE.fullmatch(ev["sid"]):
                t = traces.setdefault(ev["sid"], {"log_lines": 0, "first": ev["dt"], "last": ev["dt"]})
                t["log_lines"] += 1
                t["last"] = ev["dt"]
        for sid, key in getattr(self, "routing_sessions", {}).items():
            traces.setdefault(sid, {"log_lines": 0})["gateway_routing"] = key
        for sid, t in traces.items():
            if sid in known:
                continue
            where = []
            if t.get("log_lines"):
                where.append(f"{t['log_lines']} agent log line(s)")
            if t.get("gateway_routing"):
                where.append("gateway routing table")
            note = " (its deleted row was recovered)" if sid in recovered else ""
            self.add("deletion_indicator", session_id=sid,
                     timestamp_utc=self._local_iso(t.get("first")),
                     timestamp_origin="first agent log line for the session" if t.get("first") else None,
                     content=f"session {sid} appears in {', '.join(where)} but not in the live state.db{note}",
                     extra={k: (self._local_iso(v) if isinstance(v, datetime) else v) for k, v in t.items()})

    # -- other files -------------------------------------------------------------------------
    def _memories(self) -> None:
        paths = [self.p("SOUL.md")] + [posixpath.join(self.p("memories"), n)
                                       for n in self.src.listdir(self.p("memories")) if not n.endswith(".lock")]
        for path in paths:
            text = self.read_text(path)
            if text is None:
                continue
            ts, origin = self.file_ts(path)
            content, cut = self.clip(text)
            self.add("memory", content=content, content_truncated=cut, timestamp_utc=ts, timestamp_origin=origin,
                     extra={"kind": "persona" if path.endswith("SOUL.md") else "memory"}, **self.where(path))

    def _settings(self, text: str) -> dict:
        flat = flatten(text)
        out = {}
        for want in CONFIG_SETTINGS:
            if "[*]" in want:
                head, tail = want.split("[*]")
                for k, v in flat.items():
                    if k.startswith(head + "[") and k.endswith(tail):
                        out[k] = v
            elif want in flat:
                out[want] = flat[want]
        return {k: self.red.value_for_key(k, v) for k, v in out.items()}

    def _config(self) -> None:
        path = self.p("config.yaml")
        current = self.read_text(path)
        if current is not None:
            ts, origin = self.file_ts(path)
            settings = self._settings(current)
            self.summary["model"] = settings.get("model.default")
            self.summary["endpoint"] = settings.get("model.base_url")
            self.add("config", content="; ".join(f"{k}={v}" for k, v in settings.items()), timestamp_utc=ts,
                     timestamp_origin=origin, extra={"settings": settings, "kind": "config.yaml"}, **self.where(path))
        backups_dir = self.p("backups/config")
        snaps = []
        for name in self.src.listdir(backups_dir):
            m = BACKUP_NAME_RE.match(name)
            if m:
                snaps.append((m.group("ts"), m.group("kind"), posixpath.join(backups_dir, name)))
        snaps.sort()
        texts = [(ts, kind, p, self.read_text(p) or "") for ts, kind, p in snaps]
        for i, (ts, kind, p, text) in enumerate(texts):
            newer = texts[i + 1][3] if i + 1 < len(texts) else (current or "")
            diff = list(difflib.unified_diff(text.splitlines(), newer.splitlines(), "snapshot", "next", lineterm="", n=0))
            diff_text = self.red.text("\n".join(diff[:300]))
            local = datetime.strptime(ts, "%Y%m%d-%H%M%S")
            self.add("config_snapshot", timestamp_utc=self._local_iso(local),
                     timestamp_origin=f"backup file name (local time, {self.tz.description})",
                     content=diff_text or "(identical to the next version)",
                     content_truncated=len(diff) > 300,
                     extra={"kind": kind, "settings": self._settings(text), "diff_lines": len(diff)},
                     **self.where(p))

    def _credentials(self) -> None:
        env = self.p(".env")
        text = self.read_text(env)
        if text is not None:
            active, commented = [], []
            for line in text.splitlines():
                s = line.strip()
                if not s or "=" not in s:
                    continue
                target = commented if s.startswith("#") else active
                key, _, value = s.lstrip("#").strip().partition("=")
                key = key.strip()
                if key and key.replace("_", "").isalnum() and key.upper() == key:
                    target.append({"key": key, "value": self.red.value_for_key(key, value.strip()) if value.strip() else ""})
            ts, origin = self.file_ts(env)
            self.add("config", timestamp_utc=ts, timestamp_origin=origin,
                     content="credentials/settings set in .env: " + ", ".join(x["key"] for x in active),
                     extra={"kind": ".env", "active": active, "commented_out": [x["key"] for x in commented]},
                     **self.where(env))
        for rel in ("auth.json", "shared/nous_auth.json"):
            path = self.p(rel)
            data = _json(self.read_text(path))
            if data is None:
                continue
            keys = sorted(data.keys()) if isinstance(data, dict) else []
            providers = {}
            for k in keys:
                v = data.get(k)
                if isinstance(v, dict):
                    providers[k] = sorted(v.keys())[:30]
            ts, origin = self.file_ts(path)
            self.add("config", timestamp_utc=ts, timestamp_origin=origin,
                     content=f"credential store {rel}: " + ", ".join(keys),
                     extra={"kind": rel, "top_level_keys": keys, "entries": providers}, **self.where(path))

    def _channels(self) -> None:
        path = self.p("sessions/sessions.json")
        data = _json(self.read_text(path))
        if isinstance(data, dict):
            for key, entry in data.items():
                if not isinstance(entry, dict) or key.startswith("_"):
                    continue
                origin = entry.get("origin") or {}
                sid = entry.get("session_id")
                who = origin.get("user_name") or entry.get("display_name")
                uid = origin.get("user_id")
                if sid in self.sessions and uid:
                    self.sessions[sid]["remote_user"] = {"user_id": uid, "user_name": who}
                    for r in self.records:
                        if r.session_id == sid and r.artifact_type == "session":
                            r.extra["remote_user"] = {"user_id": uid, "user_name": who,
                                                      "platform": entry.get("platform")}
                created = self._naive_or_aware(entry.get("created_at"))
                self.add("config", session_id=sid, channel=f"{entry.get('platform')}:{uid}" if uid else entry.get("platform"),
                         timestamp_utc=created, timestamp_origin="sessions.json created_at (local time)" if created else None,
                         content=f"messaging route {key}: {entry.get('platform')} {origin.get('chat_type') or ''} "
                                 f"with {who} ({uid}) -> session {sid}",
                         extra={"kind": "session_routing", "session_key": key, "origin": origin},
                         **self.where(path))
        path = self.p("channel_directory.json")
        data = _json(self.read_text(path))
        if isinstance(data, dict):
            for platform, contacts in (data.get("platforms") or {}).items():
                for c in contacts or []:
                    if isinstance(c, dict):
                        self.add("config", channel=f"{platform}:{c.get('id')}",
                                 content=f"{platform} contact {c.get('name')} ({c.get('id')}, {c.get('type')})",
                                 extra={"kind": "channel_directory", **c}, **self.where(path))

    def _execution_state(self) -> None:
        path = self.p("gateway-starts.log")
        text = self.read_text(path)
        if text:
            for i, line in enumerate(text.split()):
                ts = epoch_to_iso(line)
                if ts:
                    self.add("execution", timestamp_utc=ts, timestamp_origin="gateway-starts.log epoch",
                             content="Hermes gateway started", extra={"kind": "gateway_start", "line": i + 1},
                             **self.where(path))
        for rel, kind in (("gateway_state.json", "gateway_state"), ("state/gateway.lifecycle.json", "gateway_lifecycle"),
                          ("state/gateway.heartbeat", "gateway_heartbeat")):
            path = self.p(rel)
            data = _json(self.read_text(path))
            if not isinstance(data, dict):
                continue
            ts = iso_from_aware_string(data.get("updated_at") or data.get("started_at") or "") or epoch_to_iso(data.get("start_time"))
            if kind == "gateway_state":
                self.summary["version"] = data.get("code_version")
                platforms = {k: (v or {}).get("state") for k, v in (data.get("platforms") or {}).items()}
                content = (f"gateway pid {data.get('pid')} {data.get('gateway_state')}; version {data.get('code_version')}; "
                           f"platforms {platforms}; argv {' '.join(data.get('argv') or [])}")
            elif kind == "gateway_heartbeat":
                mem = data.get("mem") or {}
                content = f"gateway pid {data.get('pid')} heartbeat; swap used {mem.get('swap_used_kib')} KiB"
            else:
                content = f"gateway pid {data.get('pid')} phase {data.get('phase')}"
            self.add("execution", timestamp_utc=ts, timestamp_origin=f"{rel} timestamp", content=content,
                     extra={"kind": kind, **{k: v for k, v in data.items() if k not in ("code_sha",)}}, **self.where(path))
        path = self.p("spawn-ledger.json")
        data = _json(self.read_text(path))
        for entry in data if isinstance(data, list) else []:
            if isinstance(entry, dict):
                self.add("execution", timestamp_utc=epoch_to_iso(entry.get("create_time")),
                         timestamp_origin="spawn-ledger create_time",
                         content=f"Hermes process pid {entry.get('pid')} spawned for {entry.get('purpose')} "
                                 f"(home {entry.get('hermes_home')})",
                         extra={"kind": "spawn", **entry}, **self.where(path))
        tdir = self.p("terminal-sessions")
        for name in self.src.listdir(tdir):
            path = posixpath.join(tdir, name)
            data = _json(self.read_text(path))
            if isinstance(data, dict):
                self.add("execution", session_id=data.get("session_id"), timestamp_utc=epoch_to_iso(data.get("ts")),
                         timestamp_origin="terminal-sessions ts",
                         content=f"session {data.get('session_id')} bound to terminal {name} (cwd {data.get('cwd')})",
                         extra={"kind": "terminal_binding", "tty": name, **data}, **self.where(path))
        path = self.p("runtime/active_sessions.json")
        data = _json(self.read_text(path))
        for entry in (data or {}).get("entries", []) if isinstance(data, dict) else []:
            if isinstance(entry, dict):
                self.add("execution", session_id=entry.get("session_id"),
                         timestamp_utc=epoch_to_iso(entry.get("started_at")), timestamp_origin="active_sessions started_at",
                         content=f"session {entry.get('session_id')} active in pid {entry.get('pid')} "
                                 f"via {entry.get('surface')}",
                         extra={"kind": "active_session", "pid": entry.get("pid"), "surface": entry.get("surface"),
                                "updated_utc": epoch_to_iso(entry.get("updated_at"))}, **self.where(path))

    def _install(self) -> None:
        path = self.p("logs/install.log")
        text = self.read_text(path)
        if text:
            offset = 0
            for line in text.splitlines(keepends=True):
                s = line.strip()
                if s.startswith("==>") or s.startswith("✓") or "Installation complete" in s:
                    m = INSTALL_TS_RE.search(s)
                    self.add("install", timestamp_utc=iso_from_aware_string(m.group(1)) if m else None,
                             timestamp_origin="install.log line timestamp" if m else None,
                             content=self.red.text(s[:1000]), extra={"kind": "install_log"},
                             **self.where(path, offset))
                offset += len(line.encode("utf-8"))
        rdir = self.p("logs/update_receipts")
        for name in self.src.listdir(rdir):
            if not name.endswith(".json") or name == "latest.json":
                continue
            path = posixpath.join(rdir, name)
            data = _json(self.read_text(path))
            if isinstance(data, dict):
                self.add("install", timestamp_utc=iso_from_aware_string(data.get("started_at") or ""),
                         timestamp_origin="update receipt started_at",
                         content=f"Hermes {data.get('kind')} {data.get('outcome')} (exit {data.get('exit_code')})",
                         extra={"kind": "update_receipt", "finished_utc": iso_from_aware_string(data.get("finished_at") or ""),
                                "steps": data.get("steps"), "warnings": data.get("warnings")}, **self.where(path))

    def _cron(self) -> None:
        path = self.p("cron/jobs.json")
        data = _json(self.read_text(path))
        jobs = data.get("jobs") if isinstance(data, dict) else data
        for job in jobs if isinstance(jobs, list) else []:
            if not isinstance(job, dict):
                continue
            jid = job.get("id") or job.get("job_id")
            prompt = job.get("prompt") or job.get("task") or job.get("message")
            self.cron_jobs[jid] = prompt
            self.add("config", channel=f"cron:{jid}", content=self.red.text(prompt),
                     timestamp_utc=iso_from_aware_string(str(job.get("created_at") or "")) or epoch_to_iso(job.get("created_at")),
                     timestamp_origin="cron job created_at", extra={"kind": "cron_job", **{k: v for k, v in job.items() if k != "prompt"}},
                     **self.where(path))
        self.summary["cron_jobs"] = len(self.cron_jobs)
        db = self.p("cron/executions.db")
        for row in self._small_table(db, "executions"):
            self.add("execution", channel=f"cron:{row.get('job_id')}",
                     timestamp_utc=iso_from_aware_string(str(row.get("started_at") or row.get("claimed_at") or "")),
                     timestamp_origin="cron executions started_at",
                     content=f"cron job {row.get('job_id')} run {row.get('status')}",
                     extra={"kind": "cron_execution", **row}, **self.where(db))
        odir = self.p("cron/output")
        for path in self.src.walk(odir):
            text = self.read_text(path)
            ts, origin = self.file_ts(path)
            content, cut = self.clip(text, 20000)
            self.add("execution", content=content, content_truncated=cut, timestamp_utc=ts, timestamp_origin=origin,
                     extra={"kind": "cron_output"}, **self.where(path))

    def _kanban(self) -> None:
        db = self.p("kanban.db")
        for table in ("tasks", "task_runs", "task_events", "task_comments"):
            for row in self._small_table(db, table):
                ts = next((row[k] for k in ("created_at", "started_at", "ts", "timestamp") if row.get(k)), None)
                self.add("execution", channel="kanban",
                         timestamp_utc=epoch_to_iso(ts) if isinstance(ts, (int, float)) else iso_from_aware_string(str(ts or "")),
                         timestamp_origin=f"kanban {table}",
                         content=self.red.text(json.dumps(row, default=str)[:4000]),
                         extra={"kind": f"kanban_{table}"}, **self.where(db))

    def _small_table(self, original: str, table: str) -> list:
        if not self.src.isfile(original):
            return []
        copy_dir = os.path.join(self.workdir, "aux", hashlib.sha1(original.encode()).hexdigest()[:8])
        local = self.src.materialize(original, copy_dir)
        if self.src.isfile(original + "-wal"):
            self.src.materialize(original + "-wal", copy_dir)
        try:
            conn = sqlite3.connect(local)
            conn.row_factory = sqlite3.Row
            rows = [dict(r) for r in conn.execute(f'SELECT * FROM "{table}" LIMIT 5000')]
            conn.close()
            return rows
        except sqlite3.DatabaseError:
            return []


def collect(ctx: ParseContext) -> list:
    records = []
    homes = discover_homes(ctx)
    ctx.summary.setdefault("hermes", [])
    for home in homes:
        h = HermesHome(ctx, home)
        try:
            records += h.parse()
        except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError) as exc:
            ctx.warn(f"{home}: parsing stopped ({type(exc).__name__}: {exc})")
            h.summary["error"] = str(exc)
            records += h.records
        ctx.summary["hermes"].append(h.summary)
    return records
