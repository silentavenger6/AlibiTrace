"""Hermes state.db: sessions, messages, tool calls and deleted-row recovery."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime
from typing import Optional

from ..schema import Record
from ..sqlite.recover import recover, table_signature
from ..timeutil import epoch_to_iso, iso_from_aware_string
from . import hermes_formats as fmt
from .hermes_common import (FILE_PATH_ARGS, FILE_TOOL_OPS, PROVENANCE, RECOVERY_TABLES, SYNTHETIC_USER_PREFIXES, _json, _tool_status, channel_for)


class StateMixin:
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

    # -- logs ------------------------------------------------------------------------------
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
