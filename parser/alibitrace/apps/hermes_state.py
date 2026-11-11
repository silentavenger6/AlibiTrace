"""Hermes state.db: sessions, messages, tool calls and deleted-row recovery."""
from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime, timedelta
from typing import Optional

from ..schema import Record
from ..sqlite.fts5 import GAP, RowidFilter, data_table_specs, fts5_tables, recover_fts5_text
from ..sqlite.recover import recover, table_signature
from ..timeutil import epoch_to_iso, iso, iso_from_aware_string, parse_iso
from . import hermes_formats as fmt
from .hermes_common import (FILE_PATH_ARGS, FILE_TOOL_OPS, PROVENANCE, RECOVERY_TABLES, SYNTHETIC_USER_PREFIXES, _json, _tool_status, channel_for)

_SLACK = timedelta(seconds=5)


def _note(r: Record, text: str) -> None:
    r.notes = f"{r.notes}; {text}" if r.notes else text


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
