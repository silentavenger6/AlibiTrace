"""Source-pinned Ollama desktop SQLite parsing and experimental row recovery."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone

from ..sqlite.recover import recover
from ..timeutil import iso
from .ollama import MAX_DATABASE, MAX_ROWS, clean, read_bounded, store_key, text, where

MAX_ATTACHMENT = 8 * 1024 * 1024
SCHEMAS = {19}
PROVENANCE = {"stale_page": "recovered_stale_page", "wal": "recovered_wal",
              "freelist": "recovered_freelist", "freeblock": "recovered_freeblock"}


def timestamp(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        # These mapped columns use SQLite CURRENT_TIMESTAMP when no value was supplied.
        return iso(dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt)
    except (ValueError, OverflowError):
        return None


def _identifier(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable()


def _message_ok(row):
    return (_identifier(row.get("chat_id")) and row.get("role") in ("user", "assistant", "system", "tool")
            and isinstance(row.get("content"), str)
            and (row.get("created_at") is None or timestamp(row.get("created_at")) is not None))


def _chat_ok(row):
    return _identifier(row.get("id")) and isinstance(row.get("title"), str) and timestamp(row.get("created_at")) is not None


def _tool_ok(row):
    return (isinstance(row.get("message_id"), int) and row["message_id"] > 0
            and _identifier(row.get("function_name")) and isinstance(row.get("function_arguments"), str))


class Desktop:
    def __init__(self, ctx, root):
        self.ctx = ctx
        self.src = ctx.source
        self.path = root + "/db.sqlite"
        self.store = store_key(self.path)
        self.records = []
        self.messages = {}
        self.summary = {"root": root, "surface": "desktop", "application_version": None}

    def emit(self, kind, table, row, version=None, **kwargs):
        path = self.path + "-wal" if version and version.file == "wal" else self.path
        extra = {"surface": "desktop", "store_id": self.store,
                 "schema_version": self.summary.get("schema_version")}
        extra.update(kwargs.pop("extra", {}))
        if version:
            extra["recovery"] = {"status": version.status, "where": version.where(),
                                 "complete": version.complete, "also_found": version.also_found[:20],
                                 "interpretation": "historical candidate; not proof of user deletion"}
            if version.status == "superseded":
                extra["version"] = "superseded"
        r = self.ctx.record("ollama", kind, sqlite_table=table,
                            sqlite_rowid=row.get("_rowid", row.get("id") if isinstance(row.get("id"), int) else None),
                            provenance=PROVENANCE[version.source] if version else "intact",
                            extra=extra, **where(self.ctx, path), **kwargs)
        if version:
            r.sqlite_page = version.pgno
            r.wal_frame = version.wal_frame
            r.wal_salt_generation = version.wal_generation
            r.source_offset = version.file_offset
            r.content_truncated = r.content_truncated or not version.complete
            r.notes = "; ".join([f"{version.status} candidate recovered from {version.where()}"] + version.notes)
        self.records.append(r)
        return r

    def rows(self, conn, table, query=None):
        try:
            cursor = conn.execute(query or f'SELECT rowid AS _rowid, * FROM "{table}" ORDER BY rowid')
            for index, row in enumerate(cursor):
                if index >= MAX_ROWS:
                    self.ctx.warn(f"{self.path}: {table} truncated at {MAX_ROWS} rows")
                    self.summary["rows_limited"] = True
                    break
                yield dict(row)
        except sqlite3.DatabaseError as exc:
            self.ctx.warn(f"{self.path}: cannot parse {table} ({exc})")

    def parse(self):
        if not self.src.isfile(self.path):
            return
        try:
            db_bytes = read_bounded(self.ctx, self.path, MAX_DATABASE)
            wal_path = self.path + "-wal"
            wal_bytes = read_bounded(self.ctx, wal_path, MAX_DATABASE) if self.src.isfile(wal_path) else None
            work = self.ctx.subdir("ollama", self.store)
            copy = os.path.join(work, "db.sqlite")
            # A retained/reused workspace must not contribute stale sidecars.
            for suffix in ("", "-wal", "-shm", "-journal"):
                if os.path.lexists(copy + suffix):
                    os.unlink(copy + suffix)
            with open(copy, "wb") as fh:
                fh.write(db_bytes)
            if wal_bytes:
                with open(copy + "-wal", "wb") as fh:
                    fh.write(wal_bytes)
            if self.src.isfile(self.path + "-journal"):
                self.ctx.warn(f"{self.path}: rollback journal inventoried but replay/recovery is unsupported")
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
                columns = {}
                for table in ("settings", "chats", "messages", "tool_calls", "attachments"):
                    # Never follow schema views supplied by evidence as tables.
                    obj = conn.execute("SELECT type FROM sqlite_master WHERE name=?", (table,)).fetchone()
                    columns[table] = {r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')} \
                        if obj and obj[0] == "table" else set()
                for table, required in (("chats", {"id", "title", "created_at"}),
                                         ("messages", {"id", "chat_id", "role", "content", "created_at"})):
                    if not required <= columns[table]:
                        self.summary["unsupported_schema"] = True
                        self.ctx.warn(f"{self.path}: unsupported Ollama {table} layout; missing {sorted(required - columns[table])}")
                        return
                settings = list(self.rows(conn, "settings")) if columns["settings"] else []
                version = settings[0].get("schema_version") if settings else None
                self.summary["schema_version"] = version
                if version not in SCHEMAS:
                    self.ctx.warn(f"{self.path}: untested Ollama schema {version!r}; compatible intact fields only; recovery disabled")
                for row in settings:
                    self.emit("config", "settings", row, extra={"kind": "desktop_settings", "settings": clean(self.ctx, row)})
                    custom = row.get("models")
                    if isinstance(custom, str) and custom and custom.replace("\\", "/").rstrip("/") not in \
                            getattr(self.ctx, "_ollama_layout").models:
                        self.ctx.warn(f"{self.path}: stored model root {custom!r} unresolved; supply --ollama-models for collected custom roots")
                for row in self.rows(conn, "chats"):
                    self.chat(row)
                for row in self.rows(conn, "messages"):
                    self.message(row)
                self.summary["messages_live"] = len(self.messages)
                if {"id", "message_id", "type", "function_name", "function_arguments", "function_result"} <= columns["tool_calls"]:
                    for row in self.rows(conn, "tool_calls"):
                        self.tool(row)
                elif columns["tool_calls"]:
                    self.ctx.warn(f"{self.path}: unsupported tool_calls layout")
                if {"id", "message_id", "filename", "data"} <= columns["attachments"]:
                    for row in self.rows(conn, "attachments", "SELECT id, message_id, filename, length(data) AS byte_length, "
                                          f"substr(data,1,{MAX_ATTACHMENT + 1}) AS bounded_data FROM attachments ORDER BY id"):
                        self.attachment(row)
                if self.ctx.recover and version in SCHEMAS and not self.summary.get("rows_limited"):
                    tables = {"chats": (3, _chat_ok), "messages": (min(13, len(columns["messages"])), _message_ok)}
                    if {"id", "message_id", "function_name", "function_arguments"} <= columns["tool_calls"]:
                        tables["tool_calls"] = (5, _tool_ok)
                    try:
                        versions, stats = recover(db_bytes, wal_bytes, conn, tables)
                        self.summary["recovery"] = {k: v for k, v in stats.items() if k != "wal"}
                        self.summary["wal"] = stats.get("wal")
                        # Recovered tool rows are never joined to a current message just because its ID matches.
                        for v in versions:
                            row = dict(v.values, _rowid=v.rowid)
                            {"chats": self.chat, "messages": self.message, "tool_calls": self.tool}[v.table](row, v)
                    except (ValueError, sqlite3.DatabaseError, IndexError, KeyError, OverflowError) as exc:
                        self.ctx.warn(f"{self.path}: experimental recovery failed ({exc}); intact output retained")
            finally:
                conn.close()
        except sqlite3.DatabaseError as exc:
            self.summary["error"] = str(exc)
            self.ctx.warn(f"{self.path}: Ollama database parsing stopped ({exc})")

    def chat(self, row, version=None):
        if not _chat_ok(row):
            self.ctx.warn(f"{self.path}: invalid chat row {row.get('_rowid')!r} skipped")
            return
        content, cut = text(self.ctx, row.get("title"))
        self.emit("session", "chats", row, version, session_id=row.get("id"), content=content, content_truncated=cut,
                  timestamp_utc=timestamp(row.get("created_at")), timestamp_origin="chats.created_at (SQLite UTC default / stored offset)",
                  extra={"timestamp_original": row.get("created_at")})

    def message(self, row, version=None):
        if not _message_ok(row) or (row.get("id") is not None and not isinstance(row.get("id"), int)):
            self.ctx.warn(f"{self.path}: invalid message row {row.get('_rowid')!r} skipped")
            return
        if not version:
            self.messages[row["id"]] = row
        content, cut = text(self.ctx, row.get("content"))
        thinking, thinking_cut = text(self.ctx, row.get("thinking"))
        extra = {"timestamp_original": row.get("created_at"), "updated_at_original": row.get("updated_at"),
                 "thinking": thinking, "thinking_truncated": thinking_cut,
                 "stream": row.get("stream"), "model_cloud_recorded": row.get("model_cloud"),
                 "model_ollama_host_recorded": row.get("model_ollama_host")}
        self.emit("message", "messages", row, version, session_id=row.get("chat_id"), sequence=row.get("id"),
                  role=row.get("role"), content=content, content_truncated=cut, model=row.get("model_name"),
                  timestamp_utc=timestamp(row.get("created_at")), timestamp_origin="messages.created_at (SQLite UTC default / stored offset)",
                  extra=extra)
        if row.get("tool_result") is not None:
            result, clipped = text(self.ctx, row["tool_result"])
            self.emit("tool_result", "messages", row, version, session_id=row.get("chat_id"), sequence=row.get("id"),
                      tool_result=result, content_truncated=clipped,
                      timestamp_utc=timestamp(row.get("created_at")), timestamp_origin="messages.created_at",
                      extra={"result_kind": "message.tool_result", "locator": "message-result",
                             "parent_message_id": row.get("id")})

    def tool(self, row, version=None):
        if not _tool_ok(row):
            self.ctx.warn(f"{self.path}: invalid tool row {row.get('_rowid')!r} skipped")
            return
        parent = self.messages.get(row.get("message_id"), {}) if version is None else {}
        arguments, cut = text(self.ctx, row.get("function_arguments"))
        common = {"session_id": parent.get("chat_id"), "sequence": parent.get("id"),
                  "tool_name": row.get("function_name"),
                  "timestamp_utc": timestamp(parent.get("created_at")),
                  "timestamp_origin": "parent messages.created_at" if parent else None}
        extra = {"parent_message_id": row.get("message_id"), "native_tool_row_id": row.get("id"),
                 "native_type": row.get("type"), "parent_missing": not bool(parent)}
        self.emit("tool_call", "tool_calls", row, version, tool_args=arguments, content_truncated=cut,
                  extra=dict(extra), **common)
        if row.get("function_result") is not None:
            result, clipped = text(self.ctx, row["function_result"])
            self.emit("tool_result", "tool_calls", row, version, tool_result=result, content_truncated=clipped,
                      extra=dict(extra, result_kind="tool_calls.function_result"), **common)

    def attachment(self, row):
        parent = self.messages.get(row.get("message_id"), {})
        data = row["bounded_data"]
        bounded = isinstance(data, bytes) and isinstance(row["byte_length"], int) and row["byte_length"] <= MAX_ATTACHMENT
        digest = hashlib.sha256(data).hexdigest() if bounded else None
        export = None
        if not bounded:
            self.ctx.warn(f"{self.path}: attachment {row['id']} exceeds limit or is malformed; metadata only")
        elif self.ctx.extract_attachments and self.ctx.output_dir:
            used = getattr(self.ctx, "_ollama_attachment_export_bytes", 0)
            if used + len(data) > 64 * 1024 * 1024:
                self.ctx.warn(f"{self.path}: total attachment export limit reached; metadata only")
                bounded = False
        if bounded and self.ctx.extract_attachments and self.ctx.output_dir:
            export = f"attachments/{self.store}-{row['id']}-{digest[:12]}.bin"
            destination = os.path.join(self.ctx.output_dir, *export.split("/"))
            from pathlib import Path
            resolved = Path(destination).resolve()
            if Path(self.ctx.output_dir).resolve() not in resolved.parents:
                raise ValueError("attachment output escapes report directory")
            if os.path.exists(destination) and os.stat(destination).st_nlink > 1:
                raise ValueError("refusing to overwrite a hard-linked attachment destination")
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with open(destination, "wb") as fh:
                fh.write(data)
            self.ctx._ollama_attachment_export_bytes = getattr(self.ctx, "_ollama_attachment_export_bytes", 0) + len(data)
        self.emit("config", "attachments", row, session_id=parent.get("chat_id"),
                  extra={"kind": "attachment", "parent_message_id": row.get("message_id"),
                         "filename": self.ctx.redactor.text(row.get("filename")), "byte_length": row["byte_length"],
                         "attachment_sha256": digest, "export_relative_path": export,
                         "content_not_exported": export is None})
