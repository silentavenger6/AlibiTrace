"""LM Studio agent app ("bionic", LM Studio 0.4 and later) chat databases.

Layout observed on Windows, 2026-11 (26 schema migrations):

  <.lmstudio>/apps/bionic/.internal/ng-sessions.sqlite        default project
  <.lmstudio>/apps/bionic/projects/<id>/.internal/ng-sessions.sqlite
  <.lmstudio>/apps/bionic/projects/<id>/project.json            project name
  <.lmstudio>/apps/bionic/projects/<id>/workspace/              files the agent wrote
  <.lmstudio>/apps/bionic/server-logs/YYYY-MM/*.log

``sessions`` holds one row per session (``session_json``: model, system prompt,
working directory; ``parent_session_id`` for sub-agents). ``chat_entries`` is a
linked list: each entry's ``previous_id`` points at the one before it and a
session's ``committed_head_entry_id`` is its latest entry. Message entries carry
parts: ``text``, ``reasoning``, ``toolCallRequest`` and ``toolCallResult``, the
last two joined by ``uniqueToolCallId``.

Rows deleted or rewritten since are looked for with the shared SQLite recovery
(WAL frames, stale pages, freelist pages, freeblocks). LM Studio rewrites rows
itself (context compaction, forks), so a recovered entry is a historical
candidate, never proof that a user deleted anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import sqlite3

from ..sqlite.recover import recover
from ..timeutil import epoch_to_iso
from .hermes_common import FILE_PATH_ARGS, FILE_TOOL_OPS

APP = "lmstudio"
DB_NAME = "ng-sessions.sqlite"
BASIS = "LM Studio agent app (bionic) ng-sessions.sqlite, observed 2026-11 on Windows"
MAX_DATABASE = 256 * 1024 * 1024
MAX_ROWS = 100_000
MAX_WORKSPACE_FILES = 5_000
CHAIN_LIMIT = 100_000
PROVENANCE = {"stale_page": "recovered_stale_page", "wal": "recovered_wal",
              "freelist": "recovered_freelist", "freeblock": "recovered_freeblock"}
REQUIRED = {"sessions": {"session_id", "session_json", "updated_timestamp"},
            "chat_entries": {"id", "previous_id", "entry_json"}}
ID_RE = re.compile(r"^[0-9A-Za-z_.:-]{1,128}$")


def _ident(value) -> bool:
    return isinstance(value, str) and bool(ID_RE.match(value))


def _entry_ok(r: dict) -> bool:
    j = r.get("entry_json")
    return _ident(r.get("id")) and isinstance(j, str) and j.startswith("{") and '"type"' in j[:400]


def _session_ok(r: dict) -> bool:
    j = r.get("session_json")
    ts = r.get("updated_timestamp")
    return (_ident(r.get("session_id")) and isinstance(j, str) and j.startswith("{")
            and isinstance(ts, int) and 1.4e12 < ts < 4.2e12)


def _ms(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 1.4e12 < value < 4.2e12:
        return epoch_to_iso(value / 1000)
    return None


def _key(*parts) -> str:
    return hashlib.sha256("\0".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:24]


# -- discovery --------------------------------------------------------------------------

def find(src, root: str) -> dict:
    """Bionic artifacts under one LM Studio root (a ``.lmstudio`` folder)."""
    base = root + "/apps/bionic"
    out = {"databases": [], "projects": {}, "logs": [], "workspace": [], "sidecars": []}
    if not src.isdir(base):
        return out
    candidates = [(base + "/.internal/" + DB_NAME, "default-project-identifier", base)]
    for pid in sorted(src.listdir(base + "/projects")):
        pdir = base + "/projects/" + pid
        if src.isdir(pdir):
            candidates.append((pdir + "/.internal/" + DB_NAME, pid, pdir))
            if src.isfile(pdir + "/project.json"):
                out["projects"][pid] = pdir + "/project.json"
    for db, pid, pdir in candidates:
        if src.isfile(db):
            out["databases"].append((db, pid, pdir))
        out["sidecars"] += [db + s for s in ("-wal", "-shm") if src.isfile(db + s)]
        for ws in (pdir + "/workspace",):
            for path in src.walk(ws):
                if len(out["workspace"]) >= MAX_WORKSPACE_FILES:
                    break
                if src.isfile(path):
                    out["workspace"].append((path, pid, ws))
    out["logs"] = [p for p in src.walk(base + "/server-logs") if src.isfile(p)]
    return out


def project_names(ctx, projects: dict) -> dict:
    names = {"default-project-identifier": "Default project"}
    for pid, path in projects.items():
        try:
            data = json.loads(ctx.source.read_bytes(path, 64 * 1024).decode("utf-8", "replace"))
            if isinstance(data, dict) and isinstance(data.get("name"), str):
                names[pid] = data["name"][:200]
        except (OSError, ValueError):
            ctx.warn(f"{path}: unreadable LM Studio project.json")
    return names


# -- one database ---------------------------------------------------------------------

class BionicDatabase:
    def __init__(self, ctx, path: str, project_id: str, project_name: str, helpers):
        self.ctx, self.path = ctx, path
        self.project_id, self.project_name = project_id, project_name
        self.h = helpers                    # (where, clean, text, read_bounded) from lmstudio.py
        self.store = _key(path)
        self.records: list = []
        self.stats = {"path": path, "project": project_name, "sessions": 0, "entries": 0,
                      "messages": 0, "tool_calls": 0, "tool_results": 0, "recovered_entries": 0,
                      "recovered_sessions": 0, "unlinked_entries": 0, "skipped_entry_types": {}}
        self.prompts_seen: set = set()
        self.sub_scopes: set = set()        # report session ids of sub-agent sessions

    # records -----------------------------------------------------------------------
    def emit(self, kind, version=None, **fields):
        extra = {"surface": "bionic", "store_id": self.store, "project_id": self.project_id,
                 "project_name": self.project_name}
        extra.update(fields.pop("extra", {}) or {})
        path = self.path + "-wal" if version is not None and version.file == "wal" else self.path
        if version is not None:
            extra["recovery"] = {"status": version.status, "where": version.where(),
                                 "complete": version.complete, "also_found": version.also_found[:20],
                                 "interpretation": "historical candidate; not proof of user deletion"}
        r = self.ctx.record(APP, kind, provenance=PROVENANCE[version.source] if version is not None else "intact",
                            extra=self.h.clean(self.ctx, extra), **self.h.where(self.ctx, path), **fields)
        if version is not None:
            r.sqlite_page = version.pgno
            r.wal_frame = version.wal_frame
            r.wal_salt_generation = version.wal_generation
            r.source_offset = version.file_offset
            r.content_truncated = r.content_truncated or not version.complete
            r.notes = "; ".join([f"{version.status} candidate recovered from {version.where()}"] + version.notes)
        self.records.append(r)
        return r

    # parse --------------------------------------------------------------------------
    def parse(self):
        work = self.ctx.subdir("lmstudio", self.store)
        copy = os.path.join(work, DB_NAME)
        for suffix in ("", "-wal", "-shm", "-journal"):
            if os.path.lexists(copy + suffix):
                os.unlink(copy + suffix)
        db_bytes = self.h.read_bounded(self.ctx, self.path, MAX_DATABASE)
        wal_bytes = None
        with open(copy, "wb") as fh:
            fh.write(db_bytes)
        if self.ctx.source.isfile(self.path + "-wal"):
            wal_bytes = self.h.read_bounded(self.ctx, self.path + "-wal", MAX_DATABASE)
            with open(copy + "-wal", "wb") as fh:
                fh.write(wal_bytes)
        self.wal = ({"path": self.path + "-wal", "sha256": self.ctx.source.sha256(self.path + "-wal")}
                    if wal_bytes else None)
        conn = sqlite3.connect(copy)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema=OFF")
            for table, need in REQUIRED.items():
                have = {r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')}
                if not need <= have:
                    self.ctx.warn(f"{self.path}: unsupported LM Studio {table} layout; missing {sorted(need - have)}")
                    return
            sessions = [dict(r) for r in conn.execute(
                "SELECT rowid AS _rowid, * FROM sessions ORDER BY rowid LIMIT ?", (MAX_ROWS,))]
            entries = [dict(r) for r in conn.execute(
                "SELECT rowid AS _rowid, * FROM chat_entries ORDER BY rowid LIMIT ?", (MAX_ROWS,))]
            if len(entries) >= MAX_ROWS:
                self.ctx.warn(f"{self.path}: chat_entries row limit reached")
            versions = []
            if self.ctx.recover:
                try:
                    versions, rstats = recover(db_bytes, wal_bytes, conn,
                                               {"chat_entries": (3, _entry_ok), "sessions": (5, _session_ok)})
                    self.stats["recovery"] = {k: v for k, v in rstats.items() if k != "wal"}
                except (ValueError, sqlite3.DatabaseError, IndexError, KeyError, OverflowError) as exc:
                    self.ctx.warn(f"{self.path}: recovery failed ({exc}); intact output retained")
        finally:
            conn.close()
        self.build(sessions, entries, versions)

    def build(self, sessions, entries, versions):
        live = {}
        for row in entries:
            obj = self._json(row.get("entry_json"))
            if _ident(row.get("id")):
                live[row["id"]] = {"row": row, "obj": obj, "version": None}
        rec_entries, rec_sessions = {}, []
        for v in versions:
            row = dict(v.values, _rowid=v.rowid)
            if v.table == "sessions":
                if not any(s.get("session_id") == row.get("session_id") and s.get("session_json") == row.get("session_json")
                           for s in sessions):
                    rec_sessions.append((row, v))
                continue
            nid = row.get("id")
            if not _ident(nid):
                continue
            cur = live.get(nid)
            if cur and cur["row"].get("entry_json") == row.get("entry_json"):
                continue                                   # same row found again: nothing new
            if nid in rec_entries and (rec_entries[nid]["version"].complete or not v.complete):
                rec_entries[nid]["version"].also_found.append(v.where())
                continue
            if cur:
                v.status = "superseded"
            rec_entries[nid] = {"row": row, "obj": self._json(row.get("entry_json")), "version": v}
        self.stats["entries"] = len(live)
        self.stats["recovered_entries"] = len(rec_entries)

        # sessions: parents first, so a fork's shared history stays with the session it came from
        smap = {s["session_id"]: (s, None) for s in sessions if _ident(s.get("session_id"))}
        for row, v in rec_sessions:
            if _ident(row.get("session_id")) and row["session_id"] not in smap:
                smap[row["session_id"]] = (row, v)

        def depth(sid, seen=()):
            parent = smap[sid][0].get("parent_session_id")
            return 0 if parent not in smap or parent in seen else 1 + depth(parent, seen + (sid,))
        order = sorted(smap, key=lambda sid: (depth(sid), smap[sid][0].get("updated_timestamp") or 0, sid))

        titles = {}
        for e in list(live.values()) + list(rec_entries.values()):
            o = e["obj"] or {}
            if o.get("type") == "subSessionReference" and _ident(o.get("sessionId")):
                titles.setdefault(o["sessionId"], o.get("doneTitle") or o.get("workingTitle"))

        def get(eid):
            return live.get(eid) or rec_entries.get(eid)

        owner, position, fork, how = {}, {}, {}, {}

        def walk(sid, head, label, number):
            chain, cur = [], head
            while cur and get(cur) and len(chain) < CHAIN_LIMIT:
                if cur in owner:
                    fork.setdefault(sid, cur)
                    break
                chain.append(cur)
                cur = get(cur)["row"].get("previous_id")
            for i, eid in enumerate(reversed(chain)):
                owner[eid], how[eid] = sid, label
                if number:
                    position[eid] = i

        # 1. each session's current head, parents first so shared history stays with the parent
        for sid in order:
            walk(sid, smap[sid][0].get("committed_head_entry_id"), "committed_chain", True)
        # 2. redirects: when LM Studio compacts a conversation the chain continues in a separate
        #    replay chain that a redirect entry points to
        changed = True
        while changed:
            changed = False
            for eid in list(owner):
                e = get(eid)
                obj = e["obj"] or {}
                target = e["row"].get("redirect_to_id") or (obj.get("to") if obj.get("type") == "redirect" else None)
                if _ident(target) and target not in owner and get(target):
                    walk(owner[eid], target, "redirect_target", False)
                    changed = True
        # 3. heads that recovered (earlier) versions of a session row pointed at: history the
        #    session once had, e.g. before LM Studio compacted or forked the conversation
        for row, v in rec_sessions:
            if row.get("session_id") in smap:
                walk(row["session_id"], row.get("committed_head_entry_id"), "earlier_session_head", False)

        def chain_root(eid):
            seen, cur = [], eid
            while cur and get(cur) and cur not in seen and len(seen) < CHAIN_LIMIT:
                if cur in owner:
                    return ("session", owner[cur])
                seen.append(cur)
                cur = get(cur)["row"].get("previous_id")
            return ("chain", seen[-1] if seen else eid)

        scope = {sid: _key(self.path, sid) for sid in smap}
        session_recs = {}
        for sid in order:
            row, v = smap[sid]
            session_recs[sid] = self.session(row, v, scope[sid], titles.get(sid), fork.get(sid))
            if row.get("parent_session_id"):
                self.sub_scopes.add(scope[sid])
        for sid, rec in session_recs.items():
            parent = smap[sid][0].get("parent_session_id")
            if parent in session_recs:
                rec.extra["parent_session_record_id"] = session_recs[parent].record_id
                rec.extra["parent_session_id"] = scope[parent]
                session_recs[parent].extra.setdefault("sub_session_ids", []).append(scope[sid])

        firsts, orphan_chains = {}, set()
        for group, is_recovered in ((live, False), (rec_entries, True)):
            for eid, e in group.items():
                if not is_recovered and eid in owner:
                    sid, status = owner[eid], how[eid]
                else:
                    kind, target = chain_root(eid)
                    if kind == "session":
                        sid = target
                        status = ("earlier_version_of_live_entry" if is_recovered and eid in live
                                  else how.get(eid) if how.get(eid) in ("earlier_session_head", "redirect_target")
                                  else "off_committed_chain")
                    else:
                        sid, status = None, "unlinked_chain"
                if sid is None:
                    # no session row reaches this entry: group it with the entries it is chained to
                    self.stats["unlinked_entries"] += 1
                    orphan_chains.add(target)
                    sess_scope = _key(self.path, "chain", target)
                else:
                    sess_scope = scope[sid]
                model = session_recs[sid].model if sid else None
                ts = self._time(eid, live, rec_entries)
                seq = position.get(eid) if (not is_recovered and status == "committed_chain") else None
                self.entry(e, sess_scope, seq, status, model, ts, None if sid else target)
                if sid and ts[0] and (sid not in firsts or ts[0] < firsts[sid]):
                    firsts[sid] = ts[0]
        self.stats["unlinked_chains"] = len(orphan_chains)
        for sid, rec in session_recs.items():
            if firsts.get(sid):
                rec.timestamp_utc, rec.timestamp_origin = firsts[sid], "first chat entry createdTimestamp"
        self.stats["sessions"] = len(session_recs)
        self.stats["recovered_sessions"] = sum(1 for _, v in smap.values() if v is not None)

    # helpers -------------------------------------------------------------------------
    def _json(self, value):
        if not isinstance(value, str):
            return None
        try:
            obj = json.loads(value)
            return obj if isinstance(obj, dict) else None
        except (ValueError, RecursionError):
            return None

    def _time(self, eid, live, rec):
        """An entry's own createdTimestamp, else the nearest earlier entry's (labelled estimate)."""
        cur, steps = eid, 0
        while cur and steps < 200:
            e = live.get(cur) or rec.get(cur)
            if not e:
                break
            ts = _ms((e["obj"] or {}).get("createdTimestamp"))
            if ts:
                return ts, ("chat entry createdTimestamp" if steps == 0
                            else f"estimated: time of the preceding chat entry {cur}")
            cur, steps = e["row"].get("previous_id"), steps + 1
        return None, None

    def session(self, row, version, scope, title, fork_from):
        data = self._json(row.get("session_json")) or {}
        spec = data.get("modelSpecifier") if isinstance(data.get("modelSpecifier"), dict) else {}
        params = data.get("sessionParams") if isinstance(data.get("sessionParams"), dict) else {}
        model = spec.get("indexedModelIdentifier") or spec.get("identifier")
        prompt = data.get("baseSystemPrompt")
        extra = {"native_session_id": row.get("session_id"), "native_session_key": row.get("session_id"),
                 "cwd": params.get("working_directory"),
                 "reasoning_level": (data.get("inferenceConfig") or {}).get("reasoningLevel")
                 if isinstance(data.get("inferenceConfig"), dict) else None,
                 "client_time_zone": data.get("clientTimeZone"),
                 "updated_utc": _ms(row.get("updated_timestamp")),
                 "is_transient": bool(row.get("is_transient")), "is_temporary": bool(row.get("is_temporary")),
                 "native_parent_session_id": row.get("parent_session_id"),
                 "session_kind": "sub-session" if row.get("parent_session_id") else "session",
                 "context_tokens": data.get("contextEstimation"), "committed_wal": self.wal,
                 "locator": f"session:{row.get('session_id')}"}
        if fork_from:
            extra["history_shared_from_entry"] = fork_from
        if isinstance(prompt, str) and prompt:
            digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
            extra["system_prompt_hash"] = digest
            if digest not in self.prompts_seen:
                self.prompts_seen.add(digest)
                body, cut = self.h.text(self.ctx, prompt)
                self.emit("config", version, content=body, content_truncated=cut, sqlite_table="sessions",
                          sqlite_rowid=row.get("_rowid"),
                          extra={"setting": "system_prompt", "hash": digest, "locator": f"system_prompt:{digest}"})
        name = row.get("session_name") or row.get("suggested_session_name") or title
        body, cut = self.h.text(self.ctx, name) if isinstance(name, str) and name else (None, False)
        return self.emit("session", version, session_id=scope, content=body, content_truncated=cut, model=model,
                         timestamp_utc=_ms(row.get("updated_timestamp")),
                         timestamp_origin="sessions.updated_timestamp (last update)",
                         sqlite_table="sessions", sqlite_rowid=row.get("_rowid"), extra=extra)

    def entry(self, e, scope, sequence, status, model, ts, chain_root=None):
        obj, row, version = e["obj"], e["row"], e["version"]
        common = {"session_id": scope, "sequence": sequence, "timestamp_utc": ts[0], "timestamp_origin": ts[1],
                  "sqlite_table": "chat_entries", "sqlite_rowid": row.get("_rowid")}
        base = {"native_entry_id": row.get("id"), "previous_entry_id": row.get("previous_id"),
                "chain_status": status, "committed_wal": self.wal}
        if chain_root:
            base["chain_root_entry_id"] = chain_root
        if obj is None:
            # partial recovered bytes: keep what is legible, never guess the structure
            raw = row.get("entry_json")
            if not isinstance(raw, str) or not raw:
                return None
            role = re.search(r'"role"\s*:\s*"(user|assistant|tool|system)"', raw)
            body, cut = self.h.text(self.ctx, raw)
            return self.emit("message", version, role=role.group(1) if role else None, content=body,
                             content_truncated=True, model=model,
                             extra={**base, "payload_status": "partial_or_malformed_json",
                                    "locator": f"entry:{row.get('id')}"}, **common)
        kind = obj.get("type")
        source = obj.get("source") if isinstance(obj.get("source"), dict) else {}
        base["entry_source"] = {k: source.get(k) for k in ("type", "ngModule", "handler", "toolId") if source.get(k)}
        if kind == "message" and isinstance(obj.get("message"), dict):
            return self.message(obj, base, common, model, version)
        if kind == "fileReference" and isinstance(obj.get("filePath"), str):
            return self.emit("file_operation", version, content=obj["filePath"],
                             tool_call_id=obj.get("associatedUniqueToolCallId"),
                             extra={**base, "path": obj["filePath"], "operation": "referenced",
                                    "locator": f"entry:{row.get('id')}"}, **common)
        if kind == "elicitationResponse":
            answers = [a.get("value") for a in obj.get("answers") or [] if isinstance(a, dict)]
            body, cut = self.h.text(self.ctx, "\n".join(str(a) for a in answers if a is not None))
            return self.emit("message", version, role="user", content=body, content_truncated=cut, model=model,
                             extra={**base, "kind": "elicitation_response", "native_request_id": obj.get("requestId"),
                                    "locator": f"entry:{row.get('id')}"}, **common)
        if kind in ("subSessionReference", "elicitationRequest", "interrupted"):
            label = {"subSessionReference": f"Started sub-session: {obj.get('doneTitle') or obj.get('workingTitle') or ''}",
                     "elicitationRequest": "Agent asked the user a question",
                     "interrupted": "Turn interrupted"}[kind]
            return self.emit("log_event", version, content=label.strip(),
                             tool_call_id=obj.get("associatedUniqueToolCallId") or obj.get("reviewForUniqueToolCallId"),
                             extra={**base, "kind": kind, "native_sub_session_id": obj.get("sessionId"),
                                    "locator": f"entry:{row.get('id')}"}, **common)
        skipped = self.stats["skipped_entry_types"]
        skipped[str(kind)] = skipped.get(str(kind), 0) + 1
        return None

    def message(self, obj, base, common, model, version):
        msg = obj["message"]
        role = msg.get("role") if isinstance(msg.get("role"), str) else None
        parts = [p for p in msg.get("parts") or [] if isinstance(p, dict)]
        texts = [p["text"] for p in parts if p.get("type") == "text" and isinstance(p.get("text"), str)]
        thoughts = [p["text"] for p in parts if p.get("type") == "reasoning" and isinstance(p.get("text"), str)]
        eid = base["native_entry_id"]
        extra = {**base, "hidden": bool(obj.get("hidden")), "context_tokens": obj.get("context"),
                 "locator": f"entry:{eid}"}
        handler = base["entry_source"].get("handler")
        if handler == "compaction":
            extra["compaction_replay"] = True
        if obj.get("hidden") or handler in ("compaction", "preUser"):
            extra["synthetic"] = True
            extra["synthetic_reason"] = ("re-inserted by LM Studio context compaction" if handler == "compaction"
                                         else "inserted by LM Studio, not typed by the user")
        elif role == "user" and common["session_id"] in self.sub_scopes:
            # a sub-agent session's "user" turns are its parent agent's instructions
            extra["synthetic"] = True
            extra["synthetic_reason"] = "sub-session: written by the parent agent, not typed by the user"
            extra["written_by"] = "parent_agent"
        first = None
        if texts or thoughts:
            body, cut = self.h.text(self.ctx, "\n\n".join(texts)) if texts else (None, False)
            if thoughts:
                extra["reasoning"] = self.h.text(self.ctx, "\n\n".join(thoughts))[0]
            first = self.emit("message", version, role=role, content=body, content_truncated=cut, model=model,
                              extra=extra, **common)
            self.stats["messages"] += 1
        for i, p in enumerate(parts):
            if p.get("type") == "toolCallRequest":
                self.tool_call(p, i, extra, common, model, version)
            elif p.get("type") == "toolCallResult":
                self.tool_result(p, i, extra, common, version)
        return first

    def tool_call(self, p, i, extra, common, model, version):
        args = p.get("parametersText") if isinstance(p.get("parametersText"), str) else (
            json.dumps(p.get("parameters"), ensure_ascii=False, default=str) if p.get("parameters") is not None else None)
        body, cut = self.h.text(self.ctx, args)
        name = p.get("name") if isinstance(p.get("name"), str) else None
        cid = p.get("uniqueToolCallId") if _ident(p.get("uniqueToolCallId")) else None
        self.emit("tool_call", version, role="assistant", tool_name=name, tool_call_id=cid, tool_args=body,
                      content_truncated=cut, model=model, attribution="unattributed",
                      extra={**{k: v for k, v in extra.items() if k not in ("reasoning", "synthetic", "synthetic_reason")},
                             "call_index": i, "model_tool_call_id": p.get("modelToolCallId"),
                             "resolved_tool_id": p.get("resolvedToolId"), "execution_status": "claimed_by_application",
                             "locator": f"{extra['locator']}:call:{i}"}, **common)
        self.stats["tool_calls"] += 1
        params = p.get("parameters") if isinstance(p.get("parameters"), dict) else {}
        op = next((o for k, o in FILE_TOOL_OPS if name and k in name.lower()), "access")
        for key in FILE_PATH_ARGS:
            path = params.get(key)
            if isinstance(path, str) and path:
                self.emit("file_operation", version, content=path, tool_name=name, tool_call_id=cid,
                          extra={"path": path, "operation": op, "native_entry_id": extra["native_entry_id"],
                                 "compaction_replay": extra.get("compaction_replay"),
                                 "locator": f"{extra['locator']}:call:{i}:path:{key}"}, **common)

    def tool_result(self, p, i, extra, common, version):
        items = [x.get("text") for x in p.get("result") or [] if isinstance(x, dict) and isinstance(x.get("text"), str)]
        body, cut = self.h.text(self.ctx, "\n".join(items) if items else p.get("result"))
        cid = p.get("uniqueToolCallId") if _ident(p.get("uniqueToolCallId")) else None
        self.emit("tool_result", version, role="tool", tool_call_id=cid, tool_result=body, content_truncated=cut,
                  trigger_is_external_content=True,
                  extra={**{k: v for k, v in extra.items() if k not in ("reasoning", "synthetic", "synthetic_reason")},
                         "call_index": i, "model_tool_call_id": p.get("modelToolCallId"),
                         "locator": f"{extra['locator']}:result:{i}"}, **common)
        self.stats["tool_results"] += 1


def link_tools(records) -> dict:
    """Tool results to their calls by LM Studio's own uniqueToolCallId, within one database and one
    session or recovered chain. Runs after record ids are assigned. A compaction copy links to its
    own copied call, a recovered result to a recovered call."""
    calls = {}
    for r in records:
        if r.artifact_type == "tool_call" and r.tool_call_id and r.extra.get("surface") == "bionic":
            calls.setdefault((r.extra.get("store_id"), r.session_id, r.tool_call_id), []).append(r)
    links = 0
    for r in records:
        if r.artifact_type != "tool_result" or not r.tool_call_id or r.extra.get("surface") != "bionic":
            continue
        found = calls.get((r.extra.get("store_id"), r.session_id, r.tool_call_id), [])
        same = [c for c in found if bool(c.extra.get("compaction_replay")) == bool(r.extra.get("compaction_replay"))
                and (c.provenance == "intact") == (r.provenance == "intact")] or found
        call = same[0] if len(same) == 1 else None
        r.extra["tool_link_status"] = "native_id_link" if call else ("ambiguous" if same else "unresolved")
        if call:
            r.tool_name = call.tool_name
            r.proximate_trigger_id = call.record_id
            links += 1
    return {"bionic_tool_links": links}


def workspace_record(ctx, helpers, path, pid, project_name, ws_root):
    rel = path[len(ws_root) + 1:] if path.startswith(ws_root + "/") else posixpath.basename(path)
    r = ctx.record(APP, "file_operation", provenance="intact", content=rel,
                   extra=helpers.clean(ctx, {"surface": "bionic", "kind": "workspace_file", "operation": "present in workspace",
                                             "path": rel, "project_id": pid, "project_name": project_name,
                                             "size_bytes": ctx.source.size(path), "locator": f"workspace:{path}",
                                             "interpretation": "file found in the agent's project workspace; "
                                                               "who wrote it is not established by this record"}),
                   **helpers.where(ctx, path))
    return r
