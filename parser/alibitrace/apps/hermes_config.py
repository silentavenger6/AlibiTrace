"""Hermes memories, configuration, credentials, channels, execution state, cron and kanban."""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import posixpath
import sqlite3
from datetime import datetime

from ..miniyaml import flatten
from ..timeutil import epoch_to_iso, iso_from_aware_string
from .hermes_common import (BACKUP_NAME_RE, CONFIG_SETTINGS, INSTALL_TS_RE, _json)


class ConfigMixin:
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
