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

import hashlib
import posixpath
import sqlite3
from typing import Optional

from ..context import ParseContext
from ..schema import Record
from ..timeutil import LocalTime, epoch_to_iso
from .hermes_common import CONTENT_LIMIT
from .hermes_state import StateMixin
from .hermes_logs import LogsMixin
from .hermes_config import ConfigMixin

# Re-exported: other modules import these names from here.
from .hermes_common import APP, PROVENANCE, RECOVERY_TABLES, _messages_ok, _sessions_ok  # noqa: F401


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



class HermesHome(StateMixin, LogsMixin, ConfigMixin):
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
        self.fts_rows: dict = {}
        self.fts_tables: dict = {}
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
