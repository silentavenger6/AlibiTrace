"""Constants and small helpers shared by the Hermes parser modules."""
from __future__ import annotations

import json
import re
from typing import Optional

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
