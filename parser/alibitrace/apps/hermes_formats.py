"""Hermes Agent on-disk text formats, shared by the parser and the carver.

Log lines (hermes_logging.py) look like:
    2026-01-05 09:30:00,123 INFO [20260105_093000_1a2b3c4d] agent.turn_context: conversation turn: ...
The [session_id] tag is present on every line written while an agent turn runs.
The turn-start line logs the first 80 characters of the user's message
(agent/turn_context.py), plus "origin=<fork>" for background/side turns.

Prompt history (prompt_toolkit FileHistory, local time):
    # 2026-10-18 19:49:32.620176
    +first line of the prompt
    +second line
"""

from __future__ import annotations

import ast
import re
from datetime import datetime
from typing import Optional

SESSION_ID_PATTERN = r"\d{8}_\d{6}_[0-9a-f]{6,8}"
SESSION_ID_RE = re.compile(SESSION_ID_PATTERN)
ROLES = {"user", "assistant", "tool", "system", "session_meta", "developer"}
PREVIEW_LIMIT = 80

LOG_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<ms>\d{3}) (?P<level>[A-Z]+) "
    r"(?:\[(?P<sid>[^\]\s]+)\] )?(?P<logger>[\w.\-]+): ?(?P<msg>.*)$"
)
TURN_RE = re.compile(
    r"conversation turn: session=(?P<sid>\S+) model=(?P<model>\S+) provider=(?P<provider>\S+) "
    r"platform=(?P<platform>\S+) history=(?P<history>\d+) "
    r"msg=(?P<msg>'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")(?: origin=(?P<origin>\S+))?"
)
TOOL_OK_RE = re.compile(r"\btool (?P<tool>[\w.:\-]+) completed \((?P<dur>[\d.]+)s(?:, (?P<chars>\d+) chars)?\)")
TOOL_ERR_RE = re.compile(r"\bTool (?P<tool>[\w.:\-]+) returned error \((?P<dur>[\d.]+)s\):? ?(?P<err>.*)")
API_RE = re.compile(
    r"API call #(?P<n>\d+): model=(?P<model>\S+) provider=(?P<provider>\S+) in=(?P<tin>\d+) out=(?P<tout>\d+)"
    r"(?:.*?\bid=(?P<id>\S+))?"
)
TURN_END_RE = re.compile(r"Turn ended: reason=(?P<reason>\S+)(?:.*?\bapi_calls=(?P<calls>\d+)/(?P<budget>\d+))?")
HISTORY_TS_RE = re.compile(r"^# (?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*$")


def parse_log_timestamp(ts: str, ms: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").replace(microsecond=int(ms) * 1000)


def parse_history_timestamp(ts: str) -> Optional[datetime]:
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return None


def decode_preview(literal: str) -> str:
    try:
        value = ast.literal_eval(literal)
        return value if isinstance(value, str) else str(value)
    except (ValueError, SyntaxError):
        return literal[1:-1]


def preview_truncated(preview: str) -> bool:
    return len(preview) == PREVIEW_LIMIT + 3 and preview.endswith("...")


def preview_prefix(preview: str) -> str:
    """The part of a logged preview that is verbatim message text."""
    return preview[:PREVIEW_LIMIT] if preview_truncated(preview) else preview


def normalise_for_preview(text: str) -> str:
    return (text or "").replace("\r", " ").replace("\n", " ")


def classify(msg: str) -> tuple[str, dict]:
    """Kind of agent log message and its parsed fields."""
    m = TURN_RE.search(msg)
    if m:
        preview = decode_preview(m.group("msg"))
        return "turn_start", {
            "session": m.group("sid"), "model": m.group("model"), "provider": m.group("provider"),
            "platform": m.group("platform"), "history": int(m.group("history")),
            "preview": preview, "preview_truncated": preview_truncated(preview), "origin": m.group("origin"),
        }
    m = TOOL_OK_RE.search(msg)
    if m:
        return "tool", {"tool": m.group("tool"), "status": "completed", "duration_s": float(m.group("dur")),
                        "result_chars": int(m.group("chars")) if m.group("chars") else None}
    m = TOOL_ERR_RE.search(msg)
    if m:
        return "tool", {"tool": m.group("tool"), "status": "error", "duration_s": float(m.group("dur")),
                        "error": m.group("err")[:500]}
    m = API_RE.search(msg)
    if m:
        return "api_call", {"n": int(m.group("n")), "model": m.group("model"), "provider": m.group("provider"),
                            "tokens_in": int(m.group("tin")), "tokens_out": int(m.group("tout")),
                            "response_id": m.group("id")}
    m = TURN_END_RE.search(msg)
    if m:
        return "turn_end", {"reason": m.group("reason"),
                            "api_calls": int(m.group("calls")) if m.group("calls") else None,
                            "budget": int(m.group("budget")) if m.group("budget") else None}
    return "other", {}


def parse_log_line(line: str) -> Optional[dict]:
    m = LOG_LINE_RE.match(line)
    if not m:
        return None
    kind, fields = classify(m.group("msg"))
    return {
        "dt": parse_log_timestamp(m.group("ts"), m.group("ms")),
        "ts_text": f"{m.group('ts')},{m.group('ms')}",
        "level": m.group("level"),
        "sid": m.group("sid"),
        "logger": m.group("logger"),
        "msg": m.group("msg"),
        "kind": kind,
        "fields": fields,
    }


def parse_history(text: str) -> list:
    """[(naive local datetime, prompt text, byte offset of the '#' line)]"""
    out = []
    current = None
    pos = 0
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        m = HISTORY_TS_RE.match(stripped)
        if m:
            if current:
                out.append(current)
            current = [parse_history_timestamp(m.group("ts")), [], pos]
        elif stripped.startswith("+") and current is not None:
            current[1].append(stripped[1:])
        pos += len(line.encode("utf-8"))
    if current:
        out.append(current)
    return [(dt, "\n".join(lines), off) for dt, lines, off in out]
