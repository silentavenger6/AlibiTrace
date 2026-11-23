"""Recognise conversation data by its shape, whatever agent wrote it.

Agents store the same few things: turns with a role and some text, tool calls
with a name and arguments, and tool results. They differ only in the field
names and in how deeply those are nested. This module knows the field names
used by the common message formats (OpenAI chat, Anthropic content blocks,
Gemini parts, OpenAI Responses items, ChatGPT exports, line-per-event agent
transcripts) and finds them anywhere in a JSON value. Nothing here knows any
particular application or file path.

Evidence is data: values are only read, never evaluated, and every walk is
bounded in depth and size.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

from ..timeutil import epoch_to_iso, iso

MAX_DEPTH = 14
MAX_NODES = 200_000
MAX_PART_DEPTH = 6

# Role values, whichever field holds them.
ROLE_MAP = {
    "user": "user", "human": "user", "you": "user", "me": "user", "customer": "user",
    "user_message": "user", "usermessage": "user", "user_input": "user",
    "assistant": "assistant", "ai": "assistant", "bot": "assistant", "model": "assistant", "agent": "assistant",
    "gpt": "assistant", "chatbot": "assistant", "assistant_message": "assistant", "agent_message": "assistant",
    "aimessage": "assistant", "ai_message": "assistant", "llm": "assistant",
    "system": "system", "developer": "system", "system_message": "system", "systemmessage": "system",
    "tool": "tool", "function": "tool", "toolresult": "tool", "tool_result": "tool", "tool_response": "tool",
    "function_call_output": "tool", "ipython": "tool", "observation": "tool", "toolmessage": "tool",
    "humanmessage": "user",
}
# Values of a "type" field that say what an item is (stricter than ROLE_MAP: "type" is everywhere).
TYPE_ROLES = {
    "user": "user", "human": "user", "user_message": "user", "humanmessage": "user",
    "assistant": "assistant", "ai": "assistant", "model": "assistant", "assistant_message": "assistant",
    "agent_message": "assistant", "aimessage": "assistant",
    "system": "system", "system_message": "system", "systemmessage": "system",
    "tool": "tool", "tool_result": "tool", "toolresult": "tool", "function_call_output": "tool",
    "custom_tool_call_output": "tool", "toolmessage": "tool",
    "function_call": "assistant", "custom_tool_call": "assistant", "tool_use": "assistant",
    "local_shell_call": "assistant", "reasoning": "assistant",
}
ROLE_KEYS = ("role", "author", "sender", "speaker", "from", "participant", "actor", "source_role")
BOOL_USER_KEYS = ("is_user", "isUser", "fromUser", "from_user", "isHuman", "is_human")
TEXT_KEYS = ("content", "parts", "text", "message", "body", "value", "prompt", "response", "output",
             "completion", "answer", "msg", "input", "query", "question", "reply", "result")
WRAPPER_KEYS = ("message", "payload", "data", "item", "msg", "event", "entry", "record", "turn", "chat_message")
TIME_KEYS = ("timestamp", "ts", "time", "created_at", "createdAt", "created", "create_time", "createTime",
             "sent_at", "sentAt", "date", "datetime", "updated_at", "updatedAt", "update_time",
             "start_time", "startTime", "started_at", "startedAt", "lastUpdated", "last_updated")
MODEL_KEYS = ("model", "model_name", "modelName", "model_id", "modelId", "model_slug", "modelSlug", "llm")
ID_KEYS = ("id", "uuid", "message_id", "messageId", "msg_id", "_id", "key")
PARENT_KEYS = ("parentId", "parent_id", "parentUuid", "parent_uuid", "parent", "parentMessageId", "parent_message_id")
SESSION_KEYS = ("sessionId", "session_id", "conversation_id", "conversationId", "chat_id", "chatId",
                "thread_id", "threadId", "conversation", "session", "convo_id")
TITLE_KEYS = ("title", "name", "label", "summary", "subject", "topic", "display_name", "displayName")
SHAPE_KEYS = set(ROLE_KEYS) | set(BOOL_USER_KEYS) | set(TEXT_KEYS) | {"type", "tool_calls", "function_call"}

CALL_TYPES = {"tool_use", "toolcall", "tool_call", "function_call", "functioncall", "server_tool_use",
              "custom_tool_call", "local_shell_call", "mcp_tool_use", "tool-call"}
RESULT_TYPES = {"tool_result", "toolresult", "function_response", "functionresponse", "tool_response",
                "function_call_output", "custom_tool_call_output", "mcp_tool_result", "tool-result"}
TEXT_TYPES = {"text", "input_text", "output_text", "markdown", "summary_text", "refusal"}
THINK_TYPES = {"thinking", "reasoning", "redacted_thinking", "reasoning_text"}
ATTACH_TYPES = {"image", "image_url", "input_image", "file", "input_file", "document", "audio",
                "input_audio", "inlinedata", "attachment"}

_ISO_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:[.,](\d{1,9}))?\s*"
                     r"(Z|[+-]\d{2}(?::?\d{2})?)?$", re.I)
_ID_RE = re.compile(r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{12,}|\d{6,}|"
                    r"[A-Za-z0-9_-]{20,}|\d{4}-\d{2}-\d{2}[T_ -]?[\d:.-]*|rollout-[\w.-]+|"
                    r"(?:chat|session|conv|thread|msg)[-_][\w-]{6,})$", re.I)


@dataclass
class Turn:
    role: str
    text: Optional[str] = None
    thinking: Optional[str] = None
    calls: list = field(default_factory=list)     # {"id", "name", "args"}
    results: list = field(default_factory=list)   # {"id", "name", "output", "is_error"}
    attachments: int = 0
    time: object = None
    time_key: Optional[str] = None
    model: Optional[str] = None
    native_id: Optional[str] = None
    parent_id: Optional[str] = None
    session: Optional[str] = None
    shape: str = "role+content"

    @property
    def empty(self) -> bool:
        return not (self.text or self.thinking or self.calls or self.results or self.attachments)


# -- small value helpers -------------------------------------------------------------------

def ident(value) -> Optional[str]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and 0 < len(value) <= 256 and value.isprintable():
        return value
    return None


def first(obj: dict, keys, kind=str):
    for k in keys:
        v = obj.get(k)
        if isinstance(v, kind) and not isinstance(v, bool) and v not in ("", None):
            return v, k
    return None, None


def maybe_json(value, limit: int = 4 * 1024 * 1024):
    """Decode a string that holds JSON (common in SQLite cells and tool arguments)."""
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return value
    if isinstance(value, str) and 1 < len(value) <= limit and value.lstrip()[:1] in "{[":
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            return value
    return value


def dumps(value) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)


def to_utc(value, local_tz) -> Optional[str]:
    """ISO-8601 UTC from an epoch (s/ms/us/ns) or a date string; naive strings are local time."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        s = value.strip()
        if re.fullmatch(r"\d{9,19}(\.\d+)?", s):
            value = float(s)
        else:
            m = _ISO_RE.match(s)
            if not m:
                return None
            y, mo, d, hh, mm, ss, frac, off = m.groups()
            try:
                dt = datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss or 0),
                              int((frac or "0")[:6].ljust(6, "0")))
            except ValueError:
                return None
            if not 2000 <= dt.year <= 2100:
                return None
            if off:
                if off.upper() == "Z":
                    dt = dt.replace(tzinfo=timezone.utc)
                else:
                    sign = 1 if off[0] == "+" else -1
                    digits = off[1:].replace(":", "")
                    delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0))
                    dt = dt.replace(tzinfo=timezone(sign * delta))
                return iso(dt)
            return iso(local_tz.to_utc(dt))
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e17:   # nanoseconds
            v /= 1e9
        # plausible 2000..2100 in seconds, milliseconds or microseconds
        if not (9.4e8 <= v <= 4.2e9 or 9.4e11 <= v <= 4.2e12 or 9.4e14 <= v <= 4.2e15):
            return None
        return epoch_to_iso(v)
    return None


def find_time(obj: dict):
    for k in TIME_KEYS:
        v = obj.get(k)
        if v not in (None, "") and not isinstance(v, (bool, dict, list)):
            return v, k
    return None, None


def path_pattern(rel: str) -> str:
    """'projects/-home-u-app/3f2a....jsonl' -> 'projects/*/*.jsonl': the layout, not the instance."""
    segs = rel.split("/")
    out = []
    for i, seg in enumerate(segs):
        last = i == len(segs) - 1
        stem, dot, ext = seg.rpartition(".") if last and "." in seg.lstrip(".") else (seg, "", "")
        if _ID_RE.match(stem) or (not last and seg.startswith("-") and len(seg) > 12):
            out.append("*" + (dot + ext if dot else ""))
        else:
            out.append(seg)
    return "/".join(out)


# -- role, content and tool extraction ---------------------------------------------------

def _role(obj: dict):
    for k in ROLE_KEYS:
        v = obj.get(k)
        if isinstance(v, dict):
            v = v.get("role") or v.get("name") or v.get("type")
        if isinstance(v, str) and v.strip():
            low = v.strip().lower()
            if low in ROLE_MAP:
                return ROLE_MAP[low], k
            if k == "role" and len(low) <= 32:
                return low, k
    for k in BOOL_USER_KEYS:
        if isinstance(obj.get(k), bool):
            return ("user" if obj[k] else "assistant"), k
    t = obj.get("type")
    if isinstance(t, str) and t.lower() in TYPE_ROLES:
        return TYPE_ROLES[t.lower()], "type"
    return None, None


def _call(block: dict) -> dict:
    fn = block.get("function") if isinstance(block.get("function"), dict) else {}
    fc = block.get("functionCall") if isinstance(block.get("functionCall"), dict) else {}
    src = fc or block
    name, _ = first(src, ("name", "tool_name", "toolName", "tool", "recipient"))
    name = name or fn.get("name")
    if block.get("type") == "local_shell_call":
        name = name or "shell"
    args = None
    for k in ("input", "arguments", "args", "parameters", "params", "action", "command"):
        if src.get(k) not in (None, ""):
            args = src[k]
            break
    if args is None and fn.get("arguments") is not None:
        args = fn["arguments"]
    cid, _ = first(block, ("id", "call_id", "callId", "tool_call_id", "toolCallId", "tool_use_id"))
    return {"id": ident(cid), "name": name if isinstance(name, str) else None, "args": maybe_json(args)}


def _result(block: dict, acc_text=None) -> dict:
    fr = block.get("functionResponse") if isinstance(block.get("functionResponse"), dict) else {}
    src = fr or block
    cid, _ = first(block, ("tool_use_id", "tool_call_id", "toolCallId", "call_id", "callId", "id"))
    name, _ = first(src, ("name", "tool_name", "toolName"))
    out = None
    for k in ("content", "output", "result", "response", "text", "data"):
        if src.get(k) not in (None, ""):
            out = src[k]
            break
    if isinstance(out, list):
        acc = _Acc()
        _parts(out, acc, 0)
        out = "\n".join(acc.text) if acc.text else dumps(out)
    elif isinstance(out, dict) and isinstance(out.get("output"), str):
        out = out["output"]
    err = block.get("is_error", block.get("isError"))
    if not isinstance(err, bool):
        status = block.get("status")
        err = True if isinstance(status, str) and status.lower() in ("error", "failed", "failure") else None
    return {"id": ident(cid), "name": name, "output": None if out is None else dumps(out), "is_error": err}


class _Acc:
    def __init__(self):
        self.text, self.thinking, self.calls, self.results, self.attachments = [], [], [], [], 0


def _parts(value, acc: _Acc, depth: int) -> None:
    if depth > MAX_PART_DEPTH or value is None:
        return
    if isinstance(value, str):
        if value.strip():
            acc.text.append(value)
        return
    if isinstance(value, list):
        for v in value[:2000]:
            _parts(v, acc, depth + 1)
        return
    if not isinstance(value, dict):
        return
    typ = value.get("type") if isinstance(value.get("type"), str) else ""
    low = typ.lower()
    if low in CALL_TYPES or isinstance(value.get("functionCall"), dict):
        acc.calls.append(_call(value))
    elif low in RESULT_TYPES or isinstance(value.get("functionResponse"), dict):
        acc.results.append(_result(value))
    elif low in THINK_TYPES or value.get("thought") is True:
        t = value.get("thinking") or value.get("text") or value.get("reasoning")
        if isinstance(value.get("summary"), list):
            t = t or "\n".join(s.get("text", "") for s in value["summary"] if isinstance(s, dict))
        if isinstance(t, str) and t.strip():
            acc.thinking.append(t)
        elif low == "redacted_thinking":
            acc.thinking.append("[redacted thinking]")
    elif low in ATTACH_TYPES or "inlineData" in value or "fileData" in value or "image_url" in value:
        acc.attachments += 1
    elif isinstance(value.get("text"), str) and (low in TEXT_TYPES or not low):
        if value["text"].strip():
            acc.text.append(value["text"])
    elif "parts" in value:
        _parts(value["parts"], acc, depth + 1)
    elif "content" in value and not low:
        _parts(value["content"], acc, depth + 1)
    elif isinstance(value.get("value"), str) and low in TEXT_TYPES | {""}:
        acc.text.append(value["value"])


def as_turn(obj, depth: int = 0, hint_role: Optional[str] = None) -> Optional[Turn]:
    """OBJ as one conversation turn, or None if it is not shaped like one."""
    if not isinstance(obj, dict) or depth > 3 or not (SHAPE_KEYS & obj.keys()):
        return None
    role, role_key = _role(obj)
    # wrappers: {"type": "assistant", "message": {...}}, {"type": "response_item", "payload": {...}}
    for w in WRAPPER_KEYS:
        inner = obj.get(w)
        if isinstance(inner, str):
            inner = maybe_json(inner)
        if isinstance(inner, dict) and (SHAPE_KEYS & inner.keys()):
            t = as_turn(inner, depth + 1, role or hint_role)
            if t is not None:
                _fill_outer(t, obj)
                t.shape = f"{w}-wrapped " + t.shape
                return t
    role = role or hint_role
    if role is None:
        return None
    t = Turn(role=role, shape=f"{role_key or 'outer'}+content")
    typ = obj.get("type").lower() if isinstance(obj.get("type"), str) else ""
    acc = _Acc()
    if typ in CALL_TYPES:
        acc.calls.append(_call(obj))
        t.shape = "tool-call item"
    elif typ in RESULT_TYPES:
        acc.results.append(_result(obj))
        t.role, t.shape = "tool", "tool-result item"
    elif typ in THINK_TYPES:
        _parts(obj, acc, 0)
        t.shape = "reasoning item"
    else:
        for k in TEXT_KEYS:
            v = obj.get(k)
            if k == role_key or v in (None, "", []):
                continue
            if k == "message" and isinstance(v, dict):
                continue
            _parts(maybe_json(v) if k in ("content", "parts") else v, acc, 0)
            if acc.text or acc.calls or acc.results or acc.attachments:
                break
    for k in ("reasoning_content", "reasoning", "thinking", "thoughts"):
        if isinstance(obj.get(k), str) and obj[k].strip():
            acc.thinking.append(obj[k])
            break
    for tc in obj.get("tool_calls") or obj.get("toolCalls") or []:
        if isinstance(tc, dict):
            acc.calls.append(_call(tc))
    if isinstance(obj.get("function_call"), dict):
        acc.calls.append(_call(obj["function_call"]))
    if t.role == "tool" and not acc.results:
        cid, _ = first(obj, ("tool_call_id", "toolCallId", "tool_use_id", "call_id"))
        name, _ = first(obj, ("name", "tool_name", "toolName"))
        acc.results.append({"id": ident(cid), "name": name, "output": "\n".join(acc.text) or None,
                            "is_error": obj.get("is_error") if isinstance(obj.get("is_error"), bool) else None})
        acc.text = []
    t.text = "\n\n".join(acc.text) or None
    t.thinking = "\n\n".join(acc.thinking) or None
    t.calls, t.results, t.attachments = acc.calls, acc.results, acc.attachments
    if t.empty:
        return None
    _fill_outer(t, obj)
    return t


def _fill_outer(t: Turn, obj: dict) -> None:
    if t.time is None:
        t.time, t.time_key = find_time(obj)
    if t.model is None:
        m, _ = first(obj, MODEL_KEYS)
        t.model = m if isinstance(m, str) and len(m) <= 200 else None
    if t.native_id is None:
        v, _ = first(obj, ID_KEYS, (str, int))
        t.native_id = ident(v)
    if t.parent_id is None:
        v, _ = first(obj, PARENT_KEYS, (str, int))
        t.parent_id = ident(v)
    if t.session is None:
        v, _ = first(obj, SESSION_KEYS, (str, int))
        t.session = ident(v)


def is_dialogue(turns) -> bool:
    """A real conversation has someone asking or answering, not just 'role' fields."""
    return any(t.role in ("user", "assistant") for t in turns)


# -- conversations anywhere in a JSON value -------------------------------------------------

@dataclass
class Conversation:
    meta: Optional[dict]
    turns: list          # (Turn, index or key)
    json_path: str


def session_meta(meta: Optional[dict]) -> dict:
    if not isinstance(meta, dict):
        return {}
    native, _ = first(meta, ("id", "uuid", "_id") + SESSION_KEYS, (str, int))
    title, _ = first(meta, TITLE_KEYS)
    created, ckey = find_time(meta)
    model, _ = first(meta, MODEL_KEYS)
    if model is None and isinstance(meta.get("models"), list) and meta["models"] and isinstance(meta["models"][0], str):
        model = meta["models"][0]
    return {"native_id": ident(native), "title": title if isinstance(title, str) and len(title) <= 500 else None,
            "time": created, "time_key": ckey, "model": model if isinstance(model, str) else None}


def _signature(turns) -> frozenset:
    return frozenset((t.role, (t.text or "")[:200], len(t.calls), len(t.results)) for t, _ in turns)


def find_conversations(value) -> list:
    """Every list or id-keyed map of turns inside VALUE, with the object that holds it."""
    found: list = []
    budget = [MAX_NODES]

    def visit(v, holder, path, depth):
        budget[0] -= 1
        if budget[0] < 0 or depth > MAX_DEPTH:
            return
        if isinstance(v, list):
            dicts = [(i, x) for i, x in enumerate(v) if isinstance(x, dict)]
            if dicts:
                turns = [(t, i) for i, x in dicts if (t := as_turn(x)) is not None]
                if turns and len(turns) * 2 >= len(dicts) and is_dialogue(t for t, _ in turns):
                    found.append(Conversation(holder, turns, path))
                    return
            for i, x in enumerate(v[:5000]):
                visit(x, x if isinstance(x, dict) else holder, f"{path}[{i}]", depth + 1)
            return
        if isinstance(v, dict):
            children = [(k, x) for k, x in v.items() if isinstance(x, dict)]
            if len(children) >= 2 and len(children) * 2 >= len(v):
                turns = []
                for k, x in children:
                    t = as_turn(x)
                    if t is None and isinstance(x.get("message"), dict):
                        t = as_turn(x["message"])
                        if t is not None:
                            _fill_outer(t, x)
                    if t is not None:
                        turns.append((t, k))
                if len(turns) >= 2 and len(turns) * 2 >= len(children) and is_dialogue(t for t, _ in turns):
                    found.append(Conversation(holder, _order_map(turns), path))
                    return
            for k, x in list(v.items())[:5000]:
                if isinstance(x, str) and len(x) > 2 and x.lstrip()[:1] in "{[":
                    x = maybe_json(x)
                if isinstance(x, (dict, list)):
                    visit(x, v if isinstance(x, list) else x, f"{path}.{k}", depth + 1)

    visit(value, value if isinstance(value, dict) else None, "$", 0)
    # the same messages are often stored twice (a list and an id-keyed map): keep the fuller copy
    found.sort(key=lambda c: -len(c.turns))
    kept, sigs = [], []
    for c in found:
        s = _signature(c.turns)
        if any(s <= other for other in sigs):
            continue
        kept.append(c)
        sigs.append(s)
    kept.sort(key=lambda c: c.json_path)
    return kept


def _order_map(turns: list) -> list:
    """Order an id-keyed map of turns: parent links first, then time, then storage order."""
    by_id = {t.native_id or k: (t, k) for t, k in turns}
    if any(t.parent_id for t, _ in turns):
        children: dict = {}
        roots = []
        for t, k in turns:
            if t.parent_id and t.parent_id in by_id:
                children.setdefault(t.parent_id, []).append((t, k))
            else:
                roots.append((t, k))
        out, seen = [], set()
        stack = list(reversed(roots))
        while stack:
            t, k = stack.pop()
            key = t.native_id or k
            if key in seen:
                continue
            seen.add(key)
            out.append((t, k))
            stack.extend(reversed(children.get(key, [])))
        out += [x for x in turns if (x[0].native_id or x[1]) not in seen]
        return out
    if all(t.time is not None for t, _ in turns):
        try:
            return sorted(turns, key=lambda x: float(x[0].time) if not isinstance(x[0].time, str)
                          or re.fullmatch(r"[\d.]+", x[0].time) else x[0].time)
        except (TypeError, ValueError):
            return turns
    return turns
