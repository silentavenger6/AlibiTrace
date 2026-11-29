"""Ollama discovery and conservative native relationships over collected artifacts."""
from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import posixpath

from .registry import Discovery
from ..redact import SECRET_KEY_NAME
from ..timeutil import iso

SOURCE_RELEASE = "v0.40.8"
SOURCE_COMMIT = "f580b5484a58c8370c35d669555bf887783a3f68"
MAX_DATABASE = 256 * 1024 * 1024
MAX_TEXT_FILE = 32 * 1024 * 1024
MAX_JSON = 2 * 1024 * 1024
MAX_CONTENT = 200_000
MAX_ROWS = 100_000
# The official Linux installer runs "ollama serve" as the "ollama" system user, whose home
# is /usr/share/ollama; UAC's alibitrace/agents.yaml collects this store by absolute path.
LINUX_SERVICE_HOMES = ("/usr/share/ollama/.ollama",)


@dataclass
class Layout:
    homes: list
    desktop: list
    models: list


def layout(ctx):
    if hasattr(ctx, "_ollama_layout"):
        return ctx._ollama_layout
    src = ctx.source
    homes = list(ctx.ollama_homes)
    desktop = list(ctx.ollama_desktop_dirs)
    for home in getattr(src, "home_dirs", lambda: [])():
        homes.append(posixpath.join(home, ".ollama"))
        if src.os == "windows":
            desktop.append(posixpath.join(home, "AppData/Local/Ollama"))
    if src.os != "windows":
        homes += LINUX_SERVICE_HOMES
    homes = sorted({p for p in homes if src.isdir(p)})
    desktop = sorted({p for p in desktop if src.isdir(p)})
    models = sorted({p for p in ctx.ollama_model_roots + [h + "/models" for h in homes] if src.isdir(p)})
    ctx._ollama_layout = Layout(homes, desktop, models)
    return ctx._ollama_layout


def discover(ctx):
    src = ctx.source
    found = layout(ctx)
    paths = set()
    databases = []
    for root in found.desktop:
        databases.append(root + "/db.sqlite")
        for name in src.listdir(root):
            if name.startswith("db.sqlite") or name == "config.json" or \
                    name.startswith(("app.log", "server.log", "upgrade.log")):
                paths.add(posixpath.join(root, name))
    for root in found.homes:
        for name in ("history", "history.tmp", "server.json", "config.json"):
            path = posixpath.join(root, name)
            if src.isfile(path):
                paths.add(path)
    for root in found.models:
        for name in ("manifests", "manifests-v2"):
            paths.update(src.walk(posixpath.join(root, name)))
    return Discovery(sorted(paths), databases, sorted(set(found.homes + found.desktop + found.models)))


def read_bounded(ctx, path, limit):
    if ctx.source.size(path) > limit:
        raise ValueError(f"file exceeds parser limit of {limit} bytes")
    data = ctx.source.read_bytes(path, limit + 1)
    if len(data) > limit:
        raise ValueError(f"file exceeds parser limit of {limit} bytes")
    return data


def where(ctx, path):
    return {"source_file": ctx.source.display_path(path), "source_original_path": path,
            "source_sha256": ctx.source.sha256(path)}


def clean(ctx, value):
    """Redact structured values without assuming secrets use recognized prefixes."""
    if isinstance(value, dict):
        return {str(k): (ctx.redactor.value_for_key(str(k), str(v)) if SECRET_KEY_NAME.search(str(k))
                         and not isinstance(v, (dict, list)) else clean(ctx, v)) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(ctx, v) for v in value]
    return ctx.redactor.text(value)


def text(ctx, value):
    if value is None:
        return None, False
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, default=str)
    return ctx.redactor.text(value[:MAX_CONTENT]), len(value) > MAX_CONTENT


def store_key(path):
    return hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]


def collect(ctx):
    from .ollama_desktop import Desktop
    from .ollama_runtime import collect_runtime
    found = layout(ctx)
    ctx.summary.setdefault("ollama", [])
    ctx.summary["ollama_source_basis"] = {"release": SOURCE_RELEASE, "commit": SOURCE_COMMIT,
                                           "validation": "source-derived synthetic fixtures; real VM pending"}
    records = []
    for root in found.desktop:
        parser = Desktop(ctx, root)
        try:
            parser.parse()
        except (OSError, ValueError, TypeError, KeyError) as exc:
            ctx.warn(f"{root}: Ollama desktop parsing stopped ({type(exc).__name__}: {exc})")
        records += parser.records
        parser.summary["records"] = len(parser.records)
        ctx.summary["ollama"].append(parser.summary)
    records += collect_runtime(ctx, found)
    return records


CLI_CHAT_ENDPOINT = "/api/chat"     # "ollama run" sends one streaming /api/chat request per prompt
SESSION_GAP_S = 30 * 60             # a longer pause between requests ends a CLI session
OTHER_CLIENT_S = 120                # a request this close to another agent's activity may be that agent's


def _epoch(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError, OverflowError):
        return None


def infer_history_times(records):
    """Ollama's CLI history has no times. Its last CLI session can still be placed: each prompt
    "ollama run" sends is one /api/chat request in the server journal, and the history file is
    last written by the session's final line. The session's prompts are paired, newest first,
    with the /api/chat requests before that write. The time goes in extra.inferred_time_utc;
    timestamp_utc stays empty because Ollama did not record it."""
    others = sorted(t for r in records if r.app not in ("ollama", "system", "linux", "windows")
                    and r.artifact_type in ("message", "tool_call")
                    and (t := _epoch(r.timestamp_utc)) is not None)

    def near_other_agent(t):
        i = bisect_left(others, t - OTHER_CLIENT_S)
        return i < len(others) and others[i] <= t + OTHER_CLIENT_S

    requests = sorted(((t, r) for r in records if r.app == "ollama" and r.artifact_type == "log_event"
                       and r.extra.get("kind") == "http_access" and r.extra.get("endpoint") == CLI_CHAT_ENDPOINT
                       and (t := _epoch(r.timestamp_utc)) is not None), key=lambda x: x[0])
    histories = defaultdict(list)
    for r in records:
        if r.app == "ollama" and r.artifact_type == "prompt_history" and not r.timestamp_utc:
            histories[r.source_original_path].append(r)
    result = {"method": "last CLI session's prompts paired in order with /api/chat requests before the "
                        "history file's last write", "paired": 0, "histories": []}
    for path, lines in sorted(histories.items(), key=lambda x: str(x[0])):
        lines.sort(key=lambda r: r.extra.get("line_number") or 0)
        note = {"history": path, "paired": 0}
        result["histories"].append(note)
        written = _epoch(lines[-1].extra.get("file_mtime_utc"))
        if written is None:
            note["reason"] = "history file has no last-write time"
            continue
        before = [(t, r) for t, r in requests if t <= written + 2]
        if not before or written - before[-1][0] > SESSION_GAP_S:
            note["reason"] = "no /api/chat request in the 30 minutes before the history file's last write"
            continue
        session = [before[-1]]
        for t, r in reversed(before[:-1]):
            if session[0][0] - t > SESSION_GAP_S:
                break
            session.insert(0, (t, r))
        if any(near_other_agent(t) for t, _ in session):
            note["reason"] = "another agent was active during these requests; they may not be from the CLI"
            continue
        prompts = [r for r in lines if not (r.content or "").startswith("/")]   # /bye, /set ... stay local
        pairs = list(zip(reversed(prompts), reversed(session)))
        for n, (prompt, (t, request)) in enumerate(reversed(pairs), 1):
            latency = request.extra.get("latency_s")
            sent = iso(datetime.fromtimestamp(t - latency, tz=timezone.utc)) if latency is not None else request.timestamp_utc
            prompt.extra.update(
                inferred_time_utc=sent, inferred_request_id=request.record_id,
                inferred_time_basis=(f"Ollama records no time for history lines. Paired in order with /api/chat "
                                     f"request {n} of {len(pairs)} in the last CLI session before the history "
                                     f"file was last written ({lines[-1].extra.get('file_mtime_utc')}); "
                                     + (f"the time is when that request started (logged at completion, "
                                        f"{latency:.2f} s earlier)." if latency is not None else
                                        "the time is when that request was logged (its completion).")
                                     + ("" if len(session) == len(prompts) else
                                        f" Counts differ ({len(prompts)} prompts, {len(session)} requests): "
                                        f"the newest are paired.")))
            request.extra["inferred_prompt_id"] = prompt.record_id
        note.update(paired=len(pairs), prompts=len(prompts), requests_in_session=len(session),
                    session_start_utc=session[0][1].timestamp_utc, session_end_utc=session[-1][1].timestamp_utc)
        result["paired"] += len(pairs)
    return result


def link_records(records):
    """Only unique intact database relations; prompt ancestry stays a candidate."""
    messages = defaultdict(list)
    calls = defaultdict(list)
    for r in records:
        if r.artifact_type == "message" and r.provenance == "intact":
            messages[(r.extra.get("store_id"), r.sqlite_rowid)].append(r)
        if r.artifact_type == "tool_call" and r.provenance == "intact":
            calls[(r.extra.get("store_id"), r.sqlite_rowid)].append(r)
    links = candidates = 0
    for r in records:
        if r.artifact_type not in ("tool_call", "tool_result"):
            continue
        r.attribution = "unattributed"
        r.extra["execution_status"] = "claimed_by_application"
        r.extra["attribution_status"] = "unattributed"
        if r.provenance != "intact":
            continue
        if r.artifact_type == "tool_result" and r.sqlite_table == "tool_calls":
            matching = calls.get((r.extra.get("store_id"), r.sqlite_rowid), [])
            if len(matching) == 1:
                r.proximate_trigger_id = matching[0].record_id
                r.extra["result_link_method"] = "same_tool_calls_row"
        key = (r.extra.get("store_id"), r.extra.get("parent_message_id"))
        parents = messages.get(key, [])
        if len(parents) == 1:
            r.extra["parent_message_record_id"] = parents[0].record_id
            r.extra["native_link_method"] = "tool_calls.message_id" if r.sqlite_table == "tool_calls" else "messages.tool_result field"
            links += 1
        elif len(parents) > 1:
            r.extra["attribution_status"] = "ambiguous"
        # Native chat membership + message ordering supports a candidate, not authorization.
        if len(parents) == 1 and r.session_id:
            preceding = [m for (store, _), group in messages.items() for m in group
                         if store == r.extra.get("store_id") and m.session_id == r.session_id
                         and m.role == "user" and m.sqlite_rowid < parents[0].sqlite_rowid]
            if preceding:
                candidate = max(preceding, key=lambda m: m.sqlite_rowid)
                r.extra["candidate_instruction_id"] = candidate.record_id
                r.extra["candidate_method"] = "preceding_user_row_in_same_database_and_chat"
                r.extra["attribution_status"] = "inferred_candidate"
                candidates += 1
    return {"policy": "native_database_relations_and_labelled_candidates",
            "native_message_links": links, "candidate_actions": candidates,
            "confirmed_instruction_links": 0}
