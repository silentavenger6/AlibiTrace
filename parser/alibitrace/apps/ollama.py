"""Ollama discovery and conservative native relationships over collected artifacts."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import json
import posixpath

from .registry import Discovery
from ..redact import SECRET_KEY_NAME

SOURCE_RELEASE = "v0.40.8"
SOURCE_COMMIT = "f580b5484a58c8370c35d669555bf887783a3f68"
MAX_DATABASE = 256 * 1024 * 1024
MAX_TEXT_FILE = 32 * 1024 * 1024
MAX_JSON = 2 * 1024 * 1024
MAX_CONTENT = 200_000
MAX_ROWS = 100_000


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
