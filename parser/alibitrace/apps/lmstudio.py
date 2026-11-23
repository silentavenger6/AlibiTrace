"""LM Studio discovery and conservative relationship parsing over collected artifacts."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import posixpath
import re
import sqlite3
from types import SimpleNamespace

from . import lmstudio_bionic as bionic
from .registry import Discovery
from ..redact import SECRET_KEY_NAME
from ..timeutil import LocalTime, epoch_to_iso, iso, iso_from_aware_string

SOURCE_BASIS = "LM Studio v0.2.x - v0.3.x JSON conversations; LM Studio agent app (bionic) SQLite sessions"
MAX_JSON = 32 * 1024 * 1024
MAX_TEXT_FILE = 32 * 1024 * 1024
MAX_CONTENT = 200_000
MAX_ROWS = 100_000
WEIGHT_EXTENSIONS = {
    ".gguf", ".bin", ".safetensors", ".pt", ".onnx", ".model", ".pth", ".tflite", ".mlmodel"
}


@dataclass
class Layout:
    roots: list
    conversations: list
    presets: list
    logs: list
    models: list
    pointer_files: list
    bionic: list = field(default_factory=list)   # one lmstudio_bionic.find() result per root


def layout(ctx) -> Layout:
    if hasattr(ctx, "_lmstudio_layout"):
        return ctx._lmstudio_layout
    src = ctx.source
    discovered_roots = list(ctx.lmstudio_homes)

    # User profile directory discovery
    home_dirs = getattr(src, "home_dirs", lambda: [])()
    pointer_files = []

    for home in home_dirs:
        # Check for home pointer file which redirects LM Studio root
        pointer_path = posixpath.join(home, ".lmstudio-home-pointer")
        if src.isfile(pointer_path):
            pointer_files.append(pointer_path)
            try:
                pointer_content = src.read_bytes(pointer_path, 1024).decode("utf-8", "replace").strip()
                target_root = pointer_content.replace("\\", "/").rstrip("/")
                if target_root and src.isdir(target_root):
                    discovered_roots.append(target_root)
            except (OSError, ValueError):
                pass

        # Standard roots
        discovered_roots.append(posixpath.join(home, ".lmstudio"))
        discovered_roots.append(posixpath.join(home, ".cache/lm-studio"))
        if src.os == "windows":
            discovered_roots.append(posixpath.join(home, "AppData/Roaming/LM Studio"))
            discovered_roots.append(posixpath.join(home, "AppData/Roaming/lm-studio"))

    roots = sorted({p for p in discovered_roots if src.isdir(p)})

    conversations = []
    presets = []
    logs = []
    models = []

    bionic_found = []
    for root in roots:
        # LM Studio agent app (bionic): per-project SQLite chat databases and server logs
        b = bionic.find(src, root)
        if b["databases"] or b["logs"] or b["workspace"]:
            bionic_found.append(b)
            logs.extend(b["logs"])

        # Conversations (modern & legacy, flat or nested folder categories)
        conv_dir = root + "/conversations"
        if src.isdir(conv_dir):
            for path in src.walk(conv_dir):
                name = posixpath.basename(path).lower()
                if name.endswith(".json") and src.isfile(path):
                    conversations.append(path)

        # Configuration & system prompt presets
        for preset_sub in ("config-presets", "system-prompt-presets"):
            pdir = root + "/" + preset_sub
            if src.isdir(pdir):
                for path in src.walk(pdir):
                    if path.lower().endswith(".json") and src.isfile(path):
                        presets.append(path)

        # Server and runtime logs
        for log_sub in ("server-logs", "logs"):
            ldir = root + "/" + log_sub
            if src.isdir(ldir):
                for path in src.walk(ldir):
                    if src.isfile(path):
                        ext = posixpath.splitext(path)[1].lower()
                        if ext not in WEIGHT_EXTENSIONS:
                            logs.append(path)

        # Models metadata (explicitly excluding weight files)
        mdir = root + "/models"
        if src.isdir(mdir):
            for path in src.walk(mdir):
                if path.lower().endswith(".json") and src.isfile(path):
                    models.append(path)

    ctx._lmstudio_layout = Layout(
        roots=roots,
        conversations=sorted(set(conversations)),
        presets=sorted(set(presets)),
        logs=sorted(set(logs)),
        models=sorted(set(models)),
        pointer_files=sorted(set(pointer_files)),
        bionic=bionic_found,
    )
    return ctx._lmstudio_layout


def discover(ctx) -> Discovery:
    found = layout(ctx)
    paths = set(found.conversations + found.presets + found.logs + found.models + found.pointer_files)
    databases = []
    for b in found.bionic:
        databases += [db for db, _, _ in b["databases"]]
        paths.update(databases)
        paths.update(b["sidecars"])
        paths.update(b["projects"].values())
        paths.update(p for p, _, _ in b["workspace"])
    return Discovery(sorted(paths), databases=sorted(set(databases)), roots=found.roots)


def read_bounded(ctx, path: str, limit: int) -> bytes:
    if ctx.source.size(path) > limit:
        raise ValueError(f"file exceeds parser limit of {limit} bytes")
    data = ctx.source.read_bytes(path, limit + 1)
    if len(data) > limit:
        raise ValueError(f"file exceeds parser limit of {limit} bytes")
    return data


def where(ctx, path: str) -> dict:
    return {
        "source_file": ctx.source.display_path(path),
        "source_original_path": path,
        "source_sha256": ctx.source.sha256(path),
    }


def clean(ctx, value):
    """Redact structured values without assuming secrets use recognized prefixes."""
    if isinstance(value, dict):
        return {str(k): (ctx.redactor.value_for_key(str(k), str(v)) if SECRET_KEY_NAME.search(str(k))
                         and not isinstance(v, (dict, list)) else clean(ctx, v)) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(ctx, v) for v in value]
    return ctx.redactor.text(value)


def text(ctx, value) -> tuple[str | None, bool]:
    if value is None:
        return None, False
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, default=str)
    return ctx.redactor.text(value[:MAX_CONTENT]), len(value) > MAX_CONTENT


def store_key(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8")).hexdigest()[:16]


def split_think_tags(raw: str) -> tuple[str | None, str]:
    """Extract reasoning inside <think>...</think> tags and visible text."""
    if not raw:
        return None, ""
    match = re.search(r"<think>(.*?)</think>", raw, re.DOTALL)
    if match:
        reasoning = match.group(1).strip()
        visible = (raw[:match.start()] + raw[match.end():]).strip()
        return reasoning if reasoning else None, visible
    return None, raw.strip()


def extract_texts_and_thoughts(version_dict: dict) -> tuple[list[str], list[str]]:
    """Extract visible texts and thoughts from a version dict (singleStep or multiStep)."""
    visible_texts = []
    thoughts = []

    # Direct reasoning_content on the version object
    rc = version_dict.get("reasoning_content")
    if isinstance(rc, str) and rc.strip():
        thoughts.append(rc.strip())

    vtype = version_dict.get("type")
    if vtype == "singleStep":
        content = version_dict.get("content", [])
        if isinstance(content, str):
            reasoning, visible = split_think_tags(content)
            if reasoning:
                thoughts.append(reasoning)
            if visible:
                visible_texts.append(visible)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    btext = block.get("text") or block.get("content") or ""
                    if isinstance(btext, str):
                        reasoning, visible = split_think_tags(btext)
                        if reasoning:
                            thoughts.append(reasoning)
                        if visible:
                            visible_texts.append(visible)
                elif isinstance(block, str):
                    reasoning, visible = split_think_tags(block)
                    if reasoning:
                        thoughts.append(reasoning)
                    if visible:
                        visible_texts.append(visible)
    elif vtype == "multiStep":
        steps = version_dict.get("steps", [])
        if isinstance(steps, list):
            for step in steps:
                if isinstance(step, dict):
                    step_rc = step.get("reasoning_content")
                    if isinstance(step_rc, str) and step_rc.strip():
                        thoughts.append(step_rc.strip())
                    for block in step.get("content", []):
                        if isinstance(block, dict):
                            btext = block.get("text") or block.get("content") or ""
                            if isinstance(btext, str):
                                reasoning, visible = split_think_tags(btext)
                                if reasoning:
                                    thoughts.append(reasoning)
                                if visible:
                                    visible_texts.append(visible)
                        elif isinstance(block, str):
                            reasoning, visible = split_think_tags(block)
                            if reasoning:
                                thoughts.append(reasoning)
                            if visible:
                                visible_texts.append(visible)
    else:
        # Fallback for flat content or unspecified type
        raw_content = version_dict.get("content") or version_dict.get("text")
        if isinstance(raw_content, str):
            reasoning, visible = split_think_tags(raw_content)
            if reasoning:
                thoughts.append(reasoning)
            if visible:
                visible_texts.append(visible)
        elif isinstance(raw_content, list):
            for block in raw_content:
                if isinstance(block, dict):
                    btext = block.get("text") or block.get("content") or ""
                    if isinstance(btext, str):
                        reasoning, visible = split_think_tags(btext)
                        if reasoning:
                            thoughts.append(reasoning)
                        if visible:
                            visible_texts.append(visible)
                elif isinstance(block, str):
                    reasoning, visible = split_think_tags(block)
                    if reasoning:
                        thoughts.append(reasoning)
                    if visible:
                        visible_texts.append(visible)

    return visible_texts, thoughts


def extract_model_id(data: dict) -> str | None:
    """Best-effort extraction of model identifier from conversation dict."""
    lum = data.get("lastUsedModel")
    if isinstance(lum, dict):
        for k in ("indexedModelIdentifier", "identifier", "path", "model"):
            if isinstance(lum.get(k), str) and lum[k].strip():
                return lum[k].strip()
    elif isinstance(lum, str) and lum.strip():
        return lum.strip()

    if isinstance(data.get("model"), str) and data["model"].strip():
        return data["model"].strip()
    return None


class LMStudioCollector:
    def __init__(self, ctx, found: Layout):
        self.ctx = ctx
        self.found = found
        self.records = []
        self.stats = {
            "conversations": 0,
            "messages": 0,
            "active_messages": 0,
            "historical_candidate_versions": 0,
            "presets": 0,
            "log_events": 0,
            "models": 0,
            "bionic_databases": [],
            "workspace_files": 0,
        }
        self.log_tz = None

    def collect(self) -> list:
        # 0. LM Studio agent app (bionic) chat databases and project workspaces
        self._collect_bionic()

        # 1. Pointer files
        for ppath in self.found.pointer_files:
            self._collect_pointer(ppath)

        # 2. Conversations
        for cpath in self.found.conversations:
            self._collect_conversation(cpath)

        # 3. Presets
        for ppath in self.found.presets:
            self._collect_preset(ppath)

        # 4. Logs
        for lpath in self.found.logs:
            self._collect_log(lpath)

        # 5. Models metadata
        for mpath in self.found.models:
            self._collect_model_metadata(mpath)

        return self.records

    def _collect_bionic(self):
        helpers = SimpleNamespace(where=where, clean=clean, text=text, read_bounded=read_bounded)
        zones = []
        for b in self.found.bionic:
            names = bionic.project_names(self.ctx, b["projects"])
            for db, pid, _ in b["databases"]:
                parser = bionic.BionicDatabase(self.ctx, db, pid, names.get(pid, pid), helpers)
                try:
                    parser.parse()
                except (OSError, ValueError, TypeError, sqlite3.DatabaseError, RecursionError) as exc:
                    self.ctx.warn(f"{db}: LM Studio chat database parsing stopped ({type(exc).__name__}: {exc})")
                self.records.extend(parser.records)
                self.stats["bionic_databases"].append(parser.stats)
                zones += [r.extra.get("client_time_zone") for r in parser.records
                          if r.artifact_type == "session" and r.extra.get("client_time_zone")]
            for path, pid, ws in b["workspace"]:
                self.records.append(bionic.workspace_record(self.ctx, helpers, path, pid, names.get(pid, pid), ws))
                self.stats["workspace_files"] += 1
        # Server logs write local time without an offset. Use the case time zone when one was
        # established; otherwise the zone LM Studio itself recorded for its sessions.
        if self.ctx.tz is None and zones:
            self.log_tz = LocalTime.from_spec(zones[0], "LM Studio session clientTimeZone")
            if self.log_tz is None:
                self.ctx.warn(f"LM Studio sessions record time zone {zones[0]!r}, but this Python has no zone "
                              "database to resolve it; server-log local times are treated as UTC. "
                              "Re-run with --tz (for example --tz +08:00) or install the tzdata package.")
        self.log_tz = self.log_tz or self.ctx.local_tz()

    def _collect_pointer(self, path: str):
        try:
            raw = read_bounded(self.ctx, path, 4096).decode("utf-8", "replace").strip()
            loc = where(self.ctx, path)
            r = self.ctx.record(
                "lmstudio", "config",
                provenance="intact",
                content=f"LM Studio home pointer -> {raw}",
                extra=clean(self.ctx, {"redirect_path": raw, "locator": "home_pointer"}),
                **loc
            )
            self.records.append(r)
        except (OSError, ValueError) as exc:
            self.ctx.warn(f"{path}: cannot read home pointer ({exc})")

    def _collect_conversation(self, path: str):
        try:
            raw = read_bounded(self.ctx, path, MAX_JSON)
            data = json.loads(raw.decode("utf-8", "replace"))
        except (OSError, ValueError) as exc:
            self.ctx.warn(f"{path}: cannot parse LM Studio conversation JSON ({type(exc).__name__}: {exc})")
            return

        loc = where(self.ctx, path)
        items = [data] if isinstance(data, dict) else (data if isinstance(data, list) else [])

        for conv_idx, conv in enumerate(items):
            if not isinstance(conv, dict):
                continue
            self.stats["conversations"] += 1
            cid = conv.get("id") or posixpath.basename(path).rsplit(".", 1)[0]
            if len(items) > 1:
                cid = f"{cid}_{conv_idx}"
            session_id = hashlib.sha256(f"{path}\0{cid}".encode("utf-8")).hexdigest()[:24]

            created_raw = conv.get("createdAt")
            created_iso = epoch_to_iso(created_raw)
            title = conv.get("name") or conv.get("title") or "Untitled"
            model_id = extract_model_id(conv)
            token_count = conv.get("tokenCount")

            # Emit session record
            srec = self.ctx.record(
                "lmstudio", "session",
                session_id=session_id,
                timestamp_utc=created_iso,
                timestamp_origin="conversation createdAt" if created_iso else None,
                model=model_id,
                extra=clean(self.ctx, {
                    "title": title,
                    "native_id": cid,
                    "token_count": token_count,
                    "system_prompt": conv.get("systemPrompt"),
                    "last_used_model": clean(self.ctx, conv.get("lastUsedModel")),
                    "preset": clean(self.ctx, conv.get("preset")),
                    "locator": f"session:{cid}",
                }),
                **loc
            )
            self.records.append(srec)

            messages = conv.get("messages", [])
            if not isinstance(messages, list):
                continue

            for seq, msg in enumerate(messages):
                if not isinstance(msg, dict):
                    continue

                msg_id = msg.get("id") or str(seq)
                versions = msg.get("versions")

                if isinstance(versions, list) and versions:
                    # Multi-version structure (LM Studio desktop internal layout)
                    sel = msg.get("currentlySelected", len(versions) - 1)
                    if not isinstance(sel, int) or sel < 0 or sel >= len(versions):
                        sel = len(versions) - 1

                    for v_idx, ver in enumerate(versions):
                        if not isinstance(ver, dict):
                            continue
                        self.stats["messages"] += 1
                        is_selected = (v_idx == sel)
                        if is_selected:
                            self.stats["active_messages"] += 1
                        else:
                            self.stats["historical_candidate_versions"] += 1

                        role = ver.get("role") or msg.get("role", "unknown")
                        vis_texts, thoughts = extract_texts_and_thoughts(ver)
                        body_text = "\n".join(vis_texts).strip()
                        content_str, truncated = text(self.ctx, body_text)
                        reasoning_str = "\n".join(thoughts).strip() if thoughts else None

                        ver_model = None
                        gen_info = ver.get("genInfo")
                        if isinstance(gen_info, dict):
                            ver_model = gen_info.get("indexedModelIdentifier") or gen_info.get("identifier")
                        if not ver_model:
                            ver_model = model_id

                        ver_ts = ver.get("timestamp") or ver.get("createdAt") or created_raw
                        ver_iso = epoch_to_iso(ver_ts)

                        details = {
                            "version_index": v_idx,
                            "version_count": len(versions),
                            "is_selected_version": is_selected,
                            "version_status": "active" if is_selected else "superseded_candidate",
                            "version_type": ver.get("type"),
                            "native_message_id": msg_id,
                            "locator": f"msg:{seq}:v:{v_idx}",
                        }
                        if reasoning_str:
                            details["reasoning_content"] = reasoning_str
                            details["reasoning"] = reasoning_str
                        if isinstance(gen_info, dict):
                            details["gen_info"] = clean(self.ctx, gen_info)
                        if isinstance(ver.get("stats"), dict):
                            details["stats"] = clean(self.ctx, ver.get("stats"))

                        mrec = self.ctx.record(
                            "lmstudio", "message",
                            session_id=session_id,
                            sequence=seq,
                            role=role,
                            content=content_str,
                            content_truncated=truncated,
                            model=ver_model,
                            timestamp_utc=ver_iso,
                            timestamp_origin="version timestamp" if (ver_ts and ver_ts != created_raw) else (
                                "conversation createdAt" if created_iso else None
                            ),
                            provenance="intact",
                            extra=clean(self.ctx, details),
                            **loc
                        )
                        self.records.append(mrec)
                else:
                    # Flat message structure
                    self.stats["messages"] += 1
                    self.stats["active_messages"] += 1

                    role = msg.get("role", "unknown")
                    raw_content = msg.get("content") or msg.get("text")
                    reasoning = None
                    if isinstance(raw_content, str):
                        reasoning, body_text = split_think_tags(raw_content)
                    else:
                        body_text = json.dumps(raw_content, ensure_ascii=False) if raw_content else ""

                    if msg.get("reasoning_content"):
                        reasoning = (reasoning + "\n" if reasoning else "") + str(msg["reasoning_content"]).strip()

                    content_str, truncated = text(self.ctx, body_text)
                    msg_ts = msg.get("timestamp") or msg.get("createdAt") or created_raw
                    msg_iso = epoch_to_iso(msg_ts)

                    details = {
                        "is_selected_version": True,
                        "version_status": "active",
                        "native_message_id": msg_id,
                        "locator": f"msg:{seq}",
                    }
                    if reasoning:
                        details["reasoning_content"] = reasoning

                    mrec = self.ctx.record(
                        "lmstudio", "message",
                        session_id=session_id,
                        sequence=seq,
                        role=role,
                        content=content_str,
                        content_truncated=truncated,
                        model=model_id,
                        timestamp_utc=msg_iso,
                        timestamp_origin="message timestamp" if (msg_ts and msg_ts != created_raw) else (
                            "conversation createdAt" if created_iso else None
                        ),
                        provenance="intact",
                        extra=clean(self.ctx, details),
                        **loc
                    )
                    self.records.append(mrec)

    def _collect_preset(self, path: str):
        try:
            raw = read_bounded(self.ctx, path, MAX_JSON)
            data = json.loads(raw.decode("utf-8", "replace"))
        except (OSError, ValueError) as exc:
            self.ctx.warn(f"{path}: cannot parse LM Studio preset JSON ({type(exc).__name__}: {exc})")
            return

        if not isinstance(data, dict):
            return

        self.stats["presets"] += 1
        loc = where(self.ctx, path)
        name = data.get("name") or posixpath.basename(path).rsplit(".", 1)[0]
        sp = data.get("systemPrompt") or data.get("prompt")
        params = {k: v for k, v in data.items() if k not in ("name", "systemPrompt", "prompt")}

        summary_text = f"LM Studio Preset: {name}"
        if sp:
            summary_text += f"\nSystem Prompt: {sp}"

        content_str, truncated = text(self.ctx, summary_text)
        r = self.ctx.record(
            "lmstudio", "config",
            provenance="intact",
            content=content_str,
            content_truncated=truncated,
            extra=clean(self.ctx, {
                "preset_name": name,
                "system_prompt": sp,
                "parameters": clean(self.ctx, params),
                "locator": f"preset:{name}",
            }),
            **loc
        )
        self.records.append(r)

    def _collect_log(self, path: str):
        try:
            raw = read_bounded(self.ctx, path, MAX_TEXT_FILE)
            content = raw.decode("utf-8", "replace")
        except (OSError, ValueError) as exc:
            self.ctx.warn(f"{path}: cannot read LM Studio log ({type(exc).__name__}: {exc})")
            return

        loc = where(self.ctx, path)
        ts_re = re.compile(r"\[(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]")

        for line_no, line in enumerate(content.splitlines()[:MAX_ROWS]):
            line = line.strip()
            if not line:
                continue

            self.stats["log_events"] += 1
            m = ts_re.search(line)
            ts_iso = None
            ts_origin = None
            if m:
                ts_str = m.group(1).replace(" ", "T")
                ts_iso = iso_from_aware_string(ts_str)
                ts_origin = "server log timestamp" if ts_iso else None
                if not ts_iso and not re.search(r"(?:Z|[+-]\d{2}:?\d{2})$", ts_str):
                    # No offset in the log: local time, converted with the zone chosen in _collect_bionic
                    try:
                        tz = self.log_tz or self.ctx.local_tz()
                        ts_iso = iso(tz.to_utc(datetime.fromisoformat(ts_str)))
                        ts_origin = f"server log local time converted with {tz.description} ({tz.method})"
                    except ValueError:
                        ts_iso = None

            content_str, truncated = text(self.ctx, line)
            r = self.ctx.record(
                "lmstudio", "log_event",
                provenance="log_only",
                timestamp_utc=ts_iso,
                timestamp_origin=ts_origin,
                sequence=line_no,
                content=content_str,
                content_truncated=truncated,
                extra=clean(self.ctx, {
                    "line_number": line_no,
                    "locator": f"log:{line_no}",
                }),
                **loc
            )
            self.records.append(r)

    def _collect_model_metadata(self, path: str):
        try:
            raw = read_bounded(self.ctx, path, MAX_JSON)
            data = json.loads(raw.decode("utf-8", "replace"))
        except (OSError, ValueError) as exc:
            self.ctx.warn(f"{path}: cannot parse model metadata JSON ({type(exc).__name__}: {exc})")
            return

        if not isinstance(data, dict):
            return

        self.stats["models"] += 1
        loc = where(self.ctx, path)
        # Derive model path/name from parent directory structure
        model_name = posixpath.basename(posixpath.dirname(path))
        r = self.ctx.record(
            "lmstudio", "config",
            provenance="intact",
            content=f"LM Studio cached model metadata: {model_name}",
            extra=clean(self.ctx, {
                "model_identifier": model_name,
                "metadata_file": posixpath.basename(path),
                "model_config": clean(self.ctx, data),
                "locator": f"model:{model_name}:{posixpath.basename(path)}",
            }),
            **loc
        )
        self.records.append(r)


def collect(ctx) -> list:
    found = layout(ctx)
    ctx.summary.setdefault("lmstudio", [])
    ctx.summary["lmstudio_source_basis"] = {
        "basis": SOURCE_BASIS,
        "bionic_basis": bionic.BASIS,
        "validation": "JSON conversations: synthetic fixtures; bionic SQLite: synthetic fixtures and one "
                      "user-authorized local installation",
        "recovery": "bionic chat_entries and sessions via shared SQLite recovery; historical candidates only",
    }
    collector = LMStudioCollector(ctx, found)
    records = collector.collect()
    ctx.summary["lmstudio"].append({
        "roots": found.roots,
        **collector.stats,
        "records": len(records),
    })
    return records


def link_records(records: list) -> dict:
    """Link assistant responses to preceding user messages within the same conversation."""
    by_session = defaultdict(list)
    for r in records:
        if r.artifact_type == "message" and r.session_id:
            by_session[r.session_id].append(r)

    candidates = 0
    for session_id, group in by_session.items():
        # Sort by sequence; agent app (bionic) sessions mix recovered and copied entries without a
        # chain position, so they are ordered by their own timestamps first
        group.sort(key=lambda m: ((m.timestamp_utc or "", m.sequence if m.sequence is not None else 0)
                                  if m.extra.get("surface") == "bionic"
                                  else (m.sequence if m.sequence is not None else 0,)))
        last_user = None
        for m in group:
            if m.role == "user" and m.extra.get("is_selected_version", True):
                last_user = m
            elif m.role == "assistant" and last_user:
                m.extra["candidate_instruction_id"] = last_user.record_id
                m.extra["candidate_method"] = "preceding_user_message_in_same_conversation"
                m.extra["attribution_status"] = "inferred_candidate"
                candidates += 1

    return {
        "policy": "native_conversation_relations_and_labelled_candidates",
        "candidate_actions": candidates,
        "confirmed_instruction_links": 0,
        **bionic.link_tools(records),
    }
