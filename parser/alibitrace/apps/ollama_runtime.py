"""Offline CLI/log/model evidence. Never queries Ollama or loads weights."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import posixpath
import re

from ..timeutil import iso, iso_from_aware_string
from .ollama import (MAX_CONTENT, MAX_JSON, MAX_ROWS, MAX_TEXT_FILE, clean, read_bounded,
                     store_key, text, where)

DIGEST = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
MANIFEST_TYPES = {"application/vnd.docker.distribution.manifest.v2+json",
                  "application/vnd.ollama.manifest.list.v2+json"}
METADATA_TYPES = {"application/vnd.docker.container.image.v1+json", "application/vnd.ollama.image.template",
                  "application/vnd.ollama.image.params", "application/vnd.ollama.image.system",
                  "application/vnd.ollama.image.messages", "application/vnd.ollama.image.license",
                  "application/vnd.ollama.image.json"} | MANIFEST_TYPES
GIN = re.compile(r'^\[GIN\]\s+(\d{4}/\d{2}/\d{2} - \d{2}:\d{2}:\d{2})\s*\|\s*(\d{3})\s*\|.*?\|\s*([^|]+)\|\s*(GET|POST|DELETE|PUT|HEAD|OPTIONS)\s+"([^"\s]+)"')
LOG_TIME = re.compile(r'\btime=("[^"]+"|\S+)')
MODEL_FIELD = re.compile(r'\bmodel=("[^"]*"|\S+)')


def emit(ctx, records, kind, path, surface="runtime", **kwargs):
    extra = {"surface": surface, "store_id": store_key(path)}
    extra.update(kwargs.pop("extra", {}))
    record = ctx.record("ollama", kind, extra=extra, **where(ctx, path), **kwargs)
    records.append(record)
    return record


def history(ctx, path, records):
    data = read_bounded(ctx, path, MAX_TEXT_FILE)
    offset = 0
    for number, raw in enumerate(data.splitlines(keepends=True), 1):
        if number > MAX_ROWS:
            ctx.warn(f"{path}: history limited to {MAX_ROWS} physical lines")
            break
        value = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if value:
            content, cut = text(ctx, value)
            emit(ctx, records, "prompt_history", path, "cli", content=content, content_truncated=cut,
                 source_offset=offset, extra={"line_number": number, "kind": "input_history",
                 "interpretation": "physical input-history line; no response, time, model or chat identity established"})
        offset += len(raw)


def logs(ctx, path, records):
    data = read_bounded(ctx, path, MAX_TEXT_FILE)
    offset = unmatched = 0
    for number, raw in enumerate(data.splitlines(keepends=True), 1):
        if number > MAX_ROWS:
            ctx.warn(f"{path}: log limited to {MAX_ROWS} lines")
            break
        value = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if not value:
            offset += len(raw)
            continue
        stamp = None
        basis = None
        extra = {"line_number": number, "kind": "unrecognized_log"}
        gin = GIN.match(value)
        time_match = LOG_TIME.search(value)
        if gin:
            extra.update(kind="http_access", timestamp_original=gin[1], status_code=int(gin[2]),
                         peer=gin[3].strip(), http_method=gin[4], endpoint=gin[5], request_body_retained=False)
            if ctx.tz is not None:
                stamp = iso(ctx.tz.to_utc(datetime.strptime(gin[1], "%Y/%m/%d - %H:%M:%S")))
                basis = f"log local time converted using {ctx.tz.method}"
            else:
                basis = "local log time; timezone unresolved"
        elif time_match:
            original = time_match[1].strip('"')
            stamp = iso_from_aware_string(original)
            basis = "log time with recorded offset" if stamp else "log time could not be normalized"
            extra.update(kind="structured_log", timestamp_original=original)
        elif value.lstrip().startswith("{"):
            try:
                parsed = json.loads(value)
                if isinstance(parsed, dict) and isinstance(parsed.get("time"), str):
                    stamp = iso_from_aware_string(parsed["time"])
                    basis = "JSON log time with recorded offset" if stamp else "JSON log timezone unresolved"
                    extra.update(kind="json_log", timestamp_original=parsed["time"])
            except ValueError:
                pass
        if extra["kind"] == "unrecognized_log":
            unmatched += 1
        model = MODEL_FIELD.search(value)
        content, cut = text(ctx, value)
        emit(ctx, records, "log_event", path, content=content, content_truncated=cut,
             timestamp_utc=stamp, timestamp_origin=basis, source_offset=offset,
             model=model[1].strip('"') if model else None, extra=extra)
        offset += len(raw)
    if unmatched:
        ctx.warn(f"{path}: {unmatched} unrecognized log line(s) retained without inferred semantics")


def configuration(ctx, path, records):
    value = json.loads(read_bounded(ctx, path, MAX_JSON))
    if not isinstance(value, dict):
        raise ValueError("configuration JSON must be an object")
    emit(ctx, records, "config", path, extra={"kind": "configuration", "settings": clean(ctx, value),
                                             "interpretation": "recorded configuration, not proof it was effective for a request"})


class Models:
    def __init__(self, ctx, root, records):
        self.ctx, self.root, self.records = ctx, root, records
        self.seen = set()
        self.requests = ctx.summary.setdefault("ollama_metadata_requests", [])
        self.dependencies = 0

    def linked_manifest(self, path):
        metadata = getattr(self.ctx.source, "link_metadata", lambda _: None)(path)
        if metadata is None:
            raise ValueError("link metadata unavailable")
        target = metadata["stored_target"].replace("\\", "/")
        if target.startswith("//?/"):
            target = target[4:]
        if not re.match(r"^[A-Za-z]:/", target):
            if target.startswith("/"):
                raise ValueError("absolute non-drive or network link rejected")
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
        prefix = self.root.rstrip("/") + "/blobs/"
        if not target.casefold().startswith(prefix.casefold()):
            raise ValueError("manifest link escapes its collected model blob store")
        name = target[len(prefix):]
        if not re.fullmatch(r"sha256-[0-9a-fA-F]{64}", name):
            raise ValueError("manifest link target must be one digest-named blob")
        if not self.ctx.source.isfile(target):
            self.requests.append({"original_path": target, "digest": name.replace("-", ":", 1),
                                  "referenced_by": path, "reason": "linked manifest blob not acquired"})
            raise ValueError("linked manifest blob missing")
        data = read_bounded(self.ctx, target, MAX_JSON)
        if hashlib.sha256(data).hexdigest() != name[7:].lower():
            raise ValueError("linked manifest digest mismatch")
        self.manifest(target, data=data, named_path=path,
                      link_metadata=dict(metadata, resolved_collected_path=target,
                                         target_text_sha256=hashlib.sha256(metadata["stored_target"].encode()).hexdigest()))

    def blob(self, reference, parent, depth):
        if not isinstance(reference, dict):
            self.ctx.warn(f"{parent}: malformed manifest reference")
            return
        digest = reference.get("digest")
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            self.ctx.warn(f"{parent}: invalid manifest digest; reference rejected")
            return
        media = reference.get("mediaType")
        path = self.root + "/blobs/" + digest.replace(":", "-").lower()
        eligible = media in METADATA_TYPES
        # Large weight blobs are never read or hashed implicitly.
        if not eligible:
            return {"digest_reported": digest, "media_type": media, "size": reference.get("size"),
                    "content_verified": False, "collection_status": "weight_or_unknown_media_type_excluded"}
        if not self.ctx.source.isfile(path):
            self.requests.append({"original_path": path, "digest": digest.lower(), "referenced_by": parent,
                                  "media_type": media, "reason": "referenced metadata not acquired"})
            return {"digest_reported": digest, "media_type": media, "content_verified": False, "collection_status": "missing_metadata"}
        try:
            self.dependencies += 1
            if self.dependencies > 2048:
                raise ValueError("manifest dependency limit exceeded")
            data = read_bounded(self.ctx, path, MAX_JSON)
            actual = hashlib.sha256(data).hexdigest()
            if actual != digest.split(":")[1].lower():
                self.ctx.warn(f"{path}: referenced blob SHA-256 mismatch; content not interpreted")
                emit(self.ctx, self.records, "config", path,
                     extra={"kind": "metadata_blob", "digest_reported": digest,
                            "sha256_verified": False, "referenced_by": parent})
                return {"digest_reported": digest, "media_type": media, "content_verified": False, "collection_status": "digest_mismatch"}
            if media in MANIFEST_TYPES:
                self.manifest(path, depth + 1, data)
            elif path not in self.seen:
                self.seen.add(path)
                decoded = data.decode("utf-8", errors="replace")
                try:
                    structured = json.loads(decoded)
                    decoded = json.dumps(clean(self.ctx, structured), ensure_ascii=False)
                except ValueError:
                    pass
                content, cut = text(self.ctx, decoded)
                emit(self.ctx, self.records, "config", path, content=content, content_truncated=cut,
                     extra={"kind": "metadata_blob", "media_type": media, "digest_reported": digest,
                            "sha256_verified": True, "referenced_by": parent})
            return {"digest_reported": digest, "media_type": media, "content_verified": True, "collection_status": "verified_metadata"}
        except (OSError, ValueError, RecursionError) as exc:
            self.ctx.warn(f"{path}: metadata not parsed ({exc})")
            return {"digest_reported": digest, "media_type": media, "content_verified": False, "collection_status": "unsupported_or_limited"}

    def manifest(self, path, depth=0, data=None, named_path=None, link_metadata=None):
        identity = named_path or path
        if identity in self.seen:
            return
        if depth > 8:
            raise ValueError("manifest nesting exceeds 8")
        self.seen.add(identity)
        data = read_bounded(self.ctx, path, MAX_JSON) if data is None else data
        value = json.loads(data)
        if not isinstance(value, dict):
            raise ValueError("manifest must be a JSON object")
        media = value.get("mediaType")
        if value.get("schemaVersion") != 2 or media not in MANIFEST_TYPES:
            raise ValueError("unsupported manifest schema/media type")
        model = None
        for directory in ("manifests-v2", "manifests"):
            prefix = self.root + "/" + directory + "/"
            if identity.startswith(prefix):
                parts = identity[len(prefix):].split("/")
                if len(parts) == 4:
                    model = "/".join(parts[:3]) + ":" + parts[3]
        refs = value.get("manifests", []) if media.endswith("manifest.list.v2+json") else \
            [value.get("config", {})] + value.get("layers", [])
        if not isinstance(refs, list) or len(refs) > 2048:
            raise ValueError("invalid or excessive manifest references")
        dependencies = []
        for ref in refs:
            result = self.blob(ref, path, depth)
            if result:
                dependencies.append(result)
        emit(self.ctx, self.records, "config", path, model=model,
             extra={"kind": "model_inventory", "manifest_sha256": hashlib.sha256(data).hexdigest(),
                    "media_type": media, "dependencies": dependencies,
                    "named_manifest_path": named_path, "manifest_link": link_metadata,
                    "model_use_established": False, "timestamp_basis": "inventory; no execution time inferred"})


def collect_runtime(ctx, found):
    records = []
    for root in found.homes + found.desktop:
        start = len(records)
        for name in ctx.source.listdir(root):
            path = posixpath.join(root, name)
            parser = None
            if root in found.homes and name in ("history", "history.tmp"):
                parser = history
            elif name in ("config.json", "server.json"):
                parser = configuration
            elif root in found.desktop and name.startswith(("app.log", "server.log", "upgrade.log")):
                parser = logs
            if parser and ctx.source.isfile(path):
                try:
                    parser(ctx, path, records)
                except (OSError, ValueError, TypeError, RecursionError) as exc:
                    ctx.warn(f"{path}: Ollama file skipped ({type(exc).__name__}: {exc})")
        ctx.summary["ollama"].append({"root": root, "surface": "cli/runtime", "records": len(records) - start})
    for root in found.models:
        start = len(records)
        models = Models(ctx, root, records)
        for directory in ("manifests", "manifests-v2"):
            for path in ctx.source.walk(root + "/" + directory):
                try:
                    if ctx.source.isfile(path):
                        models.manifest(path)
                    else:
                        models.linked_manifest(path)
                except (OSError, ValueError, TypeError, RecursionError) as exc:
                    ctx.warn(f"{path}: manifest skipped ({type(exc).__name__}: {exc})")
        ctx.summary["ollama"].append({"root": root, "surface": "model_inventory", "records": len(records) - start})
    return records
