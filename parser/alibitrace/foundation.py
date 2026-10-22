"""Inventory, output isolation and portable validation for both collectors."""
from __future__ import annotations

import json
import re
import hashlib
from pathlib import Path

from . import __version__
from .schema import Record, json_schema


def require_separate_paths(input_path: str, out_dir: str, workspace: str | None = None) -> None:
    roots = [Path(input_path).resolve(), Path(out_dir).resolve()]
    if workspace:
        roots.append(Path(workspace).resolve())
    for i, a in enumerate(roots):
        for b in roots[i + 1:]:
            if a == b or a in b.parents or b in a.parents:
                raise ValueError("input, output and workspace must be separate, non-overlapping paths")


def inventory(source, homes: list[str], warn, paths=None, databases=None) -> dict:
    files = []
    sets = []
    seen = set()
    scoped_paths = paths if paths is not None else (p for home in homes for p in source.walk(home))
    for path in scoped_paths:
        if path in seen:
            continue
        seen.add(path)
        try:
            if not source.isfile(path):
                warn(f"{path}: unavailable or unsupported link; not inventoried")
                continue
            files.append({"original_path": path, "collected_path": source.display_path(path),
                          "sha256": source.sha256(path), "size": source.size(path),
                          "timestamps": source.file_times(path)})
        except OSError as exc:
            warn(f"{path}: cannot inventory ({exc})")
    for db in databases if databases is not None else [home + "/state.db" for home in homes]:
        present = {name: source.isfile(db + suffix) for name, suffix in
                   (("database", ""), ("wal", "-wal"), ("shm", "-shm"), ("journal", "-journal"))}
        sets.append({"database_path": db, "present": present,
                     "consistency": "not established; file collection is not an atomic SQLite snapshot"})
        if present["wal"] and not present["database"]:
            warn(f"{db}: WAL collected without its database")
        if present["wal"] and not present["shm"]:
            warn(f"{db}: WAL present without SHM; SHM can be rebuilt on working copies")
    return {"schema_version": "1.0", "parser_version": __version__,
            "acquisition_method": source.kind, "application_version": None,
            "files": sorted(files, key=lambda f: f["original_path"]), "sqlite_sets": sets}


def validate_output(path: str) -> dict:
    root = Path(path)
    errors = []
    count = 0
    ids = set()
    valid_rows = []
    schema = json_schema()
    try:
        with (root / "records.jsonl").open(encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, 1):
                try:
                    data = json.loads(line)
                    if not isinstance(data, dict):
                        raise ValueError("record must be an object")
                    if set(data) != set(schema["properties"]):
                        raise ValueError("record fields do not match shared schema")
                    for name, spec in schema["properties"].items():
                        value = data[name]
                        if "enum" in spec and value not in spec["enum"]:
                            raise ValueError(f"invalid {name}")
                        types = spec.get("type", [])
                        types = [types] if isinstance(types, str) else types
                        actual = ("null" if value is None else "boolean" if isinstance(value, bool) else
                                  "integer" if isinstance(value, int) else "string" if isinstance(value, str) else
                                  "array" if isinstance(value, list) else "object" if isinstance(value, dict) else "number")
                        if types and actual not in types:
                            raise ValueError(f"invalid type for {name}")
                    Record(**data).finalize()
                    if data["record_id"] in ids:
                        raise ValueError("duplicate record_id")
                    ids.add(data["record_id"])
                    valid_rows.append((line_no, data))
                    count += 1
                except (TypeError, ValueError) as exc:
                    errors.append(f"records.jsonl:{line_no}: {exc}")
        manifest = json.loads((root / "evidence_manifest.json").read_text(encoding="utf-8"))
        sources = {f["original_path"]: f["sha256"] for f in manifest["files"]}
        for line_no, data in valid_rows:
            if data.get("source_original_path"):
                digest = data.get("source_sha256")
                if (not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)
                        or digest != sources.get(data["source_original_path"])):
                    errors.append(f"records.jsonl:{line_no}: source hash does not match manifest")
            for link in (data.get("originating_instruction_id"), data.get("proximate_trigger_id"),
                         data.get("extra", {}).get("candidate_instruction_id"),
                         data.get("extra", {}).get("parent_message_record_id")):
                if link is not None and link not in ids:
                    errors.append(f"records.jsonl:{line_no}: dangling record reference {link}")
            extra = data.get("extra", {})
            export = extra.get("export_relative_path")
            if export is not None:
                exported = (root / export).resolve()
                if root.resolve() not in exported.parents:
                    errors.append(f"records.jsonl:{line_no}: attachment path escapes report directory")
                elif not exported.is_file():
                    errors.append(f"records.jsonl:{line_no}: attachment export missing")
                elif exported.stat().st_size > 8 * 1024 * 1024:
                    errors.append(f"records.jsonl:{line_no}: attachment exceeds validation limit")
                elif hashlib.sha256(exported.read_bytes()).hexdigest() != extra.get("attachment_sha256"):
                    errors.append(f"records.jsonl:{line_no}: attachment hash mismatch")
        correlation_file = root / "correlations.jsonl"
        if correlation_file.is_file():
            with correlation_file.open(encoding="utf-8") as fh:
                for line_no, line in enumerate(fh, 1):
                    group = json.loads(line)
                    if not isinstance(group, dict) or not isinstance(group.get("candidate_record_ids"), list):
                        errors.append(f"correlations.jsonl:{line_no}: malformed candidate group")
                        continue
                    if group.get("runtime_record_id") not in ids or any(rid not in ids for rid in group["candidate_record_ids"]):
                        errors.append(f"correlations.jsonl:{line_no}: dangling record reference")
                    if group.get("confirmed") is not False:
                        errors.append(f"correlations.jsonl:{line_no}: contextual candidates must remain unconfirmed")
        for required in ("timeline.csv", "errors.jsonl", "summary.json"):
            if not (root / required).is_file():
                errors.append(f"missing {required}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append(str(exc))
    return {"valid": not errors, "records": count, "errors": errors}
