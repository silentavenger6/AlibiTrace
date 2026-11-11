"""The record contract shared by the Linux (UAC) and Windows (KAPE) components.

Every parser module emits Record objects. Both platforms must produce the same
fields so investigators can merge timelines from either OS. Change this file
only in agreement with both sides, bump SCHEMA_VERSION, and regenerate
record.schema.json with ``alibitrace schema``.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Optional

SCHEMA_VERSION = "1.0"

ARTIFACT_TYPE_HELP = {
    "session": "one conversation or agent session",
    "message": "a conversation turn (user, assistant, system)",
    "tool_call": "an action the agent invoked",
    "tool_result": "what an action returned",
    "file_operation": "a file an action read or wrote",
    "prompt_history": "an entry of the client's prompt history",
    "memory": "persistent agent memory or persona",
    "config": "configuration, model endpoints, credentials present (values redacted)",
    "config_snapshot": "an earlier, timestamped configuration and what changed",
    "install": "installation or update evidence",
    "execution": "process, service, gateway or scheduler activity",
    "log_event": "an application log line tied to agent activity",
    "deletion_indicator": "evidence that data existed and was removed",
    "maintenance": "application housekeeping that destroys deleted data",
}

# How the record was obtained, roughly from most to least reliable.
PROVENANCE_HELP = {
    "intact": "read from the application's storage as it stands",
    "recovered_wal": "a row version found only in a SQLite write-ahead-log frame (deleted or changed since)",
    "recovered_stale_page": "a row in a main-database page that the write-ahead log has since replaced",
    "recovered_freelist": "a row in a database page freed by a delete",
    "recovered_freeblock": "a row carved from free space inside a page; often partial, row id lost",
    "recovered_fts": ("a deleted row's text rebuilt from the postings of its full-text search index; "
                      "lower-cased unless restored from logs, session, role and time inferred"),
    "log_only": "reconstructed from application logs; no stored copy survives",
    "carved_swap": "carved from a swap file or partition",
    "carved_unallocated": "carved from unallocated disk space",
}

ATTRIBUTION_HELP = {
    "user_requested": "made in the agent's first turn after the user's instruction",
    "autonomous": "chosen by the agent after reading a tool result, or in a turn the agent started itself",
    "scheduled": "started by a scheduler (cron, kanban) rather than a person",
    "unattributed": "no originating instruction could be matched",
}

ATTRIBUTION_BASIS_HELP = {
    "db_link": "instruction and action are both stored rows",
    "log_link": "the instruction comes from an application log line",
    "time_window": "matched by time only",
    "recovered_prompt": "the instruction was recovered or carved after deletion",
    "delegation": "inherited from the parent session that delegated the work",
}

ARTIFACT_TYPES = tuple(ARTIFACT_TYPE_HELP)
PROVENANCES = tuple(PROVENANCE_HELP)
ATTRIBUTIONS = tuple(ATTRIBUTION_HELP)
ATTRIBUTION_BASES = tuple(ATTRIBUTION_BASIS_HELP)


@dataclass
class Record:
    app: str
    artifact_type: str
    provenance: str = "intact"
    record_id: Optional[str] = None
    host: Optional[str] = None
    os: Optional[str] = None
    timestamp_utc: Optional[str] = None
    timestamp_origin: Optional[str] = None
    session_id: Optional[str] = None
    run_id: Optional[str] = None
    sequence: Optional[int] = None
    channel: Optional[str] = None
    role: Optional[str] = None
    content: Optional[str] = None
    content_truncated: bool = False
    model: Optional[str] = None
    tool_name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_args: Optional[str] = None
    tool_result: Optional[str] = None
    tool_status: Optional[str] = None
    attribution: Optional[str] = None
    originating_instruction_id: Optional[str] = None
    originating_instruction_text: Optional[str] = None
    proximate_trigger_id: Optional[str] = None
    trigger_is_external_content: Optional[bool] = None
    attribution_basis: Optional[str] = None
    source_file: Optional[str] = None
    source_original_path: Optional[str] = None
    source_offset: Optional[int] = None
    sqlite_table: Optional[str] = None
    sqlite_rowid: Optional[int] = None
    sqlite_page: Optional[int] = None
    wal_frame: Optional[int] = None
    wal_salt_generation: Optional[str] = None
    source_sha256: Optional[str] = None
    corroborated_by: list = field(default_factory=list)
    notes: Optional[str] = None
    extra: dict = field(default_factory=dict)

    def locator(self) -> str:
        """Where in the source this record came from; part of the stable record_id."""
        parts = (
            self.app, self.artifact_type, self.provenance,
            self.source_original_path or self.source_file,
            self.sqlite_table, self.sqlite_rowid, self.sqlite_page, self.wal_frame,
            self.source_offset, self.sequence, self.tool_call_id, self.role,
            self.extra.get("locator"),
        )
        return "|".join("" if p is None else str(p) for p in parts)

    def finalize(self) -> "Record":
        if self.artifact_type not in ARTIFACT_TYPES:
            raise ValueError(f"unknown artifact_type {self.artifact_type!r}")
        if self.provenance not in PROVENANCES:
            raise ValueError(f"unknown provenance {self.provenance!r}")
        if self.attribution is not None and self.attribution not in ATTRIBUTIONS:
            raise ValueError(f"unknown attribution {self.attribution!r}")
        if self.record_id is None:
            self.record_id = hashlib.sha1(self.locator().encode("utf-8")).hexdigest()[:20]
        return self

    def to_dict(self) -> dict:
        return asdict(self)


def assign_ids(records: list) -> None:
    """Give every record a stable id, disambiguating identical locators."""
    seen: dict = {}
    for r in records:
        if r.record_id is None:
            base = hashlib.sha1(r.locator().encode("utf-8")).hexdigest()[:20]
            n = seen.get(base, 0)
            seen[base] = n + 1
            r.record_id = base if n == 0 else hashlib.sha1(f"{base}#{n}".encode()).hexdigest()[:20]
        r.finalize()


_JSON_TYPES = {
    "str": {"type": ["string", "null"]},
    "int": {"type": ["integer", "null"]},
    "bool": {"type": ["boolean", "null"]},
    "list": {"type": "array"},
    "dict": {"type": "object"},
}


def json_schema() -> dict:
    """JSON Schema for one line of records.jsonl, for the Windows side and validators."""
    props: dict[str, Any] = {}
    for f in fields(Record):
        t = str(f.type)
        if "bool" in t:
            spec = dict(_JSON_TYPES["bool"])
        elif "int" in t:
            spec = dict(_JSON_TYPES["int"])
        elif t.startswith("list"):
            spec = dict(_JSON_TYPES["list"])
        elif t.startswith("dict"):
            spec = dict(_JSON_TYPES["dict"])
        else:
            spec = dict(_JSON_TYPES["str"])
        props[f.name] = spec
    def described(help_map: dict, nullable: bool = False) -> dict:
        return {"enum": list(help_map) + ([None] if nullable else []),
                "description": "; ".join(f"{k}: {v}" for k, v in help_map.items())}

    props["artifact_type"] = described(ARTIFACT_TYPE_HELP)
    props["provenance"] = described(PROVENANCE_HELP)
    props["attribution"] = described(ATTRIBUTION_HELP, nullable=True)
    props["attribution_basis"] = described(ATTRIBUTION_BASIS_HELP, nullable=True)
    props["app"] = {"type": "string"}
    props["record_id"] = {"type": "string"}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"https://alibitrace/record/{SCHEMA_VERSION}",
        "title": "AlibiTrace record",
        "description": "One evidence record. Shared by the Linux (UAC) and Windows (KAPE) components.",
        "type": "object",
        "required": ["record_id", "app", "artifact_type", "provenance"],
        "properties": props,
        "additionalProperties": False,
    }


def dump_json_schema(path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(json_schema(), fh, indent=2)
        fh.write("\n")
