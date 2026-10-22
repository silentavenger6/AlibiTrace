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

ARTIFACT_TYPES = (
    "session",             # one conversation / agent session
    "message",             # a conversation turn (user, assistant, system, session_meta)
    "tool_call",           # an action the agent invoked
    "tool_result",         # what the action returned
    "file_operation",      # a file read/written by an action
    "prompt_history",      # client-side prompt history entry
    "memory",              # persistent agent memory / persona
    "config",              # configuration, credentials present, endpoints
    "config_snapshot",     # a timestamped earlier configuration
    "install",             # installation / update evidence
    "execution",           # process, service, gateway or scheduler activity
    "log_event",           # an application log line tied to agent activity
    "deletion_indicator",  # evidence that data existed and was removed
    "maintenance",         # application housekeeping that destroys deleted data
)

# How the record was obtained, roughly from most to least reliable.
PROVENANCES = (
    "intact",                # read through the application's storage as it stands
    "recovered_wal",         # row version found only in a SQLite write-ahead-log frame
    "recovered_stale_page",  # row in a main-database page that the WAL supersedes
    "recovered_freelist",    # row in a freed database page
    "recovered_freeblock",   # (partial) row carved from free space inside a page
    "log_only",              # reconstructed from application logs, no stored copy
    "carved_swap",           # carved from a swap file or partition
    "carved_unallocated",    # carved from unallocated disk space
)

ATTRIBUTIONS = (
    "user_requested",  # the action answered the instruction directly
    "autonomous",      # the agent chose it while pursuing an instruction (after tool output)
    "scheduled",       # started by a scheduler (cron, kanban) rather than a person
    "unattributed",    # no originating instruction could be matched
)

ATTRIBUTION_BASES = (
    "db_link",           # instruction and action linked through stored ids/order
    "log_link",          # instruction comes from an application log line
    "time_window",       # matched by time only
    "recovered_prompt",  # instruction was recovered or carved after deletion
    "delegation",        # inherited from a parent session that delegated the work
)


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
    props["artifact_type"] = {"enum": list(ARTIFACT_TYPES)}
    props["provenance"] = {"enum": list(PROVENANCES)}
    props["attribution"] = {"enum": list(ATTRIBUTIONS) + [None]}
    props["attribution_basis"] = {"enum": list(ATTRIBUTION_BASES) + [None]}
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
