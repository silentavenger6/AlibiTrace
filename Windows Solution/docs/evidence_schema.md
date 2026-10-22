# Shared evidence contract

Canonical schema: `../../parser/record.schema.json` (version 1.0). The Windows
extension keeps that contract rather than introducing a competing schema.

| Plan concept | Shared field |
|---|---|
| application / event_type | app / artifact_type |
| record_state / recovery method | provenance; SQLite page/frame/offset fields; extra.recovery |
| source path and hash | source_original_path, source_file, source_sha256 |
| native message identity | sqlite_table, sqlite_rowid, extra.message_uid |
| timestamp basis | timestamp_origin; timestamp_utc is null when unavailable |
| tool call/result identity | tool_call_id; proximate_trigger_id for a unique native pair |
| attribution confidence | extra.attribution_status (Windows policy) |
| inferred instruction | extra.candidate_instruction_id and extra.candidate_method |
| execution evidence | extra.execution_status=claimed_by_application |

The manifest records parser version, collection method, hashes, sizes, collected
copy timestamps and database-sidecar presence. Application release is unknown
until identified from independent version evidence; schema 31 is not a release
number. Case identity is currently the investigator's output directory, not a
new mandatory record field. The report preserves the existing shared schema;
new optional research fields should be coordinated across both platforms.

The Windows policy does not invoke the Linux engine's time-window or delegation
heuristics. It offers preceding-row candidates only within the same database and
session, stops at final replies and keeps recovered rows unattributed. Duplicate
call IDs are ambiguous; a unique native tool_call_id pairs a call/result but does
not establish the initiating instruction. Missing explicit parent IDs are a
documented limitation, not reconstructed as certain links.
