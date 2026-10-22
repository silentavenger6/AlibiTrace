# Ollama implementation inventory

Source reference: v0.40.8, commit `f580b5484a58c8370c35d669555bf887783a3f68`.
Runtime compatibility: **source-derived schema-19 fixtures tested; installed
release and actual KAPE acquisition validation pending**. Application release
is emitted as unknown; the source reference is not substituted for host evidence.

| Surface | Default examined-host path | Implemented behavior |
|---|---|---|
| Desktop | user AppData/Local/Ollama/db.sqlite and sidecars | Scoped copy, intact chats/messages/settings/tool relations, bounded attachments |
| SQLite history | Same DB/WAL | Experimental chat/message/tool recovery with table validators, offsets and physical provenance |
| CLI | user .ollama/history and history.tmp | Physical input-history lines and byte offsets; no inferred response/time/session |
| Logs | user AppData/Local/Ollama/app.log*, server.log*, upgrade.log* | Offset-bearing log records; slog/JSON timestamps and GIN access signatures; unknown lines retained |
| Configuration | .ollama/server.json, config.json and desktop config.json | Structured redaction and recorded settings; no assertion of effective use |
| Models | .ollama/models or explicit --ollama-models root | Legacy/v2 manifests, bounded referenced metadata, digest checks and missing-dependency requests |
| Named manifest links | Link inside a collected model root | Adapter-specific resolution only to a digest-named acquired blob inside that root; stored target retained |
| Weights | Model blobs | Excluded from implicit acquisition, parsing and hashing |

Use `--ollama-home`, `--ollama-desktop` or `--ollama-models` for explicit original
paths inside an already collected source. Stored model-root settings are reported
and unresolved overrides warn; they do not cause arbitrary host-path collection.
Default KAPE targets cover default Windows profiles only.

`--app hermes|ollama|all` controls the registry. Model inventory uses shared
`config` records with `extra.kind=model_inventory`; schema 1.0 is retained.
Ollama records use `extra.surface`, source-store identity and native row relations.
Thinking-labelled text is preserved as an application field, not verified intent.
Tool-row IDs are kept distinct from API call IDs. `originating_instruction_id`
stays null; preceding prompts are candidates only. Recovered tool rows are not
joined to current messages just because a numeric ID matches.

`correlations.jsonl` uses only intact user messages with a recorded model and
timestamp, and runtime log records with corresponding recorded model/time. It
compares exact model strings within 30 seconds in the same collected Windows
profile. Multiple candidates remain ambiguous; even one is unconfirmed. Missing
model/time/profile evidence produces no such association. Clock correction,
digest-to-tag normalization and recovered-prompt replay are not implemented.

Parser limits: 256 MiB per desktop DB/WAL, 32 MiB per history/log file, 2 MiB per
JSON/metadata blob, 100,000 rows/lines per table/file, 2,048 manifest dependencies,
eight nested manifest levels, 200,000 characters per content field. Oversized
inputs warn/skip; source inventory hashes may still cover those acquired files.
Attachments are hashed/exported only up to 8 MiB each and exported up to 64 MiB
per run with `--extract-attachments`. Generated names never use original filenames.
Protected source evidence retains full bytes even when a report is clipped.

Rollback journals are inventoried but not replayed or carved. Unknown database
versions may expose compatible intact columns with warnings; recovery runs only
for schema 19. Recovery cannot distinguish every never-committed/historical
version from user deletion. Filesystem carving, live API capture, process/GPU
analysis, real cloud-use attribution and Linux Ollama collection profiles remain
outside this implementation. General resource limits are not a sandbox or a
comprehensive malicious-file defense.
