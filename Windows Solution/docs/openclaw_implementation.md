# OpenClaw session analysis — initial adapter

Implemented 2026-10-24. Windows is the requested validation target. No real
OpenClaw collection was supplied, and no live acquisition was performed.

## Coverage

| Artifact | Behavior |
|---|---|
| Default `.openclaw` and `.openclaw-*` profile roots | Discover within collected user homes; custom roots via repeatable `--openclaw-home` |
| Every discovered agent's `agent/openclaw-agent.sqlite` | Read compatible `session_nodes`, `session_windows`, and text `transcript_events` columns on working copies |
| Committed WAL | SQLite replays on the working copy; records retain database hash plus WAL path/hash; this is intact snapshot parsing, not historical recovery |
| Legacy/archived `agents/<id>/sessions/*jsonl*` | Session headers, messages, tool calls/results and unknown event envelopes; preserve byte offsets |
| Shared state SQLite, `sessions.json`, config and gateway logs | Hash/inventory; explicit warning that contents are not interpreted |
| Compressed SQLite events | Visible placeholder plus warning; payload not decoded |
| Deleted SQLite rows, cold archives, compressed log files | Recovery/decompression not implemented |
| Workspaces, memories, skills, external agent directories | Not implicitly traversed or acquired by this first adapter |

The parser accepts supported formats rather than claiming all OpenClaw versions
and logs are understood. Current SQLite parsing checks required physical table
columns and refuses schema views. It does not certify an installed release.
Limits: 256 MiB per database/WAL, 32 MiB per JSONL, 4 MiB per event, 100,000 rows
per table/file and a SQLite instruction budget. Parsing limitations enter warnings.

## Identity and interpretation

Native session/event/parent/tool identifiers remain in `extra`. The report's
session ID is scoped by physical source path and native session ID. Distinct
agents, users, profiles, session windows and archived files cannot merge merely
because native IDs match. Database and JSONL copies are intentionally separate;
content deduplication across migration/archive surfaces is pending. Do not treat
the report's session total as a count of currently active chats.

Parent and result links require unique native IDs within one physical store and
session. Branches stay separate graph edges; ambiguous and missing parents are
labelled. Native links do not establish user authorization. Tool actions/results
remain `unattributed` and `claimed_by_application`; no recorded command is
executed. Tool results are external-content evidence, including the controlled
prompt-injection fixture, without claiming proven influence or OS execution.
Recognized secrets are redacted in report fields, including decoded session node
metadata. Original acquired files remain sensitive and byte-preserved.

## Windows/KAPE use

Deploy the newly built executable before running the new module. The existing
`Windows Solution/dist/AlibiTrace.exe` could not be replaced (WinError 5); it may
be in use. The validated build is:
`Windows Solution/build/openclaw-release/AlibiTrace.exe`.

Definitions: `kape/Targets/AlibiTrace_OpenClaw.tkape` and
`kape/Modules/AlibiTrace_OpenClaw.mkape`. The target scopes default/profile state,
per-agent SQLite plus sidecars, legacy session files, config and logs. It excludes
auth files outside those databases, workspaces, browser profiles and media.
Databases/config/logs can still contain secrets. Restrict `%user%` before live
collection and customize targets for nondefault state/agent directories. KAPE
placeholder quoting follows the existing 1.3.0.2 fix. Elevated KAPE acquisition
and target path remapping have not been verified.

For an existing drive-folder collection, disable targets and select the folder
containing `C/Users/...` as module source, with a separate report destination.
Standalone example from repository root after installing the parser:

```powershell
$env:PYTHONPATH = 'parser'
python -m alibitrace parse 'C:\Cases\OpenClaw Collection' --out 'C:\Cases\OpenClaw Reports' --input-format kape --app openclaw --no-carve
python -m alibitrace validate 'C:\Cases\OpenClaw Reports'
```

Add `--openclaw-home 'D:/Custom State'` for a collected custom root. This option
addresses paths inside the collection; it does not acquire a live directory.
The existing UI can parse a ZIP containing this collected drive-folder layout.
Existing-report import remains pending. The UI's aggregate session counts do not
distinguish active sessions from legacy/archive surfaces yet.

## Source basis

Pinned upstream: `openclaw/openclaw` release `v2026.10.6`, commit
`fe06181dc5ecc01cf8904abbfc26925925efefbc`. Inspected
`src/state/openclaw-agent-schema.sql`, `openclaw-agent-storage-schema.ts`,
`src/config/sessions/session-accessor.sqlite-transcript-store.ts` and
`transcript-payload.ts`. Synthetic fixtures use the relevant table columns;
they are not a native OpenClaw database or a full schema/release certification.

- https://github.com/openclaw/openclaw/blob/fe06181dc5ecc01cf8904abbfc26925925efefbc/src/state/openclaw-agent-schema.sql
- https://docs.openclaw.ai/reference/session-management-compaction/store
- https://docs.openclaw.ai/reference/database-schemas/layout

## Observed validation

51 parser/UI tests and 48 Windows tests passed: **99 total**, including 12 new
OpenClaw tests. The first Windows run had one pre-existing Ollama attachment-test
path assertion failure from short/long temp names. Using `parser/.test-tmp` for
TEMP/TMP resolved it; all 48 passed. New coverage includes agent isolation,
branches, duplicate/missing IDs, reset windows, archive isolation, malformed and
unknown envelopes, compressed placeholders, committed WAL, secret redaction,
source preservation, custom/profile roots, orphan WAL, KAPE YAML and Linux input.

Isolated PyInstaller build succeeded. Packaged CLI parsed 16 synthetic records,
matched source JSONL exactly and passed report validation. Packaged local UI
uploaded the synthetic collection ZIP, parsed/browsed 16 OpenClaw records and
downloaded the evidence manifest. Input, output and case paths contained spaces.

Executable SHA-256: `a4584556453d2001f70c4d7f27a2d60e853292b6a2835f970964f75e8d6ee643`.

The pre-existing dist executable and deployed KAPE executable were not replaced.
No commit or push performed. No real evidence or conversation text entered tests.

## Next useful work

1. Add bounded zstd decoding and cold archive support using source-pinned fixtures.
2. Interpret versioned gateway logs, legacy session metadata and redacted config;
   retain warnings for unknown variants rather than silently skipping them.
3. Add explicit configured agent/workspace paths and scoped instruction/memory/
   skill inventory; do not follow evidence-supplied paths into the live host.
4. Obtain a user-scoped Windows test collection from a known installed release;
   compare controlled activity against reports, then verify elevated KAPE.
5. Add schema-specific SQLite historical recovery only after measuring accuracy.
