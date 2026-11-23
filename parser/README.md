# AlibiTrace parser (shared by the Linux and Windows components)

Windows/KAPE integration is now available through `inputs/kape.py`. Windows-only
definitions, tests, build scripts and validation status are in
`../Windows Solution/README.md`. The shared record schema remains version 1.0.
Windows uses a conservative attribution policy: native call/result IDs are
linked, while preceding prompts remain labelled candidates. Linux retains its
existing engine described below. VM/KAPE acquisition validation is pending.

Ollama desktop SQLite (source-derived schema 19), CLI history, logs and model
metadata are available with `--app ollama`; `--app all` is the default. The
shared schema remains 1.0 and tool version is 0.2.0. Windows acquisition profiles,
controlled fixtures, synthetic scoring and held release-validation steps are in
`../Windows Solution/docs/ollama_validation.md`. No live Ollama calls or model
execution occur during parsing. Referenced model weights are excluded by default.

The parser turns a collection of local LLM and agent artifacts into one uniform set of records. For each application's storage format it does three things:

- **Reads the intact data:** conversations, prompts, tool calls, configuration and agent activity.
- **Recovers deleted data:** stale WAL frames, superseded database pages, freed pages, free space inside pages, swap and unallocated space.
- **Attributes agent actions:** every tool call and file operation is linked to the instruction that began its run.

It uses Python 3.10+ and the standard library only, so it runs unchanged on an Ubuntu target and on a Windows workstation. Tests need `pytest` (and `pyyaml` for the UAC file checks).

```bash
python -m alibitrace ui                          # web interface: upload collections, browse the agent's history
python -m alibitrace parse <input> -o out/      # UAC archive/dir, mounted root, or app folder
python -m alibitrace carve swap.img -o out/      # carve one raw image on its own
python -m alibitrace schema -o record.schema.json
python -m pytest                                 # 49 tests, all on synthetic data (python -m unittest discover -s tests also works)
```

## Any other agent: the generic parser

Hermes, Ollama, OpenClaw and LM Studio have dedicated parsers. Any other agent's folder (Claude Code,
Codex CLI, Gemini CLI, aider, Open WebUI, Jan, Goose, a home-made agent and so on) is read by
`apps/generic.py` without knowing its layout in advance. Zip the agent's data folder and upload it,
or run `parse` on the folder.

1. **Where:** a plain folder is one agent. If a zip extracts to one dot-folder (`.claude/`), that
   folder is read, so a zipped `.hermes`, `.ollama`, `.openclaw` or `.lmstudio` folder still goes to its
   dedicated parser. In UAC and KAPE collections, folders in a user's home, `.config`,
   `.local/share`, `AppData` or `Library/Application Support` are read when their name is a known agent
   or a quick probe finds chat data in them. Roots claimed by a dedicated parser are never read twice.
2. **What:** each file is classified by its content (SQLite header, JSON, JSON Lines, Markdown/text,
   history, log, config). Model weights, media, archives, code, `node_modules` and browser caches are
   skipped and counted in the summary.
3. **How:** `apps/generic_shapes.py` recognises conversation data by its shape anywhere in a value:
   turns with a role and text (OpenAI, Anthropic content blocks, Gemini parts, OpenAI Responses items,
   ChatGPT-export id maps, `{"type": "user", "message": {...}}` lines), tool calls and tool results,
   reasoning, models, times and session ids. That works in files, in SQLite rows and in JSON stored in
   SQLite cells. Deleted rows of message tables are recovered with `sqlite.recover`. Markdown
   transcripts (`#### prompt` or `User:`/`Assistant:`), prompt histories, memory and instruction files,
   logs and (redacted) settings become their own record types. File paths in tool arguments and
   `apply_patch` patches become `file_operation` records.
4. **What it learned:** `learned_layout.json` (also `summary.json` → `generic_agents`) lists, for
   each agent, the file patterns that held evidence (`projects/*/*.jsonl → conversations, JSON Lines
   transcript …`), how they were read, record counts, and what was skipped and why.

The agent is named from its folder (`.codex` → `codex`, a known list of about 40 agents), otherwise
from the folder or upload name (`--agent-name`), otherwise `unknown_agent`. Attribution uses turn order
inside one stored transcript: the first actions after a user message are `user_requested`, and actions
after a tool result are `autonomous`. Use `--app generic` to run only this parser.

Limits: LevelDB/IndexedDB stores (some Electron apps) and encrypted or binary formats are not read.
Agents whose chats live inside an editor's extension storage need that folder uploaded directly.

## Web interface

`python -m alibitrace ui` starts a local server at http://127.0.0.1:8765 and opens it in the browser. Upload a UAC collection (`.tar.gz`, `.tgz`, `.tar` or `.zip`). It's parsed in the background with the same pipeline as `parse`, and then shows:

- **Overview:** sessions, prompts, replies, actions, why the agent acted (attribution), tools used, recovered data, hash checks, warnings and downloads of the parser output.
- **Conversations:** each session in order. That includes the system prompt it ran under, every prompt, the model's thinking, its replies (formatted, or raw text) and each tool call with its arguments, output, attribution and file operations. Optionally it also shows the agent log and system events in between.
- **Actions:** every tool call in one table, with filters for tool, attribution, session, source and "after external content", plus CSV export.
- **Timeline:** every record from every source in time order, filterable by type.

Every record opens an inspector with all its fields, its source (file, SQLite row, WAL frame, hash), the links to the instruction and tool result that led to it, and a link that reopens it (`#/case/<id>/record/<record id>`). Times switch between the evidence host's time zone and UTC.

Options: `--port` (default 8765), `--cases DIR` (default `~/alibitrace-cases`), `--no-browser`. Each case is a folder there: `case.json`, `evidence/` (the upload, unchanged, with its SHA-256 in `case.json`) and `out/` (the same files `parse` writes). Cases hold evidence and, unless redacted, credentials, so keep that folder off shared drives and out of git.

The server listens on 127.0.0.1 only, makes no outside requests (no CDNs or web fonts), refuses requests addressed to any other host name, and needs an `X-AlibiTrace` header on every upload or delete, so another website open in the same browser can't drive it. Evidence text is never rendered as HTML.

## Layout

| Path | Role |
|---|---|
| `alibitrace/schema.py`, `record.schema.json` | **The shared contract.** Change it only in agreement with both sides, and regenerate the JSON Schema. |
| `alibitrace/inputs/` | Evidence readers addressed by original on-system paths: `uac.py` (Linux), `rawdir.py` (folders and mounted images). The Windows side adds `kape.py` the same way. |
| `alibitrace/sqlite/` | SQLite file-format engine: records, b-tree pages, overflow chains, WAL generations, freelist, freeblock reconstruction, and classification against the live state. It doesn't depend on any one application. |
| `alibitrace/apps/generic.py`, `generic_shapes.py` | Any other agent: finds agent folders, classifies files by content, finds conversations by shape, recovers deleted rows, reports the learned layout. |
| `alibitrace/apps/hermes.py`, `hermes_formats.py` | Hermes Agent: `state.db`, logs, history, memories, config and backups, credentials present, channels, cron/kanban, gateway and install state. |
| `alibitrace/system/` | Linux installation and execution evidence: shell history, apt/dpkg, systemd units, launchers. |
| `alibitrace/carve/carver.py` | Swap and unallocated carving: log lines, history blocks, chat and tool-call JSON, `messages` rows. |
| `alibitrace/attribution.py` | Run reconstruction and instruction matching (works on records only, for any OS or app). |
| `alibitrace/report.py` | Writes `README.md` into every output folder: what the run found and how to read the records. |
| `alibitrace/ui/` | The web interface: `server.py` (cases, uploads, background parsing, API) and `static/` (the page, standard library and plain JavaScript only). |
| `tests/` | Synthetic evidence built on the real Hermes schema (`fixtures/hermes_state_schema_v31.sql`, DDL only). |

## Provenance: how a record was obtained

`intact` · `recovered_wal` (a row version only in a WAL frame, including older WAL generations) · `recovered_stale_page` (in the main database file but superseded by the WAL) · `recovered_freelist` · `recovered_freeblock` (carved from free space inside a page, usually partial, rowid lost) · `log_only` (reconstructed from application logs) · `carved_swap` · `carved_unallocated`.

`content_truncated`, `notes` and `extra.recovery` say what is missing. A recovered overflow chain stops at the first page that has been reused, instead of mixing in unrelated bytes.

## Attribution: why an action happened

| `attribution` | Meaning |
|---|---|
| `user_requested` | The call was made in the agent's first turn after the instruction. |
| `autonomous` | The agent chose the call after reading a tool result (`proximate_trigger_id`), or during an agent-initiated turn such as Hermes' background review (`channel = fork:<origin>`), or in a delegated session. `trigger_is_external_content` marks calls that follow web, browser or file content, which is where prompt injection enters. |
| `scheduled` | The call was started by a scheduler (cron). |
| `unattributed` | No instruction could be matched (for example, it was deleted and not recovered). |

`attribution_basis` says how the instruction was linked:

- `db_link`: both are stored rows;
- `log_link`: the instruction is an `agent.log` turn start;
- `time_window`: matched by time only;
- `recovered_prompt`: the instruction was recovered or carved after deletion, so recovery restored the attribution;
- `delegation`: inherited from the parent session.

## Adding an application or the Windows input

- **New application:** add `apps/<name>.py` with `collect(ctx) -> list[Record]` and call it in `pipeline.py`. SQLite stores reuse `sqlite.recover.recover()` with a table→validator map. If the app writes logs, emit `log_event` records with `extra.log_kind` in `turn_start`, `tool` or `turn_end`, and attribution will use them.
- **KAPE input:** `inputs/kape.py` reads recreated drive folders, selected automatically or with `--input-format kape`. Hermes discovery includes `%LOCALAPPDATA%\hermes*`, profiles and explicit `--hermes-home` paths. It reuses `apps/hermes.py` and the common schema/recovery code.
