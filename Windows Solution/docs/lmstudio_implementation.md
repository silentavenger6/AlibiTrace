# LM Studio session and artifact analysis — implementation

Implemented 2026-11-15. Windows is the primary collection target via KAPE.

## Coverage

| Artifact | Location | Behavior |
|---|---|---|
| User data root (`.lmstudio`) | `%USERPROFILE%\.lmstudio\` | Discovered automatically across all user profiles |
| Legacy cache root (`.cache\lm-studio`) | `%USERPROFILE%\.cache\lm-studio\` | Backward compatibility with LM Studio 0.2.x |
| Home pointer (`.lmstudio-home-pointer`) | `%USERPROFILE%\.lmstudio-home-pointer` | Reads redirection path and discovers relocated data roots (e.g. `D:\...`) |
| Desktop AppData logs & config | `%APPDATA%\LM Studio\`, `%APPDATA%\lm-studio\` | Desktop electron application logs (`main.log`, `renderer.log`, etc.) |
| Chat conversations | `<root>\conversations\**\*.json` | Full conversation hierarchy, session metadata, message turns, multi-turn tracking |
| Multi-version turns (`versions`) | Inside conversation messages | Extracts both active version (`currentlySelected`) and superseded versions (`superseded_candidate`) |
| Multi-step assistant turns (`multiStep`) | Inside conversation versions | Parses step contents, reasoning content, and token telemetry |
| Chain-of-thought & thinking models | `<think>...</think>` tags & `reasoning_content` | Extracted into `extra.reasoning_content`, preserving clean visible text in `content` |
| Config & prompt presets | `<root>\config-presets\*.json`, `<root>\system-prompt-presets\*.json` | System prompts, model inference parameters (temperature, context length, etc.) |
| Server logs | `<root>\server-logs\*`, `<root>\logs\*` | Local inference server requests (`/v1/chat/completions`), model loading, port binding |
| Model metadata | `<root>\models\**\*.json` | Model configuration and architecture; **model weight files (`*.gguf`, `*.bin`, `*.safetensors`) are strictly ignored** |
| Custom roots | `--lmstudio-home <path>` | Repeatable CLI flag for analyst-specified collected paths |

## LM Studio agent app (0.4+, internal name "bionic")

Added 2026-11-22 (`parser/alibitrace/apps/lmstudio_bionic.py`). Newer LM Studio stores chats in SQLite, one
database per project, instead of JSON files:

| Artifact | Location | Behavior |
|---|---|---|
| Chat database | `.lmstudio\apps\bionic\projects\<id>\.internal\ng-sessions.sqlite` (+ `-wal`); default project in `.lmstudio\apps\bionic\.internal\` | Read on a working copy; source bytes and hashes preserved |
| Project name | `projects\<id>\project.json` | Shown as the session's project |
| Workspace | `projects\<id>\workspace\**`, `apps\bionic\workspace\**` | Inventoried and hashed, not read; who wrote a file is not inferred |
| Server logs | `.lmstudio\apps\bionic\server-logs\YYYY-MM\*.log` | Local times converted with the case time zone, else the sessions' `clientTimeZone` |

- **Sessions** (`sessions`): title (or a sub-session's `doneTitle`), model (`modelSpecifier`), system prompt
  (hashed, shown once), working directory and reasoning level. `parent_session_id` links sub-agent sessions to
  their parent, in both directions.
- **Chat entries** (`chat_entries`) form a linked list: `previous_id` points back and a session's
  `committed_head_entry_id` is its newest entry. Entries are assigned to sessions by walking these links (parents
  first), then by following `redirect` entries (context compaction), then from the heads of recovered earlier
  versions of a session row. `extra.chain_status` records how each entry was attached.
- **Message parts**: `text` becomes the message, `reasoning` the thinking, `toolCallRequest` a `tool_call` (file
  operations come from path parameters) and `toolCallResult` a `tool_result`. Results link to calls by LM
  Studio's `uniqueToolCallId` within one database and session.
- **Not typed by the user**: hidden or `preUser` messages, compaction copies (`source.handler = compaction`,
  `extra.compaction_replay`) and a sub-session's "user" turns (written by the parent agent) are marked
  `synthetic`, so they do not count as user prompts. The UI hides compaction copies unless asked.
- **Recovery**: `chat_entries` and `sessions` go through the shared SQLite recovery (WAL frames, stale pages,
  freelist, freeblocks). A recovered entry that no session reaches is grouped with the entries it is chained to
  (`chain_status = unlinked_chain`). Recovered rows are historical candidates: LM Studio itself rewrites rows
  (compaction, forks, temporary sessions), so recovery is not proof that a user deleted anything.
- **Validation**: synthetic fixtures (`Windows Solution/tests/test_lmstudio_bionic.py`) and one user-authorized
  local installation (Windows, 2026-11). The schema is not pinned to an LM Studio release; unsupported layouts warn
  and are skipped. Windows Python lacks the IANA zone database unless `tzdata` is installed; without it, use `--tz`.

## Identity and Attribution

- **Session identity**: Scoped by physical source path and native conversation identifier (`session_id = sha256(path + "\0" + cid)[:24]`).
- **Turn sequence & versioning**:
  - `is_selected_version = True` for the active turn (`currentlySelected`).
  - `is_selected_version = False` and `version_status = "superseded_candidate"` for historical versions, preserving prior user prompts and alternative model generations without data loss.
- **Attribution / candidate instructions**:
  - Assistant responses are paired with the immediately preceding active user instruction in the same conversation thread (`extra.candidate_instruction_id`).
  - Flagged as `inferred_candidate` with method `preceding_user_message_in_same_conversation`.
- **Sensitive data redaction**:
  - API keys, bearer tokens, passwords, and private keys within prompts or preset configurations are replaced with typed redaction markers (e.g. `[REDACTED:bearer_token]`, `[REDACTED:config_secret]`) unless `--show-secrets` is specified.

## KAPE Definitions

- **Targets**:
  - `kape/Targets/AlibiTrace_LMStudio_Conversations.tkape`:
    - Scopes `%USERPROFILE%\.lmstudio\conversations\*.json*`
    - Scopes `%USERPROFILE%\.cache\lm-studio\conversations\*.json*`
    - Scopes `%USERPROFILE%\.lmstudio-home-pointer`
    - Scopes `%USERPROFILE%\.lmstudio\config-presets\*.json*`
    - Scopes `%USERPROFILE%\.lmstudio\system-prompt-presets\*.json*`
  - `kape/Targets/AlibiTrace_LMStudio_Runtime.tkape`:
    - Scopes `%USERPROFILE%\.lmstudio\server-logs\*`
    - Scopes `%USERPROFILE%\.cache\lm-studio\server-logs\*`
    - Scopes `%USERPROFILE%\AppData\Roaming\LM Studio\logs\*`
    - Scopes `%USERPROFILE%\AppData\Roaming\lm-studio\logs\*`
    - Scopes `%USERPROFILE%\.lmstudio\models\**\*.json` (manifests/configs only, model weights excluded)
- **Module**:
  - `kape/Modules/AlibiTrace_LMStudio.mkape`:
    - Executes `parse %sourceDirectory% --out %destinationDirectory% --input-format kape --app lmstudio --no-carve`
    - Quotes are supplied by KAPE 1.3.0.2; no redundant outer quotes.
