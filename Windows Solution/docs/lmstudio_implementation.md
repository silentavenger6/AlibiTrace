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
