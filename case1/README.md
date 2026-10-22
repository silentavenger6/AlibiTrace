# AlibiTrace results

These files are AlibiTrace's **analysis of collected evidence, not the evidence itself**. The original artifacts stay where they were collected (below). Every record points back to the file, database row or byte offset it came from, so any record can be checked against the preserved evidence.

## This run

| | |
|---|---|
| Evidence | `C:\School\SIT\DFIR\AlibiTrace\parser\uac-keng-VMware-Virtual-Platform-linux-20261022204620.tar.gz` (uac) |
| Evidence SHA-256 | `8cbef6511481dd48b64e61c6201e9fcd5e456195cfc733196ab37714b1154516` |
| Host | keng-VMware-Virtual-Platform |
| Parsed | 2026-10-22T13:02:36Z to 2026-10-22T13:02:47Z with AlibiTrace 0.1.0, record schema 1.0 |
| Time zone for local times | +08:00 (collected date -R) |
| Records | 1272 |
| Credentials | redacted as [REDACTED:<type>]: telegram_bot_token x5, config_secret x20 |
| Integrity | 28 of 32 files match UAC's hashes; **4 do not** |

### At a glance

- **92** agent actions (tool calls): 10 user_requested, 82 autonomous
- **1** action(s) were chosen right after the agent read outside content (web, browser or file). Review these for prompt injection.
- **6** action(s) happened in 3 turn(s) the agent started itself, with no user prompt.
- **9** record(s) were not readable as stored: recovered after deletion, rebuilt from logs or carved (see provenance).
- **6** action(s) are linked to an instruction that only survives in recovered data or logs.

### Hermes Agent at `/home/keng/.hermes`

- Version 0.22.2, database schema 31, model `qwen3.6:35b-a3b` at `http://192.168.59.1:11434/v1`
- 4 sessions and 224 messages stored
- Write-ahead log: 625 frames, 503 of them from earlier WAL generations (a source of deleted data)
- Recovered rows: sessions: 49 earlier version(s) of rows that changed, summarised in each session record's extra.prior_versions
- Local log times checked against database UTC times: offset +08:00 in 188/188 matched prompt(s)

- Carved `[root]/swap.img` (3,530,555,392 bytes, carved_swap): 0 new record(s); hits {}; 0 already known

## Files

| File | What it is |
|---|---|
| `records.jsonl` | Every record, one JSON object per line: the full, canonical output. Shared format with the Windows (KAPE) component; see `record.schema.json` in the parser. |
| `records.csv` | The same records as a spreadsheet, for Excel or Timeline Explorer. Very long cells are cut at 32,000 characters; the JSONL is complete. |
| `summary.json` | Counts, recovery and write-ahead-log statistics, the time-zone decision, carving and integrity results, and warnings. |
| `parser.log` | The parser's own log of this run. |
| `README.md` | This file. |

## Where to start (in records.csv)

1. **Timeline:** sort by `timestamp_utc`.
2. **What the agent did:** filter `artifact_type` = `tool_call`; read `tool_name`, `tool_args`, `attribution` and `originating_instruction_text`.
3. **Possible prompt injection:** filter `attribution` = `autonomous` and `trigger_is_external_content` = `true`, then look up the `proximate_trigger_id` record to see what the agent had just read.
4. **Deleted data:** filter `provenance` to anything other than `intact`; check `notes` and `content_truncated`.
5. **Signs of deletion and clean-up:** filter `artifact_type` = `deletion_indicator` or `maintenance`.
6. **Where an instruction came from:** `channel` (e.g. `telegram:<user id>` means it arrived over Telegram, not from the local keyboard).

## Records in this run

| artifact_type | Records | Meaning |
|---|---:|---|
| `session` | 4 | one conversation or agent session |
| `message` | 141 | a conversation turn (user, assistant, system) |
| `tool_call` | 92 | an action the agent invoked |
| `tool_result` | 86 | what an action returned |
| `file_operation` | 1 | a file an action read or wrote |
| `prompt_history` | 22 | an entry of the client's prompt history |
| `memory` | 2 | persistent agent memory or persona |
| `config` | 11 | configuration, model endpoints, credentials present (values redacted) |
| `config_snapshot` | 8 | an earlier, timestamped configuration and what changed |
| `install` | 52 | installation or update evidence |
| `execution` | 129 | process, service, gateway or scheduler activity |
| `log_event` | 723 | an application log line tied to agent activity |
| `maintenance` | 1 | application housekeeping that destroys deleted data |

| provenance | Records | Meaning |
|---|---:|---|
| `intact` | 1263 | read from the application's storage as it stands |
| `log_only` | 9 | reconstructed from application logs; no stored copy survives |

| attribution | Records | Meaning |
|---|---:|---|
| `user_requested` | 21 | made in the agent's first turn after the user's instruction |
| `autonomous` | 158 | chosen by the agent after reading a tool result, or in a turn the agent started itself |

`attribution` is set on tool calls, their results and file operations.

| attribution_basis | Meaning |
|---|---|
| `db_link` | instruction and action are both stored rows |
| `log_link` | the instruction comes from an application log line |
| `time_window` | matched by time only |
| `recovered_prompt` | the instruction was recovered or carved after deletion |
| `delegation` | inherited from the parent session that delegated the work |

## Reading a record

| Field(s) | Meaning |
|---|---|
| `record_id` | Stable id of the record. Other records refer to it by this id. |
| `timestamp_utc`, `timestamp_origin` | When it happened (UTC) and which field the time came from. Local log times are converted with the time zone shown above. |
| `artifact_type` | What kind of evidence the record is (table below). |
| `session_id`, `run_id` | The conversation, and the run within it: one instruction plus everything done for it. |
| `role`, `content` | Who said what (user, assistant, tool). |
| `tool_name`, `tool_args`, `tool_result`, `tool_status` | The action the agent took, its arguments, what it returned and whether it succeeded. |
| `attribution`, `attribution_basis` | Why the action happened, and how the instruction was linked (tables below). |
| `originating_instruction_id`, `originating_instruction_text` | The instruction that began the run. |
| `proximate_trigger_id`, `trigger_is_external_content` | What the agent had just read before choosing this action, and whether that was outside content (web, browser, file). |
| `channel` | Where the instruction came from: cli, telegram:<user id>, fork:<origin> for turns the agent started itself, delegated:<parent session>. |
| `provenance`, `content_truncated`, `notes` | How the record was obtained and how complete it is (table below). |
| `source_file`, `source_original_path`, `source_offset` | The collected file it came from, that file's path on the original system, and the byte offset. |
| `sqlite_table`, `sqlite_rowid`, `sqlite_page`, `wal_frame`, `wal_salt_generation` | Exact database location, for rows read or recovered from SQLite. |
| `source_sha256` | Hash of the source file, to check the record against the preserved evidence. |
| `corroborated_by` | Other records that confirm this one, e.g. the log line for a stored tool call. |
| `extra` | Application details: reasoning text, settings, recovery details, file times. |

## Handling

This folder holds conversation content and other personal data from the evidence. Store it with the evidence and do not commit it to version control. Credentials are redacted unless the parser ran with `--show-secrets`. A redacted value still shows that a credential was present and where.
