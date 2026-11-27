"""README.md written into every output folder: what the folder is, what this run found,
and how to read the records."""

from __future__ import annotations

from .schema import ARTIFACT_TYPE_HELP, ATTRIBUTION_BASIS_HELP, ATTRIBUTION_HELP, PROVENANCE_HELP

FIELDS = (
    ("record_id", "Stable id of the record. Other records refer to it by this id."),
    ("timestamp_utc, timestamp_origin", "When it happened (UTC) and which field the time came from. Local log times "
                                        "are converted with the time zone shown above."),
    ("artifact_type", "What kind of evidence the record is (table below)."),
    ("session_id, run_id", "The conversation, and the run within it: one instruction plus everything done for it."),
    ("role, content", "Who said what (user, assistant, tool)."),
    ("tool_name, tool_args, tool_result, tool_status", "The action the agent took, its arguments, what it returned "
                                                       "and whether it succeeded."),
    ("attribution, attribution_basis", "Why the action happened, and how the instruction was linked (tables below)."),
    ("originating_instruction_id, originating_instruction_text", "The instruction that began the run."),
    ("proximate_trigger_id, trigger_is_external_content", "What the agent had just read before choosing this action, "
                                                          "and whether that was outside content (web, browser, file)."),
    ("channel", "Where the instruction came from: cli, telegram:<user id>, fork:<origin> for turns the agent started "
                "itself, delegated:<parent session>."),
    ("provenance, content_truncated, notes", "How the record was obtained and how complete it is (table below)."),
    ("source_file, source_original_path, source_offset", "The collected file it came from, that file's path on the "
                                                         "original system, and the byte offset."),
    ("sqlite_table, sqlite_rowid, sqlite_page, wal_frame, wal_salt_generation", "Exact database location, for rows "
                                                                                "read or recovered from SQLite."),
    ("source_sha256", "Hash of the source file, to check the record against the preserved evidence."),
    ("corroborated_by", "Other records that confirm this one, e.g. the log line for a stored tool call."),
    ("extra", "Application details: reasoning text, settings, recovery details, file times."),
)


SOURCE_WORDS = {"stale_page": "replaced database pages", "wal": "the write-ahead log",
                "freelist": "freed pages", "freeblock": "free space inside pages"}


def _recovery_text(recovered: dict) -> str:
    """Plain-English summary of the recovery engine's {table: {"status:source": n}} counts."""
    parts = []
    for table, labels in recovered.items():
        by_status: dict = {}
        for label, n in labels.items():
            status, _, source = label.partition(":")
            by_status.setdefault(status, {})[source] = by_status.setdefault(status, {}).get(source, 0) + n
        bits = []
        deleted = by_status.get("deleted", {})
        if deleted:
            bits.append(f"{sum(deleted.values())} deleted row(s) recovered ("
                        + ", ".join(f"{n} from {SOURCE_WORDS.get(s, s)}" for s, n in deleted.items()) + ")")
        older = by_status.get("superseded", {})
        if older:
            where = ("summarised in each session record's extra.prior_versions" if table == "sessions"
                     else "listed as records with notes 'superseded'")
            bits.append(f"{sum(older.values())} earlier version(s) of rows that changed, {where}")
        parts.append(f"{table}: " + "; ".join(bits))
    return "; ".join(parts) if parts else "none found"


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ") if value is not None else ""


def _count_table(title: str, counts: dict, help_map: dict) -> list:
    lines = [f"| {title} | Records | Meaning |", "|---|---:|---|"]
    for key in help_map:
        if counts.get(key):
            lines.append(f"| `{key}` | {counts[key]} | {help_map[key]} |")
    for key, n in counts.items():
        if key not in help_map:
            lines.append(f"| `{key}` | {n} | |")
    return lines


def render(summary: dict) -> str:
    inp = summary.get("input", {})
    counts = summary.get("counts", {})
    att = summary.get("attribution", {})
    by_prov = counts.get("by_provenance", {})
    by_type = counts.get("by_artifact_type", {})
    recovered = sum(n for k, n in by_prov.items() if k != "intact")
    integrity = summary.get("integrity") or {}

    out = [
        "# AlibiTrace results",
        "",
        "These files are AlibiTrace's **analysis of collected evidence, not the evidence itself**. The original "
        "artifacts stay where they were collected (below). Every record points back to the file, database row or "
        "byte offset it came from, so any record can be checked against the preserved evidence.",
        "",
        "## This run",
        "",
        "| | |",
        "|---|---|",
        f"| Evidence | `{_cell(inp.get('path'))}` ({_cell(inp.get('kind'))}) |",
        f"| Evidence SHA-256 | {('`' + inp['sha256'] + '`') if inp.get('sha256') else 'folder input: see source_sha256 on each record'} |",
        f"| Host | {_cell(inp.get('host') or 'not recorded in the evidence')} |",
    ]
    if inp.get("original_root") and inp.get("kind") == "rawdir" and inp["original_root"] != "/":
        out.append(f"| Original location | `{_cell(inp['original_root'])}` (worked out from the evidence) |")
    tz = summary.get("timezone", {})
    out += [
        f"| Parsed | {summary.get('started_utc')} to {summary.get('finished_utc')} with AlibiTrace "
        f"{summary.get('version')}, record schema {summary.get('schema_version')} |",
        f"| Time zone for local times | {_cell(tz.get('used'))} ({_cell(tz.get('method'))}) |",
        f"| Records | {summary.get('records', 0)} |",
        f"| Credentials | {'redacted as [REDACTED:<type>]' if summary.get('secrets_redacted', True) else '**not redacted** (--show-secrets)'}"
        + (f": {', '.join(f'{k} x{v}' for k, v in summary['redactions'].items())}" if summary.get("redactions") else "")
        + " |",
    ]
    if integrity.get("checked"):
        bad = len(integrity.get("mismatched", []))
        out.append(f"| Integrity | {integrity['matched']} of {integrity['checked']} files match UAC's hashes"
                   + (f"; **{bad} do not**" if bad else "") + " |")
    if summary.get("warnings"):
        out.append(f"| Warnings | {len(summary['warnings'])} (listed at the end) |")
    out.append("")

    out += ["### At a glance", ""]
    calls = sum(v for k, v in att.items() if k.startswith("tool_calls_") and k[11:] in ATTRIBUTION_HELP)
    out.append(f"- **{calls}** agent actions (tool calls): " + ", ".join(
        f"{att.get('tool_calls_' + k, 0)} {k}" for k in ATTRIBUTION_HELP if att.get("tool_calls_" + k)))
    if att.get("tool_calls_after_external_content"):
        out.append(f"- **{att['tool_calls_after_external_content']}** action(s) were chosen right after the agent "
                   "read outside content (web, browser or file). Review these for prompt injection.")
    if att.get("tool_calls_in_agent_initiated_turns"):
        out.append(f"- **{att['tool_calls_in_agent_initiated_turns']}** action(s) happened in "
                   f"{att.get('agent_initiated_turns', 0)} turn(s) the agent started itself, with no user prompt.")
    if recovered:
        out.append(f"- **{recovered}** record(s) were not readable as stored: recovered after deletion, "
                   "rebuilt from logs or carved (see provenance).")
    if att.get("tool_calls_attributed_via_recovery_or_logs"):
        out.append(f"- **{att['tool_calls_attributed_via_recovery_or_logs']}** action(s) are linked to an instruction "
                   "that only survives in recovered data or logs.")
    if by_type.get("deletion_indicator"):
        out.append(f"- **{by_type['deletion_indicator']}** deletion indicator(s): signs that data existed and was removed.")
    out.append("")

    models = [m for m in summary.get("models") or [] if m.get("used_by", {}).get("records") or m.get("name")]
    if models:
        out += ["### Models", "",
                "Agents name models however they like. What each name actually is, from Ollama's manifests (which "
                "weights file a name points to) and the model metadata Ollama logs when it loads that file:", "",
                "| Name in the evidence | Actually | Based on | Used in | How we know |", "|---|---|---|---|---|"]
        for m in models:
            used = m.get("used_by") or {}
            out.append(f"| {_cell(m.get('display_name') or '(no name)')} | {_cell(m.get('identified_as') or 'not identified')} "
                       f"| {_cell(m.get('base_model') if m.get('custom') else '–')} "
                       f"| {used.get('sessions', 0)} session(s), {used.get('records', 0)} record(s) "
                       f"| {_cell('; '.join(m.get('evidence') or []) or 'no manifest or load log for this name')} |")
        out.append("")

    kw = summary.get("keywords") or {}
    found = [c for c in kw.get("categories") or [] if c.get("items")]
    if found:
        out += ["### Keywords across all chats", "",
                f"Terms of interest in {kw.get('texts_scanned', 0)} prompts, replies, thinking, tool calls and tool "
                "outputs (logs and configuration are not scanned; streamed copies of a message count once). "
                "A match is a lead to read in context, not a finding on its own.", "",
                "| Category | Keyword | Records | Sessions | Where |", "|---|---|---|---|---|"]
        for c in found:
            for i in c["items"][:10]:
                where = ", ".join(f"{n} {w}" for w, n in sorted(i["where"].items(), key=lambda x: -x[1]))
                out.append(f"| {_cell(c['label'])} | {_cell(i['term'])} | {i['records']} | {len(i['sessions'])} | {_cell(where)} |")
        out.append("")

    pr = summary.get("prompt_risk") or {}
    if pr:
        out += ["### Prompts flagged by the classifier", "",
                f"{pr.get('flagged_total', 0)} of {pr.get('prompts_scanned', 0)} distinct user prompts scored at or above "
                f"{pr.get('threshold')} for malicious intent ({_cell((pr.get('model') or {}).get('algorithm') or '')}). "
                + (f"Each prompt is read with the user's previous {pr['context_turns']} prompts in its session; "
                   "\"in context\" marks prompts flagged only as a follow-up to them. " if pr.get("context_turns") else "")
                + "A score is a lead to read in its conversation, not a finding on its own.", ""]
        if pr.get("flagged"):
            out += ["| Score | Category | When | Session | Prompt |", "|---|---|---|---|---|"]
            for f in pr["flagged"][:25]:
                note = " (in context)" if f.get("flagged_without_context") is False else ""
                out.append(f"| {f['score']:.2f}{note} | {_cell(f['category_label'])} | {_cell(f.get('timestamp_utc') or 'no time')} "
                           f"| {_cell(f.get('session_id') or '–')} | {_cell(f['text'][:160])} |")
        out.append("")

    gaps = summary.get("gaps") or {}
    out += ["### What is missing", ""]
    if gaps.get("items"):
        labels = {"prompts": "prompts", "agent_turns": "agent-initiated turns", "actions": "actions",
                  "tool_outputs": "tool outputs", "messages": "messages", "session_row": "session rows",
                  "message_ids": "message rows (database-wide)"}
        out.append("The logs and database counters show these existed, but they could not be retrieved in full: "
                   + ", ".join(f"**{n}** {labels.get(k, k)}" for k, n in gaps["totals"].items()) + ".")
        out += ["", "| Session | What | Evidence says | Retrieved | Missing | What survives of the missing |",
                "|---|---|---|---|---|---|"]
        for i in gaps["items"]:
            survives = (f"{i['partial']} known from a log line only" if i["partial"] else "nothing")
            out.append(f"| {_cell(i['session_id'] or 'whole database')} | {labels.get(i['what'], i['what'])} "
                       f"| {i['expected']} ({_cell(i['expected_from'])}) | {i['found']} | **{i['missing']}** | {survives} |")
        out.append("")
    else:
        out += [f"Nothing missing: in {gaps.get('sessions_checked', 0)} session(s), everything the logs and counters "
                "record was retrieved.", ""]

    for h in summary.get("hermes", []):
        wal = h.get("wal") or {}
        rec_text = _recovery_text((h.get("recovery") or {}).get("recovered") or {})
        out += [
            f"### Hermes Agent at `{h.get('home')}`",
            "",
            f"- Version {h.get('version') or 'unknown'}, database schema {h.get('schema_version')}, "
            f"model `{h.get('model')}` at `{h.get('endpoint')}`",
            f"- {h.get('sessions', 0)} sessions and {h.get('messages_live', 0)} messages stored",
            f"- Write-ahead log: {wal.get('frames', 0)} frames, {wal.get('stale_frames', 0)} of them from earlier "
            "WAL generations (a source of deleted data)",
            f"- Recovered rows: {rec_text}",
        ]
        tzh = h.get("timezone") or {}
        if tzh.get("aligned_offset"):
            out.append(f"- Local log times checked against database UTC times: offset {tzh['aligned_offset']} "
                       f"in {tzh.get('aligned_support')} matched prompt(s)")
        out.append("")
    for c in summary.get("carving", []):
        out.append(f"- Carved `{c['file']}` ({c['bytes']:,} bytes, {c['provenance']}): {c['new_records']} new "
                   f"record(s); hits {c['hits']}; {c['duplicates']} already known")
    if summary.get("carving"):
        out.append("")
    if summary.get("ollama"):
        out += ["## Ollama evidence", "",
                "Desktop conversations, CLI input history, runtime logs and model inventory are separate sources. "
                "Application tool records do not prove OS execution. Recorded model presence does not prove use. "
                "See extra.surface, extra.kind and source locations; request bodies are not invented from access logs.", ""]
        for store in summary["ollama"]:
            out.append(f"- `{_cell(store['root'])}`: {store.get('records', 0)} records; "
                       f"surface {_cell(store.get('surface'))}; schema {_cell(store.get('schema_version'))}")
        out += ["", "`metadata_requests.json` lists missing referenced metadata for a scoped second acquisition. "
                "`correlations.jsonl` contains contextual candidates only, with ambiguity retained. "
                "Neither report establishes a confirmed initiating instruction.", ""]

    ll = summary.get("linux_logs")
    if ll and not ll.get("error"):
        out += ["## Execution check (Linux system logs)", "",
                "Shell and code tool calls set against the host's own logs. `extra.execution.status` on each call is "
                "`matched` (tied by process lineage or command line), `none` (nothing recorded although a source that "
                "records every execution covered the call) or `not_checked` (with the reason). Weak matches by time or "
                "program name only are listed, never counted.", "",
                f"- Calls: {ll.get('calls_matched', 0)} matched, {ll.get('calls_none', 0)} none, "
                f"{ll.get('calls_not_checked', 0)} not checked",
                f"- Programs the agent wrote: {len(ll.get('downloads') or [])}; agent activity without chat: "
                f"{len(ll.get('agent_activity_no_chat') or [])} burst(s); integrity indicators (not confirmed "
                f"tampering): {len(ll.get('tampering') or [])}", "",
                "| Source | Status | Records executions? |", "|---|---|---|"]
        for s in (ll.get("sources") or {}).values():
            out.append(f"| {_cell(s.get('label'))} | {s.get('status')}{' (' + s['parsing'] + ')' if s.get('parsing') not in (None, 'complete') else ''} "
                       f"| {_cell(s.get('records_execution'))} |")
        out += ["", "Limits: " + "; ".join(ll.get("limitations") or []) + ".", ""]

    out += ["## Files", "",
            "| File | What it is |", "|---|---|",
            "| `records.jsonl` | Every record, one JSON object per line: the full, canonical output. "
            "Shared format with the Windows (KAPE) component; see `record.schema.json` in the parser. |",
            "| `records.csv` | The same records as a spreadsheet, for Excel or Timeline Explorer. Very long cells "
            "are cut at 32,000 characters; the JSONL is complete. |",
            "| `summary.json` | Counts, recovery and write-ahead-log statistics, the time-zone decision, carving "
            "and integrity results, and warnings. |",
            "| `parser.log` | The parser's own log of this run. |",
            "| `README.md` | This file. |", ""]

    out += ["## Where to start (in records.csv)", "",
            "1. **Timeline:** sort by `timestamp_utc`.",
            "2. **What the agent did:** filter `artifact_type` = `tool_call`; read `tool_name`, `tool_args`, "
            "`attribution` and `originating_instruction_text`.",
            "3. **Possible prompt injection:** filter `attribution` = `autonomous` and `trigger_is_external_content` "
            "= `true`, then look up the `proximate_trigger_id` record to see what the agent had just read.",
            "4. **Deleted data:** filter `provenance` to anything other than `intact`; check `notes` and "
            "`content_truncated`.",
            "5. **Signs of deletion and clean-up:** filter `artifact_type` = `deletion_indicator` or `maintenance`.",
            "6. **Where an instruction came from:** `channel` (e.g. `telegram:<user id>` means it arrived over "
            "Telegram, not from the local keyboard).", ""]

    out += ["## Records in this run", ""]
    out += _count_table("artifact_type", by_type, ARTIFACT_TYPE_HELP) + [""]
    out += _count_table("provenance", by_prov, PROVENANCE_HELP) + [""]
    out += _count_table("attribution", counts.get("by_attribution", {}), ATTRIBUTION_HELP) + [""]
    out += ["`attribution` is set on tool calls, their results and file operations.", ""]
    out += ["| attribution_basis | Meaning |", "|---|---|"]
    out += [f"| `{k}` | {v} |" for k, v in ATTRIBUTION_BASIS_HELP.items()] + [""]

    out += ["## Reading a record", "", "| Field(s) | Meaning |", "|---|---|"]
    out += [f"| `{'`, `'.join(f.split(', '))}` | {d} |" for f, d in FIELDS] + [""]

    out += ["## Handling", "",
            "This folder holds conversation content and other personal data from the evidence. Store it with the "
            "evidence and do not commit it to version control. Credentials are redacted unless the parser ran with "
            "`--show-secrets`. A redacted value still shows that a credential was present and where.", ""]

    if summary.get("warnings"):
        out += ["## Warnings", ""] + [f"- {_cell(w)}" for w in summary["warnings"]] + [""]
    return "\n".join(out)


def write_readme(summary: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        if summary.get("input", {}).get("os") == "windows":
            fh.write("# Windows attribution policy\n\n"
                     "Tool calls and results are claims recorded by the application, not proof of OS execution. "
                     "Native relationships are preserved according to each application's schema. "
                     "Inspect extra.candidate_instruction_id and extra.attribution_status for inferred candidates; "
                     "originating_instruction_id remains null. Native links pair only the entities actually recorded. "
                     "The general attribution descriptions below describe the shared Linux engine; "
                     "Windows uses the conservative policy in summary.json.\n\n")
        fh.write(render(summary))
