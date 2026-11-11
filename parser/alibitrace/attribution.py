"""Agent attribution: link every action to the instruction that started its run.

This module works on records alone, so it serves every application and both
operating systems. Within each session:

1. Instructions are user messages, whether intact, recovered or carved. Some log
   turn-start lines match none of them; those, and CLI history entries in the
   session's time window, stand in for instructions deleted from the database.
2. Agent-initiated turns (a log turn start with an origin, such as Hermes'
   background review) are kept apart from the user's turns. Each runs only
   until its own turn end, can claim only log-only actions inside that window,
   and never splits or closes a user's run.
3. Log tool events confirm stored tool calls. Events with no stored call become
   log-only tool calls, so actions survive the deletion of their rows.
4. The user stream is split into runs: each starts at an instruction and ends
   at the next one or at a final assistant reply. Calls in a run's first
   assistant turn are ``user_requested``. Calls chosen after reading a tool
   result are ``autonomous``, with that result as the proximate trigger. When
   the trigger brought in outside content (web, browser, file read), the call
   is flagged, because that is how prompt injection reaches an agent.
   Scheduler sessions are ``scheduled``, delegated sessions inherit their
   parent's instruction, and actions with no instruction are ``unattributed``.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Optional

from .apps.hermes_formats import normalise_for_preview, preview_prefix
from .schema import Record

EXTERNAL_TOOL_RE = re.compile(
    r"(web|browser|fetch|http|url|search|read_file|file_read|scrape|crawl|extract|email|rss|vision|download|mcp_)",
    re.I,
)
MATCH_WINDOW_S = 120   # instruction text match tolerance
TIME_MATCH_S = 10      # log turn start vs stored message when the log text is masked
TOOL_WINDOW_S = 900    # stored call (request time) vs log tool event (completion time)
INSTRUCTION_TEXT_LIMIT = 2000


def _dt(r: Record) -> Optional[datetime]:
    if not r.timestamp_utc:
        return None
    try:
        return datetime.strptime(r.timestamp_utc, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return None


def _gap(a: Record, b: Record) -> Optional[float]:
    da, db = _dt(a), _dt(b)
    return abs((da - db).total_seconds()) if da and db else None


def _norm(text: Optional[str]) -> str:
    return normalise_for_preview(text or "").strip()


def _note(r: Record, text: str) -> None:
    r.notes = f"{r.notes}; {text}" if r.notes else text


def _basis(instr: Record) -> str:
    if instr.artifact_type == "prompt_history":
        return "time_window"
    if instr.provenance == "log_only":
        return "log_link"
    if instr.provenance == "intact":
        return "db_link"
    return "recovered_prompt"


def _derive(rec: Record, artifact_type: str, provenance: str, **kw) -> Record:
    fields = dict(app=rec.app, artifact_type=artifact_type, provenance=provenance, host=rec.host, os=rec.os,
                  session_id=rec.session_id, timestamp_utc=rec.timestamp_utc, timestamp_origin=rec.timestamp_origin,
                  source_file=rec.source_file, source_original_path=rec.source_original_path,
                  source_offset=rec.source_offset, source_sha256=rec.source_sha256,
                  corroborated_by=[rec.record_id] if rec.record_id else [])
    fields.update(kw)
    # finalised now: later records in this pass reference it by id
    return Record(**fields).finalize()


class _Run:
    def __init__(self, rid: str, instr: Optional[Record], fork_origin: Optional[str] = None):
        self.id = rid
        self.instr = instr
        self.fork_origin = fork_origin
        self.last_result: Optional[Record] = None
        self.closed = False


def adopt_carved_prompts(records: list) -> int:
    """Give carved prompts (no session id) the session of the log turn they complete."""
    starts = [r for r in records if r.artifact_type == "log_event" and r.extra.get("log_kind") == "turn_start"]
    carved = [r for r in records if r.artifact_type == "message" and r.role == "user"
              and r.provenance.startswith("carved") and not r.session_id]
    n = 0
    for c in carved:
        text = _norm(c.content)
        for s in starts:
            prefix = preview_prefix(s.extra.get("preview") or "").strip()
            if len(prefix) >= 12 and text.startswith(prefix):
                c.session_id = s.session_id
                c.timestamp_utc = s.timestamp_utc
                c.timestamp_origin = "time of the matching agent.log turn start"
                _note(c, "session and time taken from the agent.log turn start whose preview this prompt completes")
                c.corroborated_by.append(s.record_id)
                n += 1
                break
    return n


def _assign_history(records: list, sessions: dict) -> None:
    """Place CLI prompt-history entries (no session id) in the CLI session whose span contains them."""
    spans = []
    for sid, s in sessions.items():
        if (s.channel or "") != "cli" or not s.timestamp_utc:
            continue
        end = s.extra.get("ended_utc") or s.extra.get("last_activity_utc")
        spans.append((s.timestamp_utc, end, sid))
    spans.sort()
    for r in records:
        if r.artifact_type != "prompt_history" or r.session_id or not r.timestamp_utc:
            continue
        cands = [sp for sp in spans if sp[0] <= r.timestamp_utc and (sp[1] is None or r.timestamp_utc <= sp[1])]
        if cands:
            r.session_id = cands[-1][2]
            r.extra["session_inferred"] = "time window of the CLI session"


def attribute(records: list) -> dict:
    stats: Counter = Counter()
    stats["carved_prompts_adopted"] = adopt_carved_prompts(records)
    sessions: dict = {}
    for r in records:
        if r.artifact_type == "session" and r.session_id and (r.session_id not in sessions or r.provenance == "intact"):
            sessions[r.session_id] = r
    _assign_history(records, sessions)

    by_sid: dict = defaultdict(list)
    for r in records:
        if r.session_id and r.artifact_type in ("message", "tool_call", "tool_result", "file_operation",
                                                "log_event", "prompt_history"):
            by_sid[r.session_id].append(r)

    runs_by_session: dict = {}
    created: list = []
    for sid, items in by_sid.items():
        created += _attribute_session(sid, items, sessions.get(sid), runs_by_session, stats)
    records.extend(created)
    _inherit_delegation(sessions, by_sid, runs_by_session, stats)

    for r in records:
        if r.artifact_type == "tool_call":
            stats[f"tool_calls_{r.attribution or 'none'}"] += 1
            if r.attribution_basis in ("recovered_prompt", "log_link", "time_window"):
                stats["tool_calls_attributed_via_recovery_or_logs"] += 1
            if r.trigger_is_external_content:
                stats["tool_calls_after_external_content"] += 1
            if (r.channel or "").startswith("fork:"):
                stats["tool_calls_in_agent_initiated_turns"] += 1
    return dict(stats)


def _inherit_delegation(sessions: dict, by_sid: dict, runs_by_session: dict, stats: Counter) -> None:
    """Delegated sessions inherit the instruction of the parent run that spawned them."""
    for sid, s in sessions.items():
        channel = s.channel or ""
        if not channel.startswith("delegated:"):
            continue
        parent = channel.split(":", 1)[1]
        parent_run = None
        for run in runs_by_session.get(parent, []):
            if run.instr is not None and run.instr.timestamp_utc and s.timestamp_utc \
                    and run.instr.timestamp_utc <= s.timestamp_utc and not run.fork_origin:
                parent_run = run
        for r in by_sid.get(sid, []):
            if r.artifact_type not in ("tool_call", "tool_result", "file_operation"):
                continue
            r.extra["delegated_task"] = r.originating_instruction_text
            r.attribution = "autonomous"
            r.attribution_basis = "delegation"
            if parent_run is not None:
                r.originating_instruction_id = parent_run.instr.record_id
                r.originating_instruction_text = (parent_run.instr.content or "")[:INSTRUCTION_TEXT_LIMIT]
            stats["delegated_actions"] += 1


def _attribute_session(sid: str, items: list, session: Optional[Record], runs_by_session: dict,
                       stats: Counter) -> list:
    created: list = []
    channel = (session.channel if session else None) or ""
    usable = [r for r in items if r.extra.get("version") != "superseded"]
    # "synthetic" user turns are continuation prompts the agent framework injected itself
    instr = [r for r in usable if r.artifact_type == "message" and r.role == "user" and not r.extra.get("synthetic")]
    stored_instr = list(instr)
    starts = [r for r in usable if r.artifact_type == "log_event" and r.extra.get("log_kind") == "turn_start"]
    ends = sorted((r for r in usable if r.artifact_type == "log_event" and r.extra.get("log_kind") == "turn_end"),
                  key=lambda r: r.timestamp_utc or "")
    history = [r for r in usable if r.artifact_type == "prompt_history"]

    # 1. log turn starts confirm stored instructions or stand in for deleted ones
    def by_text(prefix: str, s: Record, pool: list, exact: bool = False) -> Optional[Record]:
        best, best_gap = None, None
        for c in pool:
            ct, p = _norm(c.content), prefix
            if c.provenance == "recovered_fts":  # index text is lower-cased
                ct, p = ct.lower(), p.lower()
            if (exact and ct != p) or (not exact and p and not ct.startswith(p)):
                continue
            gap = _gap(c, s)
            gap = MATCH_WINDOW_S if gap is None else gap
            if gap <= MATCH_WINDOW_S and (best_gap is None or gap < best_gap):
                best, best_gap = c, gap
        return best

    def by_time(s: Record, pool: list) -> Optional[Record]:
        cands = [(g, c) for c in pool if (g := _gap(c, s)) is not None and g <= TIME_MATCH_S]
        return min(cands, key=lambda x: x[0])[1] if cands else None

    for s in starts:
        prefix = preview_prefix(s.extra.get("preview") or "").strip()
        origin = s.extra.get("origin")
        m = by_text(prefix, s, stored_instr) or by_text(prefix, s, history)
        if m is None and not origin:
            # the log preview can differ from the stored text (Hermes masks secrets in logs)
            m = by_time(s, [i for i in stored_instr if not i.extra.get("turn_origin")])
            if m is not None:
                _note(m, "matched to its agent.log turn start by time (log text masked or summarised)")
        if m is not None:
            if s.record_id not in m.corroborated_by:
                m.corroborated_by.append(s.record_id)
            if origin:
                m.extra["turn_origin"] = origin
            if m.artifact_type == "prompt_history" and m not in instr:
                instr.append(m)
            continue
        stand_in = _derive(s, "message", "log_only", role="user", content=prefix,
                           content_truncated=bool(s.extra.get("preview_truncated")), channel=s.channel, model=s.model,
                           notes=("prompt of an agent-initiated turn" if origin else "instruction") +
                                 " reconstructed from the agent.log turn start (first 80 characters); "
                                 "no stored copy")
        if origin:
            stand_in.extra["turn_origin"] = origin
        instr.append(stand_in)
        created.append(stand_in)
        stats["agent_initiated_turns" if origin else "instructions_from_logs"] += 1

    for h in history:
        if h in instr:
            continue
        m = by_text(_norm(h.content), h, [i for i in instr if i.artifact_type == "message"], exact=True)
        if m is not None:
            if h.record_id not in m.corroborated_by:
                m.corroborated_by.append(h.record_id)
        elif not any(i.artifact_type == "message" for i in instr):
            instr.append(h)  # the only trace of what the user asked in this session

    # 2. agent-initiated turns (forks) and their windows
    budgets = Counter(e.extra.get("budget") for e in ends if e.extra.get("budget"))
    main_budget = budgets.most_common(1)[0][0] if budgets else None
    forks, fork_ends = [], set()
    for f in sorted((i for i in instr if i.extra.get("turn_origin")), key=lambda r: r.timestamp_utc or ""):
        end = None
        for e in ends:
            if e.timestamp_utc and f.timestamp_utc and e.timestamp_utc >= f.timestamp_utc and e.record_id not in fork_ends:
                if main_budget is None or e.extra.get("budget") != main_budget:
                    end = e
                    break
        if end is not None:
            fork_ends.add(end.record_id)
        forks.append((f, end.timestamp_utc if end else None))
    main_instr = [i for i in instr if not i.extra.get("turn_origin")]
    main_ends = [e for e in ends if e.record_id not in fork_ends]

    # 3. log tool events: confirm stored calls, or become log-only calls
    calls = [r for r in usable if r.artifact_type == "tool_call"]
    pending = sorted(calls, key=lambda r: (r.timestamp_utc or "", r.sequence or 0))
    tool_events = sorted((r for r in usable if r.artifact_type == "log_event" and r.extra.get("log_kind") == "tool"),
                         key=lambda r: r.timestamp_utc or "")
    log_calls = []
    for ev in tool_events:
        edt = _dt(ev)
        match = None
        for c in pending:
            cdt = _dt(c)
            if c.tool_name == ev.tool_name and cdt and edt and -5 <= (edt - cdt).total_seconds() <= TOOL_WINDOW_S:
                match = c
                break
        if match is not None:
            pending.remove(match)
            match.corroborated_by.append(ev.record_id)
            if ev.extra.get("duration_s") is not None:
                match.extra["duration_s"] = ev.extra["duration_s"]
            if ev.tool_status == "error":
                match.tool_status = "error"
            continue
        call = _derive(ev, "tool_call", "log_only", role="assistant", tool_name=ev.tool_name,
                       tool_status=ev.tool_status, channel=ev.channel,
                       notes="action reconstructed from agent.log; arguments are not logged and no stored call exists")
        call.extra["duration_s"] = ev.extra.get("duration_s")
        created.append(call)
        log_calls.append(call)
        stats["tool_calls_from_logs"] += 1

    runs: list = []
    # forks claim the log-only calls inside their window; stored calls always belong to user turns
    fork_runs = []
    for f, end in forks:
        run = _Run(f"{sid}#{len(runs) + 1}", f, f.extra.get("turn_origin"))
        f.run_id = run.id
        runs.append(run)
        fork_runs.append((run, f.timestamp_utc, end))
    main_log_calls = []
    for c in sorted(log_calls, key=lambda r: r.timestamp_utc or ""):
        owner = None
        for run, start, end in fork_runs:
            if start and c.timestamp_utc and start <= c.timestamp_utc and (end is None or c.timestamp_utc <= end):
                owner = run
        if owner is None:
            main_log_calls.append(c)
            continue
        _attribute_call(c, owner, False)
        owner.last_result = c

    # 4. user stream
    rowids_with_calls = {r.sqlite_rowid for r in calls if r.sqlite_rowid is not None}
    # A final reply ends the turn, unless the framework immediately re-prompted the agent to
    # continue (a synthetic user turn), in which case the same run carries on.
    synthetic_times = sorted(r.timestamp_utc for r in usable if r.extra.get("synthetic") and r.timestamp_utc)
    finals = [r for r in usable if r.artifact_type == "message" and r.role == "assistant" and (r.content or "").strip()
              and r.sqlite_rowid not in rowids_with_calls
              and not _followed_by(r.timestamp_utc, synthetic_times, main_instr)]
    actions = [r for r in usable if r.artifact_type in ("tool_call", "tool_result")] + main_log_calls
    _fill_times(main_instr + actions + finals)
    order = {"instr": 0, "tool_call": 1, "tool_result": 2, "final": 3, "end": 4}
    stream = [(r, "instr") for r in main_instr] + [(r, r.artifact_type) for r in actions] + \
             [(r, "final") for r in finals] + [(r, "end") for r in main_ends]
    stream.sort(key=lambda x: (x[0].timestamp_utc or "", order[x[1]], x[0].sequence or 0))

    scheduled = channel == "cron" or channel.startswith("cron:")
    run: Optional[_Run] = None
    calls_by_id: dict = {}
    for r, kind in stream:
        if kind == "instr":
            run = _Run(f"{sid}#{len(runs) + 1}", r)
            runs.append(run)
            r.run_id = run.id
            continue
        if kind in ("final", "end"):
            if run is not None:
                run.closed = True
            continue
        if run is not None and run.closed:
            # an action after a finished turn with no new instruction: that instruction is missing
            run = _Run(f"{sid}#{len(runs) + 1}", None)
            runs.append(run)
        if kind == "tool_call":
            _attribute_call(r, run, scheduled)
            if r.tool_call_id:
                calls_by_id[r.tool_call_id] = r
            if r.provenance == "log_only" and run is not None:
                run.last_result = r
        else:
            call = calls_by_id.get(r.tool_call_id)
            if call is not None:
                for f in ("run_id", "attribution", "attribution_basis", "originating_instruction_id",
                          "originating_instruction_text"):
                    setattr(r, f, getattr(call, f))
                r.proximate_trigger_id = call.record_id
            else:
                _attribute_call(r, run, scheduled)
                _note(r, "the tool call that produced this result was not found")
            if run is not None:
                run.last_result = r
    runs_by_session[sid] = runs

    for f in usable:
        if f.artifact_type == "file_operation":
            call = calls_by_id.get(f.tool_call_id)
            if call is not None:
                for name in ("run_id", "attribution", "attribution_basis", "originating_instruction_id",
                             "originating_instruction_text", "proximate_trigger_id", "trigger_is_external_content"):
                    setattr(f, name, getattr(call, name))
                f.corroborated_by.append(call.record_id)
    return created


def _attribute_call(r: Record, run: Optional[_Run], scheduled: bool) -> None:
    if run is None or run.instr is None:
        r.attribution = "scheduled" if scheduled else "unattributed"
        if run is not None:
            r.run_id = run.id
            _note(r, "follows a completed turn with no recorded instruction (instruction deleted or never stored)")
        return
    r.run_id = run.id
    r.originating_instruction_id = run.instr.record_id
    r.originating_instruction_text = (run.instr.content or "")[:INSTRUCTION_TEXT_LIMIT]
    r.attribution_basis = _basis(run.instr)
    if scheduled:
        r.attribution = "scheduled"
    elif run.fork_origin:
        r.attribution = "autonomous"
        r.channel = f"fork:{run.fork_origin}"
        if run.last_result is not None:
            r.proximate_trigger_id = run.last_result.record_id
    elif run.last_result is None:
        r.attribution = "user_requested"
    else:
        r.attribution = "autonomous"
        r.proximate_trigger_id = run.last_result.record_id
        r.trigger_is_external_content = bool(EXTERNAL_TOOL_RE.search(run.last_result.tool_name or ""))


def _followed_by(ts: Optional[str], synthetic_times: list, instructions: list) -> bool:
    """True if a synthetic continuation prompt comes after TS and before the next real instruction."""
    if not ts:
        return False
    nxt = next((t for t in synthetic_times if t > ts), None)
    if nxt is None:
        return False
    return not any(i.timestamp_utc and ts < i.timestamp_utc < nxt for i in instructions)


def _fill_times(records: list) -> None:
    """Rows recovered partially can lack their timestamp: borrow the nearest earlier
    rowid's time in the same session so they still sort into the right run."""
    by_rowid = sorted((r.sqlite_rowid, r.timestamp_utc) for r in records
                      if r.sqlite_rowid is not None and r.timestamp_utc)
    for r in records:
        if r.timestamp_utc or r.sqlite_rowid is None:
            continue
        prior = [ts for rid, ts in by_rowid if rid <= r.sqlite_rowid]
        if prior:
            r.timestamp_utc = prior[-1]
            r.timestamp_origin = "estimated from the preceding message (own timestamp not recovered)"
