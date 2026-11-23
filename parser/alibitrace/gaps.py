"""What the evidence says existed but could not be retrieved.

Each source counts things independently: the agent log writes a line for every prompt
and tool call, the database's id counters and per-session message counts say how many
rows were written. Comparing those counts with what was actually recovered gives, per
session, how many prompts, actions, outputs and rows are missing, and whether anything
of them survives (a log preview) or nothing at all.
"""

from __future__ import annotations

from collections import defaultdict

FULL = ("intact", "recovered", "carved")  # provenance prefixes that hold the complete record


def _kind(r) -> str:
    p = r.provenance or ""
    if p == "intact":
        return "stored"
    if p.startswith(("recovered", "carved")):
        return "recovered"
    return "partial"  # log_only: known from a log line, content incomplete


def _item(app, sid, what, expected, expected_from, found, missing, partial, explanation, records=()):
    return {"app": app, "session_id": sid, "what": what, "expected": expected, "expected_from": expected_from,
            "found": found, "missing": missing, "partial": partial, "lost": missing - partial,
            "explanation": explanation, "record_ids": [r.record_id for r in records][:50]}


def _unmatched(logged: list, found: list) -> list:
    """Log lines no retrieved record was matched to: the only trace of what is missing."""
    used = {i for r in found for i in r.corroborated_by}
    return [r for r in logged if r.record_id not in used]


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def find_gaps(records: list) -> dict:
    by_session = defaultdict(list)
    for r in records:
        if r.session_id and r.extra.get("version") != "superseded":
            by_session[(r.app, r.session_id)].append(r)
    items = []

    for (app, sid), rs in by_session.items():
        logs = [r for r in rs if r.artifact_type == "log_event"]
        # prompts the user sent, and turns the agent started itself
        for origin, what, label in ((False, "prompts", "prompt"), (True, "agent_turns", "agent-initiated turn")):
            logged = [r for r in logs if r.extra.get("log_kind") == "turn_start" and bool(r.extra.get("origin")) == origin]
            msgs = [r for r in rs if r.artifact_type == "message" and r.role == "user" and not r.extra.get("synthetic")
                    and bool(r.extra.get("turn_origin")) == origin]
            kinds = defaultdict(list)
            for m in msgs:
                kinds[_kind(m)].append(m)
            full = len(kinds["stored"]) + len(kinds["recovered"])
            expected = max(len(logged), full + len(kinds["partial"]))
            missing = expected - full
            if missing > 0:
                # every missing one was counted from a log line, and that line keeps the prompt's first 80 characters
                text = (f"The agent log records {_plural(expected, label)}; {full} found in the database "
                        f"({len(kinds['stored'])} stored, {len(kinds['recovered'])} recovered). {missing} missing: "
                        f"only the first 80 characters of {'it' if missing == 1 else 'each'} survive in the log.")
                items.append(_item(app, sid, what, expected, "agent log turn starts", full, missing, missing, text,
                                   kinds["partial"] or _unmatched(logged, msgs)))

        # actions: the log writes a line for every tool call it finished
        logged = [r for r in logs if r.extra.get("log_kind") == "tool"]
        calls = [r for r in rs if r.artifact_type == "tool_call"]
        kinds = defaultdict(list)
        for c in calls:
            kinds[_kind(c)].append(c)
        full = len(kinds["stored"]) + len(kinds["recovered"])
        expected = max(len(logged), full + len(kinds["partial"]))
        if expected - full > 0:
            missing = expected - full
            items.append(_item(app, sid, "actions", expected, "agent log tool lines", full, missing, missing,
                               f"The agent log records {_plural(expected, 'tool call')}; {full} found in the database. "
                               f"{missing} missing: the log keeps the tool name, time and outcome, but not the "
                               f"arguments or output.", kinds["partial"] or _unmatched(logged, calls)))

        # outputs: a stored call whose result row is gone
        results = {r.tool_call_id for r in rs if r.artifact_type == "tool_result" and r.tool_call_id}
        orphans = [c for c in calls if _kind(c) != "partial" and c.tool_call_id and c.tool_call_id not in results]
        if orphans:
            n = len(orphans)
            items.append(_item(app, sid, "tool_outputs", len([c for c in calls if _kind(c) != "partial"]),
                               "stored tool calls", len(calls) - len([c for c in calls if _kind(c) == "partial"]) - n,
                               n, 0, f"{_plural(n, 'tool call')} in the database {'has' if n == 1 else 'have'} no "
                                     f"stored output: what the tool returned is lost.", orphans))

        # the session's own row (title, model, start time)
        sess = [r for r in rs if r.artifact_type == "session"]
        if not sess and any(r.artifact_type in ("message", "tool_call", "log_event") for r in rs):
            chat = [r for r in rs if r.artifact_type in ("message", "tool_call", "tool_result")]
            items.append(_item(app, sid, "session_row", 1, "records that name this session", 0, 1,
                               1 if logs else 0,
                               "The session's own database row (title, model, source, start time) is gone and was "
                               "not recovered; the session is known only from "
                               + (_plural(len(chat), "chat record") if chat
                                  else _plural(len(logs), "log line") if logs else "its other records") + "."))

        # per-session message counter vs rows found
        for d in rs:
            if d.artifact_type == "deletion_indicator" and isinstance(d.extra.get("claimed"), int):
                claimed = d.extra["claimed"]
                rows = [r for r in rs if r.artifact_type in ("message", "tool_call", "tool_result")
                        and r.sqlite_table == "messages" and (r.provenance or "").startswith(FULL)]
                found = len({r.sqlite_rowid for r in rows if r.sqlite_rowid is not None}) or len(rows)
                if claimed > found:
                    items.append(_item(app, sid, "messages", claimed, "the session's message counter", found,
                                       claimed - found, 0,
                                       f"The session row counts {claimed} messages; {found} were found (stored or "
                                       f"recovered). {claimed - found} message(s) are lost.", [d]))

    # database-wide: message ids that were issued but are gone
    for d in records:
        if d.artifact_type != "deletion_indicator" or d.session_id:
            continue
        ranges = d.extra.get("gaps") or ([d.extra["missing_ids"]] if d.extra.get("missing_ids") else [])
        if not ranges:
            continue
        ids = {i for a, b in ranges for i in range(a, b + 1)}
        back = {r.sqlite_rowid for r in records if r.app == d.app and r.sqlite_table == "messages"
                and r.sqlite_rowid in ids and (r.provenance or "").startswith(("recovered", "carved"))}
        if len(ids) > len(back):
            items.append(_item(d.app, None, "message_ids", len(ids), "database id counter and gaps", len(back),
                               len(ids) - len(back), 0,
                               f"{_plural(len(ids), 'message id')} were issued but the rows are gone; "
                               f"{len(back)} recovered, {len(ids) - len(back)} lost.", [d]))

    order = {"prompts": 0, "agent_turns": 1, "actions": 2, "tool_outputs": 3, "messages": 4, "session_row": 5, "message_ids": 6}
    items.sort(key=lambda i: (i["session_id"] is None, i["session_id"] or "", order.get(i["what"], 9)))
    totals = defaultdict(int)
    for i in items:
        totals[i["what"]] += i["missing"]
    return {"items": items, "totals": dict(totals), "sessions_checked": len(by_session)}
