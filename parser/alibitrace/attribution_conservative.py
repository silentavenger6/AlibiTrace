"""Native call/result links and explicitly labelled prompt candidates for KAPE.

Hermes schema 31 stores tool_call_id, but no explicit instruction-to-call parent
ID. A preceding user row is a candidate, not proof that a user authorized a tool.
"""
from collections import defaultdict


def attribute_conservative(records: list) -> dict:
    groups = defaultdict(list)
    for r in records:
        if r.session_id:
            groups[(r.app, r.source_original_path, r.session_id)].append(r)
    candidates = links = 0
    for items in groups.values():
        instruction = None
        calls = defaultdict(list)
        for r in items:
            if r.artifact_type == "tool_call" and r.tool_call_id:
                calls[r.tool_call_id].append(r)
        for r in sorted(items, key=lambda r: (r.sequence is None, r.sequence or 0,
                                             {"message": 0, "tool_call": 1, "tool_result": 2}.get(r.artifact_type, 3))):
            if r.provenance != "intact" or r.extra.get("version") == "superseded":
                if r.artifact_type in ("tool_call", "tool_result", "file_operation"):
                    r.attribution = "unattributed"
                    r.extra["attribution_status"] = "unattributed"
                continue
            if r.artifact_type == "message" and r.role == "user" and not r.extra.get("synthetic"):
                instruction = r
            elif r.artifact_type == "message" and r.role == "assistant" and r.content:
                # A final response closes the candidate window only when this row has no calls.
                if not any(c.sqlite_rowid == r.sqlite_rowid for group in calls.values() for c in group):
                    instruction = None
            if r.artifact_type not in ("tool_call", "tool_result", "file_operation"):
                continue
            r.attribution = "unattributed"
            r.extra["attribution_status"] = "unattributed"
            r.extra["execution_status"] = "claimed_by_application"
            if instruction is not None and r.sequence is not None and instruction.sequence < r.sequence:
                r.extra["candidate_instruction_id"] = instruction.record_id
                r.extra["candidate_method"] = "preceding_user_row_in_same_database_and_session"
                r.extra["attribution_status"] = "inferred_candidate"
                candidates += 1
            matching = calls.get(r.tool_call_id, []) if r.tool_call_id else []
            if r.artifact_type in ("tool_result", "file_operation") and len(matching) == 1:
                r.proximate_trigger_id = matching[0].record_id
                r.extra["native_link_method"] = "tool_call_id"
                links += 1
            elif len(matching) > 1:
                r.extra["attribution_status"] = "ambiguous"
    return {"policy": "native_links_and_labelled_candidates", "candidate_actions": candidates,
            "native_call_links": links, "confirmed_instruction_links": 0}
