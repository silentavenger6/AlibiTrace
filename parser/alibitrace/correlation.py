"""Explicit contextual candidates, never promoted to causal or authorization links."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime
import re


def _epoch(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError, OverflowError):
        return None


def _profile(path):
    match = re.match(r"([A-Za-z]:/Users/[^/]+)(?:/|$)", path or "", re.I)
    return match[1].casefold() if match else None


def runtime_candidates(records, window_seconds=30):
    indexed = defaultdict(list)
    for r in records:
        stamp = _epoch(r.timestamp_utc)
        profile = _profile(r.source_original_path)
        if r.provenance == "intact" and r.artifact_type == "message" and r.role == "user" and r.model and stamp is not None and profile:
            indexed[(profile, r.model)].append((stamp, r.record_id))
    for values in indexed.values():
        values.sort()
    result = []
    for r in records:
        stamp = _epoch(r.timestamp_utc)
        profile = _profile(r.source_original_path)
        if r.app != "ollama" or r.extra.get("surface") != "runtime" or r.artifact_type != "log_event" \
                or not r.model or stamp is None or not profile:
            continue
        values = indexed.get((profile, r.model), [])
        lo = bisect_left(values, (stamp - window_seconds, ""))
        hi = bisect_right(values, (stamp + window_seconds, "\uffff"))
        candidates = [record_id for _, record_id in values[lo:hi]][:100]
        result.append({"runtime_record_id": r.record_id, "candidate_record_ids": candidates,
                       "candidate_count": hi - lo, "candidates_truncated": hi - lo > 100,
                       "status": "ambiguous" if hi - lo > 1 else "contextual_candidate" if candidates else "unmatched",
                       "method": "same_collected_windows_profile_exact_recorded_model_and_time_window",
                       "window_seconds": window_seconds,
                       "confirmed": False, "limitations": "same collection assumed; model tags mutable; no request-ID or causality established"})
    return result
