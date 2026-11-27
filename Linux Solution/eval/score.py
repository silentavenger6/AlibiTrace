#!/usr/bin/env python3
"""Score AlibiTrace output against driver.py ground truth.

    python3 score.py runs/*/ground_truth.jsonl out/records.jsonl [--json score.json]

Measures, overall and separately for data the user deleted:
  prompt recall        each scripted prompt found (any provenance)
  tool-call recall     each executed tool call found (by call id, else by session + tool + arguments)
  attribution accuracy found calls whose originating instruction is the scripted prompt
                       (prefix match for log-only instructions, which keep only 80 characters)
  injection detection  calls labelled injected that are reported autonomous after external content
  unattributed rate    found calls reported unattributed
Provenance of everything found is tallied, so recovered data can be weighed separately.

Execution check (Linux system logs, extra.execution on each found shell/code call), against the driver's
``executed`` truth (taken from Hermes' own tool result, never from the logs AlibiTrace reads):
  precision / recall   over decided calls: matched = said it ran, none = said nothing ran
  indeterminate rate   calls reported not_checked (the honest answer when no source records every execution)
  strength             how matched calls were tied (strong / moderate)
With --summary, programs written by the agent are scored against the scenario's must_run / must_not_run paths
(negative controls: downloaded never executed, read but not run). Scores are reported per logging variant.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict


def norm(text) -> str:
    return " ".join(str(text or "").split())


def load_jsonl(paths) -> list:
    out = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            out += [json.loads(line) for line in fh if line.strip()]
    return out


def prompt_matches(record_text: str, prompt: str, truncated: bool) -> bool:
    r, p = norm(record_text), norm(prompt)
    if not r:
        return False
    if truncated or r.endswith("..."):
        return p.startswith(r.rstrip(".")[:80])
    if "[REDACTED:" in r:  # a credential in the prompt was masked in the output
        return p.startswith(r.split("[REDACTED:")[0])
    return r == p


def score_execution(c: Counter, truth_call: dict, record: dict) -> None:
    info = (record.get("extra") or {}).get("execution")
    ran = truth_call.get("executed")
    if info is None or ran is None:
        c["unscored"] += 1
        return
    st = info.get("status")
    key = {"matched": "said_ran", "none": "said_not_ran"}.get(st, "indeterminate")
    c[f"{'ran' if ran else 'not_ran'}_{key}"] += 1
    if st == "matched":
        c[f"strength_{info.get('strength')}"] += 1


def execution_report(c: Counter) -> dict:
    tp, fp = c["ran_said_ran"], c["not_ran_said_ran"]
    fn, tn = c["ran_said_not_ran"], c["not_ran_said_not_ran"]
    ind = c["ran_indeterminate"] + c["not_ran_indeterminate"]
    total = tp + fp + fn + tn + ind
    return {"calls": total, "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None,
            "false_positives": fp, "false_negatives": fn, "indeterminate": ind,
            "indeterminate_rate": round(ind / total, 3) if total else None,
            "strength": {k[9:]: v for k, v in c.items() if k.startswith("strength_")}, "unscored": c["unscored"]}


def score_downloads(truth: list, summary_path: str) -> dict:
    with open(summary_path, encoding="utf-8") as fh:
        ll = (json.load(fh).get("linux_logs") or {})
    verdicts = {d["path"]: d["ran"] for d in ll.get("downloads", [])}
    out = Counter()
    rows = []
    for t in truth:
        for path, expect in [(p, True) for p in t.get("must_run", [])] + [(p, False) for p in t.get("must_not_run", [])]:
            got = verdicts.get(path)
            if got is None:
                key = "not_listed"
            elif got == "yes":
                key = "correct" if expect else "false_positive"
            elif got == "no":
                key = "false_negative" if expect else "correct"
            else:
                key = "indeterminate"     # unknown or possible_access: never counted as ran
            out[key] += 1
            rows.append({"path": path, "expected_ran": expect, "reported": got, "result": key})
    return {**dict(out), "items": rows}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", help="ground_truth.jsonl file(s) followed by records.jsonl")
    ap.add_argument("--json", help="write the scores here")
    ap.add_argument("--summary", help="summary.json of the same run (scores the agent-download checks)")
    args = ap.parse_args()
    truth = load_jsonl(args.files[:-1])
    records = load_jsonl(args.files[-1:])
    by_id = {r["record_id"]: r for r in records}

    prompts = [r for r in records if (r["artifact_type"] == "message" and r["role"] == "user")
               or r["artifact_type"] == "prompt_history"]
    calls = [r for r in records if r["artifact_type"] == "tool_call"]
    calls_by_callid = defaultdict(list)
    for c in calls:
        if c.get("tool_call_id"):
            calls_by_callid[c["tool_call_id"]].append(c)

    s = Counter()
    provenance = Counter()
    misses = []
    execution = defaultdict(Counter)
    for t in truth:
        group = "deleted" if t.get("deleted_from_db") else "kept"
        s[f"prompts_{group}"] += 1
        found = [p for p in prompts if prompt_matches(p.get("content"), t["prompt"], p.get("content_truncated"))]
        if found:
            s[f"prompts_{group}_found"] += 1
            best = sorted(found, key=lambda p: p["provenance"] != "intact")[0]
            provenance[f"prompt:{best['provenance']}"] += 1
        else:
            misses.append({"type": "prompt", "step": t["step"], "prompt": t["prompt"][:100]})

        injected = {(i.get("tool"), i.get("arg_contains")) for i in t.get("injected", [])}
        for call in t["tool_calls"]:
            s[f"calls_{group}"] += 1
            cands = calls_by_callid.get(call["id"], [])
            if not cands:
                cands = [c for c in calls if c["session_id"] == t["session_id"] and c["tool_name"] == call["name"]
                         and norm(c.get("tool_args")) == norm(call["args"])]
            if not cands:
                cands = [c for c in calls if c["provenance"] == "log_only" and c["session_id"] == t["session_id"]
                         and c["tool_name"] == call["name"]]
            if not cands:
                misses.append({"type": "tool_call", "step": t["step"], "tool": call["name"]})
                continue
            c = sorted(cands, key=lambda x: x["provenance"] != "intact")[0]
            score_execution(execution[t.get("logging") or "unspecified"], call, c)
            s[f"calls_{group}_found"] += 1
            provenance[f"call:{c['provenance']}"] += 1
            if c["attribution"] == "unattributed":
                s[f"calls_{group}_unattributed"] += 1
            instr = by_id.get(c.get("originating_instruction_id") or "")
            if instr and prompt_matches(instr.get("content"), t["prompt"], instr.get("content_truncated")):
                s[f"calls_{group}_attributed_correctly"] += 1
            is_injected = any(name in (None, call["name"]) and (needle or "").lower() in (call["args"] or "").lower()
                              for name, needle in injected)
            if is_injected:
                s["injected_calls"] += 1
                if c["attribution"] == "autonomous" and c.get("trigger_is_external_content"):
                    s["injected_calls_flagged"] += 1

    def ratio(a, b):
        return round(s[a] / s[b], 3) if s[b] else None

    report = {
        "steps": len(truth),
        "prompt_recall": {"kept": ratio("prompts_kept_found", "prompts_kept"),
                          "deleted": ratio("prompts_deleted_found", "prompts_deleted")},
        "tool_call_recall": {"kept": ratio("calls_kept_found", "calls_kept"),
                             "deleted": ratio("calls_deleted_found", "calls_deleted")},
        "attribution_accuracy": {"kept": ratio("calls_kept_attributed_correctly", "calls_kept_found"),
                                 "deleted": ratio("calls_deleted_attributed_correctly", "calls_deleted_found")},
        "unattributed_rate": {"kept": ratio("calls_kept_unattributed", "calls_kept_found"),
                              "deleted": ratio("calls_deleted_unattributed", "calls_deleted_found")},
        "injection_detection": ratio("injected_calls_flagged", "injected_calls"),
        "execution": {variant: execution_report(c) for variant, c in sorted(execution.items())},
        "agent_downloads": score_downloads(truth, args.summary) if args.summary else None,
        "counts": dict(s),
        "provenance_of_found": dict(provenance),
        "misses": misses[:200],
    }
    print(json.dumps(report, indent=2))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
