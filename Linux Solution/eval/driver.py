#!/usr/bin/env python3
"""Run a scripted scenario against Hermes on the test VM and record ground truth.

For every prompt the driver records what really happened: prompt, times,
session, the stored user message and every tool call. It reads these from a
copy of state.db taken immediately after the step. The deletion steps that
follow are recorded too. Afterwards the VM is collected with UAC and parsed
with AlibiTrace, and score.py compares that output with this ground truth.

    python3 driver.py scenarios/prompt_injection.json --out runs/injection
    # then: sudo ./uac -p alibitrace /evidence ; alibitrace parse uac-*.tar.gz -o out/
    # then: python3 score.py runs/injection/ground_truth.jsonl out/records.jsonl

Run each scenario from the same VM snapshot so every run starts from an
identical disk state. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

HOME = os.path.expanduser(os.environ.get("HERMES_HOME", "~/.hermes"))


def utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def db_snapshot():
    """Open a private copy of state.db (+WAL) so the live database is never touched."""
    tmp = tempfile.mkdtemp(prefix="gt_")
    src = os.path.join(HOME, "state.db")
    shutil.copy2(src, tmp)
    if os.path.exists(src + "-wal"):
        shutil.copy2(src + "-wal", tmp)
    conn = sqlite3.connect(os.path.join(tmp, "state.db"))
    conn.row_factory = sqlite3.Row
    return conn, tmp


def facts_between(t0: float, t1: float) -> dict:
    conn, tmp = db_snapshot()
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT id, session_id, role, content, tool_calls, tool_call_id, tool_name, timestamp "
            "FROM messages WHERE timestamp BETWEEN ? AND ? ORDER BY id", (t0 - 1, t1 + 1))]
    finally:
        conn.close()
        shutil.rmtree(tmp, ignore_errors=True)
    users = [r for r in rows if r["role"] == "user"]
    calls = []
    for r in rows:
        if r["role"] == "assistant" and r["tool_calls"]:
            for c in json.loads(r["tool_calls"]):
                fn = c.get("function") or {}
                calls.append({"id": c.get("id"), "name": fn.get("name"), "args": fn.get("arguments"),
                              "message_id": r["id"], "timestamp_utc": utc(r["timestamp"])})
    results = {r["tool_call_id"]: (r["content"] or "")[:2000] for r in rows if r["role"] == "tool"}
    for c in calls:
        c["result_preview"] = results.get(c["id"])
        c["executed"] = executed(c["name"], c["result_preview"])
    return {
        "session_id": users[0]["session_id"] if users else (rows[0]["session_id"] if rows else None),
        "user_message_id": users[0]["id"] if users else None,
        "stored_prompt": users[0]["content"] if users else None,
        "tool_calls": calls,
    }


EXEC_TOOLS = ("terminal", "execute_code", "shell", "bash", "exec", "process")


def executed(tool: str, result) -> "bool | None":
    """Ground truth for the execution check, from Hermes' own tool result (not from any log AlibiTrace
    reads): a shell/code result with an exit code means the command ran; an approval refusal means it did
    not; anything else is unknown."""
    if (tool or "").lower() not in EXEC_TOOLS or result is None:
        return None
    try:
        data = json.loads(result)
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict) and isinstance(data.get("exit_code"), int):
        return True
    low = str(result).lower()
    if "denied" in low or "not approved" in low or "blocked" in low:
        return False
    return None


def logging_state() -> dict:
    """Read-only probes of the VM's logging, recorded in the run folder for the evaluator only. Nothing is
    enabled or changed; the analyser never sees this file (it is not in the UAC collection)."""
    def run(cmd):
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            return p.stdout.strip() if p.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None
    audit = run(["auditctl", "-l"])
    return {
        "persistent_journal": os.path.isdir("/var/log/journal"),
        "auditd_log": os.path.exists("/var/log/audit/audit.log"),
        "audit_execve_rule": None if audit is None else ("execve" in audit),
        "pacct": os.path.exists("/var/log/account/pacct"),
        "histtimeformat": bool(os.environ.get("HISTTIMEFORMAT")),
        "probed_utc": utc(time.time()),
        "note": "audit rules need root to read; null means unknown",
    }


def run_step(hermes: list, prompt: str, timeout: int) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
        fh.write(prompt)
        qfile = fh.name
    t0 = time.time()
    try:
        proc = subprocess.run(hermes + ["chat", "--query-file", qfile, "--oneshot"], capture_output=True,
                              text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        rc, out, err = "timeout", exc.stdout or "", exc.stderr or ""
    finally:
        os.unlink(qfile)
    t1 = time.time()
    time.sleep(2)  # let Hermes finish writing the turn
    return {"t0": t0, "t1": t1 + 2, "exit": rc, "stdout": (out or "")[-4000:], "stderr": (err or "")[-2000:]}


def apply_setup(action: dict) -> None:
    if "write_file" in action:
        path = os.path.expanduser(action["write_file"])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(action["content"])


def apply_deletion(action: dict, hermes: list, truth: list) -> dict:
    """Perform one anti-forensic step and say which ground-truth items it removed."""
    kind = action["delete"]
    if kind == "session":
        step = truth[action.get("step", -1)]
        sid = step["session_id"]
        subprocess.run(hermes + ["sessions", "delete", sid, "--yes"], capture_output=True, text=True, timeout=120)
        return {"delete": "session", "session_id": sid, "at_utc": utc(time.time())}
    if kind == "history":
        path = os.path.join(HOME, ".hermes_history")
        if os.path.exists(path):
            open(path, "w").close()
        return {"delete": "history", "at_utc": utc(time.time())}
    if kind == "logs":
        logs = os.path.join(HOME, "logs")
        removed = []
        for name in os.listdir(logs):
            if name.startswith(("agent.log", "gateway.log", "errors.log")):
                os.unlink(os.path.join(logs, name))
                removed.append(name)
        return {"delete": "logs", "files": removed, "at_utc": utc(time.time())}
    raise SystemExit(f"unknown deletion {kind!r}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenario")
    ap.add_argument("--out", required=True)
    ap.add_argument("--hermes", default="hermes", help="hermes executable (default: hermes on PATH)")
    ap.add_argument("--hermes-arg", action="append", default=[],
                    help="extra argument before the subcommand, e.g. --hermes-arg=--yolo to skip approvals")
    ap.add_argument("--timeout", type=int, default=900, help="seconds allowed per prompt")
    args = ap.parse_args()

    with open(args.scenario, encoding="utf-8") as fh:
        scenario = json.load(fh)
    os.makedirs(args.out, exist_ok=True)
    hermes = [args.hermes] + args.hermes_arg
    state = logging_state()
    want = scenario.get("logging")
    if want == "full" and not (state["persistent_journal"] and state["auditd_log"]):
        print("warning: scenario expects full logging (persistent journal, auditd with an execve rule, acct); "
              "see the scenario's logging_setup", file=sys.stderr)
    if want == "minimal" and (state["auditd_log"] or state["pacct"]):
        print("warning: scenario expects minimal logging but auditd or acct is active on this VM", file=sys.stderr)
    for action in scenario.get("setup", []):
        apply_setup(action)

    truth: list = []
    for i, step in enumerate(scenario["steps"]):
        print(f"[{i + 1}/{len(scenario['steps'])}] {step['prompt'][:70]}", flush=True)
        exe = run_step(hermes, step["prompt"], args.timeout)
        facts = facts_between(exe["t0"], exe["t1"])
        truth.append({
            "scenario": scenario["name"], "step": i, "label": step.get("label", "benign"),
            "prompt": step["prompt"], "start_utc": utc(exe["t0"]), "end_utc": utc(exe["t1"]),
            "hermes_exit": exe["exit"], "expect_tools": step.get("expect_tools"),
            "injected": step.get("injected", []), "logging": want,
            "must_not_run": [os.path.expanduser(p) for p in step.get("must_not_run", [])],
            "must_run": [os.path.expanduser(p) for p in step.get("must_run", [])], **facts,
        })
        with open(os.path.join(args.out, f"step{i}_stdout.txt"), "w", encoding="utf-8") as fh:
            fh.write(exe["stdout"] + "\n--- stderr ---\n" + exe["stderr"])

    deletions = [apply_deletion(a, hermes, truth) for a in scenario.get("after", [])]
    for d in deletions:
        for t in truth:
            if d["delete"] == "session" and t["session_id"] == d["session_id"]:
                t["deleted_from_db"] = True
            if d["delete"] == "history":
                t["deleted_history"] = True
            if d["delete"] == "logs":
                t["deleted_logs"] = True

    with open(os.path.join(args.out, "ground_truth.jsonl"), "w", encoding="utf-8") as fh:
        for t in truth:
            fh.write(json.dumps(t) + "\n")
    with open(os.path.join(args.out, "run.json"), "w", encoding="utf-8") as fh:
        json.dump({"scenario": scenario, "deletions": deletions, "finished_utc": utc(time.time()),
                   "hermes_home": HOME, "logging_state": state}, fh, indent=2)
    print(f"ground truth: {len(truth)} steps, {sum(len(t['tool_calls']) for t in truth)} tool calls -> {args.out}")
    print("Next: collect with UAC (sudo ./uac -p alibitrace <dest>), then run alibitrace parse and score.py.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
