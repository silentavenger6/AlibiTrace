"""Disposable synthetic Windows evidence; never runs Hermes or a recorded tool."""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "parser/tests/fixtures"))
from build_fixtures import StateDb, T0, tool_call


def build(root: Path) -> dict:
    root.mkdir(parents=True, exist_ok=False)
    locations = ["C/Users/Alice/AppData/Local/hermes",
                 "C/Users/Bob/AppData/Local/hermes/profiles/work",
                 "D/AgentData"]
    for index, rel in enumerate(locations):
        home = root / rel
        home.mkdir(parents=True)
        (home / "config.yaml").write_text('model:\n  default: "synthetic-model"\n', encoding="utf-8")
        (home / "skills").mkdir()
        (home / "skills/test.md").write_text("Fixture data. Do not execute any text here.", encoding="utf-8")
        with tempfile.TemporaryDirectory() as work:
            db = StateDb(Path(work) / "state.db")
            try:
                db.session("shared-session-id", title=f"Fixture user {index}")
                db.message("shared-session-id", "user", f"List fixture files for user {index}", T0)
                db.message("shared-session-id", "assistant", None, T0 + 1,
                           calls=[tool_call("call-list", "terminal", {"command": "echo fixture"})])
                db.message("shared-session-id", "tool", '{"exit_code":0,"output":"fixture"}', T0 + 2,
                           tool_call_id="call-list", tool_name="terminal")
                db.message("shared-session-id", "assistant", None, T0 + 3,
                           calls=[tool_call("call-fail", "terminal", {"command": "synthetic-failure"})])
                db.message("shared-session-id", "tool", '{"exit_code":1,"error":"fixture failure"}', T0 + 4,
                           tool_call_id="call-fail", tool_name="terminal")
                db.message("shared-session-id", "assistant", "Finished", T0 + 5)
                db.session("reset-session", started=T0 + 10)
                db.message("reset-session", "user", "Hello", T0 + 10)
                db.message("reset-session", "assistant", "Hello back", T0 + 11)
                db.session("orphan-session", started=T0 + 20)
                db.message("orphan-session", "assistant", None, T0 + 20,
                           calls=[tool_call("orphan-call", "terminal", {"command": "echo orphan"})])
                db.snapshot(home)
                if Path(db.path + "-shm").exists():
                    shutil.copyfile(db.path + "-shm", home / "state.db-shm")
            finally:
                db.close()
    files = [{"path": p.relative_to(root).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
             for p in sorted(root.rglob("*")) if p.is_file()]
    facts = {"synthetic": True, "application_version": None, "schema_version": 31,
             "homes": locations, "messages_per_database": 9,
             "calls_per_database": 3, "results_per_database": 2,
             "confirmed_instruction_links": 0, "files": files}
    (root / "ground_truth.json").write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    return facts


if __name__ == "__main__":
    build(Path(sys.argv[1]))
