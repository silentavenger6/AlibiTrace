"""Synthetic tests for the LM Studio agent app ("bionic") chat database reader.

The fixture follows the table layout and entry JSON observed in a real LM Studio
installation (2026-11), with invented content only.
"""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "parser"))

from alibitrace.foundation import validate_output  # noqa: E402
from alibitrace.pipeline import run  # noqa: E402

T0 = 1_794_884_800_000          # 2026-11-17 in epoch milliseconds
SYSTEM_PROMPT = "You are a careful local agent. Synthetic fixture prompt."

SCHEMA = """
CREATE TABLE sessions (
  session_id TEXT PRIMARY KEY, session_name TEXT, committed_head_entry_id TEXT,
  session_json TEXT NOT NULL, updated_timestamp INTEGER NOT NULL, user_draft_json TEXT,
  is_transient INTEGER NOT NULL DEFAULT 0, suggested_session_name TEXT,
  is_temporary INTEGER NOT NULL DEFAULT 0, ref_count INTEGER NOT NULL DEFAULT 0,
  parent_session_id TEXT, companion_session_as TEXT);
CREATE TABLE chat_entries (
  id TEXT PRIMARY KEY, previous_id TEXT, entry_json TEXT NOT NULL, redirect_to_id TEXT,
  referenced_session_id TEXT, resource_namespace TEXT, resource_identifier TEXT,
  ref_count INTEGER NOT NULL DEFAULT 0);
"""


def uid(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def message(eid, prev, role, parts, ts, handler=None, hidden=False):
    obj = {"id": eid, "type": "message", "message": {"role": role, "parts": parts}, "createdTimestamp": ts}
    if prev:
        obj["previousId"] = prev
    if handler:
        obj["source"] = {"type": "ngModule", "ngModule": "lmstudio:core", "handler": handler}
    if hidden:
        obj["hidden"] = True
    return obj


def build_database(path: Path):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA secure_delete=OFF")
    conn.executescript(SCHEMA)
    entries = []

    def add(obj, redirect=None):
        entries.append((obj["id"], obj.get("previousId"), json.dumps(obj), redirect))

    call = "call-0001"
    add(message(uid(1), None, "user", [{"type": "text", "text": "Create notes.txt in the workspace saying hello."}], T0))
    add(message(uid(2), uid(1), "assistant", [
        {"type": "reasoning", "text": "The user wants a file; I will call write_file."},
        {"type": "toolCallRequest", "uniqueToolCallId": call, "modelToolCallId": "m1", "name": "write_file",
         "parameters": {"path": "notes.txt", "content": "hello"},
         "parametersText": json.dumps({"path": "notes.txt", "content": "hello"}), "resolvedToolId": "fs.write"},
    ], T0 + 1000))
    add(message(uid(3), uid(2), "tool", [
        {"type": "toolCallResult", "uniqueToolCallId": call, "modelToolCallId": "m1",
         "result": [{"type": "text", "text": "wrote 5 bytes"}], "details": {}},
    ], T0 + 2000, handler="toolCall"))
    add(message(uid(4), uid(3), "assistant", [{"type": "text", "text": "Done: notes.txt now says hello."}], T0 + 3000))
    add({"id": uid(5), "previousId": uid(4), "type": "subSessionReference", "sessionId": "sub-session-1",
         "workingTitle": "Checking", "doneTitle": "Checked the file"})
    # compaction: the session continues through a redirect into a replayed copy of the conversation
    add(message(uid(20), None, "user", [{"type": "text", "text": "Create notes.txt in the workspace saying hello."}],
                T0 + 4000, handler="compaction"))
    add(message(uid(21), uid(20), "assistant", [{"type": "text", "text": "Done: notes.txt now says hello."}],
                T0 + 4001, handler="compaction"))
    add({"id": uid(6), "previousId": uid(5), "type": "redirect", "from": uid(5), "to": uid(21), "stateChanges": []},
        redirect=uid(21))
    add(message(uid(7), uid(6), "user", [{"type": "text", "text": "Thanks."}], T0 + 5000))
    # sub-session (sub-agent) with its own chain
    add(message(uid(30), None, "user", [{"type": "text", "text": "Verify notes.txt."}], T0 + 1500, handler="preUser",
                hidden=True))
    add(message(uid(31), uid(30), "assistant", [{"type": "text", "text": "notes.txt exists."}], T0 + 1600))
    # rows that will be deleted: a chain that no session points to
    deleted = []
    for i in range(40):
        obj = message(uid(100 + i), uid(99 + i) if i else None, "assistant",
                      [{"type": "text", "text": f"DELETED-MARKER {i} " + "x" * 1400}], T0 + 9000 + i)
        deleted.append(obj["id"])
        add(obj)
    conn.executemany("INSERT INTO chat_entries (id, previous_id, entry_json, redirect_to_id) VALUES (?,?,?,?)", entries)
    session_json = {"baseSystemPrompt": SYSTEM_PROMPT,
                    "modelSpecifier": {"type": "indexed", "indexedModelIdentifier": "vendor/test-model-7b"},
                    "inferenceConfig": {"reasoningLevel": "medium"},
                    "sessionParams": {"working_directory": "C:\\Users\\Analyst\\.lmstudio\\apps\\bionic\\projects\\p1\\workspace"},
                    "clientTimeZone": "+08:00"}
    conn.execute("INSERT INTO sessions (session_id, session_name, committed_head_entry_id, session_json, updated_timestamp) "
                 "VALUES (?,?,?,?,?)", ("main-session-1", "Notes task", uid(7), json.dumps(session_json), T0 + 5000))
    conn.execute("INSERT INTO sessions (session_id, committed_head_entry_id, session_json, updated_timestamp, "
                 "is_transient, parent_session_id) VALUES (?,?,?,?,?,?)",
                 ("sub-session-1", uid(31), json.dumps(session_json), T0 + 1600, 1, "main-session-1"))
    conn.commit()
    conn.executemany("DELETE FROM chat_entries WHERE id=?", [(d,) for d in deleted])
    conn.commit()
    conn.close()


class LMStudioBionicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.evidence = self.root / "evidence with spaces"
        self.out = self.root / "reports"
        bionic = self.evidence / "C/Users/Analyst/.lmstudio/apps/bionic"
        project = bionic / "projects/p1"
        (project / ".internal").mkdir(parents=True)
        (project / "workspace").mkdir()
        (project / "project.json").write_text(json.dumps({"name": "Investigations", "projectType": "regular"}),
                                              encoding="utf-8")
        (project / "workspace/notes.txt").write_text("hello", encoding="utf-8")
        logs = bionic / "server-logs/2026-11"
        logs.mkdir(parents=True)
        (logs / "2026-11-17.1.log").write_text("[2026-11-17 11:06:27][INFO] server started\n", encoding="utf-8")
        self.db = project / ".internal/ng-sessions.sqlite"
        build_database(self.db)
        self.hashes = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.evidence.rglob("*") if p.is_file()}

    def tearDown(self):
        self.tmp.cleanup()

    def parse(self, **kwargs):
        summary = run(str(self.evidence), str(self.out), input_format="kape", app="lmstudio", carve=False, **kwargs)
        rows = [json.loads(line) for line in (self.out / "records.jsonl").read_text(encoding="utf-8").splitlines()]
        return [r for r in rows if r["extra"].get("surface") in ("bionic",) or r["artifact_type"] == "log_event"], summary

    def test_sessions_messages_reasoning_and_sub_sessions(self):
        rows, _ = self.parse()
        sessions = {r["extra"]["native_session_id"]: r for r in rows if r["artifact_type"] == "session"}
        self.assertEqual(set(sessions), {"main-session-1", "sub-session-1"})
        main, sub = sessions["main-session-1"], sessions["sub-session-1"]
        self.assertEqual(main["content"], "Notes task")
        self.assertEqual(sub["content"], "Checked the file")            # title from the subSessionReference
        self.assertEqual(main["model"], "vendor/test-model-7b")
        self.assertEqual(main["extra"]["project_name"], "Investigations")
        self.assertEqual(main["extra"]["reasoning_level"], "medium")
        self.assertEqual(main["timestamp_utc"], "2026-11-17T03:06:40.000000Z")  # first entry, not last update
        self.assertEqual(sub["extra"]["parent_session_id"], main["session_id"])
        self.assertIn(sub["session_id"], main["extra"]["sub_session_ids"])
        prompt = next(r for r in rows if r["artifact_type"] == "config" and r["extra"].get("setting") == "system_prompt")
        self.assertEqual(prompt["content"], SYSTEM_PROMPT)
        self.assertEqual(main["extra"]["system_prompt_hash"], prompt["extra"]["hash"])
        msgs = [r for r in rows if r["artifact_type"] == "message" and r["session_id"] == main["session_id"]
                and r["provenance"] == "intact" and not r["extra"].get("compaction_replay")]
        self.assertEqual([m["role"] for m in sorted(msgs, key=lambda m: m["timestamp_utc"])],
                         ["user", "assistant", "assistant", "user"])
        thinking = next(m for m in msgs if m["extra"].get("reasoning"))
        self.assertIn("write_file", thinking["extra"]["reasoning"])
        injected = next(r for r in rows if r["artifact_type"] == "message" and r["session_id"] == sub["session_id"]
                        and r["role"] == "user")
        self.assertTrue(injected["extra"]["synthetic"])
        sub_msgs = [r for r in rows if r["artifact_type"] == "message" and r["session_id"] == sub["session_id"]]
        self.assertTrue(all(r["extra"].get("synthetic") for r in sub_msgs if r["role"] == "user"))

    def test_tool_calls_results_and_file_operations(self):
        rows, _ = self.parse()
        call = next(r for r in rows if r["artifact_type"] == "tool_call" and r["provenance"] == "intact")
        result = next(r for r in rows if r["artifact_type"] == "tool_result" and r["provenance"] == "intact")
        self.assertEqual(call["tool_name"], "write_file")
        self.assertIn("notes.txt", call["tool_args"])
        self.assertEqual(call["attribution"], "unattributed")
        self.assertEqual(result["tool_call_id"], call["tool_call_id"])
        self.assertEqual(result["extra"]["tool_link_status"], "native_id_link")
        self.assertEqual(result["proximate_trigger_id"], call["record_id"])
        self.assertEqual(result["tool_name"], "write_file")
        self.assertEqual(result["tool_result"], "wrote 5 bytes")
        op = next(r for r in rows if r["artifact_type"] == "file_operation" and r["tool_call_id"] == call["tool_call_id"])
        self.assertEqual((op["extra"]["path"], op["extra"]["operation"]), ("notes.txt", "write"))
        ws = next(r for r in rows if r["artifact_type"] == "file_operation" and r["extra"].get("kind") == "workspace_file")
        self.assertEqual(ws["content"], "notes.txt")

    def test_compaction_replays_are_attached_and_labelled(self):
        rows, _ = self.parse()
        main = next(r for r in rows if r["artifact_type"] == "session" and r["extra"]["native_session_id"] == "main-session-1")
        replays = [r for r in rows if r["extra"].get("compaction_replay")]
        self.assertEqual(len(replays), 2)
        for r in replays:
            self.assertEqual(r["session_id"], main["session_id"])
            self.assertEqual(r["extra"]["chain_status"], "redirect_target")
            self.assertTrue(r["extra"]["synthetic"])

    def test_deleted_entries_are_recovered_as_candidates(self):
        rows, summary = self.parse()
        recovered = [r for r in rows if r["provenance"].startswith("recovered") and r["artifact_type"] == "message"]
        self.assertTrue(recovered, "no deleted chat entries were recovered")
        markers = [r for r in recovered if "DELETED-MARKER" in (r["content"] or "")]
        self.assertTrue(markers)
        for r in markers:
            self.assertEqual(r["extra"]["chain_status"], "unlinked_chain")
            self.assertEqual(r["extra"]["recovery"]["interpretation"], "historical candidate; not proof of user deletion")
        live_ids = {r["extra"].get("native_entry_id") for r in rows if r["provenance"] == "intact"}
        self.assertFalse(live_ids & {r["extra"]["native_entry_id"] for r in markers})
        stats = summary["lmstudio"][0]["bionic_databases"][0]
        self.assertGreater(stats["recovered_entries"], 0)
        rows_off, _ = self.parse(recover=False)
        self.assertFalse([r for r in rows_off if r["provenance"].startswith("recovered")])

    def test_sources_unchanged_and_output_valid(self):
        self.parse()
        after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.evidence.rglob("*") if p.is_file()}
        self.assertEqual(self.hashes, after)
        self.assertTrue(validate_output(str(self.out))["valid"])

    def test_server_log_uses_session_time_zone(self):
        rows, _ = self.parse()
        line = next(r for r in rows if r["artifact_type"] == "log_event" and "server started" in (r["content"] or ""))
        self.assertEqual(line["timestamp_utc"], "2026-11-17T03:06:27.000000Z")
        self.assertIn("clientTimeZone", line["timestamp_origin"])

    def test_kape_targets_cover_agent_app(self):
        import yaml
        conv = yaml.safe_load((REPO / "Windows Solution/kape/Targets/AlibiTrace_LMStudio_Conversations.tkape")
                              .read_text(encoding="utf-8"))
        runtime = yaml.safe_load((REPO / "Windows Solution/kape/Targets/AlibiTrace_LMStudio_Runtime.tkape")
                                 .read_text(encoding="utf-8"))
        paths = {(t["Path"], t["FileMask"]) for t in conv["Targets"] + runtime["Targets"]}
        base = "C:\\Users\\%user%\\.lmstudio\\apps\\bionic\\"
        for expected in [(base + "projects\\*\\.internal\\", "ng-sessions.sqlite*"),
                         (base + ".internal\\", "ng-sessions.sqlite*"),
                         (base + "projects\\*\\", "project.json"),
                         (base + "projects\\*\\workspace\\", "*"),
                         (base + "server-logs\\", "*")]:
            self.assertIn(expected, paths)
        for t in conv["Targets"] + runtime["Targets"]:
            self.assertNotIn(t["FileMask"].lower(), ("*.gguf", "*.safetensors"))


if __name__ == "__main__":
    unittest.main()
