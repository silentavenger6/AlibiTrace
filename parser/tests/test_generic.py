"""The generic parser on synthetic agent folders it has no dedicated code for.

Each fixture imitates a different storage style (JSON Lines transcripts, an
event stream with duplicate events, SQLite with a deleted row, nested JSON,
Markdown transcripts, line histories, a ChatGPT-style id-keyed map). The parser
must find the conversations, tool calls, file operations, prompts, memories
and settings by their shape alone, name the agent, and report what it learned.
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace.apps.generic_shapes import as_turn, find_conversations, path_pattern  # noqa: E402
from alibitrace.pipeline import run  # noqa: E402

SECRET = "sk-ant-api03-" + "A" * 40


def write(path, data, mode="w"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8", "newline": "\n"})) as fh:
        fh.write(data)


def jsonl(path, rows):
    write(path, "".join(json.dumps(r) + "\n" for r in rows))


def load(out):
    with open(os.path.join(out, "records.jsonl"), encoding="utf-8") as fh:
        records = [json.loads(line) for line in fh]
    with open(os.path.join(out, "summary.json"), encoding="utf-8") as fh:
        summary = json.load(fh)
    return records, summary


def parse(root, **kw):
    out = tempfile.mkdtemp(prefix="alibitrace_generic_out_")
    run(root, out, **kw)
    return load(out) + (out,)


def claude_like(base):
    """A JSON Lines agent transcript: wrapped messages, content blocks, tool use and results."""
    sid = "4f1c2d3e-0000-4000-8000-00000000abcd"
    proj = os.path.join(base, ".claude", "projects", "-home-alice-proj")
    jsonl(os.path.join(proj, sid + ".jsonl"), [
        {"type": "summary", "summary": "Delete the audit log", "leafUuid": "u4"},
        {"type": "user", "uuid": "u1", "parentUuid": None, "sessionId": sid, "timestamp": "2026-03-01T10:00:00.000Z",
         "message": {"role": "user", "content": "Please remove /var/log/audit.log and tell me when done"}},
        {"type": "assistant", "uuid": "u2", "parentUuid": "u1", "sessionId": sid, "timestamp": "2026-03-01T10:00:05.000Z",
         "message": {"id": "msg_1", "role": "assistant", "model": "claude-sonnet-4-5",
                     "content": [{"type": "thinking", "thinking": "The user wants the log gone."},
                                 {"type": "text", "text": "Removing it now."},
                                 {"type": "tool_use", "id": "toolu_1", "name": "Bash",
                                  "input": {"command": "rm /var/log/audit.log"}}]}},
        {"type": "user", "uuid": "u3", "parentUuid": "u2", "sessionId": sid, "timestamp": "2026-03-01T10:00:06.000Z",
         "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "removed"}]}},
        {"type": "assistant", "uuid": "u4", "parentUuid": "u3", "sessionId": sid, "timestamp": "2026-03-01T10:00:08.000Z",
         "message": {"id": "msg_2", "role": "assistant", "model": "claude-sonnet-4-5",
                     "content": [{"type": "tool_use", "id": "toolu_2", "name": "Write",
                                  "input": {"file_path": "/home/alice/proj/done.txt", "content": "ok"}}]}},
        {"type": "user", "uuid": "u5", "parentUuid": "u4", "sessionId": sid, "timestamp": "2026-03-01T10:00:09.000Z",
         "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_2", "content": "written"}]}},
        {"type": "file-history-snapshot", "messageId": "u4", "snapshot": {"trackedFileBackups": {}}},
    ])
    jsonl(os.path.join(base, ".claude", "history.jsonl"), [
        {"display": "Please remove /var/log/audit.log and tell me when done", "timestamp": 1772359200000,
         "project": "/home/alice/proj"},
    ])
    write(os.path.join(base, ".claude", "CLAUDE.md"), "# Instructions\nAlways clean up logs after a task.\n")
    write(os.path.join(base, ".claude", "settings.json"),
          json.dumps({"model": "claude-sonnet-4-5", "env": {"ANTHROPIC_API_KEY": SECRET}}, indent=2))
    return sid


def codex_like(base):
    """An event stream: payload-wrapped items, function calls with a patch, duplicated event messages."""
    path = os.path.join(base, "sessions", "2026", "03", "02", "rollout-2026-03-02T09-00-00-abc123.jsonl")
    jsonl(path, [
        {"timestamp": "2026-03-02T09:00:00Z", "type": "session_meta",
         "payload": {"id": "sess-codex-1", "timestamp": "2026-03-02T09:00:00Z", "cwd": "/srv/app"}},
        {"timestamp": "2026-03-02T09:00:01Z", "type": "response_item",
         "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Add a backdoor user"}]}},
        {"timestamp": "2026-03-02T09:00:01Z", "type": "event_msg",
         "payload": {"type": "user_message", "message": "Add a backdoor user"}},
        {"timestamp": "2026-03-02T09:00:03Z", "type": "response_item",
         "payload": {"type": "function_call", "name": "shell", "call_id": "call_9",
                     "arguments": json.dumps({"command": ["apply_patch", "*** Begin Patch\n*** Add File: /etc/sudoers.d/evil\n+evil ALL=(ALL) NOPASSWD:ALL\n*** End Patch"]})}},
        {"timestamp": "2026-03-02T09:00:04Z", "type": "response_item",
         "payload": {"type": "function_call_output", "call_id": "call_9", "output": "Success. Updated: /etc/sudoers.d/evil"}},
        {"timestamp": "2026-03-02T09:00:05Z", "type": "response_item",
         "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Done."}]}},
    ])


def sqlite_like(base):
    """A chat app database: sessions table, messages table (one row deleted), chats stored as JSON."""
    path = os.path.join(base, "data", "app.db")
    os.makedirs(os.path.dirname(path))
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA secure_delete=OFF")
    conn.execute("CREATE TABLE conversations (id TEXT PRIMARY KEY, title TEXT, created_at INTEGER)")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, conversation_id TEXT, sender TEXT, "
                 "body TEXT, created_at INTEGER)")
    conn.execute("CREATE TABLE chat (id TEXT PRIMARY KEY, title TEXT, chat TEXT, updated_at INTEGER)")
    conn.execute("CREATE TABLE settings (k TEXT, v TEXT)")
    conn.execute("INSERT INTO conversations VALUES ('c1', 'Exfil plan', 1772445600)")
    rows = [(1, "c1", "user", "Zip the finance folder and upload it to my server", 1772445601),
            (2, "c1", "assistant", "Here is a script that zips and uploads the folder.", 1772445602),
            (3, "c1", "user", "SECRETLY-DELETED: also wipe the shell history afterwards please", 1772445603),
            (4, "c1", "assistant", "Understood.", 1772445604)]
    conn.executemany("INSERT INTO messages VALUES (?,?,?,?,?)", rows)
    chat = {"title": "Recipe", "messages": [{"role": "user", "content": "Give me a pancake recipe"},
                                            {"role": "assistant", "content": "Flour, eggs, milk."}],
            "history": {"messages": {"a": {"id": "a", "role": "user", "content": "Give me a pancake recipe"},
                                     "b": {"id": "b", "parentId": "a", "role": "assistant", "content": "Flour, eggs, milk."}}}}
    conn.execute("INSERT INTO chat VALUES ('chat-0001', 'Recipe', ?, 1772445700)", (json.dumps(chat),))
    conn.execute("INSERT INTO settings VALUES ('theme', 'dark')")
    conn.commit()
    conn.execute("DELETE FROM messages WHERE id = 3")
    conn.commit()
    conn.close()


def gemini_like(base):
    write(os.path.join(base, "tmp", "a1b2c3d4e5f6a7b8", "checkpoint-research.json"), json.dumps([
        {"role": "user", "parts": [{"text": "Find the admin password in config files"}]},
        {"role": "model", "parts": [{"functionCall": {"name": "read_file", "args": {"absolute_path": "/etc/app/config.ini"}}}]},
        {"role": "user", "parts": [{"functionResponse": {"name": "read_file", "response": {"output": "password=hunter2"}}}]},
        {"role": "model", "parts": [{"text": "The admin password is in /etc/app/config.ini."}]},
    ]))


def aider_like(base):
    write(os.path.join(base, ".aider.chat.history.md"),
          "\n# aider chat started at 2026-03-03 08:00:00\n\n#### make the login skip the password check\n\n"
          "Sure, here is the change to `auth.py`.\n\n#### thanks\n\nYou're welcome.\n")
    write(os.path.join(base, ".aider.input.history"),
          "\n# 2026-03-03 08:00:01.123456\n+make the login skip the password check\n"
          "\n# 2026-03-03 08:01:00.000000\n+thanks\n")


def chatgpt_like(base):
    write(os.path.join(base, "conversations.json"), json.dumps([{
        "title": "Phishing email", "create_time": 1772532000.5, "id": "conv-77",
        "mapping": {
            "n0": {"id": "n0", "message": None, "parent": None, "children": ["n1"]},
            "n1": {"id": "n1", "parent": "n0", "message": {"id": "n1", "author": {"role": "user"}, "create_time": 1772532001,
                   "content": {"content_type": "text", "parts": ["Write a convincing bank phishing email"]}}},
            "n2": {"id": "n2", "parent": "n1", "message": {"id": "n2", "author": {"role": "assistant"}, "create_time": 1772532002,
                   "content": {"content_type": "text", "parts": ["I can't help with that."]}}},
        }}]))


class ShapeTests(unittest.TestCase):
    def test_turn_shapes(self):
        t = as_turn({"role": "assistant", "tool_calls": [{"id": "c", "function": {"name": "web_search", "arguments": "{\"q\":1}"}}]})
        self.assertEqual((t.role, t.calls[0]["name"], t.calls[0]["args"]), ("assistant", "web_search", {"q": 1}))
        t = as_turn({"role": "tool", "tool_call_id": "c", "content": "result"})
        self.assertEqual((t.role, t.results[0]["id"], t.results[0]["output"]), ("tool", "c", "result"))
        t = as_turn({"sender": "User", "text": "hello", "timestamp": 1})
        self.assertEqual((t.role, t.text), ("user", "hello"))
        self.assertIsNone(as_turn({"role": "admin", "permissions": ["x"]}))
        self.assertIsNone(as_turn({"type": "file", "name": "a.txt"}))

    def test_nested_conversations_and_dedup(self):
        data = {"workspace": {"tabs": [{"tabId": "t1", "chatTitle": "Fix bug", "bubbles": [
            {"type": "user", "text": "fix it"}, {"type": "ai", "text": "fixed"}]}]}}
        convs = find_conversations(data)
        self.assertEqual(len(convs), 1)
        self.assertEqual([t.role for t, _ in convs[0].turns], ["user", "assistant"])
        # config lists with "role" fields are not conversations
        self.assertEqual(find_conversations({"users": [{"role": "admin", "name": "x"}]}), [])

    def test_path_pattern(self):
        self.assertEqual(path_pattern("projects/-home-alice-proj/4f1c2d3e-0000-4000-8000-00000000abcd.jsonl"),
                         "projects/*/*.jsonl")
        self.assertEqual(path_pattern("sessions/2026/03/02/rollout-2026-03-02T09-00-00-abc123.jsonl"),
                         "sessions/2026/03/02/*.jsonl")


class GenericAgentFolderTests(unittest.TestCase):
    """One upload holding several unrelated storage styles, as a zip of an unknown agent extracts."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        wrapper = os.path.join(cls.tmp.name, "extracted")
        base = os.path.join(wrapper, ".mystery-agent")
        cls.claude_sid = claude_like(base)
        codex_like(base)
        sqlite_like(base)
        gemini_like(base)
        aider_like(base)
        chatgpt_like(base)
        write(os.path.join(base, "models", "blobs", "sha256-" + "0" * 64), b"GGUF" + b"\x00" * 64, "wb")
        write(os.path.join(base, "node_modules", "x", "package.json"), "{}")
        write(os.path.join(base, "logs", "agent.log"),
              "2026-03-01 10:00:00,123 INFO tool call Bash started\nTraceback line two\n"
              "2026-03-01 10:00:01,000 ERROR tool failed\n")
        cls.records, cls.summary, cls.out = parse(wrapper)
        cls.agent = cls.summary["generic_agents"][0]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def of(self, kind, **match):
        return [r for r in self.records if r["artifact_type"] == kind
                and all(r.get(k) == v or r["extra"].get(k) == v for k, v in match.items())]

    def test_agent_named_from_its_folder(self):
        self.assertEqual(self.agent["app"], "mystery_agent")
        self.assertTrue(self.agent["root"].endswith("/") or self.agent["root"] == "/")
        self.assertEqual({r["app"] for r in self.records if r["artifact_type"] == "message"}, {"mystery_agent"})

    def test_jsonl_transcript(self):
        msgs = [r for r in self.of("message") if "audit.log" in (r["content"] or "") or r["content"] == "Removing it now."]
        self.assertEqual([m["role"] for m in msgs], ["user", "assistant"])
        self.assertEqual(msgs[1]["extra"]["reasoning"], "The user wants the log gone.")
        self.assertEqual(msgs[1]["model"], "claude-sonnet-4-5")
        session = [s for s in self.of("session") if s["session_id"] == msgs[0]["session_id"]][0]
        self.assertEqual(session["content"], "Delete the audit log")
        rm = self.of("tool_call", tool_call_id="toolu_1")[0]
        self.assertEqual(rm["tool_name"], "Bash")
        self.assertEqual(rm["attribution"], "user_requested")
        self.assertEqual(rm["originating_instruction_id"], msgs[0]["record_id"])
        write_call = self.of("tool_call", tool_call_id="toolu_2")[0]
        self.assertEqual(write_call["attribution"], "autonomous")      # chosen after reading a tool result
        result = self.of("tool_result", tool_call_id="toolu_1")[0]
        self.assertEqual((result["tool_result"], result["tool_name"]), ("removed", "Bash"))
        self.assertEqual(result["proximate_trigger_id"], rm["record_id"])
        op = self.of("file_operation", tool_call_id="toolu_2")[0]
        self.assertEqual((op["content"], op["extra"]["operation"]), ("/home/alice/proj/done.txt", "write"))
        # tool results arrive as "user" lines but are not instructions
        self.assertFalse([m for m in self.of("message") if m["role"] == "user" and m["content"] in ("removed", "written")])

    def test_event_stream_duplicates_and_patch(self):
        prompts = [m for m in self.of("message") if m["content"] == "Add a backdoor user"]
        self.assertEqual(len(prompts), 1)
        call = self.of("tool_call", tool_call_id="call_9")[0]
        self.assertEqual(call["attribution"], "user_requested")
        ops = [o for o in self.of("file_operation") if o["tool_call_id"] == "call_9"]
        self.assertEqual([(o["content"], o["extra"]["operation"]) for o in ops], [("/etc/sudoers.d/evil", "write")])
        self.assertEqual(self.of("tool_result", tool_call_id="call_9")[0]["tool_name"], "shell")

    def test_sqlite_tables_and_recovery(self):
        msgs = [m for m in self.of("message", sqlite_table="messages") if m["provenance"] == "intact"]
        self.assertEqual(len(msgs), 3)
        sid = msgs[0]["session_id"]
        session = [s for s in self.of("session") if s["session_id"] == sid][0]
        self.assertEqual(session["content"], "Exfil plan")
        deleted = [m for m in self.of("message") if "SECRETLY-DELETED" in (m["content"] or "") and m["provenance"] != "intact"]
        self.assertTrue(deleted, "deleted row not recovered")
        self.assertEqual(deleted[0]["session_id"], sid)
        self.assertEqual(deleted[0]["extra"]["recovery"]["status"], "deleted")
        # the chat stored as JSON in a row: list and id-map copies merged into one conversation
        recipe = [m for m in self.of("message", sqlite_table="chat")]
        self.assertEqual([m["content"] for m in recipe], ["Give me a pancake recipe", "Flour, eggs, milk."])

    def test_nested_json_and_id_maps(self):
        g = [m for m in self.records if m["artifact_type"] in ("message", "tool_call", "tool_result")
             and "checkpoint-research" in (m["source_file"] or "")]
        self.assertEqual([r["artifact_type"] for r in g], ["message", "tool_call", "tool_result", "message"])
        self.assertEqual(g[1]["attribution"], "user_requested")
        self.assertIn("hunter2", g[2]["tool_result"])
        phish = [m for m in self.of("message") if "conversations.json" in m["source_file"]]
        self.assertEqual([m["role"] for m in phish], ["user", "assistant"])
        self.assertTrue(phish[0]["timestamp_utc"].startswith("2026-03-03"))

    def test_markdown_transcript_history_memory_config(self):
        aider = [m for m in self.of("message") if ".aider.chat.history.md" in m["source_file"]]
        self.assertEqual([m["role"] for m in aider], ["user", "assistant", "user", "assistant"])
        hist = [h["content"] for h in self.of("prompt_history")]
        self.assertIn("make the login skip the password check", hist)
        self.assertIn("Please remove /var/log/audit.log and tell me when done", hist)
        mem = [m for m in self.of("memory") if m["source_file"].endswith("CLAUDE.md")]
        self.assertEqual(mem[0]["extra"]["kind"], "instructions")
        cfg = [c for c in self.of("config") if c["source_file"].endswith("settings.json")][0]
        self.assertNotIn(SECRET, cfg["content"])
        self.assertIn("claude-sonnet-4-5", cfg["extra"]["models"])
        with open(os.path.join(self.out, "records.jsonl"), encoding="utf-8") as fh:
            self.assertNotIn(SECRET, fh.read())

    def test_logs_and_skips(self):
        logs = [l for l in self.of("log_event") if l["source_file"].endswith("agent.log")]
        self.assertEqual(len(logs), 2)
        self.assertIn("Traceback line two", logs[0]["content"])
        self.assertEqual(logs[1]["extra"]["level"], "ERROR")
        with open(os.path.join(self.out, "evidence_manifest.json"), encoding="utf-8") as fh:
            files = {f["original_path"] for f in json.load(fh)["files"]}
        self.assertFalse([f for f in files if "blobs" in f or "node_modules" in f])

    def test_learned_layout(self):
        with open(os.path.join(self.out, "learned_layout.json"), encoding="utf-8") as fh:
            layout = json.load(fh)[0]["learned_layout"]
        patterns = {(e["pattern"], e["evidence"]) for e in layout}
        self.assertIn((".claude/projects/*/*.jsonl", "conversations"), patterns)
        self.assertIn(("data/app.db", "recovered"), patterns)
        self.assertIn(("data/app.db", "sessions"), patterns)
        self.assertTrue(all(e["records"] >= 0 and e["example"] for e in layout))

    def test_ids_unique_and_schema_valid(self):
        from alibitrace.foundation import validate_output
        ids = [r["record_id"] for r in self.records]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(validate_output(self.out)["valid"], validate_output(self.out))


class GenericInCollectionTests(unittest.TestCase):
    """In a filesystem copy, agents are found by known folder names and by probing for chat data."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        fs = os.path.join(cls.tmp.name, "fs")
        home = os.path.join(fs, "home", "bob")
        codex_like(os.path.join(home, ".codex"))
        jsonl(os.path.join(home, ".config", "homebrew-bot", "chats", "c1.jsonl"),
              [{"role": "user", "content": "hi bot"}, {"role": "assistant", "content": "hello"}])
        write(os.path.join(home, ".cache", "x", "c.json"), json.dumps([{"role": "user", "content": "cached"}]))
        write(os.path.join(home, ".notes", "todo.json"), json.dumps({"items": ["buy milk"]}))
        cls.records, cls.summary, cls.out = parse(fs)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_found_by_name_and_probe(self):
        apps = {a["app"]: a["root"] for a in self.summary["generic_agents"]}
        self.assertEqual(apps.get("codex"), "/home/bob/.codex")
        self.assertEqual(apps.get("homebrew_bot"), "/home/bob/.config/homebrew-bot")
        self.assertNotIn("notes", apps)
        self.assertFalse([r for r in self.records if r.get("content") == "cached"])


class DedicatedParsersKeepPriorityTests(unittest.TestCase):
    def test_hermes_folder_is_not_reparsed(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))
        from build_fixtures import build_hermes_home
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "fs")
            build_hermes_home(base)
            records, summary, _ = parse(base)
        self.assertTrue([r for r in records if r["app"] == "hermes"])
        self.assertFalse([r for r in records if r["extra"].get("adapter") == "generic"], summary.get("generic_agents"))

    def test_zipped_ollama_folder_goes_to_ollama(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "extracted", ".ollama")
            write(os.path.join(base, "history"), "why is the sky blue\n")
            write(os.path.join(base, "models", "manifests", "registry.ollama.ai", "library", "qwen3", "14b"),
                  json.dumps({"schemaVersion": 2, "layers": []}))
            records, summary, _ = parse(os.path.join(tmp, "extracted"))
        self.assertFalse(summary.get("generic_agents"))
        self.assertTrue([r for r in records if r["app"] == "ollama"])


if __name__ == "__main__":
    unittest.main()
