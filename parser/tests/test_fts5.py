"""Deleted messages rebuilt from Hermes' full-text indexes (messages_fts, messages_fts_trigram).

Each database deletes a session and then VACUUMs, so no copy of the message rows
survives in free space or the WAL: only the index postings (originals plus the delete
tombstones) remain. Everything here is synthetic."""

import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))

from build_fixtures import MODEL, T0, StateDb, _local, tool_call  # noqa: E402

from alibitrace.pipeline import run  # noqa: E402
from alibitrace.schema import PROVENANCES  # noqa: E402
from alibitrace.sqlite.fts5 import (GAP, Fts5Recovery, RowidFilter, fts5_tables, parse_leaf,  # noqa: E402
                                    plausible_leaf, recover_fts5_text, segment_page)
from alibitrace.sqlite.recover import recover  # noqa: E402

S_LIVE = "20261026_200000_aaaaaa"
S_DEL = "20261026_201000_bbbbbb"
S_AFTER = "20261026_203000_cccccc"
PROMPT = "Find the Budget spreadsheet and Email it to Alice, please."
ANSWER = "I found Budget-2026.xlsx in ~/Documents. Sending it now."
FOLLOW = "Thanks! Now delete this session."
LONG = ("abc " * 1500) + "aaaa" * 1400   # poslists and pages that continue onto later leaves


def build(dirpath: str, filler: int = 0) -> tuple:
    """state.db with a live session, a deleted session (then VACUUM) and a later live one."""
    os.makedirs(os.path.join(dirpath, "build"), exist_ok=True)
    db = StateDb(os.path.join(dirpath, "build", "state.db"))
    db.begin()
    db.session(S_LIVE, "cli", T0)
    db.message(S_LIVE, "user", "hello there", T0 + 1)
    db.message(S_LIVE, "assistant", "Hi! How can I help?", T0 + 2)
    for i in range(filler):  # one term ("com") whose doclist spans several leaves
        db.message(S_LIVE, "assistant", f"common filler {i}", T0 + 3)
    db.commit()
    db.begin()
    db.session(S_DEL, "cli", T0 + 600, title="Budget")
    ids = {"prompt": db.message(S_DEL, "user", PROMPT, T0 + 601)}
    ids["call"] = db.message(S_DEL, "assistant", "", T0 + 605,
                             calls=[tool_call("call_f1", "search_files", {"pattern": "Budget*.xlsx"})])
    ids["result"] = db.message(S_DEL, "tool", '{"matches": ["/home/tester/Documents/Budget-2026.xlsx"]}',
                               T0 + 606, tool_call_id="call_f1", tool_name="search_files")
    ids["answer"] = db.message(S_DEL, "assistant", ANSWER, T0 + 610)
    ids["follow"] = db.message(S_DEL, "user", FOLLOW, T0 + 640)
    ids["long"] = db.message(S_DEL, "assistant", LONG, T0 + 645)
    db.commit()
    db.begin()
    db.conn.execute("DELETE FROM messages WHERE session_id = ?", (S_DEL,))
    db.conn.execute("DELETE FROM sessions WHERE id = ?", (S_DEL,))
    db.commit()
    db.begin()
    db.session(S_AFTER, "cli", T0 + 1200)
    db.message(S_AFTER, "user", "what time is it", T0 + 1201)
    db.commit()
    db.checkpoint("TRUNCATE")
    db.conn.execute("VACUUM")
    db.checkpoint("TRUNCATE")
    return db, ids


class Fts5UnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db, self.ids = build(self.tmp.name, filler=1500)
        self.path = self.db.snapshot(os.path.join(self.tmp.name, "evidence"))
        self.conn = sqlite3.connect(self.path)

    def tearDown(self):
        self.conn.close()
        self.db.close()
        self.tmp.cleanup()

    def rebuild(self):
        tables = fts5_tables(self.conn)
        live = {r[0] for r in self.conn.execute("SELECT id FROM messages")}
        top = self.conn.execute("SELECT seq FROM sqlite_sequence WHERE name='messages'").fetchone()[0]
        return recover_fts5_text(self.conn, tables, RowidFilter(top, live))

    def test_schema_is_read_from_create_statements(self):
        tables = {t.name: t for t in fts5_tables(self.conn)}
        self.assertEqual(tables["messages_fts"].columns, ["content", "tool_name", "tool_calls"])
        self.assertEqual(tables["messages_fts"].tokenizer, "unicode61")
        self.assertEqual(tables["messages_fts_trigram"].tokenizer, "trigram")
        self.assertTrue(tables["messages_fts_trigram"].per_character)

    def test_rows_are_gone_from_sqlite_storage(self):
        with open(self.path, "rb") as fh:
            data = fh.read()
        self.assertNotIn(ANSWER.encode(), data, "VACUUM should leave no copy of the row itself")
        versions, _ = recover(data, None, self.conn, {"messages": (9, lambda r: True)})
        self.assertFalse([v for v in versions if v.rowid in self.ids.values()])

    def test_trigram_index_gives_the_text_character_for_character(self):
        rows, stats = self.rebuild()
        tri = {k: rows[i]["messages_fts_trigram"] for k, i in self.ids.items() if "messages_fts_trigram" in rows.get(i, {})}
        self.assertEqual(tri["prompt"].columns["content"], PROMPT.lower())
        self.assertEqual(tri["answer"].columns["content"], ANSWER.lower())
        self.assertEqual(tri["follow"].columns["content"], FOLLOW.lower())
        self.assertEqual(tri["long"].columns["content"], LONG, "poslists continued across leaf pages")
        self.assertTrue(all(t.complete("content") and t.tombstone for t in tri.values()))
        self.assertNotIn("result", tri, "the trigram index leaves out tool output")
        self.assertGreater(stats["live_pages"], 3)

    def test_word_index_gives_tool_rows(self):
        rows, _ = self.rebuild()
        result = rows[self.ids["result"]]["messages_fts"]
        self.assertEqual(result.columns["tool_name"], "search files", "unicode61 splits at '_'")
        self.assertEqual(result.columns["content"], "matches home tester documents budget 2026 xlsx")
        call = rows[self.ids["call"]]["messages_fts"]
        self.assertIn("function name search files arguments pattern budget xlsx", call.columns["tool_calls"])

    def test_live_rows_are_not_rebuilt(self):
        rows, _ = self.rebuild()
        live = {r[0] for r in self.conn.execute("SELECT id FROM messages")}
        self.assertFalse(live & set(rows))

    def test_leaf_helpers(self):
        blocks = self.conn.execute("SELECT id, block FROM messages_fts_trigram_data").fetchall()
        leaves = [(i, b) for i, b in blocks if segment_page(i)]
        self.assertTrue(leaves)
        self.assertTrue(all(plausible_leaf(b) for _i, b in leaves))
        self.assertFalse(plausible_leaf(b"\x00\x00\x00\x02junk"))
        self.assertIsNone(segment_page(10))  # structure record
        terms = {t for _i, b in leaves[:1] for t, *_ in parse_leaf(b)}
        self.assertTrue(all(t[:1] == b"0" for t in terms))

    def test_gaps_are_marked_when_postings_are_missing(self):
        rid = self.ids["answer"]
        rec = Fts5Recovery(fts5_tables(self.conn), {rid})
        rec.add_live(self.conn)
        posts = rec.postings["messages_fts_trigram"][rid]
        for p in list(posts):
            if 10 <= p[1] <= 14:   # lose the trigrams starting at characters 10-14
                posts.discard(p)
        rt = rec.rebuild()[rid]["messages_fts_trigram"]
        text = rt.columns["content"]
        self.assertEqual(text[:12], ANSWER.lower()[:12])
        self.assertEqual(text[12:15], GAP * 3, "characters covered by no surviving trigram")
        self.assertEqual(text[15:], ANSWER.lower()[15:])
        self.assertEqual(rt.coverage["content"], (len(ANSWER) - 3, len(ANSWER)))
        self.assertFalse(rt.complete("content"))


class Fts5PipelineTests(unittest.TestCase):
    """The deleted session comes back in the UI's records, in order, with roles."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = os.path.join(cls.tmp.name, "fs")
        home = os.path.join(base, "home", "tester", ".hermes")
        os.makedirs(os.path.join(home, "logs"))
        db, cls.ids = build(cls.tmp.name)
        db.snapshot(home)
        db.close()

        def turn(t, sid, msg):
            return (f"{_local(t, 8)} INFO [{sid}] agent.turn_context: conversation turn: session={sid} "
                    f"model={MODEL} provider=custom platform=cli history=0 msg={msg!r}")
        with open(os.path.join(home, "logs", "agent.log"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join([turn(T0 + 1, S_LIVE, "hello there"), turn(T0 + 601, S_DEL, PROMPT),
                                turn(T0 + 640, S_DEL, FOLLOW), turn(T0 + 1201, S_AFTER, "what time is it")]) + "\n")
        with open(os.path.join(home, ".hermes_history"), "w", encoding="utf-8", newline="\n") as fh:
            for t, p in ((T0 + 1, "hello there"), (T0 + 601, PROMPT), (T0 + 1201, "what time is it")):
                fh.write(f"\n# {_local(t, 8).replace(',', '.')}000\n+{p}\n")
        cls.out = os.path.join(cls.tmp.name, "out")
        run(base, cls.out)
        with open(os.path.join(cls.out, "records.jsonl"), encoding="utf-8") as fh:
            cls.records = [json.loads(line) for line in fh]
        cls.rebuilt = {r["sqlite_rowid"]: r for r in cls.records if r["provenance"] == "recovered_fts"
                       and r["artifact_type"] in ("message", "tool_result")}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_provenance_is_in_the_schema(self):
        self.assertIn("recovered_fts", PROVENANCES)

    def test_deleted_session_is_rebuilt_in_order(self):
        conv = sorted((r for r in self.records if r["session_id"] == S_DEL
                       and r["artifact_type"] in ("message", "tool_call", "tool_result")),
                      key=lambda r: (r["timestamp_utc"], r["sequence"]))
        self.assertEqual([(r["sequence"], r["artifact_type"], r["role"]) for r in conv], [
            (self.ids["prompt"], "message", "user"), (self.ids["call"], "tool_call", "assistant"),
            (self.ids["result"], "tool_result", "tool"), (self.ids["answer"], "message", "assistant"),
            (self.ids["follow"], "message", "user"), (self.ids["long"], "message", "assistant")])
        self.assertTrue(all(r["provenance"] == "recovered_fts" for r in conv))
        self.assertEqual(conv[1]["tool_name"], "search_files")

    def test_prompt_case_restored_from_history_else_lower_case(self):
        prompt = self.rebuilt[self.ids["prompt"]]
        self.assertEqual(prompt["content"], PROMPT)
        self.assertIn(".hermes_history", prompt["notes"])
        follow = self.rebuilt[self.ids["follow"]]   # in agent.log only; preview is exact, so case comes back
        self.assertEqual(follow["content"], FOLLOW)
        answer = self.rebuilt[self.ids["answer"]]
        self.assertEqual(answer["content"], ANSWER.lower())
        self.assertIn("lower-cased", answer["notes"])
        self.assertTrue(answer["timestamp_origin"].startswith("estimated"))

    def test_no_log_only_duplicate_for_rebuilt_prompts(self):
        stand_ins = [r for r in self.records if r["provenance"] == "log_only" and r["artifact_type"] == "message"
                     and r["session_id"] == S_DEL]
        self.assertEqual(stand_ins, [])

    def test_actions_attribute_to_the_rebuilt_prompt(self):
        call = next(r for r in self.records if r["provenance"] == "recovered_fts" and r["artifact_type"] == "tool_call")
        self.assertEqual(call["originating_instruction_text"], PROMPT)
        self.assertEqual(call["attribution_basis"], "recovered_prompt")


if __name__ == "__main__":
    unittest.main()
