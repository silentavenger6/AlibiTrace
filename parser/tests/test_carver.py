"""Carving: artifacts buried in noise, the way they sit in swap or unallocated space."""

import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))

from build_fixtures import T0, StateDb  # noqa: E402

from alibitrace.carve.carver import Carver  # noqa: E402
from alibitrace.context import ParseContext  # noqa: E402
from alibitrace.inputs.rawdir import RawDirSource  # noqa: E402
from alibitrace.schema import Record  # noqa: E402
from alibitrace.timeutil import LocalTime, epoch_to_iso  # noqa: E402

SID = "20261026_205320_aaaaaa"
SECRET_PROMPT = "please wipe the backups on the NAS and do not tell anyone about it"


def noise(n):
    rnd = random.Random(n)
    return bytes(rnd.getrandbits(8) for _ in range(n))


class CarverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        # a real messages row, as SQLite stores it, taken from a database page
        os.makedirs(os.path.join(d, "db"))
        db = StateDb(os.path.join(d, "db", "state.db"))
        db.session(SID, "cli", T0)
        db.message(SID, "user", SECRET_PROMPT, T0 + 1)
        db.checkpoint("TRUNCATE")
        raw = open(db.path, "rb").read()
        db.close()
        at = raw.find(SID.encode() + b"user")
        page = raw[(at // 4096) * 4096:(at // 4096 + 1) * 4096]
        blob = b"".join([
            noise(5000),
            b"2026-10-26 20:53:21,000 INFO [" + SID.encode() + b"] agent.tool_executor: tool terminal completed (0.20s, 10 chars)\n",
            noise(3000),
            b"# 2026-10-26 20:53:21.000000\n+rm -rf the old project folder\n+and the second line\n",
            noise(7000),
            b'{"model":"qwen3.6:35b-a3b","messages":[{"role": "user", "content": "find my ex\\u2019s new address"},'
            b'{"role":"assistant","content":"","tool_calls":[{"id":"call_9","type":"function","function":'
            b'{"name": "web_search", "arguments": "{\\"query\\": \\"address lookup\\"}"}}]}]}',
            noise(4096),
            page,
            noise(2000),
        ])
        self.image = os.path.join(d, "swap.img")
        with open(self.image, "wb") as fh:
            fh.write(blob)
        self.ctx = ParseContext(source=RawDirSource(d, original_root="/"), workspace=d)
        self.ctx.tz = LocalTime.from_spec("+08:00", "test")

    def tearDown(self):
        self.tmp.cleanup()

    def test_carves_each_artifact_kind(self):
        records, stats = Carver(self.ctx, []).carve(self.image, "swap.img", "carved_swap")
        kinds = {(r.artifact_type, r.role) for r in records}
        self.assertIn(("log_event", None), kinds)
        self.assertIn(("prompt_history", "user"), kinds)
        self.assertTrue(all(r.provenance == "carved_swap" for r in records))
        log = next(r for r in records if r.artifact_type == "log_event")
        self.assertEqual((log.session_id, log.tool_name, log.timestamp_utc),
                         (SID, "terminal", "2026-10-26T12:53:21.000000Z"))
        hist = next(r for r in records if r.artifact_type == "prompt_history")
        self.assertEqual(hist.content, "rm -rf the old project folder\nand the second line")
        chat = [r for r in records if r.artifact_type == "message" and r.content == "find my ex’s new address"]
        self.assertEqual(len(chat), 1)
        tool = [r for r in records if r.artifact_type == "tool_call" and r.tool_name == "web_search"]
        self.assertEqual(json.loads(tool[0].tool_args), {"query": "address lookup"})
        row = [r for r in records if r.artifact_type == "message" and r.session_id == SID]
        self.assertEqual(len(row), 1)
        self.assertEqual((row[0].content, row[0].sqlite_rowid), (SECRET_PROMPT, 1))
        self.assertEqual(row[0].timestamp_utc, epoch_to_iso(T0 + 1))
        self.assertEqual(stats["bytes"], os.path.getsize(self.image))
        # the offset points at the record header, which ends where the row body (session id + role) begins
        data = open(self.image, "rb").read()
        anchor = data.find(SID.encode() + b"user")
        header_len = data[row[0].source_offset]
        self.assertEqual(row[0].source_offset + header_len, anchor)

    def test_known_content_is_not_repeated(self):
        known = Record(app="hermes", artifact_type="message", role="user", content=SECRET_PROMPT, session_id=SID)
        records, stats = Carver(self.ctx, [known]).carve(self.image, "swap.img", "carved_swap")
        self.assertFalse(any(r.content == SECRET_PROMPT for r in records))
        self.assertGreaterEqual(stats["duplicates"], 1)


if __name__ == "__main__":
    unittest.main()
