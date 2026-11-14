"""Gap analysis: what the logs and database counters say existed but was not retrieved."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace.gaps import find_gaps  # noqa: E402
from alibitrace.schema import Record, assign_ids  # noqa: E402

SID = "20261026_210000_aaaaaa"


def rec(artifact_type, provenance="intact", **kw):
    return Record(app="hermes", artifact_type=artifact_type, provenance=provenance, session_id=kw.pop("session_id", SID), **kw)


class GapTests(unittest.TestCase):
    def test_eight_prompts_logged_four_retrieved_means_four_missing(self):
        records = [rec("session")]
        records += [rec("log_event", extra={"log_kind": "turn_start", "preview": f"prompt {i}"}, source_offset=i) for i in range(8)]
        records += [rec("message", role="user", content=f"prompt {i}", sqlite_rowid=i) for i in range(3)]
        records += [rec("message", "recovered_wal", role="user", content="prompt 3", sqlite_rowid=3)]
        records += [rec("message", "log_only", role="user", content=f"prompt {i}", source_offset=100 + i) for i in range(4, 8)]
        assign_ids(records)
        gaps = find_gaps(records)
        item = next(i for i in gaps["items"] if i["what"] == "prompts")
        self.assertEqual((item["expected"], item["found"], item["missing"], item["partial"], item["lost"]), (8, 4, 4, 4, 0))
        self.assertIn("8 prompts; 4 found in the database (3 stored, 1 recovered). 4 missing", item["explanation"])
        self.assertEqual(len(item["record_ids"]), 4)
        self.assertEqual(gaps["totals"], {"prompts": 4})

    def test_complete_session_has_no_gaps(self):
        records = [rec("session"), rec("log_event", extra={"log_kind": "turn_start", "preview": "hi"}),
                   rec("message", role="user", content="hi"),
                   rec("log_event", extra={"log_kind": "tool"}, tool_name="terminal", source_offset=2),
                   rec("tool_call", tool_name="terminal", tool_call_id="c1"), rec("tool_result", tool_call_id="c1")]
        assign_ids(records)
        self.assertEqual(find_gaps(records)["items"], [])

    def test_lost_outputs_counters_and_message_ids(self):
        records = [rec("session"),
                   rec("tool_call", tool_name="terminal", tool_call_id="c1", sqlite_table="messages", sqlite_rowid=5),
                   rec("deletion_indicator", sqlite_table="sessions", extra={"claimed": 6, "stored": 1}),
                   rec("deletion_indicator", session_id=None, sqlite_table="messages", extra={"gaps": [[1, 4]]}),
                   rec("message", "recovered_freelist", session_id=None, role="user", content="x",
                       sqlite_table="messages", sqlite_rowid=2)]
        assign_ids(records)
        by_what = {i["what"]: i for i in find_gaps(records)["items"]}
        self.assertEqual(by_what["tool_outputs"]["missing"], 1)
        self.assertEqual((by_what["messages"]["expected"], by_what["messages"]["missing"]), (6, 5))
        self.assertEqual((by_what["message_ids"]["expected"], by_what["message_ids"]["found"], by_what["message_ids"]["missing"]), (4, 1, 3))


if __name__ == "__main__":
    unittest.main()
