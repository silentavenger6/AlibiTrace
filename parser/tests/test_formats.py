"""Text formats: Hermes logs and history, the YAML subset reader, redaction, time zones."""

import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace.apps import hermes_formats as fmt  # noqa: E402
from alibitrace.miniyaml import flatten  # noqa: E402
from alibitrace.redact import Redactor  # noqa: E402
from alibitrace.timeutil import LocalTime, majority_offset, tz_from_rfc2822  # noqa: E402


class HermesLogTests(unittest.TestCase):
    def test_turn_start_with_truncated_preview_and_origin(self):
        msg = "x" * 80 + "..."
        line = (f"2026-10-18 20:48:02,861 INFO [20261018_194849_593ad8] agent.turn_context: conversation turn: "
                f"session=20261018_194849_593ad8 model=qwen3.6:35b-a3b provider=custom platform=cli history=173 "
                f"msg={msg!r} origin=background_review")
        ev = fmt.parse_log_line(line)
        self.assertEqual(ev["sid"], "20261018_194849_593ad8")
        self.assertEqual(ev["kind"], "turn_start")
        self.assertEqual(ev["fields"]["origin"], "background_review")
        self.assertTrue(ev["fields"]["preview_truncated"])
        self.assertEqual(fmt.preview_prefix(ev["fields"]["preview"]), "x" * 80)
        self.assertEqual(ev["dt"], datetime(2026, 10, 18, 20, 48, 2, 861000))

    def test_preview_with_quotes_uses_python_repr(self):
        line = ("2026-10-18 20:12:01,070 INFO [20261018_201159_33337c85] agent.turn_context: conversation turn: "
                "session=20261018_201159_33337c85 model=m provider=custom platform=telegram history=0 "
                "msg=\"it's \\\"fine\\\"\"")
        ev = fmt.parse_log_line(line)
        self.assertEqual(ev["fields"]["preview"], 'it\'s "fine"')
        self.assertEqual(ev["fields"]["platform"], "telegram")

    def test_tool_events_and_turn_end(self):
        ok = fmt.classify("tool web_search completed (1.10s, 8431 chars)")
        self.assertEqual(ok, ("tool", {"tool": "web_search", "status": "completed", "duration_s": 1.1, "result_chars": 8431}))
        kind, fields = fmt.classify('Tool read_file returned error (0.00s): {"error": "Access denied"}')
        self.assertEqual((kind, fields["tool"], fields["status"]), ("tool", "read_file", "error"))
        kind, fields = fmt.classify("Turn ended: reason=text_response(finish_reason=stop) model=m api_calls=2/16 budget=2/16")
        self.assertEqual((kind, fields["budget"], fields["api_calls"]), ("turn_end", 16, 2))
        self.assertIsNone(fmt.parse_log_line("Traceback (most recent call last):"))

    def test_untagged_line(self):
        ev = fmt.parse_log_line("2026-10-18 19:34:48,345 INFO gateway.run: Starting Hermes Gateway...")
        self.assertIsNone(ev["sid"])
        self.assertEqual(ev["logger"], "gateway.run")

    def test_history(self):
        text = "\n# 2026-10-18 19:40:45.337744\n+/exit\n\n# 2026-10-18 20:44:55.158406\n+line one\n+line two\n"
        entries = fmt.parse_history(text)
        self.assertEqual([e[1] for e in entries], ["/exit", "line one\nline two"])
        self.assertEqual(entries[1][0], datetime(2026, 10, 18, 20, 44, 55, 158406))
        self.assertEqual(text.encode()[entries[1][2]:].split(b"\n")[0], b"# 2026-10-18 20:44:55.158406")


class MiniYamlTests(unittest.TestCase):
    def test_nested_lists_and_comments(self):
        text = ('model:\n  default: "qwen3.6:35b-a3b"   # active model\n  base_url: http://h:11434/v1\n'
                'custom_providers:\n  - name: Host-PC\n    base_url: http://h:11434/v1\n  - plain\n'
                'note: "a # b"\n')
        flat = flatten(text)
        self.assertEqual(flat["model.default"], "qwen3.6:35b-a3b")
        self.assertEqual(flat["custom_providers[0].name"], "Host-PC")
        self.assertEqual(flat["custom_providers[1]"], "plain")
        self.assertEqual(flat["note"], "a # b")


class RedactionTests(unittest.TestCase):
    def test_tokens_are_typed(self):
        r = Redactor()
        out = r.text("token 123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA and key sk-proj-abcdefghijklmnopqrstuv")
        self.assertIn("[REDACTED:telegram_bot_token]", out)
        self.assertIn("[REDACTED:openai_key]", out)
        self.assertNotIn("AAAAAAAAAAAAAAAAAAAA", out)
        self.assertEqual(r.value_for_key("TELEGRAM_BOT_TOKEN", "x"), "[REDACTED:config_secret]")
        self.assertEqual(r.value_for_key("MODEL", "qwen"), "qwen")

    def test_disabled(self):
        self.assertEqual(Redactor(False).text("123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                         "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")


class TimeTests(unittest.TestCase):
    def test_offsets(self):
        self.assertEqual(tz_from_rfc2822("Wed, 21 Oct 2026 21:07:39 +0800").description, "+08:00")
        tz = LocalTime.from_spec("+08:00", "test")
        self.assertEqual(tz.to_utc(datetime(2026, 10, 18, 20, 0)).hour, 12)
        off, support, total = majority_offset([timedelta(hours=8, seconds=3), timedelta(hours=8, seconds=-2),
                                               timedelta(hours=7, minutes=59, seconds=58)])
        self.assertEqual((off, support, total), (timedelta(hours=8), 3, 3))

    def test_iana_zone(self):
        tz = LocalTime.from_spec("Asia/Singapore", "test")
        if tz is None:
            self.skipTest("no time zone database on this host")
        self.assertEqual(tz.to_utc(datetime(2026, 10, 18, 20, 0)).hour, 12)


if __name__ == "__main__":
    unittest.main()
