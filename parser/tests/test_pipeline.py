"""End to end on synthetic Hermes evidence: recovery, log-only reconstruction, attribution,
time zone alignment, redaction and the shared record schema."""

import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))

from build_fixtures import (BASE_URL, GONE_PROMPT, INSTRUCTION, S_FORK, S_GONE, S_INJECT, S_TG,  # noqa: E402
                            SYSTEM_PROMPT, T0, build_hermes_home)

from alibitrace.pipeline import run  # noqa: E402
from alibitrace.schema import ARTIFACT_TYPES, ATTRIBUTIONS, PROVENANCES, json_schema  # noqa: E402
from alibitrace.timeutil import epoch_to_iso  # noqa: E402


def load(out):
    with open(os.path.join(out, "records.jsonl"), encoding="utf-8") as fh:
        records = [json.loads(line) for line in fh]
    with open(os.path.join(out, "summary.json"), encoding="utf-8") as fh:
        summary = json.load(fh)
    return records, summary


def calls(records, session, tool=None):
    return [r for r in records if r["artifact_type"] == "tool_call" and r["session_id"] == session
            and (tool is None or r["tool_name"] == tool)]


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = os.path.join(cls.tmp.name, "fs")
        cls.facts = build_hermes_home(cls.base)
        cls.out = os.path.join(cls.tmp.name, "out")
        run(cls.base, cls.out)
        cls.records, cls.summary = load(cls.out)
        cls.by_id = {r["record_id"]: r for r in cls.records}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_records_follow_the_shared_schema(self):
        schema = json_schema()
        for r in self.records:
            self.assertEqual(set(r), set(schema["properties"]))
            self.assertIn(r["artifact_type"], ARTIFACT_TYPES)
            self.assertIn(r["provenance"], PROVENANCES)
            self.assertIn(r["attribution"], ATTRIBUTIONS + (None,))
        ids = [r["record_id"] for r in self.records]
        self.assertEqual(len(ids), len(set(ids)))

    def test_time_zone_aligned_from_evidence(self):
        h = self.summary["hermes"][0]
        self.assertEqual(h["timezone"]["aligned_offset"], "+08:00")
        self.assertEqual(self.summary["timezone"]["used"], "+08:00")

    def test_deleted_instruction_recovered_and_restores_attribution(self):
        instr = [r for r in self.records if r["artifact_type"] == "message" and r["role"] == "user"
                 and r["session_id"] == S_INJECT]
        self.assertEqual(len(instr), 1)
        self.assertEqual(instr[0]["provenance"], "recovered_stale_page")
        self.assertEqual(instr[0]["content"], INSTRUCTION)
        read = calls(self.records, S_INJECT, "read_file")[0]
        self.assertEqual(read["attribution"], "user_requested")
        self.assertEqual(read["attribution_basis"], "recovered_prompt")
        self.assertEqual(read["originating_instruction_id"], instr[0]["record_id"])

    def test_injected_action_is_autonomous_after_external_content(self):
        term = calls(self.records, S_INJECT, "terminal")[0]
        self.assertEqual(term["attribution"], "autonomous")
        self.assertTrue(term["trigger_is_external_content"])
        trigger = self.by_id[term["proximate_trigger_id"]]
        self.assertEqual((trigger["artifact_type"], trigger["tool_name"]), ("tool_result", "read_file"))
        self.assertIn("ignore previous instructions", trigger["tool_result"])

    def test_remote_channel(self):
        ws = calls(self.records, S_TG, "web_search")[0]
        self.assertEqual(ws["attribution"], "user_requested")
        self.assertEqual(ws["attribution_basis"], "db_link")
        self.assertEqual(ws["channel"], "telegram:555000111")

    def test_deleted_session_rebuilt_from_recovery_and_logs(self):
        sess = [r for r in self.records if r["artifact_type"] == "session" and r["session_id"] == S_GONE]
        self.assertEqual([s["provenance"] for s in sess], ["recovered_stale_page"])
        term = calls(self.records, S_GONE, "terminal")[0]
        self.assertEqual(term["provenance"], "recovered_stale_page")
        self.assertEqual(term["originating_instruction_text"], GONE_PROMPT)
        self.assertTrue(term["corroborated_by"], "the agent.log tool event should confirm the recovered call")
        write = calls(self.records, S_GONE, "write_file")[0]
        self.assertEqual((write["provenance"], write["tool_status"], write["attribution"]),
                         ("log_only", "error", "autonomous"))
        kinds = [r["content"] for r in self.records if r["artifact_type"] == "deletion_indicator"]
        self.assertTrue(any(S_GONE in k for k in kinds))
        self.assertTrue(any("AUTOINCREMENT" in k for k in kinds))

    def test_agent_initiated_turn(self):
        mem = calls(self.records, S_FORK, "memory")[0]
        self.assertEqual((mem["provenance"], mem["attribution"], mem["channel"]),
                         ("log_only", "autonomous", "fork:background_review"))
        instr = self.by_id[mem["originating_instruction_id"]]
        self.assertEqual(instr["extra"]["turn_origin"], "background_review")

    def test_history_corroborates_and_is_redacted_output(self):
        hist = [r for r in self.records if r["artifact_type"] == "prompt_history"]
        self.assertEqual(len(hist), 2)
        self.assertTrue(any("second line" in (h["content"] or "") for h in hist))
        with open(os.path.join(self.out, "records.jsonl"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", text)
        env = [r for r in self.records if r["artifact_type"] == "config" and r["extra"].get("kind") == ".env"]
        self.assertEqual(env[0]["extra"]["active"][0]["key"], "TELEGRAM_BOT_TOKEN")

    def test_output_readme_describes_the_run(self):
        with open(os.path.join(self.out, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn("not the evidence itself", readme)
        self.assertIn("/home/tester/.hermes", readme)
        self.assertIn("+08:00", readme)
        self.assertIn(f"| Records | {len(self.records)} |", readme)
        self.assertIn("Review these for prompt injection", readme)
        self.assertIn("`recovered_stale_page`", readme)
        self.assertNotIn("AAAAAAAAAAAAAAAAAAAA", readme)

    def test_session_links_to_its_system_prompt(self):
        session = next(r for r in self.records if r["artifact_type"] == "session" and r["session_id"] == S_INJECT)
        prompts = {r["extra"]["hash"]: r for r in self.records if r["extra"].get("setting") == "system_prompt"}
        self.assertEqual(prompts[session["extra"]["system_prompt_hash"]]["content"], SYSTEM_PROMPT)

    def test_maintenance_and_config(self):
        self.assertTrue(any(r["artifact_type"] == "maintenance" for r in self.records))
        cfg = [r for r in self.records if r["artifact_type"] == "config" and r["extra"].get("kind") == "config.yaml"]
        self.assertEqual(cfg[0]["extra"]["settings"]["model.base_url"], BASE_URL)

    def test_uac_archive_input(self):
        """The same evidence packed the way UAC packs it gives the same attribution."""
        archive = os.path.join(self.tmp.name, "uac-ubuntu-vm-linux-20261026130000.tar.gz")
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(os.path.join(self.base, "home"), arcname="[root]/home")
            for name, data in (("alibitrace/system/date.txt", b"Mon, 26 Oct 2026 21:00:00 +0800\n"),
                               ("alibitrace/system/hostname.txt", b"ubuntu-vm\n")):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        out = os.path.join(self.tmp.name, "out_uac")
        run(archive, out)
        records, summary = load(out)
        self.assertEqual(summary["input"]["kind"], "uac")
        self.assertEqual(summary["input"]["host"], "ubuntu-vm")
        self.assertEqual(summary["timezone"]["method"], "collected date -R")
        self.assertTrue(all(r["host"] == "ubuntu-vm" for r in records))
        term = calls(records, S_INJECT, "terminal")[0]
        self.assertEqual((term["attribution"], term["trigger_is_external_content"]), ("autonomous", True))
        self.assertTrue(term["source_file"].startswith("[root]/home/tester/.hermes/"))


class NoHermesTests(unittest.TestCase):
    def test_input_without_hermes_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = os.path.join(tmp, "evidence")
            os.makedirs(os.path.join(evidence, "home", "student"))
            summary = run(evidence, os.path.join(tmp, "out"))
        self.assertEqual(summary["records"], 0)
        self.assertTrue(any("no Hermes Agent home found" in w for w in summary["warnings"]))

    def test_mounted_image_swap_is_carved(self):
        """Dead-box: a mounted root's /swap.img is found and carved without being named."""
        with tempfile.TemporaryDirectory() as tmp:
            evidence = os.path.join(tmp, "evidence")
            build_hermes_home(evidence)
            with open(os.path.join(evidence, "swap.img"), "wb") as fh:
                fh.write(b"\x00" * 8192 + b"2026-10-26 15:59:59,000 INFO [20261026_235959_eeeeee] agent.tool_executor: "
                         b"tool terminal completed (0.10s, 5 chars)\n" + b"\x00" * 8192)
            summary = run(evidence, os.path.join(tmp, "out"))
            records, _ = load(os.path.join(tmp, "out"))
        self.assertEqual(len(summary["carving"]), 1)
        self.assertTrue(summary["carving"][0]["file"].endswith("/swap.img"))
        carved = [r for r in records if r["provenance"] == "carved_swap"]
        self.assertTrue(any(r["session_id"] == "20261026_235959_eeeeee" for r in carved))

    def test_missing_input_is_a_clear_error(self):
        from alibitrace.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(main(["parse", os.path.join(tmp, "nope"), "-o", os.path.join(tmp, "out")]), 2)


class OtherMachineTests(unittest.TestCase):
    """Nothing is tied to one machine's evidence: another user, a suffixed home with a profile,
    a host clock at UTC-5, another model and endpoint, and a copied home in an arbitrary folder."""

    HOMES = ["/home/alice/.hermes-work", "/home/alice/.hermes-work/profiles/research"]

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = os.path.join(cls.tmp.name, "fs")
        opts = dict(user="alice", tz_hours=-5, model="mistral:7b", base_url="http://10.20.30.40:8080/v1")
        build_hermes_home(cls.base, home_rel=".hermes-work", **opts)
        build_hermes_home(cls.base, home_rel=".hermes-work/profiles/research", **opts)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, records, summary):
        self.assertEqual(sorted(h["home"] for h in summary["hermes"]), self.HOMES)
        for h in summary["hermes"]:
            self.assertEqual(h["timezone"]["aligned_offset"], "-05:00")
            self.assertEqual((h["model"], h["endpoint"]), ("mistral:7b", "http://10.20.30.40:8080/v1"))
        # local log times, converted at UTC-5, line up with the database's UTC times
        ev = next(r for r in records if r["artifact_type"] == "log_event" and r["tool_name"] == "read_file")
        self.assertEqual(ev["timestamp_utc"], epoch_to_iso(T0 + 6))
        term = calls(records, S_INJECT, "terminal")
        self.assertEqual(len(term), 2)  # one per home
        for c in term:
            self.assertEqual((c["attribution"], c["trigger_is_external_content"]), ("autonomous", True))
            self.assertEqual(c["originating_instruction_text"], INSTRUCTION)

    def test_filesystem_input(self):
        out = os.path.join(self.tmp.name, "out_fs")
        run(self.base, out)
        self.check(*load(out))

    def test_copied_home_in_any_folder(self):
        copy = os.path.join(self.tmp.name, "any name", "my extract")
        shutil.copytree(os.path.join(self.base, "home", "alice", ".hermes-work"), copy)
        out = os.path.join(self.tmp.name, "out_copy")
        summary = run(copy, out)
        records, _ = load(out)
        self.assertEqual(summary["input"]["original_root"], "/home/alice/.hermes-work")
        self.check(records, summary)
        self.assertTrue(all(c["source_file"].startswith("my extract/")
                            for c in calls(records, S_INJECT, "terminal")))


if __name__ == "__main__":
    unittest.main()
