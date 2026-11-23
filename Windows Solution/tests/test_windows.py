from contextlib import closing
import hashlib
import fnmatch
import json
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "parser"))
sys.path.insert(0, str(Path(__file__).parent / "fixtures"))
from build_windows_fixture import build
from alibitrace.cli import main
from alibitrace.foundation import validate_output
from alibitrace.inputs.kape import KapeSource
from alibitrace.output import _cell
from alibitrace.pipeline import run


class WindowsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.evidence = self.base / "collection with spaces"
        self.facts = build(self.evidence)
        self.out = self.base / "reports with spaces"

    def tearDown(self):
        self.tmp.cleanup()

    def parse(self, **kwargs):
        summary = run(str(self.evidence), str(self.out), input_format="kape", carve=False,
                      hermes_homes=["D:/AgentData"], **kwargs)
        rows = [json.loads(line) for line in (self.out / "records.jsonl").read_text(encoding="utf-8").splitlines()]
        return rows, summary

    def test_windows_discovery_parsing_provenance_and_native_links(self):
        rows, summary = self.parse()
        self.assertEqual(summary["input"]["os"], "windows")
        databases = [h for h in summary["hermes"] if h.get("messages_live")]
        self.assertEqual(len(databases), 3)
        self.assertEqual([h["messages_live"] for h in databases], [9] * 3)
        self.assertEqual(len([r for r in rows if r["artifact_type"] == "tool_call"]), 9)
        attribution = summary["attribution"]
        self.assertEqual((attribution["scope"], attribution["homes"]), ("per Hermes home", 3))
        self.assertEqual((attribution["tool_calls_user_requested"], attribution["tool_calls_autonomous"],
                          attribution["tool_calls_unattributed"]), (3, 3, 3))
        by_id = {r["record_id"]: r for r in rows}
        self.assertEqual(len(by_id), len(rows))
        for r in rows:
            self.assertEqual(r["os"], "windows")
            self.assertRegex(r["source_sha256"], r"^[a-f0-9]{64}$")
            # each user's actions are explained only by a prompt from the same database and session,
            # even though all three databases reuse the same session id
            instruction = r["originating_instruction_id"]
            if r["artifact_type"] == "tool_call" and instruction:
                prompt = by_id[instruction]
                self.assertEqual(prompt["source_original_path"], r["source_original_path"])
                self.assertEqual(prompt["session_id"], r["session_id"])
                self.assertEqual(prompt["role"], "user")
                self.assertIn(r["attribution"], ("user_requested", "autonomous"))
            if r["session_id"] == "orphan-session" and r["artifact_type"] == "tool_call":
                self.assertIsNone(instruction)
                self.assertEqual(r["attribution"], "unattributed")
        self.assertTrue(validate_output(str(self.out))["valid"])
        self.assertTrue(any(r["tool_status"] == "error" for r in rows))

    def test_sources_unchanged_and_logical_output_deterministic(self):
        self.parse()
        first = (self.out / "records.jsonl").read_bytes()
        self.parse()
        self.assertEqual(first, (self.out / "records.jsonl").read_bytes())
        for entry in self.facts["files"]:
            self.assertEqual(hashlib.sha256((self.evidence / entry["path"]).read_bytes()).hexdigest(), entry["sha256"])

    def test_case_insensitive_paths_and_traversal_rejection(self):
        src = KapeSource(str(self.evidence))
        self.assertIsNotNone(src.local_path(r"c:\users\ALICE\appdata\local\HERMES\state.db"))
        for bad in ("C:/../outside", "C:/Users/../../outside", "//server/share", "/etc/passwd", "C:/Users/file:stream"):
            self.assertIsNone(src.local_path(bad))

    def test_empty_collection_and_scan_cli(self):
        empty = self.base / "empty"
        empty.mkdir()
        result = run(str(empty), str(self.out), input_format="kape")
        self.assertEqual(result["records"], 0)
        self.assertTrue(validate_output(str(self.out))["valid"])
        self.assertEqual(main(["scan", str(self.evidence), "-o", str(self.base / "scan"), "--input-format", "kape"]), 0)
        self.assertEqual(main(["validate", str(self.base / "scan")]), 0)

    def test_overlap_rejected_before_logging_writes_to_evidence(self):
        forbidden = self.evidence / "output"
        self.assertEqual(main(["parse", str(self.evidence), "-o", str(forbidden)]), 2)
        self.assertFalse(forbidden.exists())

    def test_corrupt_database_does_not_stop_other_users(self):
        bad = self.evidence / self.facts["homes"][0] / "state.db"
        bad.write_bytes(b"not sqlite")
        for suffix in ("-wal", "-shm"):
            bad.with_name(bad.name + suffix).unlink(missing_ok=True)
        rows, summary = self.parse()
        self.assertTrue(summary["warnings"])
        self.assertEqual(len([r for r in rows if r["artifact_type"] == "tool_call"]), 6)

    def test_validator_rejects_modified_record_hash(self):
        self.parse()
        lines = (self.out / "records.jsonl").read_text(encoding="utf-8").splitlines()
        data = json.loads(lines[0])
        data["source_sha256"] = "0" * 64
        lines[0] = json.dumps(data)
        (self.out / "records.jsonl").write_text("\n".join(lines), encoding="utf-8")
        self.assertFalse(validate_output(str(self.out))["valid"])

    def test_csv_formula_escaping_preserves_json_values(self):
        for value in ("=1+1", " @cmd", "+cmd", "-cmd", "\tcmd"):
            self.assertTrue(_cell(value).startswith("'"))
        self.assertEqual(_cell("ordinary text"), "ordinary text")

    def test_kape_yaml_and_default_fixture_collection_scope(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("install Windows Solution/requirements-dev.txt for YAML checks")
        solution = REPO / "Windows Solution"
        target = yaml.safe_load((solution / "kape/Targets/AlibiTrace_Hermes.tkape").read_text())
        module = yaml.safe_load((solution / "kape/Modules/AlibiTrace.mkape").read_text())
        uuid.UUID(target["Id"])
        uuid.UUID(module["Id"])
        self.assertTrue(target["RecreateDirectories"])
        for entry in target["Targets"]:
            self.assertTrue({"Name", "Category", "Path", "Recursive", "FileMask"} <= set(entry))
        processor = module["Processors"][0]
        self.assertIn('parse %sourceDirectory% --out %destinationDirectory%', processor["CommandLine"])
        self.assertNotIn('"%sourceDirectory%"', processor["CommandLine"])
        self.assertNotIn('"%destinationDirectory%"', processor["CommandLine"])
        self.assertIn("--input-format kape", processor["CommandLine"])
        for fact in self.facts["files"]:
            if not fact["path"].startswith("C/"):
                continue  # custom paths need a separate acquisition target
            parts = fact["path"].split("/")[1:]
            matched = False
            for entry in target["Targets"]:
                pattern = entry["Path"][3:].replace("\\", "/").replace("%user%", "*").strip("/").split("/")
                if len(parts) < len(pattern) + 1:
                    continue
                if not entry["Recursive"] and len(parts) != len(pattern) + 1:
                    continue
                if all(fnmatch.fnmatchcase(p.casefold(), pat.casefold()) for p, pat in zip(parts, pattern)):
                    matched = fnmatch.fnmatchcase(parts[-1], entry["FileMask"])
                    if matched:
                        break
            self.assertTrue(matched, fact["path"])

    def test_unknown_schema_is_reported_and_incompatible_layout_is_skipped(self):
        import sqlite3
        home = self.evidence / self.facts["homes"][0]
        for name in ("state.db", "state.db-wal", "state.db-shm"):
            (home / name).unlink(missing_ok=True)
        with closing(sqlite3.connect(home / "state.db")) as conn:
            conn.executescript("CREATE TABLE schema_version(version); INSERT INTO schema_version VALUES(999); "
                               "CREATE TABLE sessions(id); CREATE TABLE messages(id);")
        rows, summary = self.parse()
        self.assertTrue(summary["hermes"][0]["unsupported_schema"])
        self.assertTrue(any("untested Hermes schema version 999" in w for w in summary["warnings"]))
        self.assertTrue(any("unsupported sessions layout" in w for w in summary["warnings"]))
        self.assertEqual(len([r for r in rows if r["artifact_type"] == "tool_call"]), 6)

    def test_second_turn_uses_its_own_candidate_instruction(self):
        import sqlite3
        path = self.evidence / "D/AgentData/state.db"
        with closing(sqlite3.connect(path)) as conn:
            conn.execute("INSERT INTO messages(session_id,role,content,timestamp) VALUES(?,?,?,?)",
                         ("shared-session-id", "user", "Second instruction", 1793000030.0))
            conn.execute("INSERT INTO messages(session_id,role,tool_calls,timestamp) VALUES(?,?,?,?)",
                         ("shared-session-id", "assistant", json.dumps([{"id": "second-turn", "type": "function",
                           "function": {"name": "terminal", "arguments": "{}"}}]), 1793000031.0))
            conn.commit()
        rows, _ = self.parse()
        prompt = next(r for r in rows if r["content"] == "Second instruction")
        action = next(r for r in rows if r["tool_call_id"] == "second-turn")
        self.assertEqual(action["originating_instruction_id"], prompt["record_id"])
        self.assertEqual(action["attribution"], "user_requested")

    def test_duplicate_native_call_ids_are_ambiguous(self):
        from alibitrace.schema import Record, assign_ids
        from alibitrace.attribution_conservative import attribute_conservative
        rows = [Record(app="hermes", artifact_type=kind, session_id="same", tool_call_id="duplicate",
                       sequence=index, source_original_path="C:/test/state.db")
                for index, kind in enumerate(("tool_call", "tool_call", "tool_result"))]
        assign_ids(rows)
        attribute_conservative(rows)
        self.assertEqual(rows[-1].extra["attribution_status"], "ambiguous")
        self.assertIsNone(rows[-1].proximate_trigger_id)

    def test_validator_handles_non_object_records(self):
        self.out.mkdir()
        (self.out / "records.jsonl").write_text("[]\n", encoding="utf-8")
        result = validate_output(str(self.out))
        self.assertFalse(result["valid"])
        self.assertTrue(any("record must be an object" in error for error in result["errors"]))


if __name__ == "__main__":
    unittest.main()
