from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "parser"))
sys.path.insert(0, str(Path(__file__).parent / "fixtures/ollama"))
from build_fixture import build, MODEL
from alibitrace.cli import main
from alibitrace.foundation import validate_output
from alibitrace.inputs.kape import KapeSource
from alibitrace.pipeline import run


class OllamaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        # resolve() so comparisons against resolved paths hold when TEMP is an 8.3 short path
        self.root = Path(self.tmp.name).resolve()
        self.evidence = self.root / "evidence with spaces"
        self.facts = build(self.evidence)
        self.out = self.root / "reports"

    def tearDown(self):
        self.tmp.cleanup()

    def parse(self, **kwargs):
        summary = run(str(self.evidence), str(self.out), input_format="kape", app="ollama", carve=False,
                      ollama_model_roots=["D:/OllamaModels"], **kwargs)
        rows = [json.loads(line) for line in (self.out / "records.jsonl").read_text(encoding="utf-8").splitlines()]
        return rows, summary

    def test_intact_conversations_native_links_and_user_isolation(self):
        rows, summary = self.parse()
        intact = [r for r in rows if r["provenance"] == "intact"]
        self.assertEqual(sum(r["artifact_type"] == "message" for r in intact), self.facts["live_messages"])
        self.assertEqual(sum(r["artifact_type"] == "session" for r in intact), self.facts["live_chats"])
        calls = [r for r in intact if r["artifact_type"] == "tool_call"]
        self.assertEqual(len(calls), 2)
        by_id = {r["record_id"]: r for r in rows}
        self.assertEqual(len(rows), len(by_id))
        for call in calls:
            parent = by_id[call["extra"]["parent_message_record_id"]]
            candidate = by_id[call["extra"]["candidate_instruction_id"]]
            self.assertEqual(call["source_original_path"], parent["source_original_path"])
            self.assertEqual(call["source_original_path"], candidate["source_original_path"])
            self.assertIsNone(call["tool_call_id"])
            self.assertIsNone(call["originating_instruction_id"])
            self.assertEqual(call["attribution"], "unattributed")
        self.assertTrue(any(r["extra"].get("thinking") == "Stored thinking field" for r in rows))
        self.assertEqual(summary["selected_applications"], ["ollama"])
        self.assertTrue(validate_output(str(self.out))["valid"])

    def test_recovery_has_physical_provenance_and_no_confident_ancestry(self):
        rows, summary = self.parse()
        recovered = [r for r in rows if r["content"] == self.facts["deleted_canary"]]
        self.assertTrue(recovered)
        for r in recovered:
            self.assertNotEqual(r["provenance"], "intact")
            self.assertIsNotNone(r["sqlite_page"])
            self.assertIsNotNone(r["source_offset"])
            self.assertIsNone(r["originating_instruction_id"])
            self.assertIn("historical candidate", r["extra"]["recovery"]["interpretation"])
        self.assertTrue(any(s.get("recovery") for s in summary["ollama"]))

    def test_recovery_disabled_keeps_committed_wal_records(self):
        rows, _ = self.parse(recover=False)
        self.assertFalse(any(r["provenance"].startswith("recovered") for r in rows))
        self.assertEqual(sum(r["artifact_type"] == "message" for r in rows), 12)

    def test_cli_history_is_input_only_and_configs_redact_secrets(self):
        rows, _ = self.parse()
        history = [r for r in rows if r["artifact_type"] == "prompt_history"]
        self.assertEqual(len(history), 3)
        self.assertEqual([r["source_offset"] for r in history], [0, 19, 28])
        for row in history:
            self.assertIsNone(row["timestamp_utc"])
            self.assertIsNone(row["session_id"])
            self.assertIsNone(row["model"])
        self.assertNotIn("plain-fixture-secret", (self.out / "records.jsonl").read_text())
        self.assertIn("'=CSV_FORMULA_INPUT", (self.out / "timeline.csv").read_text(encoding="utf-8-sig"))

    def test_model_metadata_verified_weights_never_read_and_missing_metadata_reported(self):
        weight_name = self.facts["weight_digest"].replace(":", "-")
        original_open = KapeSource.open
        def guard(source, original):
            if original.endswith(weight_name):
                raise AssertionError("parser attempted to read weights")
            return original_open(source, original)
        with patch.object(KapeSource, "open", guard):
            rows, summary = self.parse()
        models = [r for r in rows if r["extra"].get("kind") == "model_inventory"]
        self.assertGreaterEqual(len(models), 2)
        self.assertTrue(all(not r["extra"]["model_use_established"] for r in models))
        self.assertTrue(any(r["extra"].get("sha256_verified") for r in rows))
        self.assertTrue(summary["ollama_metadata_requests"])
        manifest = json.loads((self.out / "evidence_manifest.json").read_text())
        self.assertFalse(any(weight_name in f["original_path"] for f in manifest["files"]))

    def test_sources_unchanged_and_repeated_output_identical(self):
        self.parse()
        first = (self.out / "records.jsonl").read_bytes()
        self.parse()
        self.assertEqual(first, (self.out / "records.jsonl").read_bytes())
        for f in self.facts["files"]:
            self.assertEqual(hashlib.sha256((self.evidence / f["path"]).read_bytes()).hexdigest(), f["sha256"])

    def test_attachment_export_has_safe_generated_name_and_hash(self):
        rows, _ = self.parse(extract_attachments=True)
        attachments = [r for r in rows if r["extra"].get("kind") == "attachment"]
        self.assertEqual(len(attachments), 2)
        for record in attachments:
            path = (self.out / record["extra"]["export_relative_path"]).resolve()
            self.assertIn(self.out, path.parents)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), record["extra"]["attachment_sha256"])
        self.assertFalse((self.root / "outside.txt").exists())

    def test_logs_preserve_unknown_lines_and_do_not_invent_request_content(self):
        rows, _ = self.parse()
        access = next(r for r in rows if r["extra"].get("kind") == "http_access")
        self.assertIsNone(access["timestamp_utc"])
        self.assertEqual(access["extra"]["endpoint"], "/api/chat")
        self.assertFalse(access["extra"]["request_body_retained"])
        self.assertTrue(any(r["extra"].get("kind") == "unrecognized_log" for r in rows))
        rows, _ = self.parse(tz="+08:00")
        access = next(r for r in rows if r["extra"].get("kind") == "http_access")
        self.assertEqual(access["timestamp_utc"], "2026-10-23T04:00:02.000000Z")

    def test_corrupt_store_and_bad_manifest_are_isolated(self):
        home = self.evidence / "C/Users/Alice/AppData/Local/Ollama"
        (home / "db.sqlite").write_bytes(b"not sqlite")
        for suffix in ("-wal", "-shm"):
            (home / ("db.sqlite" + suffix)).unlink(missing_ok=True)
        bad = self.evidence / "D/OllamaModels/manifests/registry.ollama.ai/library/bad/latest"
        bad.parent.mkdir(parents=True)
        bad.write_text('{"bad":')
        rows, summary = self.parse()
        self.assertEqual(sum(r["artifact_type"] == "message" and r["provenance"] == "intact" for r in rows), 6)
        self.assertTrue(any("manifest skipped" in w for w in summary["warnings"]))

    def test_unknown_schema_warns_and_skips_recovery(self):
        home = self.evidence / "C/Users/Bob/AppData/Local/Ollama/db.sqlite"
        with closing(sqlite3.connect(home)) as conn:
            conn.execute("UPDATE settings SET schema_version=999")
            conn.commit()
        rows, summary = self.parse()
        self.assertTrue(any("untested Ollama schema 999" in w for w in summary["warnings"]))
        self.assertEqual(sum(r["artifact_type"] == "message" and r["provenance"] == "intact" for r in rows), 12)

    def test_application_selection_and_scan_cli(self):
        self.assertEqual(main(["scan", str(self.evidence), "-o", str(self.out), "--app", "ollama",
                               "--input-format", "kape", "--ollama-models", "D:/OllamaModels"]), 0)
        self.assertEqual((self.out / "records.jsonl").read_text(), "")
        manifest = json.loads((self.out / "evidence_manifest.json").read_text())
        self.assertTrue(manifest["files"])
        self.assertEqual(set(manifest["applications"]), {"ollama"})

    def test_runtime_correlation_keeps_concurrent_prompt_candidates_ambiguous(self):
        rows, summary = self.parse()
        groups = [json.loads(line) for line in (self.out / "correlations.jsonl").read_text().splitlines()]
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["status"], "ambiguous")
        self.assertEqual(groups[0]["candidate_count"], 2)
        by_id = {r["record_id"]: r for r in rows}
        for rid in groups[0]["candidate_record_ids"]:
            self.assertIn("/Alice/", by_id[rid]["source_original_path"])
        self.assertFalse(groups[0]["confirmed"])
        self.assertEqual(summary["correlation"]["confirmed_links"], 0)

    def test_manifest_digest_mismatch_and_path_traversal_are_diagnosed(self):
        models = self.evidence / "D/OllamaModels"
        template = {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                    "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                               "digest": "sha256:" + "b" * 64}, "layers": []}
        bad_blob = models / ("blobs/sha256-" + "b" * 64)
        bad_blob.write_bytes(b"wrong bytes")
        path = models / "manifests/registry.ollama.ai/library/fixture-model/tiny"
        path.write_text(json.dumps(template))
        template["config"]["digest"] = "../../secret"
        other = path.with_name("malicious")
        other.write_text(json.dumps(template))
        _, summary = self.parse()
        self.assertTrue(any("SHA-256 mismatch" in w for w in summary["warnings"]))
        self.assertTrue(any("invalid manifest digest" in w for w in summary["warnings"]))

    def test_safe_collected_link_resolution_and_escape_rejection(self):
        from alibitrace.apps.ollama_runtime import Models
        from alibitrace.context import ParseContext
        from build_fixture import write_blob
        models_root = self.evidence / "D/OllamaModels"
        value = {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                 "config": {"digest": "sha256:" + "0" * 64,
                            "mediaType": "application/vnd.docker.container.image.v1+json"}, "layers": []}
        digest = write_blob(models_root, value)
        source = KapeSource(str(self.evidence))
        ctx = ParseContext(source=source, workspace=str(self.root / "work"))
        records = []
        parser = Models(ctx, "D:/OllamaModels", records)
        named = "D:/OllamaModels/manifests-v2/ollama.com/library/linked/latest"
        link = {"named_path": named, "stored_target": "../../../../blobs/" + digest.replace(":", "-")}
        with patch.object(source, "link_metadata", return_value=link):
            parser.linked_manifest(named)
        inventory = next(r for r in records if r.extra.get("kind") == "model_inventory")
        self.assertEqual(inventory.extra["named_manifest_path"], named)
        self.assertTrue(inventory.source_original_path.startswith("D:/OllamaModels/blobs/"))
        link["stored_target"] = "C:/Users/Alice/secret.txt"
        with patch.object(source, "link_metadata", return_value=link):
            with self.assertRaisesRegex(ValueError, "escapes"):
                parser.linked_manifest(named)

    def test_checkpoint_secure_delete_and_vacuum_negative_recovery_control(self):
        home = self.evidence / "C/Users/Alice/AppData/Local/Ollama/db.sqlite"
        with closing(sqlite3.connect(home, isolation_level=None)) as conn:
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("VACUUM")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        rows, _ = self.parse()
        self.assertFalse(any(r["content"] == self.facts["deleted_canary"] for r in rows))

    def test_attachment_limit_and_unknown_log_do_not_stop_parsing(self):
        with patch("alibitrace.apps.ollama_desktop.MAX_ATTACHMENT", 4):
            rows, summary = self.parse(extract_attachments=True)
        attachments = [r for r in rows if r["extra"].get("kind") == "attachment"]
        self.assertEqual(len(attachments), 2)
        self.assertTrue(all(r["extra"]["export_relative_path"] is None for r in attachments))
        self.assertTrue(any("attachment" in warning and "limit" in warning for warning in summary["warnings"]))

    def test_kape_definitions_and_scoped_metadata_target_generation(self):
        import importlib.util
        import uuid
        try:
            import yaml
        except ImportError:
            self.skipTest("install Windows Solution/requirements-dev.txt for YAML checks")
        solution = REPO / "Windows Solution"
        for relative in ("kape/Targets/AlibiTrace_Ollama_Desktop.tkape", "kape/Targets/AlibiTrace_Ollama_Runtime.tkape",
                         "kape/Modules/AlibiTrace_Ollama.mkape"):
            doc = yaml.safe_load((solution / relative).read_text())
            uuid.UUID(doc["Id"])
            if "Targets" in doc:
                self.assertTrue(doc["RecreateDirectories"])
                self.assertFalse(any("blobs" in target["Path"] for target in doc["Targets"]))
            else:
                self.assertIn("--app ollama", doc["Processors"][0]["CommandLine"])
                self.assertIn('parse %sourceDirectory% --out %destinationDirectory%', doc["Processors"][0]["CommandLine"])
        module_spec = importlib.util.spec_from_file_location("metadata_target", solution / "scripts/build_ollama_metadata_target.py")
        target_module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(target_module)
        self.parse()
        output = self.root / "metadata.tkape"
        self.assertEqual(target_module.build(self.out / "metadata_requests.json", output), 1)
        doc = yaml.safe_load(output.read_text())
        self.assertEqual(doc["Targets"][0]["MaxSize"], 2 * 1024 * 1024)
        self.assertNotIn("*", doc["Targets"][0]["FileMask"])
        malicious = self.root / "bad-requests.json"
        malicious.write_text(json.dumps([{"original_path": "D:/../secret/blobs/sha256-" + "a" * 64}]))
        with self.assertRaises(ValueError):
            target_module.build(malicious, self.root / "bad.tkape")

    def test_all_mode_preserves_both_adapters(self):
        import shutil
        sys.path.insert(0, str(Path(__file__).parent / "fixtures"))
        from build_windows_fixture import build as build_hermes
        hermes = self.root / "hermes-fixture"
        build_hermes(hermes)
        shutil.copytree(hermes / "C", self.evidence / "C", dirs_exist_ok=True)
        summary = run(str(self.evidence), str(self.out), app="all", input_format="kape", carve=False,
                      ollama_model_roots=["D:/OllamaModels"])
        rows = [json.loads(line) for line in (self.out / "records.jsonl").read_text().splitlines()]
        self.assertEqual({r["app"] for r in rows}, {"hermes", "ollama"})
        self.assertEqual(set(summary["selected_applications"]), {"hermes", "ollama", "openclaw", "lmstudio", "generic"})
        self.assertTrue(validate_output(str(self.out))["valid"])

    def test_synthetic_ground_truth_scores_deleted_and_superseded_separately(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("ollama_scorer", REPO / "Windows Solution/scripts/evaluate_ollama_fixture.py")
        scorer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(scorer)
        self.parse()
        result = scorer.evaluate(self.evidence / "ground_truth.json", self.out / "records.jsonl")
        for group, expected in (("intact", 20), ("recovery", 2), ("superseded_history", 1)):
            self.assertEqual(result[group]["expected"], expected)
            self.assertEqual(result[group]["precision"], 1)
            self.assertEqual(result[group]["recall"], 1)

    def test_parser_does_not_execute_recorded_commands_or_contact_services(self):
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process execution")), \
             patch("os.system", side_effect=AssertionError("unexpected shell execution")), \
             patch("urllib.request.urlopen", side_effect=AssertionError("unexpected network request")):
            rows, _ = self.parse()
        self.assertTrue(any(r["tool_args"] == '{"command":"echo fixture"}' for r in rows))

    def test_exported_attachment_tampering_fails_report_validation(self):
        rows, _ = self.parse(extract_attachments=True)
        attachment = next(r for r in rows if r["extra"].get("export_relative_path"))
        (self.out / attachment["extra"]["export_relative_path"]).write_bytes(b"tampered")
        result = validate_output(str(self.out))
        self.assertFalse(result["valid"])
        self.assertTrue(any("attachment hash mismatch" in error for error in result["errors"]))

    def test_reused_workspace_does_not_replay_stale_sidecars(self):
        from alibitrace.apps.ollama import store_key
        workspace = self.root / "retained workspace"
        self.parse(workspace=str(workspace))
        source = self.evidence / "C/Users/Alice/AppData/Local/Ollama/db.sqlite"
        stale = source.with_name("db.sqlite-wal").read_bytes()
        copy = workspace / "ollama" / store_key("C:/Users/Alice/AppData/Local/Ollama/db.sqlite") / "db.sqlite"
        copy.with_name("db.sqlite-wal").write_bytes(stale)
        with closing(sqlite3.connect(source, isolation_level=None)) as conn:
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("VACUUM")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        rows, _ = self.parse(workspace=str(workspace))
        self.assertFalse(any(r["content"] == self.facts["deleted_canary"] for r in rows))

    def test_attachment_destination_hard_link_does_not_modify_source(self):
        from alibitrace.apps.ollama import store_key
        source = self.evidence / "C/Users/Alice/AppData/Local/Ollama/db.sqlite"
        before = hashlib.sha256(source.read_bytes()).hexdigest()
        digest = hashlib.sha256(b"synthetic attachment").hexdigest()
        directory = self.out / "attachments"
        directory.mkdir(parents=True)
        destination = directory / (store_key("C:/Users/Alice/AppData/Local/Ollama/db.sqlite") + "-1-" + digest[:12] + ".bin")
        destination.hardlink_to(source)
        _, summary = self.parse(extract_attachments=True)
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)
        self.assertTrue(any("hard-linked attachment" in warning for warning in summary["warnings"]))


if __name__ == "__main__":
    unittest.main()
