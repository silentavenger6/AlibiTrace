"""Comprehensive synthetic Windows tests for LM Studio parser adapter and KAPE targets."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "parser"))

from alibitrace.cli import main
from alibitrace.foundation import validate_output
from alibitrace.pipeline import run


class LMStudioTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.evidence = self.root / "evidence with spaces"
        self.out = self.root / "reports with spaces"

        # Standard user home
        self.user_home = self.evidence / "C/Users/Analyst"
        self.lmstudio_dir = self.user_home / ".lmstudio"
        self.conv_dir = self.lmstudio_dir / "conversations"
        self.presets_dir = self.lmstudio_dir / "config-presets"
        self.logs_dir = self.lmstudio_dir / "server-logs"
        self.models_dir = self.lmstudio_dir / "models"

        for d in (self.conv_dir, self.presets_dir, self.logs_dir, self.models_dir):
            d.mkdir(parents=True, exist_ok=True)

        # 1. Multi-version conversation with thinking models and secret
        self.sample_conv = {
            "name": "Investigation Notes",
            "createdAt": 1757985544937,
            "tokenCount": 142,
            "lastUsedModel": {
                "indexedModelIdentifier": "qwen2.5-coder-7b",
                "identifier": "qwen2.5-coder-7b",
            },
            "systemPrompt": "You are a DFIR assistant.",
            "messages": [
                {
                    "id": "msg-0",
                    "role": "user",
                    "currentlySelected": 0,
                    "versions": [
                        {
                            "type": "singleStep",
                            "role": "user",
                            "content": [
                                {
                                    "type": "text",
                                    "text": "Analyze script with Bearer synthetic-secret-token-1234567890",
                                }
                            ],
                        }
                    ],
                },
                {
                    "id": "msg-1",
                    "role": "assistant",
                    "currentlySelected": 1,
                    "versions": [
                        {
                            "type": "singleStep",
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "text",
                                    "text": "<think>\nPreliminary thought.\n</think>\nFirst generation that user regenerated.",
                                }
                            ],
                            "genInfo": {
                                "indexedModelIdentifier": "qwen2.5-coder-7b",
                                "tokenCount": 20,
                            },
                        },
                        {
                            "type": "multiStep",
                            "role": "assistant",
                            "steps": [
                                {
                                    "content": [
                                        {
                                            "type": "text",
                                            "text": "Second finalized response with analysis.",
                                        }
                                    ],
                                    "reasoning_content": "Detailed step reasoning.",
                                }
                            ],
                            "genInfo": {
                                "indexedModelIdentifier": "qwen2.5-coder-7b",
                                "tokenCount": 45,
                                "tokensPerSecond": 38.2,
                            },
                        },
                    ],
                },
            ],
        }
        (self.conv_dir / "chat1.conversation.json").write_text(
            json.dumps(self.sample_conv), encoding="utf-8"
        )

        # 2. Config preset
        self.sample_preset = {
            "name": "Forensics Preset",
            "systemPrompt": "Investigate all suspicious artifacts carefully.",
            "temperature": 0.2,
            "contextLength": 8192,
            "apiKey": "synthetic-preset-secret-67890",
        }
        (self.presets_dir / "forensics.json").write_text(
            json.dumps(self.sample_preset), encoding="utf-8"
        )

        # 3. Server log
        log_content = (
            "[2026-06-06 14:00:00.100] [INFO] Server started on port 1234\n"
            "[2026-06-06 14:00:05.200] [INFO] Model loaded: qwen2.5-coder-7b\n"
            "[2026-06-06 14:00:10.500] [INFO] POST /v1/chat/completions 200 OK\n"
        )
        (self.logs_dir / "server.log").write_text(log_content, encoding="utf-8")

        # 4. Model metadata + dummy weight file (to ensure weights are untouched)
        qwen_dir = self.models_dir / "qwen/qwen2.5-coder-7b"
        qwen_dir.mkdir(parents=True, exist_ok=True)
        (qwen_dir / "config.json").write_text(
            json.dumps({"architecture": "qwen2", "vocab_size": 152064}), encoding="utf-8"
        )
        # Weight file (must NOT be parsed as JSON or read)
        (qwen_dir / "qwen2.5-coder-7b.gguf").write_bytes(b"GGUF_MOCK_BINARY_WEIGHTS" * 100)

    def tearDown(self):
        self.tmp.cleanup()

    def parse(self, **kwargs):
        summary = run(
            str(self.evidence),
            str(self.out),
            input_format="kape",
            app="lmstudio",
            carve=False,
            **kwargs
        )
        records = [
            json.loads(line)
            for line in (self.out / "records.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        return records, summary

    def test_lmstudio_conversations_versions_and_reasoning(self):
        rows, summary = self.parse()
        self.assertEqual(summary["selected_applications"], ["lmstudio"])

        # Validate against shared record schema and manifest hashes
        validation = validate_output(str(self.out))
        self.assertTrue(validation["valid"], validation["errors"])

        # Check session record
        sessions = [r for r in rows if r["artifact_type"] == "session"]
        self.assertEqual(len(sessions), 1)
        sess = sessions[0]
        self.assertEqual(sess["app"], "lmstudio")
        self.assertEqual(sess["model"], "qwen2.5-coder-7b")
        self.assertEqual(sess["extra"]["title"], "Investigation Notes")

        # Check messages (user turn has 1 version; assistant turn has 2 versions -> 3 message records)
        messages = [r for r in rows if r["artifact_type"] == "message"]
        self.assertEqual(len(messages), 3)

        # Check user message
        user_msg = next(r for r in messages if r["role"] == "user")
        self.assertTrue(user_msg["extra"]["is_selected_version"])
        self.assertEqual(user_msg["extra"]["version_status"], "active")
        # Ensure secret was redacted
        self.assertNotIn("synthetic-secret-token-1234567890", user_msg["content"])
        self.assertIn("[REDACTED:bearer_token]", user_msg["content"])

        # Check assistant versions
        assistant_msgs = [r for r in messages if r["role"] == "assistant"]
        self.assertEqual(len(assistant_msgs), 2)

        # The superseded version (index 0)
        superseded = next(r for r in assistant_msgs if r["extra"]["version_index"] == 0)
        self.assertFalse(superseded["extra"]["is_selected_version"])
        self.assertEqual(superseded["extra"]["version_status"], "superseded_candidate")
        self.assertIn("First generation that user regenerated", superseded["content"])
        self.assertEqual(superseded["extra"]["reasoning_content"], "Preliminary thought.")

        # The active version (index 1)
        active = next(r for r in assistant_msgs if r["extra"]["version_index"] == 1)
        self.assertTrue(active["extra"]["is_selected_version"])
        self.assertEqual(active["extra"]["version_status"], "active")
        self.assertIn("Second finalized response with analysis", active["content"])
        self.assertIn("Detailed step reasoning", active["extra"]["reasoning_content"])

        # Attribution / candidate instruction linking
        for a_msg in assistant_msgs:
            self.assertEqual(a_msg["extra"]["candidate_instruction_id"], user_msg["record_id"])
            self.assertEqual(a_msg["extra"]["attribution_status"], "inferred_candidate")

    def test_presets_logs_and_model_metadata(self):
        rows, summary = self.parse()

        # Preset record
        presets = [r for r in rows if r["artifact_type"] == "config" and "Preset" in r["content"]]
        self.assertEqual(len(presets), 1)
        p = presets[0]
        self.assertEqual(p["extra"]["preset_name"], "Forensics Preset")
        self.assertNotIn("synthetic-preset-secret-67890", json.dumps(p["extra"]))

        # Server log records
        logs = [r for r in rows if r["artifact_type"] == "log_event"]
        self.assertEqual(len(logs), 3)
        self.assertTrue(all(l["provenance"] == "log_only" for l in logs))
        self.assertIn("Server started on port 1234", logs[0]["content"])

        # Model config record (and verify gguf was ignored)
        model_configs = [
            r for r in rows if r["artifact_type"] == "config" and "cached model metadata" in r["content"]
        ]
        self.assertEqual(len(model_configs), 1)
        self.assertEqual(model_configs[0]["extra"]["model_identifier"], "qwen2.5-coder-7b")

        manifest = json.loads((self.out / "evidence_manifest.json").read_text(encoding="utf-8"))
        manifest_files = [f["original_path"] for f in manifest["files"]]
        # Ensure .gguf weight file was NOT inventoried as a read source
        self.assertFalse(any(p.endswith(".gguf") for p in manifest_files))

    def test_home_pointer_redirection(self):
        # Create a custom root on D drive
        custom_root = self.evidence / "D/ExternalLMStudio"
        custom_conv = custom_root / "conversations"
        custom_conv.mkdir(parents=True, exist_ok=True)
        (custom_conv / "custom_chat.json").write_text(
            json.dumps({
                "name": "External Chat",
                "createdAt": 1757985500000,
                "messages": [
                    {"role": "user", "content": "External question"},
                    {"role": "assistant", "content": "External answer"},
                ],
            }),
            encoding="utf-8"
        )
        # Write .lmstudio-home-pointer in Analyst home
        (self.user_home / ".lmstudio-home-pointer").write_text(
            "D:\\ExternalLMStudio", encoding="utf-8"
        )

        rows, summary = self.parse()
        sessions = [r for r in rows if r["artifact_type"] == "session"]
        # Both standard chat and external chat discovered
        self.assertEqual(len(sessions), 2)
        titles = {s["extra"]["title"] for s in sessions}
        self.assertIn("External Chat", titles)
        self.assertIn("Investigation Notes", titles)

    def test_legacy_cache_folder_discovery(self):
        # Create legacy .cache/lm-studio directory
        legacy_dir = self.user_home / ".cache/lm-studio/conversations"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        (legacy_dir / "legacy_chat.json").write_text(
            json.dumps({
                "name": "Legacy Chat",
                "createdAt": 1757900000000,
                "messages": [
                    {"role": "user", "content": "Legacy question"},
                    {"role": "assistant", "content": "Legacy answer"},
                ],
            }),
            encoding="utf-8"
        )

        rows, summary = self.parse()
        titles = {r["extra"]["title"] for r in rows if r["artifact_type"] == "session"}
        self.assertIn("Legacy Chat", titles)

    def test_kape_definitions_syntax(self):
        import yaml
        kape_dir = REPO / "Windows Solution/kape"

        # Check target: conversations
        conv_target = kape_dir / "Targets/AlibiTrace_LMStudio_Conversations.tkape"
        self.assertTrue(conv_target.exists())
        conv_data = yaml.safe_load(conv_target.read_text(encoding="utf-8"))
        self.assertIn("Targets", conv_data)
        self.assertTrue(len(conv_data["Targets"]) >= 4)
        for t in conv_data["Targets"]:
            self.assertEqual(t["Category"], "Applications")
            self.assertTrue(t["Path"].startswith("C:\\Users\\%user%"))

        # Check target: runtime
        runtime_target = kape_dir / "Targets/AlibiTrace_LMStudio_Runtime.tkape"
        self.assertTrue(runtime_target.exists())
        rt_data = yaml.safe_load(runtime_target.read_text(encoding="utf-8"))
        self.assertIn("Targets", rt_data)
        self.assertTrue(len(rt_data["Targets"]) >= 4)
        for t in rt_data["Targets"]:
            self.assertEqual(t["Category"], "Applications")

        # Check module
        module = kape_dir / "Modules/AlibiTrace_LMStudio.mkape"
        self.assertTrue(module.exists())
        mod_data = yaml.safe_load(module.read_text(encoding="utf-8"))
        self.assertEqual(mod_data["Category"], "AlibiTrace")
        self.assertIn("--app lmstudio", mod_data["Processors"][0]["CommandLine"])

    def test_scan_cli_with_lmstudio(self):
        scan_out = self.root / "scan_out"
        code = main([
            "scan",
            str(self.evidence),
            "-o",
            str(scan_out),
            "--input-format",
            "kape",
            "--app",
            "lmstudio",
        ])
        self.assertEqual(code, 0)
        manifest = json.loads((scan_out / "evidence_manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(len(manifest["files"]) > 0)

    def test_malformed_json_warns_and_continues(self):
        # Create a malformed JSON file
        (self.conv_dir / "broken.json").write_text("{this is not valid json", encoding="utf-8")
        rows, summary = self.parse()
        self.assertTrue(any("cannot parse LM Studio conversation JSON" in w for w in summary["warnings"]))
        # Valid chat was still parsed
        self.assertTrue(any(r["artifact_type"] == "session" for r in rows))

    def test_multi_turn_candidate_instruction_linking(self):
        # 2 user turns and 2 assistant turns
        multi_turn = {
            "name": "Multi Turn Conversation",
            "createdAt": 1757986000000,
            "messages": [
                {"role": "user", "content": "Question 1"},
                {"role": "assistant", "content": "Answer 1"},
                {"role": "user", "content": "Question 2"},
                {"role": "assistant", "content": "Answer 2"},
            ],
        }
        (self.conv_dir / "multi_turn.json").write_text(json.dumps(multi_turn), encoding="utf-8")
        rows, summary = self.parse()

        mt_msgs = [r for r in rows if r["artifact_type"] == "message" and r["content"] in (
            "Question 1", "Answer 1", "Question 2", "Answer 2"
        )]
        self.assertEqual(len(mt_msgs), 4)
        q1 = next(r for r in mt_msgs if r["content"] == "Question 1")
        a1 = next(r for r in mt_msgs if r["content"] == "Answer 1")
        q2 = next(r for r in mt_msgs if r["content"] == "Question 2")
        a2 = next(r for r in mt_msgs if r["content"] == "Answer 2")

        self.assertEqual(a1["extra"]["candidate_instruction_id"], q1["record_id"])
        self.assertEqual(a2["extra"]["candidate_instruction_id"], q2["record_id"])

    def test_multi_conversation_array_format(self):
        array_conv = [
            {"name": "Array Chat A", "createdAt": 1757987000000, "messages": [{"role": "user", "content": "Hi A"}]},
            {"name": "Array Chat B", "createdAt": 1757987001000, "messages": [{"role": "user", "content": "Hi B"}]},
        ]
        (self.conv_dir / "array_chats.json").write_text(json.dumps(array_conv), encoding="utf-8")
        rows, summary = self.parse()
        titles = {r["extra"]["title"] for r in rows if r["artifact_type"] == "session"}
        self.assertIn("Array Chat A", titles)
        self.assertIn("Array Chat B", titles)

    def test_custom_lmstudio_home_cli(self):
        ext_home = self.evidence / "D/CustomLMStudio"
        ext_conv = ext_home / "conversations"
        ext_conv.mkdir(parents=True, exist_ok=True)
        (ext_conv / "custom.json").write_text(
            json.dumps({"name": "Custom Home Chat", "messages": [{"role": "user", "content": "Custom"}]}),
            encoding="utf-8"
        )
        custom_out = self.root / "custom_out"
        code = main([
            "parse",
            str(self.evidence),
            "-o",
            str(custom_out),
            "--input-format",
            "kape",
            "--app",
            "lmstudio",
            "--lmstudio-home",
            "D:/CustomLMStudio",
            "--no-carve",
        ])
        self.assertEqual(code, 0)
        records = [json.loads(l) for l in (custom_out / "records.jsonl").read_text(encoding="utf-8").splitlines()]
        titles = {r["extra"]["title"] for r in records if r["artifact_type"] == "session"}
        self.assertIn("Custom Home Chat", titles)


if __name__ == "__main__":
    unittest.main()

