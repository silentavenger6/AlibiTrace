"""Model identification: what a custom model name really is."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace.models import identify_models, norm_name  # noqa: E402
from alibitrace.schema import Record, assign_ids  # noqa: E402

QWEN = "a8cc1361f3145dc01f6d77c6c82c9116b9ffe3c97b34716fe20418455876c40e"
GEMMA = "cd20f2b3f2e30239023189c04e65754b0cc7c38959665ac727461ee470df16cf"
BLOBS = "C:\\Users\\User\\.ollama\\models\\blobs\\sha256-"
LOG = "C:/Users/User/AppData/Local/Ollama/server.log"


def manifest(name, digest, system=False):
    deps = [{"digest_reported": "sha256:" + digest, "media_type": "application/vnd.ollama.image.model", "size": 9276184896},
            {"digest_reported": "sha256:" + "1" * 64, "media_type": "application/vnd.ollama.image.params"}]
    if system:
        deps.append({"digest_reported": "sha256:" + "2" * 64, "media_type": "application/vnd.ollama.image.system"})
    return Record(app="ollama", artifact_type="config", model=name, source_original_path=f"manifests/{name}",
                  extra={"kind": "model_inventory", "dependencies": deps})


def log_lines(digest, offset, when, arch, name, size, quant, params):
    lines = [
        (f'time={when} level=INFO source=llama_server.go:1088 msg="loading model via llama-server" model={BLOBS}{digest}', when),
        (f"llama_model_loader: loaded meta data with 27 key-value pairs and 443 tensors from {BLOBS}{digest} (version GGUF V3)", None),
        (f"llama_model_loader: - kv   0:                       general.architecture str              = {arch}", None),
        (f"llama_model_loader: - kv   2:                               general.name str              = {name}", None),
        (f"llama_model_loader: - kv   4:                         general.size_label str              = {size}", None),
        (f"print_info: file type   = {quant}", None),
        (f"print_info: model params          = {params}", None),
    ]
    return [Record(app="ollama", artifact_type="log_event", content=text, source_original_path=LOG,
                   source_offset=offset + i, timestamp_utc=ts) for i, (text, ts) in enumerate(lines)]


class ModelTests(unittest.TestCase):
    def test_names_are_normalised(self):
        self.assertEqual(norm_name("registry.ollama.ai/library/qwen3:14b"), "qwen3:14b")
        self.assertEqual(norm_name("EvilAlibi"), "evilalibi:latest")
        self.assertIsNone(norm_name(BLOBS + QWEN))

    def test_custom_model_is_identified_through_shared_weights_and_load_metadata(self):
        use = Record(app="hermes", artifact_type="message", role="assistant", model="EvilAlibi:latest", session_id="s1",
                     timestamp_utc="2026-11-01T09:00:00Z")
        gemma_use = Record(app="hermes", artifact_type="message", role="assistant", model="labmodel:latest", session_id="s2",
                           timestamp_utc="2026-10-25T10:13:00Z")
        records = [manifest("ollama.com/library/EvilAlibi:latest", QWEN, system=True),
                   manifest("registry.ollama.ai/library/qwen3:14b", QWEN),
                   *log_lines(QWEN, 0, "2026-11-01T08:59:00Z", "qwen3", "Qwen3 14B", "14B", "Q4_K - Medium", "14.77 B"),
                   *log_lines(GEMMA, 100, "2026-10-25T10:12:22Z", "gemma4", "Source", "31B", "Q4_K - Medium", "30.70 B"),
                   use, gemma_use]
        assign_ids(records)
        models = {m["name"]: m for m in identify_models(records)}

        evil = models["evilalibi:latest"]
        self.assertEqual((evil["identified_as"], evil["base_model"], evil["custom"], evil["basis"]),
                         ("Qwen3 14B (Q4_K_M)", "qwen3:14b", True, "manifest"))
        self.assertEqual(evil["display_name"], "EvilAlibi:latest")
        self.assertTrue(evil["system_prompt"])
        self.assertEqual(use.extra["model_identified_as"], "Qwen3 14B (Q4_K_M)")
        self.assertEqual(use.extra["model_base"], "qwen3:14b")

        base = models["qwen3:14b"]
        self.assertEqual((base["base_model"], base["custom"]), (None, False))

        # no manifest for labmodel: the weights Ollama loaded just before it was used, and their metadata
        lab = models["labmodel:latest"]
        self.assertEqual((lab["identified_as"], lab["basis"], lab["weights_sha256"]), ("Gemma4 31B (Q4_K_M)", "time", GEMMA))
        self.assertIn("inferred by time", lab["evidence"][0])


if __name__ == "__main__":
    unittest.main()
