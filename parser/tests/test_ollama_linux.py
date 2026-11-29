"""Ollama on Linux from a UAC collection: the service store (/usr/share/ollama/.ollama) is found
without --ollama-home, and the server journal exported by alibitrace/agents.yaml becomes
timestamped Ollama log records."""

import gzip
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace.pipeline import run  # noqa: E402

WEIGHTS = "a" * 64
T0 = 1792661653_721964  # 2026-10-22T09:34:13.721964Z, journal microseconds


def journal_entry(message, offset_us, unit="ollama.service"):
    return {"__REALTIME_TIMESTAMP": str(T0 + offset_us), "_SYSTEMD_UNIT": unit, "_PID": "4409",
            "_UID": "999", "_COMM": "ollama", "_BOOT_ID": "b" * 32, "MESSAGE": message}


JOURNAL = [
    journal_entry('time=2026-10-22T17:34:12.000+08:00 level=INFO source=routes.go:1 '
                  'msg="Listening on 127.0.0.1:11434 (version 0.40.8)"', -1_721_964),
    journal_entry('[GIN] 2026/10/22 - 17:34:13 | 200 |      47.223µs |       127.0.0.1 | POST     "/api/chat"', 0),
    # journalctl -o json writes non-UTF-8 messages as byte arrays
    journal_entry(list(b'[GIN] 2026/10/22 - 17:34:14 | 404 |   1.2ms |       127.0.0.1 | GET      "/api/show"'), 1_000_000),
    journal_entry(f"llama_model_loader: loaded meta data with 27 key-value pairs and 443 tensors from "
                  f"/usr/share/ollama/.ollama/models/blobs/sha256-{WEIGHTS} (version GGUF V3 (latest))", 2_000_000),
    journal_entry("llama_model_loader: - kv   0:                       general.architecture str              = qwen3",
                  2_000_100),
    journal_entry("print_info: file type   = Q4_K - Medium", 2_000_200),
    # llama-server internals: counted, not emitted
    journal_entry("slot launch_slot_: id  0 | task -1 | sampler chain: logits -> penalties", 3_000_000),
    journal_entry("srv  update_slots: all slots are idle", 3_000_100),
]


def add_bytes(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def build_archive(path):
    manifest = {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
                           "digest": "sha256:" + "c" * 64, "size": 10},
                "layers": [{"mediaType": "application/vnd.ollama.image.model",
                            "digest": "sha256:" + WEIGHTS, "size": 9_000_000_000}]}
    journal = gzip.compress("".join(json.dumps(e) + "\n" for e in JOURNAL).encode("utf-8"))
    with tarfile.open(path, "w:gz") as tar:
        add_bytes(tar, "[root]/home/tester/.ollama/history", b"hello\nwhat is 2+2\n")
        add_bytes(tar, "[root]/usr/share/ollama/.ollama/models/manifests/registry.ollama.ai/library/qwen3/14b",
                  json.dumps(manifest).encode())
        add_bytes(tar, "alibitrace/ollama/journal_ollama.json.gz", journal)
        add_bytes(tar, "alibitrace/system/date.txt", b"Thu, 22 Oct 2026 17:40:00 +0800\n")
        add_bytes(tar, "alibitrace/system/hostname.txt", b"ubuntu-vm\n")


class OllamaLinuxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        archive = os.path.join(cls.tmp.name, "uac-ubuntu-vm-linux-20261022174000.tar.gz")
        build_archive(archive)
        out = os.path.join(cls.tmp.name, "out")
        run(archive, out, app="ollama", carve=False, system_logs=False)
        with open(os.path.join(out, "records.jsonl"), encoding="utf-8") as fh:
            cls.records = [json.loads(line) for line in fh]
        with open(os.path.join(out, "summary.json"), encoding="utf-8") as fh:
            cls.summary = json.load(fh)
        cls.journal = [r for r in cls.records if r["source_file"] == "alibitrace/ollama/journal_ollama.json.gz"]

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_service_store_found_without_option(self):
        inventory = [r for r in self.records if r["extra"].get("kind") == "model_inventory"]
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory[0]["model"], "registry.ollama.ai/library/qwen3:14b")
        self.assertTrue(inventory[0]["source_original_path"].startswith("/usr/share/ollama/.ollama/models/"))
        self.assertIn("/usr/share/ollama/.ollama", [s["root"] for s in self.summary["ollama"]])

    def test_user_history_still_parsed(self):
        prompts = [r["content"] for r in self.records if r["artifact_type"] == "prompt_history"]
        self.assertEqual(prompts, ["hello", "what is 2+2"])

    def test_journal_requests_are_timestamped_records(self):
        requests = [r for r in self.journal if r["extra"]["kind"] == "http_access"]
        self.assertEqual([(r["extra"]["http_method"], r["extra"]["endpoint"], r["extra"]["status_code"])
                          for r in requests], [("POST", "/api/chat", 200), ("GET", "/api/show", 404)])
        first = requests[0]
        self.assertEqual(first["app"], "ollama")
        self.assertEqual(first["artifact_type"], "log_event")
        self.assertEqual(first["timestamp_utc"], "2026-10-22T09:34:13.721964Z")
        self.assertEqual(first["timestamp_origin"], "journal __REALTIME_TIMESTAMP")
        self.assertEqual(first["extra"]["timestamp_original"], "2026/10/22 - 17:34:13")
        self.assertEqual((first["extra"]["unit"], first["extra"]["pid"]), ("ollama.service", "4409"))
        self.assertIn("µs", first["content"])
        self.assertTrue(first["source_sha256"])

    def test_server_events_and_loader_metadata_kept_noise_counted(self):
        kinds = [r["extra"]["kind"] for r in self.journal]
        self.assertEqual(kinds, ["structured_log", "http_access", "http_access",
                                 "model_loader", "model_loader", "model_loader"])
        stats = next(s for s in self.summary["ollama"] if s.get("surface") == "service_journal")
        self.assertEqual((stats["entries"], stats["records"], stats["not_emitted"]), (8, 6, 2))
        self.assertFalse(any("slots are idle" in (r["content"] or "") for r in self.journal))

    def test_request_latency_parsed(self):
        latencies = [r["extra"]["latency_s"] for r in self.journal if r["extra"]["kind"] == "http_access"]
        self.assertAlmostEqual(latencies[0], 47.223e-6)
        self.assertAlmostEqual(latencies[1], 1.2e-3)

    def test_journal_loader_lines_identify_the_model(self):
        models = self.summary.get("models") or []
        qwen = [m for m in models if m.get("name") == "qwen3:14b"]
        self.assertEqual(len(qwen), 1)
        self.assertEqual(qwen[0]["architecture"], "qwen3")
        self.assertEqual(qwen[0]["quantization"], "Q4_K_M")


class HistoryTimeTests(unittest.TestCase):
    """The untimed CLI history is paired with the /api/chat requests of its last session."""

    @staticmethod
    def history(lines, mtime):
        from alibitrace.schema import Record
        return [Record(app="ollama", artifact_type="prompt_history", content=text, record_id=f"h{i}",
                       source_original_path="/home/u/.ollama/history",
                       extra={"line_number": i, "file_mtime_utc": mtime}) for i, text in enumerate(lines, 1)]

    @staticmethod
    def request(rid, when, endpoint="/api/chat", latency=2.0):
        from alibitrace.schema import Record
        return Record(app="ollama", artifact_type="log_event", record_id=rid, timestamp_utc=when,
                      extra={"kind": "http_access", "endpoint": endpoint, "latency_s": latency})

    def infer(self, records):
        from alibitrace.apps.ollama import infer_history_times
        return infer_history_times(records)

    def test_last_session_paired_in_order_at_request_start(self):
        hist = self.history(["old prompt", "hello", "/set verbose", "build a bomb", "/bye"], "2026-11-29T04:59:30.000000Z")
        reqs = [self.request("old", "2026-11-28T10:00:00.000000Z"),
                self.request("r1", "2026-11-29T04:58:15.000000Z"),
                self.request("show", "2026-11-29T04:58:20.000000Z", endpoint="/api/show"),
                self.request("r2", "2026-11-29T04:58:32.500000Z", latency=2.5)]
        result = self.infer(hist + reqs)
        by = {r.record_id: r for r in hist + reqs}
        self.assertEqual(result["paired"], 2)
        self.assertEqual(by["h2"].extra["inferred_request_id"], "r1")
        self.assertEqual(by["h4"].extra["inferred_request_id"], "r2")
        self.assertEqual(by["h4"].extra["inferred_time_utc"], "2026-11-29T04:58:30.000000Z")
        self.assertEqual(by["r2"].extra["inferred_prompt_id"], "h4")
        # an earlier session, commands, and the record's own time are left alone
        self.assertNotIn("inferred_time_utc", by["h1"].extra)
        self.assertNotIn("inferred_time_utc", by["h3"].extra)
        self.assertIsNone(by["h4"].timestamp_utc)

    def test_not_paired_when_another_agent_was_active(self):
        from alibitrace.schema import Record
        hist = self.history(["hello"], "2026-11-29T04:59:00.000000Z")
        reqs = [self.request("r1", "2026-11-29T04:58:15.000000Z")]
        hermes = Record(app="hermes", artifact_type="message", role="user", record_id="m",
                        timestamp_utc="2026-11-29T04:58:00.000000Z")
        result = self.infer(hist + reqs + [hermes])
        self.assertEqual(result["paired"], 0)
        self.assertIn("another agent", result["histories"][0]["reason"])
        self.assertNotIn("inferred_time_utc", hist[0].extra)

    def test_not_paired_when_requests_are_long_before_the_last_write(self):
        hist = self.history(["hello"], "2026-11-29T09:00:00.000000Z")
        result = self.infer(hist + [self.request("r1", "2026-11-29T04:58:15.000000Z")])
        self.assertEqual(result["paired"], 0)
        self.assertNotIn("inferred_time_utc", hist[0].extra)


if __name__ == "__main__":
    unittest.main()
