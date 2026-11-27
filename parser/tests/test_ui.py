"""The web UI server: upload, background parse, case API, and its request guards."""

import http.client
import io
import json
import os
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))

from build_fixtures import S_INJECT, build_hermes_home  # noqa: E402

from alibitrace import progress  # noqa: E402
from alibitrace.ui.server import (CaseStore, _parser_command, expected_duration, extract_zip,  # noqa: E402
                                  make_server, seconds_left)

ARCHIVE_NAME = "uac-ubuntu-vm-linux-20261026130000"
COLLECTION_FILES = (("alibitrace/system/date.txt", b"Mon, 26 Oct 2026 21:00:00 +0800\n"),
                    ("alibitrace/system/hostname.txt", b"ubuntu-vm\n"))


class UiMergeIntegrationTests(unittest.TestCase):
    def test_cli_keeps_ui_dispatch_with_the_extended_parser_commands(self):
        from alibitrace.cli import main
        with patch("alibitrace.ui.server.serve", return_value=0) as serve:
            self.assertEqual(main(["ui", "--port", "9876", "--cases", "test-cases", "--no-browser"]), 0)
        serve.assert_called_once_with("test-cases", 9876, open_browser=False)

    def test_frozen_ui_worker_invokes_the_executable_parse_command(self):
        with patch("sys.frozen", True, create=True), patch("sys.executable", "AlibiTrace.exe"):
            self.assertEqual(_parser_command("evidence with spaces", "report with spaces"),
                             ["AlibiTrace.exe", "parse", "evidence with spaces", "-o", "report with spaces"])


class ParseProgressTests(unittest.TestCase):
    def test_percent_rises_through_the_stages_and_ends_at_100(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "progress.jsonl")
            with patch.dict(os.environ, {progress.ENV: path}):
                progress.plan("windows", skip={"carve"})
                for name in progress.WEIGHTS["windows"]:
                    if name != "carve":
                        progress.stage(name)
                progress.step(1, 1)
                progress._emit(1.0, force=True)
            with open(path, encoding="utf-8") as fh:
                lines = [json.loads(line) for line in fh]
        percents = [line["percent"] for line in lines]
        self.assertEqual(percents, sorted(percents))
        self.assertEqual((percents[0], percents[-1]), (0.0, 100.0))
        self.assertNotIn("carve", lines[0]["stages"])

    def test_first_guess_prefers_the_same_evidence_then_the_usual_rate(self):
        case = {"id": "new", "sha256": "a", "size": 200}
        other = {"id": "1", "sha256": "b", "size": 100, "parse_seconds": 10}
        same = {"id": "2", "sha256": "a", "size": 200, "status": "ready",
                "parse_started_utc": "2026-01-01T00:00:00Z", "parse_finished_utc": "2026-01-01T00:01:30Z"}
        self.assertIsNone(expected_duration(case, []))
        self.assertEqual(expected_duration(case, [other]), 20)
        self.assertEqual(expected_duration(case, [other, same]), 90)

    def test_time_left(self):
        self.assertIsNone(seconds_left(0, 3, None))
        self.assertEqual(seconds_left(0, 10, 60), 50)
        self.assertEqual(seconds_left(50, 40, 60), 40)       # this run's own pace takes over


class StopParseTests(unittest.TestCase):
    # a stand-in parser: leaves a temporary file, starts a child tool and never finishes
    SLOW = ("import os, subprocess, sys, tempfile, time\n"
            "tempfile.mkstemp()\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "with open(sys.argv[1], 'w') as fh: fh.write(str(child.pid))\n"
            "time.sleep(60)\n")

    def until(self, check, timeout=30):
        deadline = time.time() + timeout
        while not check():
            self.assertLess(time.time(), deadline, "timed out")
            time.sleep(0.05)

    def test_stop_ends_a_running_parse_and_removes_a_queued_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "child.pid")
            command = lambda *_: [sys.executable, "-c", self.SLOW, marker]  # noqa: E731
            with patch("alibitrace.ui.server._parser_command", command):
                store = CaseStore(os.path.join(tmp, "cases"))
                first = store.create("a.tar.gz", io.BytesIO(b"x"), 1)["id"]
                second = store.create("b.tar.gz", io.BytesIO(b"y"), 1)["id"]
                self.until(lambda: os.path.exists(marker) and os.path.getsize(marker))
                self.assertEqual(store.stop(second)["status"], "stopped")
                store.stop(first)
                self.until(lambda: store.get(first)["status"] == "stopped" and not store._running)
            for cid in (first, second):
                self.assertEqual(store.get(cid)["status"], "stopped")
                self.assertTrue(os.listdir(store.path(cid, "evidence")))      # the upload is kept
                self.assertFalse(os.path.exists(store.path(cid, "tmp")))
            with self.assertRaises(ValueError):
                store.stop(first)
            store.delete(first)

    def test_stop_while_unpacking(self):
        with tempfile.TemporaryDirectory() as tmp:
            started, release = threading.Event(), threading.Event()

            def slow_extract(_archive, _dest, on_progress):
                started.set()
                release.wait(30)
                on_progress(0.5)
                return 1

            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as zf:
                zf.writestr("a.txt", b"x")
            with patch("alibitrace.ui.server.extract_zip", slow_extract):
                store = CaseStore(os.path.join(tmp, "cases"))
                cid = store.create("a.zip", io.BytesIO(data.getvalue()), len(data.getvalue()))["id"]
                self.assertTrue(started.wait(30))
                store.stop(cid)
                release.set()
                self.until(lambda: store.get(cid)["status"] == "stopped" and not store._running)


class UiServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = os.path.join(cls.tmp.name, "fs")
        build_hermes_home(base)
        cls.archive = os.path.join(cls.tmp.name, ARCHIVE_NAME + ".tar.gz")
        with tarfile.open(cls.archive, "w:gz") as tar:
            tar.add(os.path.join(base, "home"), arcname="[root]/home")
            for name, data in COLLECTION_FILES:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        cls.zip = os.path.join(cls.tmp.name, ARCHIVE_NAME + ".zip")
        with zipfile.ZipFile(cls.zip, "w") as zf:
            for root, _, files in os.walk(os.path.join(base, "home")):
                for f in files:
                    full = os.path.join(root, f)
                    zf.write(full, "[root]/" + os.path.relpath(full, base).replace(os.sep, "/"))
            for name, data in COLLECTION_FILES:
                zf.writestr(name, data)
        cls.server = make_server(os.path.join(cls.tmp.name, "cases"), port=0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            res = conn.getresponse()
            return res.status, dict(res.getheaders()), res.read()
        finally:
            conn.close()

    def upload(self, path, name="test case", extra_headers=None):
        with open(path, "rb") as fh:
            data = fh.read()
        headers = {"X-AlibiTrace": "1", "X-Filename": os.path.basename(path),
                   "Content-Type": "application/octet-stream", **(extra_headers or {})}
        return self.request("POST", "/api/cases?name=" + name.replace(" ", "%20"), data, headers)

    def wait(self, cid, timeout=180):
        deadline = time.time() + timeout
        while time.time() < deadline:
            _, _, body = self.request("GET", f"/api/cases/{cid}")
            case = json.loads(body)["case"]
            if case["status"] not in ("queued", "parsing"):
                return case
            time.sleep(0.5)
        self.fail(f"case {cid} did not finish parsing")

    def test_upload_parse_and_browse(self):
        status, _, body = self.upload(self.archive)
        self.assertEqual(status, 201, body)
        case = json.loads(body)
        self.assertEqual(case["file"], ARCHIVE_NAME + ".tar.gz")
        case = self.wait(case["id"])
        self.assertEqual(case["status"], "ready", case.get("error"))
        self.assertEqual(case["result"]["host"], "ubuntu-vm")

        status, _, body = self.request("GET", f"/api/cases/{case['id']}/records")
        self.assertEqual(status, 200)
        records = [json.loads(line) for line in body.decode("utf-8").splitlines()]
        self.assertEqual(len(records), case["result"]["records"])
        sessions = {r["session_id"] for r in records if r["artifact_type"] == "session"}
        self.assertIn(S_INJECT, sessions)

        status, headers, body = self.request("GET", f"/api/cases/{case['id']}/files/summary.json")
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertEqual(json.loads(body)["input"]["host"], "ubuntu-vm")

        _, _, body = self.request("GET", "/api/cases")
        self.assertIn(case["id"], [c["id"] for c in json.loads(body)])

        status, _, _ = self.request("DELETE", f"/api/cases/{case['id']}", headers={"X-AlibiTrace": "1"})
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET", f"/api/cases/{case['id']}")
        self.assertEqual(status, 404)

    def upload_zip(self, name, members):
        path = os.path.join(self.tmp.name, name)
        with zipfile.ZipFile(path, "w") as zf:
            for member, data in members:
                zf.writestr(member, data)
        status, _, body = self.upload(path, name=name)
        self.assertEqual(status, 201, body)
        return self.wait(json.loads(body)["id"])

    def test_zip_without_agent_data_explains_why(self):
        case = self.upload_zip("holiday-photos.zip", [("photos/beach.jpg", b"\xff\xd8 not evidence"), ("notes.txt", b"hi")])
        self.assertEqual(case["status"], "unsupported")
        self.assertIn("No agent activity was found in holiday-photos.zip", case["error"])
        self.assertIn("notes.txt, photos/", case["error"])      # what was actually uploaded
        self.assertIn("UAC collection", case["error"])           # and what is supported

    def test_empty_zip_says_so(self):
        case = self.upload_zip("empty.zip", [])
        self.assertEqual(case["status"], "unsupported")
        self.assertIn("The zip is empty", case["error"])

    def test_file_that_is_not_a_zip_says_so(self):
        path = os.path.join(self.tmp.name, "renamed.zip")
        with open(path, "wb") as fh:
            fh.write(b"this is a text file with a .zip name")
        status, _, body = self.upload(path, name="renamed")
        case = self.wait(json.loads(body)["id"])
        self.assertEqual(case["status"], "failed")
        self.assertIn("not a valid zip file", case["error"])

    def test_zipped_uac_archive_is_parsed(self):
        with open(self.archive, "rb") as fh:
            case = self.upload_zip("wrapped.zip", [(ARCHIVE_NAME + ".tar.gz", fh.read())])
        self.assertEqual(case["status"], "ready", case.get("error"))
        self.assertEqual(case["result"]["host"], "ubuntu-vm")

    def test_zip_collection_is_parsed(self):
        status, _, body = self.upload(self.zip, name="zip case")
        self.assertEqual(status, 201, body)
        case = self.wait(json.loads(body)["id"])
        self.assertEqual(case["status"], "ready", case.get("error"))
        self.assertGreater(case["result"]["tool_calls"], 0)

    def test_lmstudio_zip_collection_is_parsed(self):
        conv_json = json.dumps([{
            "id": "chat-ui-test",
            "name": "LM Studio UI Test",
            "createdAt": 1700000000000,
            "messages": [
                {
                    "id": "m1",
                    "role": "user",
                    "versions": [{"role": "user", "type": "singleStep", "content": [{"text": "Hello LM Studio"}]}],
                    "currentlySelected": 0,
                },
                {
                    "id": "m2",
                    "role": "assistant",
                    "versions": [{"role": "assistant", "type": "singleStep", "content": [{"text": "Hello there!"}]}],
                    "currentlySelected": 0,
                }
            ]
        }]).encode("utf-8")
        case = self.upload_zip("lmstudio-case.zip", [
            ("C/Users/Analyst/.lmstudio/conversations/chat.json", conv_json)
        ])
        self.assertEqual(case["status"], "ready", case.get("error"))
        self.assertGreater(case["result"]["records"], 0)
        self.assertEqual(case["result"]["sessions"], 1)

    def test_page_and_static_files_are_served_with_a_csp(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"AlibiTrace", body)
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        for name in ("core.js", "render.js", "shell.js", "overview.js", "conversations.js", "drawer.js", "progressview.js", "main.js",
                     "app.css"):
            status, _, _ = self.request("GET", f"/static/{name}")
            self.assertEqual(status, 200, name)
        status, _, body = self.request("GET", "/api/info")
        self.assertIn("recovered_wal", json.loads(body)["help"]["provenance"])

    def test_requests_from_other_sites_are_refused(self):
        status, _, _ = self.upload(self.archive, extra_headers={"X-AlibiTrace": ""})
        self.assertEqual(status, 403)
        status, _, _ = self.upload(self.archive, extra_headers={"Origin": "http://evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.request("GET", "/api/cases", headers={"Host": f"evil.example:{self.port}"})
        self.assertEqual(status, 403)

    def test_bad_uploads_and_paths_are_refused(self):
        status, _, _ = self.request("POST", "/api/cases", b"data",
                                    {"X-AlibiTrace": "1", "X-Filename": "notes.txt"})
        self.assertEqual(status, 400)
        for path in ("/static/..%2Fserver.py", "/api/cases/..%2F..%2Fetc/records", "/api/cases/x/files/case.json"):
            status, _, _ = self.request("GET", path)
            self.assertEqual(status, 404, path)

    def test_zip_members_cannot_escape_the_case_folder(self):
        evil = os.path.join(self.tmp.name, "evil.zip")
        with zipfile.ZipFile(evil, "w") as zf:
            zf.writestr("../outside.txt", b"x")
        dest = os.path.join(self.tmp.name, "zip_dest")
        with self.assertRaises(ValueError):
            extract_zip(evil, dest)
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "outside.txt")))


if __name__ == "__main__":
    unittest.main()
