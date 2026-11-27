"""KAPE modules run on raw Windows artifacts (kape_modules.py), with a fake tool runner instead of
the real EZ tools: it writes CSVs with the tools' header rows to the --csv folder."""

import csv
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace import kape_modules  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_winexec import (AMCACHE_HEADER, FIXTURES, MFT_HEADER, PECMD_HEADER, SRUM_APP_HEADER,  # noqa: E402
                          SRUM_NET_HEADER, pf_row, write_csv)

USN_HEADER = ["Name", "UpdateTimestamp", "UpdateReasons", "ParentEntryNumber", "EntryNumber"]


def touch(path: Path, data: bytes = b"x") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def make_kape(root: Path, tools=("PECmd.exe", "AmcacheParser.exe", "SrumECmd.exe", "MFTECmd.exe")) -> Path:
    for t in tools:
        touch(root / "Modules" / "bin" / t)
    touch(root / "kape.exe")
    return root


class FakeTools:
    """Stands in for the EZ tools: records every call and writes a CSV for the tool to --csv."""

    def __init__(self, fail=(), pf_rows=None, dirty_srum=False, srum_needs_repair=False, output=None):
        self.calls, self.fail, self.pf_rows, self.dirty_srum = [], set(fail), pf_rows, dirty_srum
        self.srum_needs_repair, self.output = srum_needs_repair, output or {}
        self.recovered = False

    def __call__(self, argv, cwd, timeout):
        self.calls.append((list(argv), cwd))
        tool = os.path.basename(argv[0])
        if "--version" in argv:
            return 0, f"{tool} 1.2.3.4"
        if tool == "esentutl":
            if "/p" in argv or not self.srum_needs_repair:
                self.recovered = True
            return 0, "Operation completed successfully"
        if tool in self.fail:
            return 1, self.output.get(tool, f"{tool}: boom")
        out = argv[argv.index("--csv") + 1]
        if tool == "PECmd.exe":
            write_csv(os.path.join(out, "1_PECmd_Output.csv"), PECMD_HEADER,
                      self.pf_rows or [pf_row("WHOAMI.EXE", r"WINDOWS\SYSTEM32\WHOAMI.EXE", [1_794_000_001])])
        elif tool == "AmcacheParser.exe":
            write_csv(os.path.join(out, "1_Amcache_UnassociatedFileEntries.csv"), AMCACHE_HEADER, [])
        elif tool == "SrumECmd.exe":
            if self.dirty_srum and not self.recovered:
                return 1, "Error: database is dirty. Run esentutl"
            write_csv(os.path.join(out, "1_SrumECmd_AppResourceUseInfo_Output.csv"), SRUM_APP_HEADER, [])
            write_csv(os.path.join(out, "1_SrumECmd_NetworkUsages_Output.csv"), SRUM_NET_HEADER, [])
        elif tool == "MFTECmd.exe":
            name = argv[argv.index("--csvf") + 1]
            write_csv(os.path.join(out, name), USN_HEADER if "_J_" in name else MFT_HEADER, [])
        return 0, "done"


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.coll = self.dir / "collection"
        self.mdest = str(self.dir / "ws" / "kape_modules")
        self.kape = make_kape(self.dir / "kape")
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        os.environ.pop(kape_modules.ENV_VAR, None)
        self.addCleanup(env.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def raw_all(self):
        touch(self.coll / "C" / "Windows" / "Prefetch" / "WHOAMI.EXE-1A2B3C4D.pf")
        touch(self.coll / "C" / "Windows" / "appcompat" / "Programs" / "Amcache.hve")
        touch(self.coll / "C" / "Windows" / "appcompat" / "Programs" / "Amcache.hve.LOG1")
        touch(self.coll / "C" / "Windows" / "System32" / "sru" / "SRUDB.dat")
        touch(self.coll / "C" / "Windows" / "System32" / "sru" / "SRU.log")
        touch(self.coll / "C" / "Windows" / "System32" / "config" / "SOFTWARE")
        touch(self.coll / "C" / "$MFT")
        touch(self.coll / "C" / "$Extend" / "$J")

    def run_modules(self, tools, existing=None, **kw):
        return kape_modules.run_modules(str(self.coll), self.mdest, existing or {}, kape=kw.pop("kape", str(self.kape)),
                                        runner=tools, **kw)


class FindKape(Base):
    def test_explicit_path_kape_exe_or_bin(self):
        for p in (self.kape, self.kape / "kape.exe", self.kape / "Modules" / "bin"):
            self.assertEqual(kape_modules.find_kape(str(p))[0], str(self.kape))

    def test_explicit_wrong_path_is_not_replaced_by_default(self):
        self.assertIsNone(kape_modules.find_kape(str(self.dir / "nowhere"))[0])

    def test_environment_variable(self):
        with mock.patch.dict(os.environ, {kape_modules.ENV_VAR: str(self.kape)}):
            self.assertEqual(kape_modules.find_kape()[0], str(self.kape))

    def test_default_locations(self):
        with mock.patch.object(kape_modules, "default_locations", return_value=[str(self.dir / "x"), str(self.kape)]):
            self.assertEqual(kape_modules.find_kape()[0], str(self.kape))


class Decide(Base):
    def test_raw_files_found_case_insensitively(self):
        self.raw_all()
        raw = kape_modules.find_raw(str(self.coll))
        self.assertEqual([len(raw[k]) for k in ("prefetch", "amcache", "srum", "mft", "usn", "software")], [1] * 6)

    def test_every_module_runs_and_mirrors_kape_arguments(self):
        self.raw_all()
        tools = FakeTools()
        res = self.run_modules(tools)
        self.assertEqual({s: v["status"] for s, v in res["sources"].items()}, {s: "generated" for s in kape_modules.SOURCES})
        self.assertEqual(res["modules_run"], ["PECmd", "AmcacheParser", "SrumECmd", "MFTECmd_$MFT", "MFTECmd_$J"])
        runs = {os.path.basename(a[0]): a for a, _ in tools.calls if "--version" not in a}
        self.assertIn("--mp", runs["PECmd.exe"])
        self.assertIn("-i", runs["AmcacheParser.exe"])
        self.assertIn("-r", runs["SrumECmd.exe"])          # the SOFTWARE hive of the same drive
        self.assertIn("-m", runs["MFTECmd.exe"])           # last MFTECmd call is $J, with $MFT
        self.assertEqual(res["tool_versions"]["PECmd.exe"], "1.2.3.4")
        self.assertTrue(os.path.isfile(os.path.join(self.mdest, "logs", "PECmd.txt")))

    def test_evidence_is_not_written_hives_and_srum_are_copies(self):
        self.raw_all()
        tools = FakeTools()
        self.run_modules(tools)
        for argv, _ in tools.calls:
            tool = os.path.basename(argv[0])
            if tool in ("AmcacheParser.exe", "SrumECmd.exe") and "-f" in argv:
                self.assertTrue(argv[argv.index("-f") + 1].startswith(self.mdest), argv)
            if "--csv" in argv:
                self.assertTrue(argv[argv.index("--csv") + 1].startswith(self.mdest), argv)
        self.assertFalse(os.path.exists(os.path.join(self.mdest, "_copies")))

    def test_csv_in_zip_means_not_run(self):
        self.raw_all()
        tools = FakeTools()
        res = self.run_modules(tools, existing={"prefetch": [str(self.coll / "PECmd_Output.csv")]})
        self.assertEqual(res["sources"]["prefetch"]["status"], "csv_in_zip")
        self.assertNotIn("PECmd", res["modules_run"])
        self.assertFalse(any(os.path.basename(a[0]) == "PECmd.exe" for a, _ in tools.calls))

    def test_not_collected_needs_no_kape(self):
        self.coll.mkdir()
        tools = FakeTools()
        res = self.run_modules(tools, kape=str(self.dir / "nowhere"))
        self.assertEqual({v["status"] for v in res["sources"].values()}, {"not_collected"})
        self.assertEqual(tools.calls, [])
        self.assertIn("AlibiTrace_Execution", res["sources"]["srum"]["note"])
        self.assertIn("AlibiTrace_FileSystem", res["sources"]["mft"]["note"])

    def test_raw_present_kape_missing(self):
        self.raw_all()
        res = self.run_modules(FakeTools(), kape=str(self.dir / "nowhere"))
        self.assertEqual(res["sources"]["srum"]["status"], "kape_not_found")
        self.assertIn("raw SRUDB.dat collected, but KAPE was not found", res["sources"]["srum"]["note"])

    def test_one_tool_missing_from_bin(self):
        self.raw_all()
        kape = make_kape(self.dir / "kape2", tools=("PECmd.exe",))
        res = self.run_modules(FakeTools(), kape=str(kape))
        self.assertEqual(res["sources"]["prefetch"]["status"], "generated")
        self.assertEqual(res["sources"]["amcache"]["status"], "kape_not_found")
        self.assertIn("AmcacheParser.exe is not in", res["sources"]["amcache"]["error"])

    def test_disabled(self):
        self.raw_all()
        tools = FakeTools()
        res = self.run_modules(tools, enabled=False)
        self.assertEqual({v["status"] for v in res["sources"].values()}, {"disabled"})
        self.assertEqual(tools.calls, [])

    def test_tool_failure_is_reported_not_raised(self):
        self.raw_all()
        res = self.run_modules(FakeTools(fail={"AmcacheParser.exe"}))
        a = res["sources"]["amcache"]
        self.assertEqual(a["status"], "tool_failed")
        self.assertIn("boom", a["error"])
        self.assertEqual(res["sources"]["prefetch"]["status"], "generated")

    def test_tool_cannot_start(self):
        self.raw_all()

        def runner(argv, cwd, timeout):
            raise FileNotFoundError(2, "not found", argv[0])
        res = self.run_modules(runner)
        self.assertEqual(res["sources"]["prefetch"]["status"], "kape_failed")

    @unittest.skipUnless(os.name == "nt", "esentutl is a Windows tool")
    def test_dirty_srum_recovered_on_copy(self):
        self.raw_all()
        tools = FakeTools(dirty_srum=True)
        res = self.run_modules(tools)
        self.assertEqual(res["sources"]["srum"]["status"], "generated")
        self.assertIn("esentutl /r sru /i", res["sources"]["srum"]["repairs"][0])
        esent = next(c for c in tools.calls if c[0][0] == "esentutl")
        self.assertTrue(esent[1].startswith(self.mdest))   # run in the copy's folder

    @unittest.skipUnless(os.name == "nt", "esentutl is a Windows tool")
    def test_dirty_srum_with_missing_logs_repaired_on_copy(self):
        self.raw_all()
        tools = FakeTools(dirty_srum=True, srum_needs_repair=True)
        res = self.run_modules(tools)
        self.assertEqual(res["sources"]["srum"]["status"], "generated")
        self.assertIn("esentutl /p", res["sources"]["srum"]["repairs"][0])
        repair = next(c for c in tools.calls if c[0][0] == "esentutl" and "/p" in c[0])
        self.assertIn("/o", repair[0])                    # no confirmation prompt
        self.assertTrue(repair[1].startswith(self.mdest))  # never on the evidence

    def test_unknown_prefetch_version_is_explained(self):
        self.raw_all()
        out = ("C:\\x\\A.EXE-1.pf ==> (Unknown version '0000001F')\nC:\\x\\B.EXE-2.pf ==> (Unknown version '0000001F')")
        res = self.run_modules(FakeTools(fail={"PECmd.exe"}, output={"PECmd.exe": out}))
        err = res["sources"]["prefetch"]["error"]
        self.assertIn("Prefetch format version 31", err)
        self.assertIn("update PECmd", err)
        self.assertNotIn("C:\\x", err)


@unittest.skipUnless(os.path.isfile(os.path.join(FIXTURES, "build_windows_fixture.py")), "Windows fixture not present")
class Pipeline(Base):
    """A target-only KAPE collection parsed end to end; the generated CSVs feed winexec and ntfs."""

    def build(self):
        sys.path.insert(0, FIXTURES)
        from build_windows_fixture import build
        build(self.coll)

    def parse(self, out, tools, **kw):
        from alibitrace.pipeline import run
        real = kape_modules.run_modules

        def with_fake(*a, **k):
            k["runner"] = tools
            return real(*a, **k)
        with mock.patch.object(kape_modules, "run_modules", with_fake):
            run(str(self.coll), str(self.dir / out), input_format="kape", carve=False,
                hermes_homes=["D:/AgentData"], kape=kw.pop("kape", str(self.kape)), **kw)
        with open(self.dir / out / "summary.json", encoding="utf-8") as fh:
            return json.load(fh)

    def test_generated_csvs_are_used(self):
        self.build()
        touch(self.coll / "C" / "Windows" / "Prefetch" / "WHOAMI.EXE-1A2B3C4D.pf")
        touch(self.coll / "C" / "$MFT")
        s = self.parse("out", FakeTools())
        self.assertEqual(s["kape"]["sources"]["prefetch"]["status"], "generated")
        self.assertEqual(s["execution"]["sources"]["prefetch"]["status"], "found")
        self.assertEqual(s["execution"]["sources"]["prefetch"]["kape"]["status"], "generated")
        self.assertTrue(any(c["kind"] == "prefetch" and c["sha256"] for c in s["execution"]["csv_files"]))
        self.assertIn("SRUDB.dat not collected", s["execution"]["sources"]["srum"]["note"])
        self.assertEqual(s["kape"]["sources"]["mft"]["status"], "generated")
        self.assertTrue(s["ntfs"]["sources"])               # the generated $MFT CSV was read

    def test_kape_failure_does_not_stop_the_parse(self):
        self.build()
        touch(self.coll / "C" / "Windows" / "Prefetch" / "WHOAMI.EXE-1A2B3C4D.pf")
        s = self.parse("out", FakeTools(fail={"PECmd.exe"}))
        self.assertEqual(s["kape"]["sources"]["prefetch"]["status"], "tool_failed")
        self.assertEqual(s["execution"]["sources"]["prefetch"]["status"], "missing")
        self.assertIn("PECmd produced no CSV", s["execution"]["sources"]["prefetch"]["note"])
        self.assertTrue(any("KAPE module PECmd" in w for w in s["warnings"]))

    def test_kape_not_found_note(self):
        self.build()
        touch(self.coll / "C" / "Windows" / "System32" / "sru" / "SRUDB.dat")
        s = self.parse("out", FakeTools(), kape=str(self.dir / "nowhere"))
        self.assertIn("raw SRUDB.dat collected, but KAPE was not found",
                      s["execution"]["sources"]["srum"]["note"])
        self.assertIn("$MFT not collected", s["ntfs"]["note"])

    def test_no_kape_option(self):
        self.build()
        touch(self.coll / "C" / "Windows" / "Prefetch" / "WHOAMI.EXE-1A2B3C4D.pf")
        tools = FakeTools()
        s = self.parse("out", tools, use_kape=False)
        self.assertEqual(s["kape"]["sources"]["prefetch"]["status"], "disabled")
        self.assertEqual(tools.calls, [])


if __name__ == "__main__":
    unittest.main()
