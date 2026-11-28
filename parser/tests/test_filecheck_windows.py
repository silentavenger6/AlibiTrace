"""Windows file checks: MFTECmd $MFT/$J CSVs, Windows paths and commands, and journal verdicts.
Synthetic records and CSVs only, laid out like MFTECmd's output."""

import csv
import json
import os
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace import ntfs  # noqa: E402
from alibitrace.filecheck import (check_files, is_noise_windows, parse_tool_args_windows,  # noqa: E402
                                  parse_windows_shell, resolve_windows)
from alibitrace.schema import Record  # noqa: E402

HOME = "C:/Users/bob"
STATE = f"{HOME}/AppData/Local/hermes/state.db"
T = 1_794_000_000  # call start (whole seconds)

MFT_HEADER = ["EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath",
              "FileName", "Extension", "FileSize", "ReferenceCount", "ReparseTarget", "IsDirectory", "HasAds",
              "IsAds", "SI<FN", "uSecZeros", "Copied", "SiFlags", "NameType", "Created0x10", "Created0x30",
              "LastModified0x10", "LastModified0x30", "LastRecordChange0x10", "LastRecordChange0x30",
              "LastAccess0x10", "LastAccess0x30", "UpdateSequenceNumber", "LogfileSequenceNumber", "SecurityId",
              "ObjectIdFileDroid", "LoggedUtilStream", "ZoneIdContents", "SourceFile"]
USN_HEADER = ["Name", "Extension", "EntryNumber", "SequenceNumber", "ParentEntryNumber", "ParentSequenceNumber",
              "ParentPath", "UpdateSequenceNumber", "UpdateTimestamp", "UpdateReasons", "FileAttributes",
              "OffsetToData", "SourceFile"]
MFT_SOURCE = r"E:\Case\C\$MFT"
USN_SOURCE = r"E:\Case\C\$Extend\$J"


def mt(sec: float) -> str:
    """An MFTECmd timestamp (UTC, 7 fractional digits)."""
    dt = datetime.fromtimestamp(sec, timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S") + f".{int(round((sec % 1) * 1e7)):07d}"


def ts(sec: int) -> str:
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def mft_row(entry, parent, name, created, modified=None, size=10, is_dir=False, in_use=True, fn_created=None,
            si_fn=False):
    modified = created if modified is None else modified
    return {"EntryNumber": entry, "SequenceNumber": 1, "InUse": in_use, "ParentEntryNumber": 5,
            "ParentSequenceNumber": 5, "ParentPath": parent, "FileName": name, "FileSize": size,
            "IsDirectory": is_dir, "IsAds": False, "SI<FN": si_fn, "uSecZeros": False,
            "Created0x10": mt(created), "Created0x30": mt(fn_created if fn_created is not None else created),
            "LastModified0x10": mt(modified), "LastRecordChange0x10": mt(modified),
            "LastAccess0x10": mt(modified), "SourceFile": MFT_SOURCE}


def usn_row(parent, name, when, reasons, parent_entry=0, with_path=True):
    return {"Name": name, "EntryNumber": 100, "SequenceNumber": 1, "ParentEntryNumber": parent_entry,
            "ParentSequenceNumber": 1, "ParentPath": parent if with_path else "",
            "UpdateTimestamp": mt(when), "UpdateReasons": reasons, "SourceFile": USN_SOURCE}


def write_csv(path, header, rows):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=header)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in header})


def call(cid, tool, args, start=T, end=T + 2, session="s1"):
    c = Record(app="hermes", artifact_type="tool_call", session_id=session, tool_name=tool, tool_call_id=cid,
               tool_args=json.dumps(args), timestamp_utc=ts(start), source_original_path=STATE)
    r = Record(app="hermes", artifact_type="tool_result", session_id=session, tool_call_id=cid,
               timestamp_utc=ts(end), source_original_path=STATE)
    return [c, r]


def file_tool(cid, path, op="write", tool="write_file", start=T, content=None):
    args = {"path": path} if content is None else {"path": path, "content": content}
    recs = call(cid, tool, args, start=start, end=start + 2)
    f = Record(app="hermes", artifact_type="file_operation", session_id="s1", tool_name=tool, tool_call_id=cid,
               timestamp_utc=ts(start), content=path, extra={"path": path, "operation": op},
               source_original_path=STATE)
    return recs + [f]


def ops_for(records, cid):
    return [r for r in records if r.artifact_type == "file_operation" and r.tool_call_id == cid]


class PathTests(unittest.TestCase):
    def test_forms_hermes_writes_on_windows(self):
        self.assertEqual(resolve_windows(r"C:\Lab\work\hello.txt", HOME, None)[0], "C:/Lab/work/hello.txt")
        self.assertEqual(resolve_windows(r"C:\\Users\\bob\\Desktop\\a.txt", HOME, None)[0], "C:/Users/bob/Desktop/a.txt")
        self.assertEqual(resolve_windows("c:/hello.txt", HOME, None)[0], "C:/hello.txt")
        self.assertEqual(resolve_windows("/e/agents/hello.txt", HOME, None)[0], "E:/agents/hello.txt")
        self.assertEqual(resolve_windows("/mnt/d/x.txt", HOME, None)[0], "D:/x.txt")
        self.assertEqual(resolve_windows("~/notes.md", HOME, None)[0], f"{HOME}/notes.md")
        self.assertEqual(resolve_windows(r"%USERPROFILE%\Desktop\x", HOME, None)[0], f"{HOME}/Desktop/x")
        self.assertEqual(resolve_windows(r"$env:USERPROFILE\x", HOME, None)[0], f"{HOME}/x")
        self.assertEqual(resolve_windows(r"out\x.txt", HOME, r"C:\Users\bob")[0], f"{HOME}/out/x.txt")
        self.assertEqual(resolve_windows("../x.txt", HOME, "C:/Users/bob/work")[0], f"{HOME}/x.txt")

    def test_unresolvable_paths_say_why(self):
        self.assertIn("variable", resolve_windows(r"%TEMP%\x", HOME, None)[1])
        self.assertIn("variable", resolve_windows(r"$HOMEPATH\x", HOME, None)[1])
        self.assertIn("UNC", resolve_windows(r"\\server\share\x", HOME, None)[1])
        self.assertIn("wildcard", resolve_windows("C:/x/*.txt", HOME, None)[1])
        self.assertIn("unknown", resolve_windows("x.txt", HOME, None)[1])
        self.assertIn("drive", resolve_windows("/tmp/x", HOME, None)[1])

    def test_noise(self):
        self.assertTrue(is_noise_windows("c:/windows/prefetch/x.pf"))
        self.assertTrue(is_noise_windows("c:/users/bob/appdata/local/temp/tmp1.txt"))
        self.assertTrue(is_noise_windows("c:/users/bob/appdata/local/hermes/state.db-wal"))
        self.assertFalse(is_noise_windows("c:/users/bob/appdata/local/hermes/config.yaml"))
        self.assertFalse(is_noise_windows("c:/users/bob/desktop/a.txt"))


class CommandTests(unittest.TestCase):
    def ops(self, cmd):
        return [(p, o) for p, o, _ in parse_windows_shell(cmd) if o != "cd"]

    def test_hermes_bash_argv(self):
        ops, _ = parse_tool_args_windows({"cmd": ["bash", "-lc", 'echo "Hello World" > hello.txt']})
        self.assertEqual([(p, o) for p, o, _ in ops], [("hello.txt", "write")])
        ops, _ = parse_tool_args_windows({"command": r"rm C:\Users\bob\old.txt && cp a.txt /c/Users/bob/b.txt"})
        self.assertEqual([(p, o) for p, o, _ in ops], [("C:/Users/bob/old.txt", "delete"), ("/c/Users/bob/b.txt", "copy")])

    def test_powershell_and_cmd(self):
        self.assertEqual(self.ops(r'Set-Content -Path C:\x\a.txt -Value "hi"'), [("C:/x/a.txt", "write")])
        self.assertEqual(self.ops(r'"hi" | Out-File C:\x\b.txt -Encoding utf8'), [("C:/x/b.txt", "write")])
        self.assertEqual(self.ops(r"Remove-Item -LiteralPath C:\x\c.txt -Force"), [("C:/x/c.txt", "delete")])
        self.assertEqual(self.ops(r"Move-Item C:\x\a.txt C:\y\a.txt"), [("C:/x/a.txt", "delete"), ("C:/y/a.txt", "move")])
        self.assertEqual(self.ops(r"New-Item -ItemType Directory -Path C:\x\new"), [("C:/x/new", "mkdir")])
        self.assertEqual(self.ops(r"New-Item -Path C:\x -Name n.txt"), [("C:/x/n.txt", "create")])
        self.assertEqual(self.ops(r"Rename-Item C:\x\a.txt b.txt"), [("C:/x/a.txt", "delete"), ("C:/x/b.txt", "move")])
        self.assertEqual(self.ops(r"Invoke-WebRequest -Uri https://e.test/p -OutFile C:\x\p.exe"), [("C:/x/p.exe", "write")])
        self.assertEqual(self.ops(r'powershell -NoProfile -Command "Remove-Item C:\x\d.txt"'), [("C:/x/d.txt", "delete")])
        self.assertEqual(self.ops(r"cmd /c del /q C:\x\e.txt"), [("C:/x/e.txt", "delete")])


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_csvs_are_found_by_header(self):
        write_csv(os.path.join(self.dir, "20261118_MFTECmd_$MFT_Output.csv"), MFT_HEADER, [])
        os.makedirs(os.path.join(self.dir, "sub"))
        write_csv(os.path.join(self.dir, "sub", "renamed.csv"), USN_HEADER, [])
        write_csv(os.path.join(self.dir, "2026-11-18T14_06_25_CopyLog.csv"), ["CopiedTimestamp", "SourceFile"], [])
        found = ntfs.find_csvs([self.dir])
        self.assertEqual([os.path.basename(p) for p in found["mft"]], ["20261118_MFTECmd_$MFT_Output.csv"])
        self.assertEqual([os.path.basename(p) for p in found["usn"]], ["renamed.csv"])

    def test_drive_parents_filtering_and_flags(self):
        write_csv(os.path.join(self.dir, "mft.csv"), MFT_HEADER, [
            mft_row(40, r".\Users", "bob", T - 9000, is_dir=True),
            mft_row(41, r".\Users\bob", "Desktop", T - 9000, is_dir=True),
            mft_row(50, r".\Users\bob\Desktop", "Wanted.txt", T - 5000, T + 1),
            mft_row(51, r".\Users\bob\Desktop", "old.txt", T - 5000),           # outside spans, not wanted
            mft_row(52, r".\Windows\Prefetch", "X.pf", T + 1),                  # noise
            mft_row(53, r".\Users\bob\Desktop", "during.txt", T + 1),           # in a span
            mft_row(54, r".\Users\bob\Desktop", "stomped.txt", T - 90000, fn_created=T - 10, si_fn=True),
        ])
        write_csv(os.path.join(self.dir, "j.csv"), USN_HEADER, [
            usn_row("", "Wanted.txt", T + 1, "DataExtend|Close", parent_entry=41, with_path=False),
            usn_row(r".\Users\bob\Desktop", "other.txt", T - 400, "FileCreate"),
        ])
        csvs = ntfs.find_csvs([self.dir])
        wanted = {"c:/users/bob/desktop/wanted.txt", "c:/users/bob/desktop/stomped.txt"}
        ev = ntfs.load(csvs, wanted, ntfs.Spans([(T - 1, T + 4)]), is_noise_windows)
        self.assertIn("c:/users/bob/desktop/wanted.txt", ev.entries)
        self.assertIn("c:/users/bob/desktop/during.txt", ev.entries)
        self.assertNotIn("c:/users/bob/desktop/old.txt", ev.entries)
        self.assertNotIn("c:/windows/prefetch/x.pf", ev.entries)
        self.assertEqual(ev.entries["c:/users/bob/desktop/wanted.txt"]["display"], "C:/Users/bob/Desktop/Wanted.txt")
        self.assertEqual(ev.entries["c:/users/bob/desktop/stomped.txt"]["flags"], ["si_before_fn"])
        # $J parent resolved from the $MFT directory entries (MFTECmd run without -m)
        self.assertEqual([r for _, r in ev.journal["c:/users/bob/desktop/wanted.txt"]], [("Close", "DataExtend")])
        self.assertNotIn("c:/users/bob/desktop/other.txt", ev.journal)  # outside spans, not wanted
        self.assertEqual(ev.coverage["C"][0], ntfs.parse_time(mt(T - 400)))


class JournalVerdictTests(unittest.TestCase):
    def run_check(self, records, mft_rows, usn_rows=None):
        with tempfile.TemporaryDirectory() as d:
            write_csv(os.path.join(d, "mft.csv"), MFT_HEADER, mft_rows)
            if usn_rows is not None:
                write_csv(os.path.join(d, "j.csv"), USN_HEADER, usn_rows)
            csvs = ntfs.find_csvs([d])

            def loader(wanted, ranges, is_noise):
                return ntfs.load(csvs, wanted, ntfs.Spans(ranges), is_noise)
            stats = check_files(records, None, "windows", loader)
        return records, stats

    D = r".\Users\bob\Desktop"
    START = usn_row(r".\Users\bob", "x.tmp", T - 3600, "FileCreate")  # the journal reaches back an hour

    def test_write_confirmed_although_changed_later(self):
        recs = file_tool("w1", r"C:\Users\bob\Desktop\report.txt", content="hello")
        recs, stats = self.run_check(recs, [mft_row(60, self.D, "report.txt", T + 1, T + 600, size=99)], [
            self.START,
            usn_row(self.D, "report.txt", T + 1, "FileCreate"),
            usn_row(self.D, "report.txt", T + 1.2, "DataExtend|FileCreate|Close"),
            usn_row(self.D, "report.txt", T + 600, "DataOverwrite"),
            usn_row(self.D, "report.txt", T + 600.1, "DataOverwrite|Close"),
        ])
        f = ops_for(recs, "w1")[0]
        self.assertEqual(f.extra["resolved_path"], "C:/Users/bob/Desktop/report.txt")
        self.assertEqual(f.extra["disk_verdict"], "confirmed")
        self.assertTrue(f.extra["journal"]["confirms"])
        self.assertEqual([(e["kind"], e["by"]) for e in f.extra["later_events"]], [("modified", None)])
        self.assertNotIn("size_mismatch", f.extra)
        self.assertEqual(stats["journal_confirmed"], 1)

    def test_covered_and_no_write_means_not_changed(self):
        recs = file_tool("w1", "C:/Users/bob/Desktop/a.txt")
        recs, _ = self.run_check(recs, [mft_row(61, self.D, "a.txt", T - 5000, T + 300)], [
            self.START, usn_row(self.D, "a.txt", T + 300, "DataExtend")])
        f = ops_for(recs, "w1")[0]
        self.assertEqual(f.extra["disk_verdict"], "not_changed")
        self.assertTrue(f.extra["journal"]["covered"])
        self.assertEqual(f.extra["later_events"][0]["kind"], "modified")

    def test_journal_starting_after_the_call_keeps_the_snapshot_verdict(self):
        recs = file_tool("w1", "C:/Users/bob/Desktop/a.txt")
        recs, stats = self.run_check(recs, [mft_row(61, self.D, "a.txt", T - 5000, T + 300)], [
            usn_row(self.D, "a.txt", T + 300, "DataExtend")])
        f = ops_for(recs, "w1")[0]
        self.assertEqual(f.extra["disk_verdict"], "changed_later")
        self.assertFalse(f.extra["journal"]["covered"])
        self.assertEqual(stats["journal_not_covered"], 1)

    def test_mft_only_works_like_the_bodyfile(self):
        recs = file_tool("w1", "C:/Users/bob/Desktop/a.txt")
        recs, _ = self.run_check(recs, [mft_row(61, self.D, "a.txt", T + 1)])
        f = ops_for(recs, "w1")[0]
        self.assertEqual(f.extra["disk_verdict"], "confirmed")
        self.assertFalse(f.extra["journal"]["covered"])

    def test_write_then_deleted_by_a_later_call(self):
        recs = file_tool("w1", "C:/Users/bob/Desktop/tmp.txt") + \
            file_tool("d1", "C:/Users/bob/Desktop/tmp.txt", op="delete", tool="delete_file", start=T + 100)
        recs, _ = self.run_check(recs, [mft_row(62, self.D, "tmp.txt", T + 1, in_use=False)], [
            self.START,
            usn_row(self.D, "tmp.txt", T + 1, "FileCreate|DataExtend|Close"),
            usn_row(self.D, "tmp.txt", T + 101, "FileDelete|Close")])
        w, d = ops_for(recs, "w1")[0], ops_for(recs, "d1")[0]
        self.assertEqual(w.extra["disk_verdict"], "confirmed")
        self.assertEqual(w.extra["later_events"][0]["kind"], "deleted")
        self.assertEqual(w.extra["later_events"][0]["by"]["tool_call_id"], "d1")
        self.assertIn("mft_deleted_entry", w.extra)
        self.assertEqual(d.extra["disk_verdict"], "deleted")
        self.assertTrue(d.extra["journal"]["confirms"])

    def test_bash_command_on_windows(self):
        sess = Record(app="hermes", artifact_type="session", session_id="s1", extra={"cwd": r"C:\Users\bob"})
        recs = [sess] + call("t1", "terminal", {"cmd": ["bash", "-lc", 'echo "Hello" > hello.txt']})
        recs, _ = self.run_check(recs, [mft_row(63, r".\Users\bob", "hello.txt", T + 1),
                                        mft_row(64, r".\Users\bob\AppData\Local\Temp", "t.tmp", T + 1)], [
            self.START, usn_row(r".\Users\bob", "hello.txt", T + 1, "FileCreate|DataExtend|Close")])
        ops = ops_for(recs, "t1")
        self.assertEqual([o.extra["resolved_path"] for o in ops], ["C:/Users/bob/hello.txt"])
        self.assertEqual(ops[0].extra["detection"], ["command", "time_window"])
        self.assertEqual(ops[0].extra["disk_verdict"], "confirmed")

    def test_permission_change_confirmed_by_security_change(self):
        self.assertEqual(parse_windows_shell(r"icacls C:\x\a.txt /grant bob:F")[0][:2], ("C:/x/a.txt", "permissions"))
        self.assertEqual(parse_windows_shell(r"attrib +h C:\x\a.txt")[0][:2], ("C:/x/a.txt", "permissions"))
        recs = call("c1", "terminal", {"command": r"icacls C:\Users\bob\Desktop\a.txt /grant bob:F"})
        recs, _ = self.run_check(recs, [mft_row(66, self.D, "a.txt", T - 5000)], [
            self.START, usn_row(self.D, "a.txt", T + 1, "SecurityChange|Close")])
        f = [o for o in ops_for(recs, "c1") if o.extra["operation"] == "permissions"][0]
        self.assertEqual(f.extra["disk_verdict"], "confirmed")
        self.assertTrue(f.extra["journal"]["confirms"])

    def test_timestomp_flag_is_carried(self):
        recs = file_tool("r1", "C:/Users/bob/Desktop/s.txt", op="read", tool="read_file")
        recs, _ = self.run_check(recs, [mft_row(65, self.D, "s.txt", T - 90000, fn_created=T - 10)])
        self.assertEqual(ops_for(recs, "r1")[0].extra["timestamp_flags"], ["si_before_fn"])

    def test_no_csvs_means_not_checked(self):
        recs = file_tool("w1", "C:/Users/bob/a.txt")
        check_files(recs, None, "windows", lambda *a: None)
        f = ops_for(recs, "w1")[0]
        self.assertEqual(f.extra["disk_verdict"], "not_checked")
        self.assertIn("MFTECmd", f.extra["on_disk_reason"])


def i_file(original: str, deleted_epoch: int, version: int = 2, size: int = 5) -> bytes:
    """A Recycle Bin $I file."""
    ft = int((deleted_epoch + 11644473600) * 10_000_000)
    path = original.encode("utf-16-le") + b"\x00\x00"
    if version == 1:
        return struct.pack("<QQQ", 1, size, ft) + path.ljust(520, b"\x00")
    return struct.pack("<QQQI", 2, size, ft, len(path) // 2) + path


def mft_record(data: bytes, sequence: int = 1) -> bytes:
    """A 1024-byte FILE record holding DATA as resident unnamed $DATA (fixups included)."""
    rec = bytearray(1024)
    rec[0:4] = b"FILE"
    struct.pack_into("<HH", rec, 4, 48, 3)          # update sequence array at 48, 3 entries
    struct.pack_into("<H", rec, 16, sequence)
    struct.pack_into("<H", rec, 20, 56)             # first attribute
    struct.pack_into("<I", rec, 28, 1024)
    struct.pack_into("<H", rec, 48, 0x0101)         # update sequence number
    attr_len = (24 + len(data) + 7) // 8 * 8
    struct.pack_into("<IIBB", rec, 56, 0x80, attr_len, 0, 0)
    struct.pack_into("<IH", rec, 56 + 16, len(data), 24)
    rec[56 + 24:56 + 24 + len(data)] = data
    struct.pack_into("<I", rec, 56 + attr_len, 0xFFFFFFFF)
    for i in (1, 2):                                # sector ends hold the USN; originals go in the array
        rec[48 + 2 * i:50 + 2 * i] = rec[i * 512 - 2:i * 512]
        rec[i * 512 - 2:i * 512] = b"\x01\x01"
    return bytes(rec)


BIN = r".\$Recycle.Bin\S-1-5-21-1-1001"


class RecycleBinAndIndexWordTests(unittest.TestCase):
    """C:\\Lab\\work\\hello.txt written by the agent, then the folder deleted to the Recycle Bin."""

    def run_check(self, records, extra_rows=()):
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "C", "$MFT")
            os.makedirs(os.path.dirname(raw))
            with open(raw, "wb") as fh:
                fh.write(b"\x00" * 1024 * 70 + mft_record(i_file(r"C:\Lab\work", T + 5000)))
            rows = [dict(mft_row(70, BIN, "$IAB12CD", T + 5000), SourceFile=raw),
                    dict(mft_row(71, BIN, "$RAB12CD", T - 700, is_dir=True), SourceFile=raw),
                    dict(mft_row(72, BIN + r"\$RAB12CD", "hello.txt", T + 1, size=5), SourceFile=raw),
                    *extra_rows]
            write_csv(os.path.join(d, "mft.csv"), MFT_HEADER, rows)
            csvs = ntfs.find_csvs([d])

            def loader(wanted, ranges, is_noise, word_queries=None):
                return ntfs.load(csvs, wanted, ntfs.Spans(ranges), is_noise, word_queries=word_queries)
            stats = check_files(records, None, "windows", loader)
        return records, stats

    def test_i_file_versions(self):
        for v in (1, 2):
            got = ntfs.parse_i_file(i_file(r"C:\Lab\work", T, version=v))
            self.assertEqual(got["original_path"], r"C:\Lab\work")
            self.assertAlmostEqual(got["deleted"], T, delta=1)
        self.assertIsNone(ntfs.parse_i_file(b"\x00" * 40))

    def test_recycled_file_keeps_the_write_verdict(self):
        recs, stats = self.run_check(file_tool("w1", r"C:\Lab\work\hello.txt", content="hello"))
        f = ops_for(recs, "w1")[0]
        self.assertEqual(f.extra["disk_verdict"], "recycled")
        self.assertEqual(f.extra["verdict_before_recycle"], "confirmed")
        self.assertEqual(f.extra["resolved_path"], "C:/Lab/work/hello.txt")
        self.assertTrue(f.extra["recycled"]["recycle_path"].endswith("/$RAB12CD/hello.txt"))
        self.assertEqual(f.extra["recycled"]["recycled_item"], "C:/Lab/work")
        self.assertEqual(f.extra["later_events"][-1]["kind"], "recycled")
        self.assertEqual(stats["in_recycle_bin"], 1)

    def test_recycled_delete_is_consistent(self):
        recs, _ = self.run_check(file_tool("d1", r"C:\Lab\work", op="delete", tool="delete_file", start=T + 4999))
        self.assertEqual(ops_for(recs, "d1")[0].extra["disk_verdict"], "deleted")

    def test_index_words_call_gets_its_file(self):
        sess = Record(app="hermes", artifact_type="session", session_id="s1")
        fts = dict(app="hermes", session_id="s1", provenance="recovered_fts", source_original_path=STATE,
                   timestamp_origin="estimated: the full-text index keeps no time")
        c = Record(artifact_type="tool_call", tool_name="write_file", record_id="r1",
                   tool_args="content hello path c lab work hello txt", timestamp_utc=ts(T), **fts)
        s = Record(artifact_type="tool_call", tool_name="search_files", record_id="r2",
                   tool_args="path c lab work pattern txt", timestamp_utc=ts(T + 10), **fts)
        nxt = Record(app="hermes", artifact_type="message", session_id="s1", timestamp_utc=ts(T + 30))
        recs, stats = self.run_check([sess, c, s, nxt], [mft_row(80, r".\Lab", "other", T - 9000, is_dir=True)])
        ops = [r for r in recs if r.artifact_type == "file_operation"]
        w = [o for o in ops if o.extra.get("call_record_id") == "r1"]
        self.assertEqual([o.extra["path"] for o in w], ["C:/Lab/work/hello.txt"])  # not C:/Lab/work too
        self.assertEqual(w[0].extra["detection"], ["index_words"])
        self.assertEqual(w[0].extra["verdict_before_recycle"], "confirmed")  # run lasts to the next message
        self.assertEqual(w[0].extra["disk_verdict"], "recycled")
        srch = [o for o in ops if o.extra.get("call_record_id") == "r2"]
        self.assertEqual([(o.extra["path"], o.extra["operation"]) for o in srch], [("C:/Lab/work", "search")])
        self.assertEqual(stats["detected_by_index_words"], 2)

    def test_widest_and_ambiguous_matches(self):
        from alibitrace.filecheck import _widest_matches
        words = ntfs.index_words("path c lab work hello txt")
        self.assertEqual(_widest_matches(words, ["C:/Lab/work", "C:/Lab/work/hello.txt"]),
                         [("C:/Lab/work/hello.txt", False)])
        self.assertEqual(_widest_matches(words, ["C:/lab/work/hello.txt", "C:/lab-work/hello.txt"]),
                         [("C:/lab-work/hello.txt", True), ("C:/lab/work/hello.txt", True)])


if __name__ == "__main__":
    unittest.main()
