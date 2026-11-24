"""File checks against the bodyfile: path resolution, command/code parsing, the time window,
explicit on-disk status and collapsing of large changes. Synthetic records and bodyfile only."""

import json
import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace.filecheck import check_files, collapse, parse_python, parse_shell, resolve  # noqa: E402
from alibitrace.schema import Record  # noqa: E402

HOME = "/home/alice"
STATE = f"{HOME}/.hermes/state.db"


def ts(sec: int) -> str:
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


T = 1_794_000_000  # call start (whole seconds)


def bf_entry(mtime, crtime=None, size=10, mode="-rw-r--r--"):
    return {"mode": mode, "uid": "1000", "gid": "1000", "size": size,
            "atime": mtime, "mtime": mtime, "ctime": mtime, "crtime": crtime or mtime}


def call(cid, tool, args, start=T, end=T + 2, session="s1"):
    c = Record(app="hermes", artifact_type="tool_call", session_id=session, tool_name=tool, tool_call_id=cid,
               tool_args=json.dumps(args), timestamp_utc=ts(start), source_original_path=STATE)
    r = Record(app="hermes", artifact_type="tool_result", session_id=session, tool_call_id=cid,
               timestamp_utc=ts(end), source_original_path=STATE)
    return [c, r]


def ops_for(records, cid):
    return [r for r in records if r.artifact_type == "file_operation" and r.tool_call_id == cid]


class ResolveTests(unittest.TestCase):
    def test_home_and_relative_paths(self):
        self.assertEqual(resolve("~/hello.txt", HOME, None)[0], f"{HOME}/hello.txt")
        self.assertEqual(resolve("$HOME/a/../b.txt", HOME, None)[0], f"{HOME}/b.txt")
        self.assertEqual(resolve("notes/x.md", HOME, "/srv/proj")[0], "/srv/proj/notes/x.md")
        self.assertEqual(resolve("x.md", HOME, "~/work")[0], f"{HOME}/work/x.md")

    def test_unresolvable_paths_say_why(self):
        self.assertIsNone(resolve("x.md", HOME, None)[0])
        self.assertIn("variable", resolve("$OUT/x", HOME, None)[1])
        self.assertIn("pattern", resolve("*.log", HOME, "/tmp")[1])


class ParseTests(unittest.TestCase):
    def ops(self, cmd):
        return [(p, o) for p, o, _ in parse_shell(cmd) if o != "cd"]

    def test_redirections_and_common_commands(self):
        self.assertEqual(self.ops("echo hi > ~/hello.txt"), [("~/hello.txt", "write")])
        self.assertEqual(self.ops("grep x f 2>/dev/null >> log.txt"), [("log.txt", "append")])
        self.assertEqual(self.ops("cmd 2>&1 | tee -a out.txt"), [("out.txt", "append")])
        self.assertEqual(self.ops("touch a b && mkdir -p d"), [("a", "create"), ("b", "create"), ("d", "mkdir")])
        self.assertEqual(self.ops("sed -i 's/a/b/' ~/.env"), [("~/.env", "modify")])
        self.assertEqual(self.ops("cp src.txt /tmp/dst.txt"), [("/tmp/dst.txt", "copy")])
        self.assertEqual(self.ops("rm -f old.txt 2>/dev/null"), [("old.txt", "delete")])
        self.assertEqual(self.ops("sudo bash -c 'echo x > /etc/motd'"), [("/etc/motd", "write")])
        self.assertEqual(self.ops("curl -s -o page.html https://example.com"), [("page.html", "write")])

    def test_cd_is_followed(self):
        out = parse_shell("cd ~/proj && touch a.txt")
        self.assertEqual(out[0][1:], ("cd", "~/proj"))
        self.assertEqual(out[1][:2], ("a.txt", "create"))

    def test_python(self):
        code = ("import os, shutil, subprocess\nfrom pathlib import Path\n"
                "p = os.path.expanduser('~/out.txt')\n"
                "with open(p, 'w') as fh: fh.write('x')\n"
                "Path('~/notes.md').expanduser().write_text('y')\n"
                "open('/etc/hosts').read()\n"
                "shutil.move('/tmp/a', '/srv/b')\n"
                "subprocess.run('echo z > ~/z.txt', shell=True)\n")
        got = {(p, o) for p, o, _ in parse_python(code)}
        self.assertIn(("~/out.txt", "write"), got)
        self.assertIn(("~/notes.md", "write"), got)
        self.assertIn(("/srv/b", "move"), got)
        self.assertIn(("~/z.txt", "write"), got)
        self.assertNotIn(("/etc/hosts", "write"), got)


class CollapseTests(unittest.TestCase):
    def test_installs_collapse_and_lone_files_stay(self):
        sp = f"{HOME}/.venv/lib/site-packages"
        paths = [f"{sp}/{pkg}/{f}.py" for pkg in ("a", "b", "c", "d") for f in ("x", "y", "z")]
        paths += [f"{HOME}/.config/app.conf", f"{HOME}/Desktop/hello.txt"]
        out = dict(collapse(paths, 3))
        self.assertEqual(len(out[sp]), 12)
        self.assertEqual(out[f"{HOME}/Desktop/hello.txt"], [])
        self.assertEqual(len(collapse(paths, 100)), len(paths))


class CheckFilesTests(unittest.TestCase):
    def setUp(self):
        self.session = Record(app="hermes", artifact_type="session", session_id="s1", extra={"cwd": f"{HOME}/proj"},
                              source_original_path=STATE)
        self.bodyfile = {
            f"{HOME}/hello.txt": bf_entry(T + 1),                       # written by the echo below
            f"{HOME}/proj/report.md": bf_entry(T - 5000),               # old file the agent read
            f"{HOME}/side-effect.txt": bf_entry(T + 2),                 # changed in the window, not named
            f"{HOME}/.cache/thing/blob": bf_entry(T + 1),               # noise
            f"{HOME}/.hermes/logs/agent.log": bf_entry(T + 1),          # the agent's own log: noise
            f"{HOME}/.hermes/.env": bf_entry(T + 1),                    # user-relevant agent file: kept
            f"{HOME}/proj": bf_entry(T - 9000, mode="drwxr-xr-x"),
        }

    def run_check(self, records, bodyfile=None, os_name="linux"):
        stats = check_files(records, self.bodyfile if bodyfile is None else bodyfile, os_name)
        return records, stats

    def file_tool(self, path, op="read"):
        c = call("f1", "read_file", {"path": path})
        f = Record(app="hermes", artifact_type="file_operation", session_id="s1", tool_call_id="f1",
                   tool_name="read_file", content=path, extra={"path": path, "operation": op},
                   source_original_path=STATE)
        return [self.session] + c + [f]

    def test_file_tool_status_is_explicit(self):
        recs, _ = self.run_check(self.file_tool("report.md"))
        f = ops_for(recs, "f1")[0]
        self.assertEqual(f.extra["on_disk"], "present")
        self.assertEqual(f.extra["resolved_path"], f"{HOME}/proj/report.md")
        self.assertFalse(f.extra["changed_during_call"])

        recs, _ = self.run_check(self.file_tool("~/missing.txt"))
        self.assertEqual(ops_for(recs, "f1")[0].extra["on_disk"], "not_found")

        recs, _ = self.run_check(self.file_tool("~/hello.txt"), bodyfile={})
        f = ops_for(recs, "f1")[0]
        self.assertEqual(f.extra["on_disk"], "not_checked")
        self.assertIn("no bodyfile", f.extra["on_disk_reason"])

    def test_shell_call_found_by_command_and_window(self):
        recs = [self.session] + call("c1", "terminal", {"command": "echo hi > ~/hello.txt"})
        recs, stats = self.run_check(recs)
        by_path = {f.extra.get("resolved_path") or f.content: f for f in ops_for(recs, "c1")}
        hello = by_path[f"{HOME}/hello.txt"]
        self.assertEqual(hello.extra["detection"], ["command", "time_window"])
        self.assertEqual(hello.extra["on_disk"], "present")
        self.assertTrue(hello.extra["changed_during_call"])
        side = by_path[f"{HOME}/side-effect.txt"]
        self.assertEqual(side.extra["detection"], ["time_window"])
        self.assertIn(f"{HOME}/.hermes/.env", by_path)
        self.assertNotIn(f"{HOME}/.cache/thing/blob", by_path)
        self.assertNotIn(f"{HOME}/.hermes/logs/agent.log", by_path)
        self.assertEqual(stats["detected_by_both"], 1)

    def test_code_call_and_deletion(self):
        code = "import os\nos.remove(os.path.expanduser('~/gone.txt'))\nopen('out.csv', 'w').write('a')\n"
        recs = [self.session] + call("c2", "execute_code", {"code": code}, start=T - 3000, end=T - 2999)
        recs, _ = self.run_check(recs)
        by_path = {f.extra.get("resolved_path") or f.content: f for f in ops_for(recs, "c2")}
        gone = by_path[f"{HOME}/gone.txt"]
        self.assertEqual((gone.extra["operation"], gone.extra["on_disk"]), ("delete", "not_found"))
        out = by_path[f"{HOME}/proj/out.csv"]
        self.assertEqual((out.extra["detection"], out.extra["on_disk"]), (["command"], "not_found"))

    def test_large_changes_are_grouped(self):
        bf = dict(self.bodyfile)
        for i in range(300):
            bf[f"{HOME}/.venv/lib/site-packages/pkg{i % 30}/m{i}.py"] = bf_entry(T + 1)
        recs = [self.session] + call("c3", "terminal", {"command": "pip install -r req.txt"})
        recs, stats = self.run_check(recs, bodyfile=bf)
        ops = ops_for(recs, "c3")
        self.assertLessEqual(len(ops), 12)
        grouped = [f for f in ops if f.extra.get("group_count")]
        self.assertEqual(sum(f.extra["group_count"] for f in grouped), 300)
        self.assertEqual(stats.get("omitted_over_cap", 0), 0)

    def file_op(self, cid, tool, path, op, args, start):
        recs = call(cid, tool, args, start=start, end=start + 1)
        recs.append(Record(app="hermes", artifact_type="file_operation", session_id="s1", tool_call_id=cid,
                           tool_name=tool, content=path, extra={"path": path, "operation": op},
                           source_original_path=STATE))
        return recs

    def test_verdict_write_then_patch(self):
        path = f"{HOME}/Desktop/test.txt"
        bf = {path: bf_entry(T + 100, size=26)}
        recs = [self.session]
        recs += self.file_op("w1", "write_file", path, "write", {"path": path, "content": "testtest"}, T)
        recs += self.file_op("p1", "patch", path, "modify", {"path": path}, T + 100)
        recs, stats = self.run_check(recs, bodyfile=bf)
        w, p = ops_for(recs, "w1")[0].extra, ops_for(recs, "p1")[0].extra
        self.assertEqual(w["disk_verdict"], "changed_later")
        self.assertEqual(w["expected_size"], 8)
        self.assertEqual(w["file_size"], 26)
        self.assertEqual(w["changed_later_by"]["tool_call_id"], "p1")
        self.assertEqual(p["disk_verdict"], "confirmed")
        self.assertEqual(stats["verdict_changed_later"], 1)

    def test_two_later_changes_are_reported_separately(self):
        path = f"{HOME}/.hermes/.env"
        bf = {path: bf_entry(T + 900, crtime=T + 401, size=500)}
        recs = [self.session]
        recs += self.file_op("c1", "execute_code", path, "write", {}, T)
        recs += self.file_op("s1", "terminal", path, "modify", {}, T + 400)
        recs, _ = self.run_check(recs, bodyfile=bf)
        first, sed = ops_for(recs, "c1")[0].extra, ops_for(recs, "s1")[0].extra
        self.assertEqual(first["disk_verdict"], "changed_later")
        self.assertEqual([(ev["kind"], (ev["by"] or {}).get("tool_call_id")) for ev in first["later_events"]],
                         [("replaced", "s1"), ("modified", None)])
        self.assertEqual(sed["disk_verdict"], "confirmed")
        self.assertEqual([(ev["kind"], ev["by"]) for ev in sed["later_events"]], [("modified", None)])

    def test_other_verdicts(self):
        bf = {f"{HOME}/old.txt": bf_entry(T - 500), f"{HOME}/kept.txt": bf_entry(T - 500)}
        recs = [self.session]
        recs += self.file_op("r1", "read_file", f"{HOME}/old.txt", "read", {}, T)
        recs += self.file_op("w2", "write_file", f"{HOME}/old.txt", "write", {"content": "x"}, T + 10)
        recs += self.file_op("d1", "delete_file", f"{HOME}/gone.txt", "delete", {}, T + 20)
        recs += self.file_op("d2", "delete_file", f"{HOME}/kept.txt", "delete", {}, T + 30)
        recs += self.file_op("w3", "write_file", f"{HOME}/never.txt", "write", {"content": "x"}, T + 40)
        recs, _ = self.run_check(recs, bodyfile=bf)
        got = {cid: ops_for(recs, cid)[0].extra["disk_verdict"] for cid in ("r1", "w2", "d1", "d2", "w3")}
        self.assertEqual(got, {"r1": "exists", "w2": "not_changed", "d1": "deleted",
                               "d2": "still_present", "w3": "missing"})

    def test_no_file_times_is_not_confirmed(self):
        path = f"{HOME}/notimes.txt"
        bf = {path: {"mode": "-rw-r--r--", "size": 5}}
        recs = [self.session] + self.file_op("w1", "write_file", path, "write", {"content": "hello"}, T)
        recs, _ = self.run_check(recs, bodyfile=bf)
        e = ops_for(recs, "w1")[0].extra
        self.assertEqual(e["disk_verdict"], "exists")
        self.assertTrue(e["no_file_times"])

    def test_permission_changes_use_ctime(self):
        path = f"{HOME}/key.pem"
        changed = {path: dict(bf_entry(T - 5000), ctime=T + 1)}   # chmod moved only ctime
        untouched = {path: bf_entry(T - 5000)}
        self.assertEqual([(p, o) for p, o, _ in parse_shell("chmod 600 ~/key.pem")], [("~/key.pem", "permissions")])
        recs = [self.session] + call("c1", "terminal", {"command": "chmod 600 ~/key.pem"})
        recs, _ = self.run_check(recs, bodyfile=changed)
        self.assertEqual(ops_for(recs, "c1")[0].extra["disk_verdict"], "confirmed")
        recs = [self.session] + call("c1", "terminal", {"command": "chown bob ~/key.pem"})
        recs, _ = self.run_check(recs, bodyfile=untouched)
        self.assertEqual(ops_for(recs, "c1")[0].extra["disk_verdict"], "not_changed")

    def test_added_file_records_carry_the_call_attribution(self):
        recs = [self.session] + call("c1", "terminal", {"command": "echo hi > ~/hello.txt"})
        c = recs[1]
        c.record_id, c.attribution, c.attribution_basis = "call-1", "user_requested", "db_link"
        c.originating_instruction_id, c.originating_instruction_text = "msg-1", "say hi"
        recs, _ = self.run_check(recs)
        f = ops_for(recs, "c1")[0]
        self.assertEqual((f.attribution, f.attribution_basis, f.originating_instruction_text),
                         ("user_requested", "db_link", "say hi"))
        self.assertIn("call-1", f.corroborated_by)

    def test_call_rebuilt_from_the_log_gets_time_window_files(self):
        # attribution rebuilds calls from agent.log: no tool call id, no arguments, a duration
        c = Record(app="hermes", artifact_type="tool_call", provenance="log_only", session_id="s1",
                   tool_name="terminal", timestamp_utc=ts(T), source_original_path=STATE,
                   record_id="logcall-1", attribution="autonomous", extra={"duration_s": 2})
        recs, _ = self.run_check([self.session, c])
        ops = [r for r in recs if r.artifact_type == "file_operation"]
        side = next(f for f in ops if f.content == f"{HOME}/side-effect.txt")
        self.assertEqual(side.extra["detection"], ["time_window"])
        self.assertEqual(side.extra["call_record_id"], "logcall-1")
        self.assertEqual(side.attribution, "autonomous")
        self.assertEqual(side.extra["disk_verdict"], "confirmed")

    def test_windows_collections_are_not_checked(self):
        recs, _ = self.run_check(self.file_tool("C:/Users/a/x.txt"), bodyfile={}, os_name="windows")
        f = ops_for(recs, "f1")[0]
        self.assertEqual(f.extra["on_disk"], "not_checked")
        self.assertIn("Windows", f.extra["on_disk_reason"])


if __name__ == "__main__":
    unittest.main()
