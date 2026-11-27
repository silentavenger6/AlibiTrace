"""Linux system logs: readers, coverage, integrity indicators, executable identity and execution matching.

Everything is synthetic: bytes and text built in the test (journal files with struct, utmp/pacct records,
syslog lines), laid out like the real formats. No real host log is used as a fixture."""

import gzip
import io
import json
import lzma
import os
import struct
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from alibitrace.inputs.rawdir import RawDirSource  # noqa: E402
from alibitrace.linuxlogs import audit_log, coverage, exeinfo, pacct, syslog_text, sysstat, utmp  # noqa: E402
from alibitrace.linuxlogs.common import YearlessClock, read_evidence, rotated  # noqa: E402
from alibitrace.linuxlogs.journal_file import JournalError, open_journal  # noqa: E402
from alibitrace.timeutil import LocalTime  # noqa: E402

T = 1_794_000_000          # 2026-11-06T22:40:00Z
SGT = LocalTime.from_spec("+08:00", "test")


# ---------------------------------------------------------------- synthetic journal files
def build_journal(entries, compact=False, xz_fields=(), zstd_fields=(), lz4_fields=(), truncate=None,
                  state=2, head_seqnum=1, seqnums=None):
    """A minimal journal file: header + one DATA object per field + one ENTRY per entry, objects in file order.
    ENTRIES: [(realtime_us, {FIELD: value})]."""
    incompat = (16 if compact else 0) | (1 if xz_fields else 0) | (8 if zstd_fields else 0) | (2 if lz4_fields else 0)
    body = bytearray()
    header_size = 272
    objects = []

    def put(obj: bytes) -> int:
        off = header_size + len(body)
        body.extend(obj)
        body.extend(b"\x00" * ((8 - len(obj) % 8) % 8))
        objects.append(off)
        return off

    seqs = seqnums or list(range(head_seqnum, head_seqnum + len(entries)))
    boot = bytes.fromhex("11" * 16)
    for (rt, fields), seq in zip(entries, seqs):
        offs = []
        for k, v in fields.items():
            payload = f"{k}={v}".encode()
            flags = 0
            if k in xz_fields:
                payload, flags = lzma.compress(payload, format=lzma.FORMAT_XZ), 1
            elif k in zstd_fields:
                payload, flags = b"\x28\xb5\x2f\xfd" + payload, 4
            elif k in lz4_fields:
                payload, flags = struct.pack("<Q", len(payload)) + payload, 2
            head_len = 72 if compact else 64
            obj = struct.pack("<BB6xQ", 1, flags, head_len + len(payload)) + b"\x00" * (head_len - 16) + payload
            offs.append(put(obj))
        items = b"".join(struct.pack("<I", o) for o in offs) if compact else \
            b"".join(struct.pack("<QQ", o, 0) for o in offs)
        obj = struct.pack("<BB6xQ", 3, 0, 64 + len(items)) + struct.pack("<QQQ", seq, rt, rt) + boot + \
            struct.pack("<Q", 0) + items
        put(obj)
    hdr = bytearray(header_size)
    hdr[0:8] = b"LPKSHHRH"
    struct.pack_into("<II", hdr, 8, 0, incompat)
    hdr[16] = state
    hdr[72:88] = bytes.fromhex("22" * 16)
    struct.pack_into("<15Q", hdr, 88, header_size, len(body), 0, 0, 0, 0, objects[-1] if objects else 0,
                     len(objects), len(entries), seqs[-1] if seqs else 0, seqs[0] if seqs else 0, 0,
                     entries[0][0] if entries else 0, entries[-1][0] if entries else 0, 0)
    data = bytes(hdr) + bytes(body)
    return data[:truncate] if truncate else data


def us(t):
    return int(t * 1_000_000)


class JournalReaderTests(unittest.TestCase):
    def entries(self):
        return [(us(T), {"_COMM": "bash", "_PID": "100", "_CMDLINE": "bash -c ls", "MESSAGE": "hello",
                         "_BOOT_ID": "11" * 16}),
                (us(T + 1), {"_COMM": "sudo", "_PID": "101", "SYSLOG_IDENTIFIER": "sudo",
                             "MESSAGE": "    bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id"})]

    def test_regular_and_compact_layouts(self):
        for compact in (False, True):
            j = open_journal(build_journal(self.entries(), compact=compact))
            got = list(j.entries())
            self.assertEqual(len(got), 2, compact)
            self.assertEqual(got[0]["fields"]["_CMDLINE"], "bash -c ls")
            self.assertEqual(got[1]["seqnum"], 2)
            self.assertTrue(j.stats["complete"])
            self.assertEqual(j.compact, compact)

    def test_xz_field_decoded_and_zstd_lz4_fields_unreadable_but_entry_kept(self):
        j = open_journal(build_journal(self.entries(), xz_fields=("MESSAGE",), zstd_fields=("_CMDLINE",)))
        got = list(j.entries())
        self.assertEqual(got[0]["fields"]["MESSAGE"], "hello")            # xz decoded
        self.assertNotIn("_CMDLINE", got[0]["fields"])                    # zstd: no stdlib decoder (pre-3.14)
        self.assertEqual(got[0]["fields"]["_COMM"], "bash")               # the rest of the entry survives
        self.assertTrue(any("zstd" in r for r in j.stats["unreadable_fields"]) or
                        "_CMDLINE" in got[0]["fields"])
        j = open_journal(build_journal(self.entries(), lz4_fields=("MESSAGE",)))
        got = list(j.entries())
        self.assertNotIn("MESSAGE", got[0]["fields"])
        self.assertIn("lz4-compressed field: no lz4 decoder in the Python standard library", j.stats["unreadable_fields"])

    def test_truncated_dirty_file_reports_how_far_it_got(self):
        full = build_journal(self.entries(), state=1)
        j = open_journal(full[:len(full) - 20])
        got = list(j.entries())
        self.assertEqual(len(got), 1)
        self.assertFalse(j.stats["complete"])
        self.assertIn("invalid size", j.stats["stop_reason"])

    def test_not_a_journal_and_unknown_incompatible_flag(self):
        with self.assertRaises(JournalError):
            open_journal(b"x" * 400)
        data = bytearray(build_journal(self.entries()))
        struct.pack_into("<I", data, 12, 0x100)
        with self.assertRaises(JournalError) as ctx:
            open_journal(bytes(data))
        self.assertIn("unknown incompatible", str(ctx.exception))


# ---------------------------------------------------------------- text syslog
class SyslogTextTests(unittest.TestCase):
    def test_rfc3339_line_is_exact(self):
        p = syslog_text.parse_line("2026-11-27T10:15:02.123456+08:00 host sudo:     bob : TTY=pts/0 ; PWD=/home/bob ; "
                                   "USER=root ; COMMAND=/usr/bin/apt install -y curl", None)
        t, basis, note, host, tag, pid, msg = p
        self.assertEqual(basis, "exact")
        self.assertAlmostEqual(t, datetime(2026, 11, 27, 2, 15, 2, 123456, tzinfo=timezone.utc).timestamp(), places=3)
        kind, f = syslog_text.classify(tag, pid, msg)
        self.assertEqual(kind, "sudo")
        self.assertEqual(f["cmdline"], "/usr/bin/apt install -y curl")
        self.assertEqual((f["user"], f["run_as"], f["cwd"], f["claim"]), ("bob", "root", "/home/bob", "privileged_invocation"))

    def test_traditional_line_takes_year_from_mtime_and_rolls_back_over_new_year(self):
        mtime = datetime(2027, 1, 2, 4, 0, tzinfo=timezone.utc).timestamp()
        clock = YearlessClock(SGT, mtime, "bodyfile")
        t, basis, note, *_ = syslog_text.parse_line("Dec 31 23:59:00 host CRON[5]: (root) CMD (run-parts)", clock)
        self.assertEqual(basis, "syslog_no_year")
        self.assertEqual(datetime.fromtimestamp(t, timezone.utc).year, 2026)   # December belongs to the previous year
        self.assertIn("inferred", note)
        t2, *_ = syslog_text.parse_line("Jan  2 09:00:00 host CRON[6]: (root) CMD (x)", clock)
        self.assertEqual(datetime.fromtimestamp(t2, timezone.utc).date().isoformat(), "2027-01-02")
        self.assertIsNone(YearlessClock(SGT, None, "?").convert("Jan", 1, 0, 0, 0)[0])

    def test_structured_messages(self):
        cases = {
            ("pkexec", "bob: Executing command [USER=root] [TTY=unknown] [CWD=/home/bob] [COMMAND=/usr/bin/true]"): "pkexec",
            ("sshd", "Accepted publickey for bob from 192.0.2.4 port 50000 ssh2: ED25519"): "ssh_login",
            ("sshd", "Failed password for invalid user admin from 192.0.2.9 port 4000 ssh2"): "ssh_failed",
            ("CRON", "(bob) CMD (/home/bob/agent.sh)"): "cron_cmd",
            ("systemd", "hermes-gateway.service: Consumed 2min 3.5s CPU time, 512.0M memory peak, 1.5M incoming IP traffic, 300K outgoing IP traffic."): "resource_accounting",
            ("systemd", "Started hermes-gateway.service - Hermes gateway."): "unit_started",
            ("kernel", "[UFW BLOCK] IN=ens33 OUT= MAC=00 SRC=192.0.2.1 DST=192.0.2.2 LEN=60 PROTO=TCP SPT=1 DPT=22"): "firewall",
            ("snoopy", "[login:bob ssh:((undefined)) sid:9 tty:/dev/pts/0 (0/bob) uid:bob(1000)/bob(1000) cwd:/tmp]: ls -la"): "snoopy_exec",
            ("ollama", '[GIN] 2026/11/25 - 13:16:34 | 200 |  1.2s |       127.0.0.1 | POST     "/api/chat"'): "app_request",
        }
        for (tag, msg), kind in cases.items():
            self.assertEqual(syslog_text.classify(tag, 1, msg)[0], kind, msg)
        _, f = syslog_text.classify("systemd", 1, "x.service: Consumed 2min 3.5s CPU time, 512.0M memory peak, "
                                                   "1.5M incoming IP traffic, 300K outgoing IP traffic.")
        self.assertEqual(f["metrics"]["cpu_seconds"], 123.5)
        self.assertEqual(f["metrics"]["memory_peak_bytes"], 512 * 1024 ** 2)
        self.assertEqual(f["metrics"]["ip_egress_bytes"], 300 * 1024)
        self.assertNotIn("io_read_bytes", f["metrics"])        # not reported -> absent (unknown), never 0


# ---------------------------------------------------------------- binary records
def utmp_record(typ, pid, line, user, host, sec, bo="<"):
    rec = bytearray(384)
    struct.pack_into(bo + "hxxi", rec, 0, typ, pid)
    rec[8:8 + len(line)] = line.encode()
    rec[44:44 + len(user)] = user.encode()
    rec[76:76 + len(host)] = host.encode()
    struct.pack_into(bo + "ii", rec, 340, sec, 0)
    return bytes(rec)


def acct_v3(comm, pid, ppid, uid, btime, elapsed_s, exitcode=0, flag=0):
    rec = struct.pack("<BBHIIIIIIf8H", flag, 3, 0, exitcode, uid, uid, pid, ppid, btime, elapsed_s * 100,
                      100, 50, 2048, 4096, 0, 0, 0, 0)
    return rec + comm.encode().ljust(16, b"\x00")


class BinaryRecordTests(unittest.TestCase):
    def test_wtmp_logins_boot_and_integrity_indicators(self):
        data = (utmp_record(2, 0, "~", "reboot", "6.8.0", T) + utmp_record(7, 42, "pts/0", "bob", "192.0.2.5", T + 10) +
                b"\x00" * 384 + utmp_record(8, 42, "pts/0", "", "", T + 5))
        events, info, ind = utmp.parse_utmp(data, "wtmp", "/var/log/wtmp")
        self.assertEqual([e["kind"] for e in events], ["boot", "login", "logout"])
        self.assertEqual(events[1]["user"], "bob")
        self.assertEqual(info["byte_order"], "little")
        self.assertEqual({i["kind"] for i in ind}, {"zeroed_records"})       # 5 s backwards is within tolerance
        events, _, ind = utmp.parse_utmp(utmp_record(7, 1, "pts/1", "a", "", T) + utmp_record(7, 2, "pts/1", "b", "", T - 600),
                                         "wtmp", "/var/log/wtmp")
        self.assertEqual([i["kind"] for i in ind], ["time_backwards"])

    def test_utmp_big_endian_and_unsupported_layout(self):
        events, info, _ = utmp.parse_utmp(utmp_record(7, 9, "tty1", "root", "", T, bo=">"), "wtmp", "/x")
        self.assertEqual((info["byte_order"], events[0]["user"]), ("big", "root"))
        junk = bytes(range(256)) + bytes(128)
        events, info, _ = utmp.parse_utmp(junk, "wtmp", "/x")
        self.assertEqual(info["status"], "unreadable")
        self.assertFalse(events)

    def test_pacct_v3_start_end_exit_and_fork_only(self):
        data = acct_v3("curl", 300, 200, 1000, T, 2.5, exitcode=0) + acct_v3("bash", 301, 200, 1000, T + 1, 0.1, flag=1)
        events, info = pacct.parse(data, "/var/log/account/pacct")
        self.assertEqual(info["status"], "found")
        e = events[0]
        self.assertEqual((e["comm"], e["pid"], e["ppid"], e["exit_status"], e["claim"]), ("curl", 300, 200, 0, "completion"))
        self.assertEqual(e["start_time"], T)
        self.assertAlmostEqual(e["time"], T + 2.5, places=1)
        self.assertTrue(events[1]["forked_only"])
        self.assertEqual(events[1]["claim"], "presence")                   # forked without exec: not an execution
        bad = bytearray(acct_v3("x", 1, 1, 0, T, 1))
        bad[1] = 2
        events, info = pacct.parse(bytes(bad), "/p")
        self.assertEqual(info["status"], "unreadable")

    def test_comp_t(self):
        self.assertEqual(pacct.comp_t(0x2001), 8)      # mantissa 1, exponent 1 -> 1 << 3


class AuditLogTests(unittest.TestCase):
    LINES = [
        'type=SYSCALL msg=audit(1794000000.100:77): arch=c000003e syscall=59 success=yes exit=0 a0=55 ppid=4000 pid=4001 '
        'auid=1000 uid=1000 gid=1000 ses=3 tty=pts0 comm="curl" exe="/usr/bin/curl" key=(null)',
        'type=EXECVE msg=audit(1794000000.100:77): argc=3 a0="curl" a1="-o" a2=2F746D702F78',
        'type=CWD msg=audit(1794000000.100:77): cwd="/home/bob"',
        'type=SYSCALL msg=audit(1794000001.000:78): arch=c000003e syscall=59 success=no exit=-2 ppid=4000 pid=4002 '
        'auid=1000 uid=1000 ses=3 comm="nothere" exe="/usr/bin/nothere"',
        'type=EXECVE msg=audit(1794000001.000:78): argc=1 a0="nothere"',
        "type=CONFIG_CHANGE msg=audit(1794000002.000:79): auid=0 ses=3 op=remove_rule key=(null) list=4 res=1",
    ]

    def test_grouped_exec_with_hex_argv_and_failed_exec(self):
        groups = list(audit_log.group_lines(enumerate(self.LINES, 1)))
        events = [audit_log.to_event(t, s, r, "audit", "/var/log/audit/audit.log") for t, s, r in groups]
        ok, failed, change = events
        self.assertEqual(ok["cmdline"], "curl -o /tmp/x")
        self.assertEqual((ok["ppid"], ok["auid"], ok["cwd"], ok["success"], ok["claim"]),
                         (4000, 1000, "/home/bob", True, "exec_success"))
        self.assertEqual((failed["success"], failed["claim"], failed["exit"]), (False, "exec_attempt", "-2"))
        self.assertEqual(change["kind"], "audit_config_change")


class SysstatTests(unittest.TestCase):
    def test_sar_cpu_and_interface_sections_with_scope(self):
        text = ("Linux 6.8.0 (vm) \t2026-11-13 \t_x86_64_\t(2 CPU)\n\n"
                "10:00:01        CPU      %usr     %nice      %sys   %iowait    %steal     %idle\n"
                "10:10:01        all      2.00      0.00      1.00      0.00      0.00     97.00\n"
                "10:20:01        all      4.00      0.00      1.00      0.00      0.00     95.00\n\n"
                "10:00:01        IFACE   rxpck/s   txpck/s    rxkB/s    txkB/s   rxcmp/s   txcmp/s  rxmcst/s   %ifutil\n"
                "10:10:01         ens33      1.00      1.00      2.00      1.00      0.00      0.00      0.00      0.00\n"
                "10:20:01         ens33      1.00      1.00      4.00      1.00      0.00      0.00      0.00      0.00\n"
                "10:20:01            lo      1.00      1.00      4.00      1.00      0.00      0.00      0.00      0.00\n")
        events, info = sysstat.parse_sar(text, "/var/log/sysstat/sar13", SGT)
        cpu = [e for e in events if e["measurement"]["scope"] == "system"]
        net = [e for e in events if e["measurement"]["scope"] == "interface"]
        self.assertEqual([e["measurement"]["value"] for e in cpu], [3.0, 5.0])
        self.assertIsNone(net[0]["measurement"]["rx_bytes"])                # first interval: start unknown -> null
        self.assertEqual(net[1]["measurement"]["rx_bytes"], 4 * 1024 * 600)
        self.assertTrue(net[1]["measurement"]["derived"])
        self.assertEqual(len(net), 2)                                        # loopback skipped
        self.assertEqual(datetime.fromtimestamp(cpu[0]["time"], timezone.utc).hour, 2)   # 10:10 +08:00


# ---------------------------------------------------------------- reading helpers
class TmpRoot(unittest.TestCase):
    """A mounted-root-like temporary directory (no tests of its own)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.src = RawDirSource(self.root, "/")

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, path, data: bytes):
        full = os.path.join(self.root, *path.strip("/").split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)



class ReadingTests(TmpRoot):
    def test_rotation_order_and_compression(self):
        self.put("/var/log/auth.log", b"new\n")
        self.put("/var/log/auth.log.1", b"older\n")
        self.put("/var/log/auth.log.2.gz", gzip.compress(b"oldest\n"))
        self.put("/var/log/auth.log.3.zst", b"\x28\xb5\x2f\xfd" + b"x" * 10)
        paths = rotated(self.src, "/var/log", ("auth.log",))
        self.assertEqual([os.path.basename(p) for p in paths],
                         ["auth.log.3.zst", "auth.log.2.gz", "auth.log.1", "auth.log"])
        self.assertEqual(read_evidence(self.src, "/var/log/auth.log.2.gz").data, b"oldest\n")
        res = read_evidence(self.src, "/var/log/auth.log.3.zst")
        self.assertIn("zstd", res.error)                                    # reported, never silently skipped

    def test_bounded_decompression(self):
        self.put("/var/log/syslog.1.gz", gzip.compress(b"a" * 5000))
        res = read_evidence(self.src, "/var/log/syslog.1.gz", limit=1000)
        self.assertTrue(res.truncated)
        self.assertEqual(len(res.data), 1000)


# ---------------------------------------------------------------- matching (linexec) on synthetic evidence
from alibitrace.linuxlogs import Evidence, linexec  # noqa: E402
from alibitrace.schema import Record, assign_ids  # noqa: E402


def ts_iso(sec):
    return datetime.fromtimestamp(sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def call_pair(cid, command, start, end, app="hermes", sid="s1", args=None):
    c = Record(app=app, artifact_type="tool_call", session_id=sid, tool_call_id=cid, tool_name="terminal",
               timestamp_utc=ts_iso(start), source_original_path="/home/bob/.hermes/state.db",
               tool_args=json.dumps(args if args is not None else {"command": command}))
    r = Record(app=app, artifact_type="tool_result", session_id=sid, tool_call_id=cid, tool_name="terminal",
               timestamp_utc=ts_iso(end))
    return [c, r]


class FakeCtx:
    def __init__(self, src):
        self.source = src


def ev_of(src, events, obs=None):
    ev = Evidence(src, SGT, [])
    for e in events:
        e.setdefault("source_file", "/var/log/audit/audit.log")
        e.setdefault("time_basis", "exact")
        ev.add(e)
        ev.observe(e["source"], e)
    for source, (first, last) in (obs or {}).items():
        o = ev.obs[source]
        o["events"] = o["events"] or 1
        o["first"], o["last"] = first, last
    return ev


def cfg_of():
    return {"mounts": [{"mount_point": "/", "atime_policy": "relatime", "source": "live mount output",
                        "options": ["relatime"], "fs": "ext4", "device": "/dev/sda1"}],
            "auditd": {}, "journald": {}, "logrotate": {}, "shell": {}}


def audit_ev(t, pid, ppid, comm, cmdline, success=True, ses=2, boot=None):
    e = {"source": "audit", "kind": "audit_exec", "time": t, "pid": pid, "ppid": ppid, "comm": comm,
         "exe": "/usr/bin/" + comm, "cmdline": cmdline, "success": success, "audit_session": ses,
         "claim": "exec_success" if success else "exec_attempt"}
    if boot:
        e["boot_id"] = boot
    return e


def agent_ev(t, pid=4000, comm="hermes", boot=None):
    return {"source": "journal", "kind": "log", "time": t, "pid": pid, "comm": comm, "uid": 1000,
            "process_cmdline": f"/usr/bin/python3 /usr/local/bin/{comm}", "audit_session": 2, "boot_id": boot,
            "claim": "exec_success", "source_file": "/var/log/journal/x/system.journal"}


class MatchBase(TmpRoot):
    AUDIT_FOUND = {"status": "found", "execve_records_seen": True}

    def run_match(self, records, events, cov, obs=None):
        ev = ev_of(self.src, events, obs)
        ev.collection_time = T + 9000
        full_cov = {k: {"status": "unknown"} for k in coverage.SOURCES}
        full_cov.update(cov)
        assign_ids(records)
        res = linexec.check_linux_execution(records, ev, cfg_of(), full_cov, FakeCtx(self.src))
        return {r.tool_call_id: r.extra.get("execution") for r in records if r.artifact_type == "tool_call"}, res



class MatchingTests(MatchBase):
    def test_lineage_and_command_make_a_strong_match_and_copies_count_once(self):
        recs = call_pair("c1", "curl -o /tmp/x http://example.com/x", T, T + 3)
        events = [agent_ev(T - 100), agent_ev(T + 50),
                  audit_ev(T + 1, 5001, 4000, "curl", "curl -o /tmp/x http://example.com/x"),
                  {"source": "pacct", "kind": "process_end", "time": T + 2, "start_time": T + 1, "pid": 5001,
                   "ppid": 4000, "comm": "curl", "claim": "completion", "exit_status": 0,
                   "source_file": "/var/log/account/pacct"}]
        info, _ = self.run_match(recs, events, {"audit": self.AUDIT_FOUND}, {"audit": (T - 1000, T + 1000)})
        x = info["c1"]
        self.assertEqual((x["status"], x["strength"], x["claim"]), ("matched", "strong", "completion"))
        self.assertEqual(x["observed_executions"], 1)        # audit + pacct of one process
        self.assertIn("not the total", x["observed_meaning"])

    def test_unrelated_process_in_window_is_only_a_weak_candidate(self):
        recs = call_pair("c1", "python3 build.py", T, T + 5)
        events = [audit_ev(T + 2, 6000, 1, "apt-check", "apt-check")]
        info, _ = self.run_match(recs, events, {"audit": self.AUDIT_FOUND}, {"audit": (T - 1000, T + 1000)})
        x = info["c1"]
        self.assertEqual(x["status"], "none")                # audit covered the window and nothing of the call ran
        self.assertEqual(x["weak_candidates"][0]["program"], "apt-check")
        self.assertEqual(x["weak_candidates"][0]["strength"], "weak")

    def test_program_name_only_is_weak_even_with_the_same_login_session(self):
        recs = call_pair("c1", "ls -la /srv", T, T + 2)
        events = [agent_ev(T - 10), audit_ev(T + 1, 7000, 1, "ls", "ls --color=auto", ses=2)]
        info, _ = self.run_match(recs, events, {"audit": self.AUDIT_FOUND}, {"audit": (T - 1000, T + 1000)})
        self.assertNotEqual(info["c1"]["status"], "matched")
        self.assertEqual(info["c1"]["weak_candidates"][0]["basis"], ["same_session", "program", "time_window"])

    def test_journal_covering_the_window_is_not_execution_coverage(self):
        recs = call_pair("c1", "wget http://example.com/a", T, T + 2)
        events = [agent_ev(T - 100), agent_ev(T + 100)]
        info, _ = self.run_match(recs, events, {"journal": {"status": "found"}, "audit": {"status": "not_enabled"},
                                                "pacct": {"status": "unknown"}},
                                 {"journal": (T - 1000, T + 1000)})
        x = info["c1"]
        self.assertEqual(x["status"], "not_checked")
        self.assertIn("only hold processes that log", x["reason"])

    def test_failed_exec_is_an_attempt_not_a_success(self):
        recs = call_pair("c1", "nothere --flag", T, T + 2)
        events = [agent_ev(T - 10), audit_ev(T + 1, 5005, 4000, "nothere", "nothere --flag", success=False)]
        info, _ = self.run_match(recs, events, {"audit": self.AUDIT_FOUND}, {"audit": (T - 1000, T + 1000)})
        self.assertEqual((info["c1"]["status"], info["c1"]["claim"]), ("matched", "exec_attempt"))

    def test_pid_reuse_across_boots_breaks_lineage(self):
        recs = call_pair("c1", "id", T, T + 2)
        events = [agent_ev(T - 86400, boot="A"),                      # pid 4000 was hermes in an earlier boot
                  {"source": "journal", "kind": "log", "time": T - 5, "pid": 4000, "comm": "cron", "boot_id": "B",
                   "source_file": "/j"},
                  audit_ev(T + 1, 5010, 4000, "sleep", "sleep 5", boot="B")]
        info, _ = self.run_match(recs, events, {"audit": self.AUDIT_FOUND}, {"audit": (T - 1000, T + 1000)})
        self.assertNotEqual(info["c1"]["status"], "matched")

    def test_concurrent_agent_on_the_same_account_is_not_this_calls_child(self):
        events = [agent_ev(T - 10), agent_ev(T - 10, pid=4100, comm="openclaw"),
                  audit_ev(T + 1, 5020, 4100, "date", "date")]                 # openclaw's child
        recs = call_pair("c1", "date", T, T + 3)
        info, _ = self.run_match(recs, events, {"audit": self.AUDIT_FOUND}, {"audit": (T - 1000, T + 1000)})
        self.assertEqual(info["c1"]["strength"], "moderate")                  # the command matches; lineage does not
        recs2 = call_pair("c2", "true", T, T + 3)
        info2, _ = self.run_match(recs2, [dict(e) for e in events], {"audit": self.AUDIT_FOUND},
                                  {"audit": (T - 1000, T + 1000)})
        self.assertNotEqual(info2["c2"]["status"], "matched")

    def test_repeated_log_records_of_one_execution_count_once(self):
        recs = call_pair("c1", "sudo apt install -y jq", T, T + 4)
        line = "    bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt install -y jq"
        j = {"source": "journal", "kind": "sudo", "time": T + 1, "pid": 900, "comm": "sudo", "message": line,
             "cmdline": "/usr/bin/apt install -y jq", "claim": "privileged_invocation", "source_file": "/j"}
        sysl = dict(j, source="auth", time=T + 1.2, source_file="/var/log/auth.log")
        info, _ = self.run_match(recs, [j, sysl], {"auth": {"status": "found"}, "journal": {"status": "found"}},
                                 {"auth": (T - 1000, T + 1000), "journal": (T - 1000, T + 1000)})
        x = info["c1"]
        self.assertEqual((x["status"], x["claim"], x["observed_executions"]), ("matched", "privileged_invocation", 1))

    def test_sudo_only_call_without_a_sudo_record_is_none_within_scope(self):
        recs = call_pair("c1", "sudo systemctl restart nginx", T, T + 2)
        info, _ = self.run_match(recs, [], {"auth": {"status": "found"}, "journal": {"status": "found"}},
                                 {"auth": (T - 1000, T + 1000)})
        self.assertEqual(info["c1"]["status"], "none")
        self.assertEqual(info["c1"]["scope"], "sudo invocations only")

    def test_untimed_history_is_never_given_a_time(self):
        recs = call_pair("c1", "make deploy", T, T + 2)
        hist = {"source": "shell_history", "kind": "shell_command", "time": None, "time_basis": "order_only",
                "cmdline": "make deploy", "claim": "recorded_command", "source_file": "/home/bob/.bash_history"}
        info, _ = self.run_match(recs, [hist], {})
        x = info["c1"]
        self.assertEqual(x["status"], "not_checked")
        w = x["weak_candidates"][0]
        self.assertIsNone(w["time_utc"])
        self.assertEqual(w["claim"], "recorded_command")

    def test_log_only_call_gets_inferred_commands_without_overwriting_arguments(self):
        recs = call_pair("c1", None, T, T + 3, args={})
        events = [agent_ev(T - 10), audit_ev(T + 1, 5030, 4000, "git", "git pull --rebase")]
        info, _ = self.run_match(recs, events, {"audit": self.AUDIT_FOUND}, {"audit": (T - 1000, T + 1000)})
        x = info["c1"]
        self.assertFalse(x["arguments_logged"])
        self.assertEqual(x["inferred"][0]["command"], "git pull --rebase")
        self.assertIn("pid", x["inferred"][0]["basis"])
        self.assertEqual(recs[0].tool_args, "{}")                           # original record untouched

    def test_system_wide_measurements_are_never_attributed(self):
        recs = call_pair("c1", "ls", T, T + 2)
        m = {"source": "sysstat", "kind": "measurement", "time": T + 60, "source_file": "/var/log/sysstat/sar13",
             "measurement": {"scope": "interface", "subject": "ens33", "metric": "network_bytes", "rx_bytes": None,
                             "tx_bytes": 1000, "interval_start": T, "interval_end": T + 60, "cumulative": False,
                             "observation": "historical"}}
        svc = {"source": "journal", "kind": "resource_accounting", "time": T + 5, "subject_unit": "hermes-gateway.service",
               "metrics": {"cpu_seconds": 2.0}, "source_file": "/j"}
        _, res = self.run_match(recs, [m, svc], {})
        ctx = res["resources"]["system_and_interface"][0]
        self.assertIsNone(ctx["attribution"])
        self.assertIsNone(ctx["rx_bytes"])                                   # unknown stays null, never 0
        s = res["resources"]["services"][0]
        self.assertEqual(s["attribution"]["agent"], "hermes")
        self.assertIsNone(s["ip_egress_bytes"])
        self.assertIn("does not establish a successful transfer", " ".join(res["resources"]["rules"]))


class DownloadTests(MatchBase):
    def records_with_download(self, path="/tmp/tool.sh"):
        recs = call_pair("c1", f"curl -o {path} http://example.com/t", T, T + 3)
        f = Record(app="hermes", artifact_type="file_operation", session_id="s1", tool_call_id="c1",
                   tool_name="terminal", timestamp_utc=ts_iso(T), content=path)
        f.extra = {"path": path, "resolved_path": path, "operation": "write", "operations": ["write"],
                   "detection": ["command"], "on_disk": "present"}
        return recs + [f]

    def test_downloaded_executable_never_executed(self):
        _, res = self.run_match(self.records_with_download(), [agent_ev(T - 10)],
                                {"audit": self.AUDIT_FOUND, "pacct": {"status": "unknown"}},
                                {"audit": (T - 1000, T + 10000)})
        d = res["downloads"][0]
        self.assertEqual((d["path"], d["ran"]), ("/tmp/tool.sh", "no"))      # audit covered write..collection
        _, res = self.run_match(self.records_with_download(), [], {"audit": {"status": "not_enabled"}})
        self.assertEqual(res["downloads"][0]["ran"], "unknown")             # nothing could have recorded it

    def test_downloaded_executable_that_ran(self):
        events = [agent_ev(T - 10), audit_ev(T + 60, 5040, 1, "tool.sh", "/bin/sh /tmp/tool.sh")]
        _, res = self.run_match(self.records_with_download(), events, {"audit": self.AUDIT_FOUND},
                                {"audit": (T - 1000, T + 10000)})
        d = res["downloads"][0]
        self.assertEqual((d["ran"], d["runs"], d["claim"]), ("yes", 1, "exec_success"))

    def test_downloaded_executable_read_but_not_run_is_possible_access_only(self):
        bodyfile = os.path.join(self.root, "..", "bf")
        recs = self.records_with_download()
        self.src._bodyfile = {"/tmp/tool.sh": {"mode": "-rwxr-xr-x", "atime": T + 300, "mtime": T + 1, "ctime": T + 1,
                                               "crtime": 0, "size": 10}}
        _, res = self.run_match(recs, [], {"audit": {"status": "not_enabled"}})
        d = res["downloads"][0]
        self.assertEqual(d["ran"], "possible_access")
        self.assertIn("relatime", d["possible_access"]["means"] + d["possible_access"]["policy"])
        self.assertEqual(d["runs"], 0)
        del bodyfile


class CoverageTests(TmpRoot):
    def test_missing_audit_with_no_installation_evidence_is_unknown_not_disabled(self):
        ev = Evidence(self.src, SGT, [])
        cov = coverage.assess(ev, coverage.logging_config(self.src, []), [], None)
        self.assertEqual(cov["audit"]["status"], "unknown")
        self.assertEqual(cov["pacct"]["status"], "unknown")

    def test_volatile_journal_is_not_enabled_with_a_configuration_caveat(self):
        self.put("/etc/systemd/journald.conf", b"[Journal]\nStorage=volatile\n")
        ev = Evidence(self.src, SGT, [])
        cov = coverage.assess(ev, coverage.logging_config(self.src, []), [], None)
        self.assertEqual(cov["journal"]["status"], "not_enabled")
        self.assertIn("does not prove", cov["journal"]["basis"])

    def test_found_source_that_starts_after_the_activity_needs_rotation_evidence(self):
        ev = Evidence(self.src, SGT, [])
        ev.file("auth", "/var/log/auth.log")["status"] = "found"
        ev.observe("auth", {"time": T + 5000, "kind": "session", "time_basis": "exact",
                            "source_file": "/var/log/auth.log"})
        spans = [("hermes", "s1", T, T + 100)]
        cfg = coverage.logging_config(self.src, [])
        cov = coverage.assess(ev, cfg, spans, T)
        self.assertEqual((cov["auth"]["status"], cov["auth"]["covers_activity"]), ("found", "no"))
        for n in range(1, 5):
            ev.file("auth", f"/var/log/auth.log.{n}.gz")["status"] = "found"
        cfg["logrotate"] = {"/var/log/auth.log": {"rotate": 4, "config": "/etc/logrotate.d/rsyslog"}}
        cov = coverage.assess(ev, cfg, spans, T)
        self.assertEqual(cov["auth"]["status"], "rotated_out")
        self.assertIn("logrotate keeps 4", cov["auth"]["rotation_evidence"])

    def test_rotation_or_unclean_shutdown_is_low_confidence_and_explained(self):
        ev = Evidence(self.src, SGT, [])
        ev.journal_files.append({"path": "/var/log/journal/x/system@1-2.journal~", "state": "ONLINE",
                                 "entries_read": 5, "n_entries": 5, "complete": True, "stop_reason": "end of file",
                                 "head_seqnum": 1})
        ev.seqnums["id"] = [(1, T, "a"), (2, T + 1, "a"), (40, T + 50, "b")]
        ind = coverage.integrity(ev, {"mounts": []}, [])
        self.assertEqual({i["kind"] for i in ind}, {"dirty_journal", "seqnum_gap"})
        for i in ind:
            self.assertEqual(i["confidence"], "low")
            self.assertTrue(i["legitimate_explanations"])
            self.assertIsNone(i["independent_evidence"])

    def test_mount_options_and_atime_policy(self):
        self.put("/etc/fstab", b"UUID=1 / ext4 defaults 0 1\nUUID=2 /data xfs noatime 0 2\n")
        m = coverage.mount_options(self.src)
        self.assertEqual(coverage.atime_policy(m, "/data/x")["policy"], "noatime")
        self.assertTrue(coverage.atime_policy(m, "/home/a")["policy"].startswith("relatime"))


class ExecutableIdentityTests(TmpRoot):
    def elf(self):
        """64-bit little-endian x86_64 PIE with PT_INTERP and a GNU build-id note."""
        interp = b"/lib64/ld-linux-x86-64.so.2\x00"
        desc = bytes.fromhex("aabbccddeeff00112233445566778899aabbccdd")
        note = struct.pack("<III", 4, len(desc), 3) + b"GNU\x00" + desc
        ph = struct.pack("<IIQQQQQQ", 3, 4, 200, 0, 0, len(interp), len(interp), 1) + \
            struct.pack("<IIQQQQQQ", 4, 4, 240, 0, 0, len(note), len(note), 4)
        hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0,
                                                                            64, 56, 2, 64, 0, 0)
        data = bytearray(hdr + ph)
        data += b"\x00" * (200 - len(data)) + interp
        data += b"\x00" * (240 - len(data)) + note
        return bytes(data)

    def test_elf_identity_package_ownership_and_hashes(self):
        self.put("/usr/bin/tool", self.elf())
        self.put("/var/lib/dpkg/info/tool.list", b"/usr/bin/tool\n")
        self.put("/var/lib/dpkg/info/tool.md5sums", b"00000000000000000000000000000000  usr/bin/tool\n")
        self.put("/var/lib/dpkg/status", b"Package: tool\nStatus: install ok installed\nVersion: 2.1\n\n")
        db = exeinfo.PackageDb(self.src)
        bf = {"/usr/bin/tool": {"mode": "-rwsr-xr-x", "uid": "0", "gid": "0", "size": 300, "atime": T, "mtime": T - 5,
                                "ctime": T - 5, "crtime": 0, "inode": 77}}
        x = exeinfo.identify(self.src, "/usr/bin/tool", db, {"/usr/bin/tool": "cap_net_raw=ep"}, {}, bf)
        self.assertEqual(x["file_type"], "ELF")
        self.assertEqual((x["elf"]["class"], x["elf"]["machine"], x["elf"]["interpreter"]),
                         ("64-bit", "x86_64", "/lib64/ld-linux-x86-64.so.2"))
        self.assertEqual(x["elf"]["build_id"], "aabbccddeeff00112233445566778899aabbccdd")
        self.assertEqual((x["package"]["ownership"], x["package"]["package"], x["package"]["version"]),
                         ("package", "tool", "2.1"))
        self.assertFalse(x["hashes"]["matches_package"])                    # changed since the package shipped it
        self.assertEqual(len(x["hashes"]["current_sha256"]), 64)
        self.assertTrue(x["metadata"]["setuid"])
        self.assertIsNone(x["macb"]["born"])                                 # missing birth time stays unknown
        self.assertEqual(x["capabilities"], "cap_net_raw=ep")

    def test_script_standalone_and_unknown_ownership(self):
        self.put("/tmp/run.sh", b"#!/usr/bin/env python3\nprint(1)\n")
        x = exeinfo.identify(self.src, "/tmp/run.sh", exeinfo.PackageDb(self.src), {}, {}, {})
        self.assertEqual((x["file_type"], x["script"]["interpreter"]), ("script", "python3"))
        self.assertEqual(x["package"]["ownership"], "unknown")               # no manifests to check against
        self.put("/var/lib/dpkg/info/x.list", b"/usr/bin/x\n")
        x = exeinfo.identify(self.src, "/tmp/run.sh", exeinfo.PackageDb(self.src), {}, {}, {})
        self.assertEqual(x["package"]["ownership"], "standalone")
        y = exeinfo.identify(self.src, "/tmp/gone", exeinfo.PackageDb(self.src), {}, {}, {})
        self.assertFalse(y["present_at_collection"])


class FilesystemTests(unittest.TestCase):
    def test_same_inode_on_different_filesystems_is_not_a_hard_link(self):
        entry = {"inode": 5, "mode": "-rw-r--r--", "mtime": T, "atime": T, "ctime": T, "crtime": 0}
        bf = {"/home/a/f": dict(entry), "/data/g": dict(entry), "/home/a/h": dict(entry)}
        cfg = {"mounts": [{"mount_point": "/", "atime_policy": "relatime", "source": "live mount output"},
                          {"mount_point": "/data", "atime_policy": "noatime", "source": "live mount output"}]}
        f = Record(app="hermes", artifact_type="file_operation", content="/home/a/f")
        f.extra = {"path": "/home/a/f", "on_disk": "present"}
        out = linexec._filesystem([f], {}, [], bf, cfg, [])
        self.assertEqual(out["hard_link_candidates"][0]["same_inode_same_mount"], ["/home/a/h"])
        self.assertNotIn("B", {e["macb"] for e in out["timeline"]})          # no birth time: not invented
        self.assertTrue(any("not the creation time" in l for l in out["limitations"]))


class CarveLogsTests(unittest.TestCase):
    def test_fragments_from_an_image_with_dedupe_against_parsed_logs(self):
        from alibitrace.linuxlogs import carve_logs
        blob = (b"\x00" * 5000 +
                b"2026-11-06T22:40:05.000000+00:00 vm sudo:   bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; "
                b"COMMAND=/usr/bin/apt purge auditd\n" + b"\x00" * 3000 +
                b"_COMM=curl\x00\x00\x00\x00_CMDLINE=curl -o /tmp/x http://example.com/x\x00" + b"\x00" * 3000 +
                b'type=EXECVE msg=audit(1794000001.500:99): argc=2 a0="wget" a1=687474703A2F2F782F79\n' +
                b"Nov  6 22:40:09 vm CRON[77]: (root) CMD (/usr/local/bin/backup)\n" + b"\x00" * 1000)
        with tempfile.TemporaryDirectory() as tmp:
            img = os.path.join(tmp, "swap.img")
            with open(img, "wb") as fh:
                fh.write(blob)
            known = [{"cmdline": "/usr/local/bin/backup", "time": None}]
            found, stats = carve_logs.carve_images([(img, "swap.img", "carved_swap")], known)
        kinds = {e["kind"]: e for e in found}
        self.assertEqual(kinds["sudo"]["cmdline"], "/usr/bin/apt purge auditd")
        self.assertEqual(kinds["sudo"]["provenance"], "carved_swap")
        self.assertIsNotNone(kinds["sudo"]["time"])                          # RFC 3339: exact
        self.assertEqual(kinds["journal_fragment"]["comm"], "curl")
        self.assertIsNone(kinds["journal_fragment"]["time"])                 # no time in a DATA object
        self.assertEqual(kinds["audit_exec"]["cmdline"], "wget http://x/y")
        self.assertEqual(kinds["audit_exec"]["claim"], "exec_attempt")      # success= not recovered
        self.assertNotIn("cron_cmd", kinds)                                  # already parsed from intact logs
        self.assertEqual(stats[0]["duplicates"], 1)


# ---------------------------------------------------------------- pipeline: full and minimal logging
class PipelineLoggingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))
        from build_linux_logs import build_linux_uac
        from alibitrace.pipeline import run
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = {}
        for mode in ("full", "minimal"):
            base = os.path.join(cls.tmp.name, mode)
            os.makedirs(base)
            root = build_linux_uac(base, mode)
            out = os.path.join(base, "out")
            cls.out[mode] = (run(root, out, carve=False), out)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def calls(self, mode):
        _, out = self.out[mode]
        with open(os.path.join(out, "records.jsonl"), encoding="utf-8") as fh:
            recs = [json.loads(l) for l in fh]
        return {r["tool_call_id"]: r for r in recs if r["artifact_type"] == "tool_call"
                and r["extra"].get("execution")}, recs

    def test_full_logging_matches_each_terminal_call_by_lineage(self):
        calls, recs = self.calls("full")
        t1 = calls["call_t1"]["extra"]["execution"]
        self.assertEqual((t1["status"], t1["strength"]), ("matched", "strong"))
        self.assertIn("curl", t1["programs"])
        self.assertEqual(t1["observed_executions"], 3)                      # bash, curl, sh (curl's pacct merged)
        self.assertEqual(calls["call_x1"]["extra"]["execution"]["status"], "matched")
        linux = [r for r in recs if r["app"] == "linux" and r["artifact_type"] == "execution"
                 and r["extra"].get("calls")]
        self.assertTrue(linux)
        for r in linux:
            self.assertTrue(r["source_sha256"])
            self.assertIn(r["extra"]["strength"], ("strong", "moderate"))
        sm, out = self.out["full"]
        src = sm["linux_logs"]["sources"]
        self.assertEqual((src["audit"]["status"], src["pacct"]["status"], src["journal"]["status"]),
                         ("found", "found", "found"))
        self.assertTrue(src["audit"]["execve_records_seen"])
        from alibitrace.foundation import validate_output
        self.assertTrue(validate_output(out)["valid"])

    def test_minimal_logging_parses_and_says_why_each_call_is_not_checked(self):
        sm, out = self.out["minimal"]
        src = sm["linux_logs"]["sources"]
        self.assertEqual(src["journal"]["status"], "not_enabled")
        self.assertEqual(src["audit"]["status"], "not_enabled")
        self.assertEqual(src["pacct"]["status"], "not_enabled")
        self.assertEqual(src["wtmp"]["status"], "not_collected")             # on the host per the bodyfile
        self.assertIn("would show", src["audit"]["means"])
        calls, _ = self.calls("minimal")
        for cid in ("call_t1", "call_x1"):
            x = calls[cid]["extra"]["execution"]
            self.assertEqual(x["status"], "not_checked")
            self.assertIn("auditd not enabled", x["reason"])
        w = calls["call_t1"]["extra"]["execution"]["weak_candidates"]
        self.assertEqual((w[0]["source"], w[0]["time_utc"]), ("shell_history", None))
        self.assertIn("anti_forensic_command", {t["kind"] for t in sm["linux_logs"]["tampering"]})
        from alibitrace.foundation import validate_output
        self.assertTrue(validate_output(out)["valid"])

    def test_windows_execution_summary_absent_on_linux(self):
        sm, _ = self.out["full"]
        self.assertNotIn("execution", sm)


if __name__ == "__main__":
    unittest.main()
