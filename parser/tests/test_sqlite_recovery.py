"""Recovery engine tests: each test creates one known deletion pattern and checks the
engine finds exactly the removed rows, from the expected place."""

import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures"))

from build_fixtures import T0, StateDb, tool_call  # noqa: E402

from alibitrace.sqlite.btree import parse_db_header  # noqa: E402
from alibitrace.sqlite.record import decode_record, encode_varint, read_varint  # noqa: E402
from alibitrace.sqlite.recover import recover  # noqa: E402
from alibitrace.sqlite.wal import Wal  # noqa: E402

ROLES = {"user", "assistant", "tool", "system", "session_meta"}
TABLES = {
    "messages": (9, lambda r: isinstance(r.get("session_id"), str) and r.get("role") in ROLES
                 and (r.get("timestamp") is None or isinstance(r.get("timestamp"), (int, float)))),
    "sessions": (17, lambda r: isinstance(r.get("id"), str) and isinstance(r.get("started_at"), (int, float))),
}
SID = "20261026_205320_aaaaaa"


def run_recovery(db_copy):
    db = open(db_copy, "rb").read()
    wal_path = db_copy + "-wal"
    wal = open(wal_path, "rb").read() if os.path.exists(wal_path) else None
    conn = sqlite3.connect(db_copy)
    try:
        return recover(db, wal, conn, TABLES)
    finally:
        conn.close()


def recovered(versions, table="messages"):
    return [v for v in versions if v.table == table]


class VarintTests(unittest.TestCase):
    def test_roundtrip(self):
        for v in (0, 1, 127, 128, 16383, 16384, 2 ** 32, 2 ** 56 - 1, 2 ** 56, 2 ** 63 - 1):
            enc = encode_varint(v)
            self.assertEqual(read_varint(enc, 0), (v, len(enc)))
        self.assertEqual(len(encode_varint(2 ** 63 - 1)), 9)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        os.makedirs(os.path.join(self.dir, "build"))
        self.db = StateDb(os.path.join(self.dir, "build", "state.db"))
        self.db.begin()
        self.db.session(SID, "cli", T0)
        self.ids = [self.db.message(SID, "user" if i % 2 == 0 else "assistant", f"message number {i} " + "x" * 40, T0 + i)
                    for i in range(12)]
        self.db.commit()
        self.db.checkpoint("TRUNCATE")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def snapshot(self):
        return self.db.snapshot(os.path.join(self.dir, "evidence"))

    def test_wal_checksum_chain(self):
        self.db.conn.execute("DELETE FROM messages WHERE id = ?", (self.ids[3],))
        copy = self.snapshot()
        wal = Wal(open(copy + "-wal", "rb").read())
        self.assertTrue(wal.header.checksum_ok)
        self.assertTrue(wal.frames)
        self.assertTrue(all(f.valid and f.committed for f in wal.frames))

    def test_stale_page_recovers_row_deleted_after_checkpoint(self):
        self.db.conn.execute("DELETE FROM messages WHERE id = ?", (self.ids[4],))
        versions, stats = run_recovery(self.snapshot())
        rows = recovered(versions)
        self.assertEqual([v.rowid for v in rows], [self.ids[4]])
        v = rows[0]
        self.assertEqual(v.status, "deleted")
        self.assertEqual(v.source, "stale_page")
        self.assertTrue(v.complete)
        self.assertEqual(v.values["content"], "message number 4 " + "x" * 40)
        self.assertEqual(v.values["id"], self.ids[4])

    def test_superseded_version(self):
        self.db.conn.execute("UPDATE messages SET content = 'edited' WHERE id = ?", (self.ids[2],))
        rows = recovered(run_recovery(self.snapshot())[0])
        old = [v for v in rows if v.rowid == self.ids[2]]
        self.assertEqual(len(old), 1)
        self.assertEqual(old[0].status, "superseded")
        self.assertEqual(old[0].values["content"], "message number 2 " + "x" * 40)

    def test_freeblock_reconstructs_small_deleted_row(self):
        self.db.conn.execute("DELETE FROM messages WHERE id = ?", (self.ids[6],))
        self.db.checkpoint("TRUNCATE")
        versions, _ = run_recovery(self.snapshot())
        rows = recovered(versions)
        self.assertEqual(len(rows), 1, [v.values.get("content") for v in rows])
        v = rows[0]
        self.assertEqual(v.source, "freeblock")
        self.assertIsNone(v.rowid)              # the rowid is overwritten by the freeblock header
        self.assertEqual(v.values["session_id"], SID)
        self.assertEqual(v.values["content"], "message number 6 " + "x" * 40)

    def test_freelist_recovers_rows_of_freed_pages(self):
        # Deleting a whole session frees its leaf pages. SQLite's rebalancing rewrites
        # some pages before freeing them, so not every row survives; the ones that
        # do come back complete and with their rowids.
        self.db.begin()
        sid2 = "20261026_210000_eeeeee"
        self.db.session(sid2, "cli", T0 + 100)
        ids = [self.db.message(sid2, "assistant", f"filler {i} " + "f" * 3000, T0 + 102 + i) for i in range(8)]
        self.db.commit()
        self.db.checkpoint("TRUNCATE")
        self.db.conn.execute("DELETE FROM messages WHERE session_id = ?", (sid2,))
        self.db.checkpoint("TRUNCATE")
        versions, stats = run_recovery(self.snapshot())
        rows = recovered(versions)
        self.assertGreater(stats["freelist_pages"]["db"], 0)
        self.assertTrue(all(v.status == "deleted" for v in rows))
        freed = [v for v in rows if v.source == "freelist" and v.complete]
        self.assertGreaterEqual(len(freed), 4)
        for v in freed:
            self.assertIn(v.rowid, ids)
            self.assertEqual(v.values["content"], f"filler {ids.index(v.rowid)} " + "f" * 3000)

    def test_large_deleted_row_follows_surviving_overflow_chain(self):
        # The first freed overflow page becomes the freelist trunk, which overwrites
        # its link, so the content is recovered up to that point and flagged partial.
        big = "B" * 15000
        big_id = self.db.message(SID, "tool", big, T0 + 50, tool_call_id="call_1", tool_name="read_file")
        self.db.message(SID, "assistant", "after the big row", T0 + 51)
        self.db.checkpoint("TRUNCATE")
        self.db.conn.execute("DELETE FROM messages WHERE id = ?", (big_id,))
        self.db.checkpoint("TRUNCATE")
        rows = recovered(run_recovery(self.snapshot())[0])
        self.assertEqual(len(rows), 1)
        v = rows[0]
        self.assertEqual((v.status, v.values["session_id"], v.values["role"]), ("deleted", SID, "tool"))
        self.assertTrue(v.values["content"].startswith("B" * 2700))
        self.assertEqual(set(v.values["content"]), {"B"})
        if v.complete:
            self.assertEqual(v.values["content"], big)

    def test_older_wal_generation(self):
        # generation 1: many frames, then a row that is deleted before the checkpoint
        self.db.begin()
        sid3 = "20261026_220000_ffffff"
        self.db.session(sid3, "cli", T0 + 500)
        for i in range(30):
            self.db.message(sid3, "assistant", f"bulk {i} " + "b" * 1500, T0 + 501 + i)
        self.db.commit()
        self.db.begin()
        doomed = self.db.message(sid3, "user", "only in an older WAL generation", T0 + 600)
        self.db.commit()
        self.db.conn.execute("DELETE FROM messages WHERE id = ?", (doomed,))
        self.db.checkpoint("RESTART")
        # generation 2: a small write restarts the WAL from frame 0
        self.db.conn.execute("UPDATE sessions SET title = 'gen2' WHERE id = ?", (SID,))
        copy = self.snapshot()
        wal = Wal(open(copy + "-wal", "rb").read())
        self.assertTrue(any(not f.current for f in wal.frames), "expected stale frames")
        rows = [v for v in recovered(run_recovery(copy)[0]) if v.rowid == doomed]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].source, "wal")
        self.assertTrue(rows[0].wal_generation.startswith("stale:"))
        self.assertEqual(rows[0].values["content"], "only in an older WAL generation")

    def test_no_false_positives_on_untouched_db(self):
        versions, _ = run_recovery(self.snapshot())
        self.assertEqual(recovered(versions), [])

    def test_walker_matches_sqlite(self):
        from alibitrace.sqlite.btree import iter_table_leaf_cells, walk_table_leaves
        copy = self.snapshot()
        data = open(copy, "rb").read()
        h = parse_db_header(data)
        get = lambda pg: data[(pg - 1) * h.page_size: pg * h.page_size] or None  # noqa: E731
        conn = sqlite3.connect(copy)
        root = conn.execute("select rootpage from sqlite_master where name='messages'").fetchone()[0]
        expected = {r[0]: r[1] for r in conn.execute("select id, content from messages")}
        conn.close()
        got = {}
        for pg, hdr, page in walk_table_leaves(root, get, h.usable, len(data) // h.page_size):
            for cell in iter_table_leaf_cells(page, hdr, h.usable, get, len(data) // h.page_size):
                got[cell.rowid] = decode_record(cell.payload).values[3]
        self.assertEqual(got, expected)


if __name__ == "__main__":
    unittest.main()
