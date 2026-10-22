"""Write-ahead log parsing.

A WAL file is a 32-byte header followed by frames (24-byte header + one page).
Frames whose salts match the header belong to the current generation; they are
valid up to the first checksum failure and applied up to the last commit frame.
When the WAL restarts after a checkpoint, a new generation overwrites it from
the start, so frames left beyond its end still carry the old salts. Those
stale frames are full page images from before the restart, and they often
hold rows that no longer exist anywhere else.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
HEADER_SIZE = 32
FRAME_HEADER_SIZE = 24


@dataclass
class WalHeader:
    magic: int
    big_endian: bool
    version: int
    page_size: int
    checkpoint_seq: int
    salt1: int
    salt2: int
    cksum1: int
    cksum2: int
    checksum_ok: bool


@dataclass
class WalFrame:
    index: int
    offset: int          # file offset of the frame header
    pgno: int
    commit_size: int     # database size in pages after commit; 0 if not a commit frame
    salt1: int
    salt2: int
    current: bool        # salts match the WAL header
    valid: bool          # part of the current generation's valid checksum chain
    committed: bool      # valid and at or before the last commit frame (SQLite applies it)
    generation: str
    txn: int             # transaction number within its generation
    txn_end: int         # index of the commit frame closing this frame's transaction
    data: bytes = field(repr=False)

    @property
    def page_offset(self) -> int:
        return self.offset + FRAME_HEADER_SIZE


def wal_checksum(data: bytes, s0: int, s1: int, big_endian: bool) -> tuple[int, int]:
    n = len(data) // 4
    ints = struct.unpack((">" if big_endian else "<") + f"{n}I", data[: n * 4])
    for i in range(0, n - 1, 2):
        s0 = (s0 + ints[i] + s1) & 0xFFFFFFFF
        s1 = (s1 + ints[i + 1] + s0) & 0xFFFFFFFF
    return s0, s1


class Wal:
    def __init__(self, data: bytes):
        self.data = data
        self.header: Optional[WalHeader] = None
        self.frames: list[WalFrame] = []
        if len(data) < HEADER_SIZE:
            return
        magic, version, ps, ckpt, salt1, salt2, ck1, ck2 = struct.unpack(">8I", data[:HEADER_SIZE])
        if magic not in (WAL_MAGIC_LE, WAL_MAGIC_BE):
            return
        big = magic == WAL_MAGIC_BE
        if ps == 0 or ps & (ps - 1):
            ps = 65536 if ps == 1 else ps
        hs0, hs1 = wal_checksum(data[:24], 0, 0, big)
        self.header = WalHeader(magic, big, version, ps, ckpt, salt1, salt2, ck1, ck2, (hs0, hs1) == (ck1, ck2))
        self._parse_frames()

    def _parse_frames(self) -> None:
        h = self.header
        ps = h.page_size
        size = FRAME_HEADER_SIZE + ps
        count = (len(self.data) - HEADER_SIZE) // size
        s0, s1 = h.cksum1, h.cksum2
        chain_ok = h.checksum_ok
        last_commit = -1
        raw = []
        for i in range(count):
            off = HEADER_SIZE + i * size
            pgno, commit, fs1, fs2, fc1, fc2 = struct.unpack_from(">6I", self.data, off)
            page = self.data[off + FRAME_HEADER_SIZE: off + size]
            current = (fs1, fs2) == (h.salt1, h.salt2)
            valid = False
            if current and chain_ok:
                s0, s1 = wal_checksum(self.data[off:off + 8] + page, s0, s1, h.big_endian)
                if (s0, s1) == (fc1, fc2):
                    valid = True
                    if commit:
                        last_commit = i
                else:
                    chain_ok = False
            elif current:
                pass
            else:
                chain_ok = False
            raw.append((i, off, pgno, commit, fs1, fs2, current, valid, page))

        # transaction numbering per generation (a commit frame closes a transaction)
        txn_counter: dict = {}
        pending: dict = {}
        for i, off, pgno, commit, fs1, fs2, current, valid, page in raw:
            gen = f"current:{fs1:08x}" if current else f"stale:{fs1:08x}"
            t = txn_counter.setdefault(gen, 0)
            frame = WalFrame(
                index=i, offset=off, pgno=pgno, commit_size=commit, salt1=fs1, salt2=fs2,
                current=current, valid=valid, committed=valid and i <= last_commit,
                generation=gen, txn=t, txn_end=-1, data=page,
            )
            self.frames.append(frame)
            pending.setdefault(gen, []).append(frame)
            if commit:
                for f in pending[gen]:
                    f.txn_end = i
                pending[gen] = []
                txn_counter[gen] = t + 1
        for gen, frames in pending.items():
            for f in frames:
                f.txn_end = frames[-1].index
        self._by_page: dict = {}
        for f in self.frames:
            self._by_page.setdefault((f.generation, f.pgno), []).append(f)

    @property
    def page_size(self) -> int:
        return self.header.page_size if self.header else 0

    def latest_committed(self) -> dict:
        """pgno -> data of the version SQLite would read (last committed frame per page)."""
        out = {}
        for f in self.frames:
            if f.committed:
                out[f.pgno] = f.data
        return out

    def generations(self) -> dict:
        out: dict = {}
        for f in self.frames:
            g = out.setdefault(f.generation, {"frames": 0, "commits": 0, "valid": 0})
            g["frames"] += 1
            g["commits"] += 1 if f.commit_size else 0
            g["valid"] += 1 if f.valid else 0
        return out

    def page_version_for(self, frame: WalFrame, pgno: int) -> Optional[bytes]:
        """Version of PGNO as of FRAME's transaction: the latest frame of the same
        generation at or before the end of that transaction."""
        best = None
        for f in self._by_page.get((frame.generation, pgno), ()):
            if f.index <= frame.txn_end and (best is None or f.index > best.index):
                best = f
        return best.data if best else None

    def summary(self) -> dict:
        if not self.header:
            return {"present": bool(self.data), "valid_header": False}
        return {
            "present": True,
            "valid_header": True,
            "page_size": self.header.page_size,
            "checkpoint_seq": self.header.checkpoint_seq,
            "salt1": f"{self.header.salt1:08x}",
            "frames": len(self.frames),
            "current_frames": sum(1 for f in self.frames if f.current),
            "committed_frames": sum(1 for f in self.frames if f.committed),
            "stale_frames": sum(1 for f in self.frames if not f.current),
            "generations": self.generations(),
        }
