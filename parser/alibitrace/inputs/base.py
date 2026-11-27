"""Common view over collected evidence, addressed by original (on-system) paths.

Parsers never touch evidence in place: they read through this interface, and
anything that must be opened by another library (SQLite) is first copied into
the workspace with ``materialize``.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import shutil
from typing import Callable, Iterator, Optional


class EvidenceSource:
    kind = "base"

    def __init__(self, label: str):
        self.label = label
        self.host: Optional[str] = None
        self.os: Optional[str] = "linux"
        self._sha256: dict[str, str] = {}
        self._bodyfile: Optional[dict] = None
        self._uac_hashes: Optional[dict] = None
        self.integrity = {"checked": 0, "matched": 0, "mismatched": []}

    # -- path mapping (implemented by subclasses) ---------------------------------
    def local_path(self, original: str) -> Optional[str]:
        """Local filesystem path holding the copy of ORIGINAL, or None."""
        raise NotImplementedError

    def display_path(self, original: str) -> str:
        """How records refer to the collected copy (source_file)."""
        return original

    def walk_prune(self, original_dir: str, name: str) -> bool:
        """True to skip descending into a directory while walking."""
        return False

    # -- generic operations ---------------------------------------------------------
    def exists(self, original: str) -> bool:
        lp = self.local_path(original)
        return bool(lp) and os.path.exists(lp)

    def isfile(self, original: str) -> bool:
        lp = self.local_path(original)
        return bool(lp) and os.path.isfile(lp)

    def isdir(self, original: str) -> bool:
        lp = self.local_path(original)
        return bool(lp) and os.path.isdir(lp)

    def listdir(self, original: str) -> list[str]:
        lp = self.local_path(original)
        if not lp or not os.path.isdir(lp):
            return []
        try:
            return sorted(os.listdir(lp))
        except OSError:
            return []

    def walk(self, original_dir: str, prune: Optional[Callable[[str, str], bool]] = None) -> Iterator[str]:
        """Yield original paths of files below ORIGINAL_DIR."""
        base = self.local_path(original_dir)
        if not base or not os.path.isdir(base):
            return
        for dirpath, dirnames, filenames in os.walk(base):
            rel = os.path.relpath(dirpath, base)
            odir = original_dir if rel == "." else posixpath.join(original_dir, rel.replace(os.sep, "/"))
            dirnames[:] = sorted(
                d for d in dirnames
                if not self.walk_prune(odir, d) and not (prune and prune(odir, d))
            )
            for f in sorted(filenames):
                yield posixpath.join(odir, f)

    def size(self, original: str) -> int:
        lp = self.local_path(original)
        return os.path.getsize(lp) if lp else 0

    def open(self, original: str):
        lp = self.local_path(original)
        if not lp:
            raise FileNotFoundError(original)
        return open(lp, "rb")

    def read_bytes(self, original: str, limit: Optional[int] = None) -> bytes:
        with self.open(original) as fh:
            return fh.read() if limit is None else fh.read(limit)

    def read_text(self, original: str, limit: Optional[int] = None) -> str:
        return self.read_bytes(original, limit).decode("utf-8", errors="replace")

    def mtime(self, original: str) -> Optional[float]:
        lp = self.local_path(original)
        try:
            return os.path.getmtime(lp) if lp else None
        except OSError:
            return None

    def materialize(self, original: str, dest_dir: str) -> Optional[str]:
        """Copy ORIGINAL into DEST_DIR (keeping its name) and return the copy's path."""
        lp = self.local_path(original)
        if not lp or not os.path.isfile(lp):
            return None
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, posixpath.basename(original))
        shutil.copy2(lp, dest)
        return dest

    def sha256(self, original: str) -> Optional[str]:
        if original in self._sha256:
            return self._sha256[original]
        lp = self.local_path(original)
        if not lp or not os.path.isfile(lp):
            return None
        h = hashlib.sha256()
        with open(lp, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        digest = h.hexdigest()
        self._sha256[original] = digest
        self._verify_against_uac(original, lp)
        return digest

    # -- collection metadata (UAC only; empty for other sources) ---------------------
    def collection_files(self, prefix: str = "") -> list[str]:
        """Collector outputs outside [root] (e.g. 'alibitrace/system/date.txt')."""
        return []

    def collection_local(self, rel: str) -> Optional[str]:
        return None

    def bodyfile(self) -> dict:
        """original path -> {'atime','mtime','ctime','crtime','size','mode','uid','gid'} (epochs)."""
        if self._bodyfile is None:
            self._bodyfile = {}
            for rel in self.collection_files():
                name = rel.rsplit("/", 1)[-1]
                if name == "bodyfile.txt" or name.endswith(".bodyfile.txt"):
                    self._load_bodyfile(self.collection_local(rel))
        return self._bodyfile

    def _load_bodyfile(self, local: Optional[str]) -> None:
        if not local:
            return
        with open(local, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("|")
                if len(parts) < 11:
                    continue
                name = "|".join(parts[1:len(parts) - 9])

                def num(v):
                    try:
                        return int(float(v))
                    except ValueError:
                        return None

                tail = parts[-9:]
                entry = {
                    "mode": tail[1], "uid": tail[2], "gid": tail[3], "size": num(tail[4]),
                    "atime": num(tail[5]), "mtime": num(tail[6]),
                    "ctime": num(tail[7]), "crtime": num(tail[8]),
                }
                inode = num(tail[0].split("-", 1)[0]) if tail[0] else None
                if inode:
                    entry["inode"] = inode
                self._bodyfile[name] = entry

    def file_times(self, original: str) -> dict:
        """Best available timestamps for ORIGINAL and where they came from."""
        bf = self.bodyfile().get(original)
        if bf:
            return dict(bf, origin="bodyfile")
        mt = self.mtime(original)
        return {"mtime": mt, "origin": "collected copy mtime"} if mt is not None else {}

    def uac_hashes(self) -> dict:
        """original path -> {algorithm: digest} from UAC hash collector output."""
        if self._uac_hashes is None:
            self._uac_hashes = {}
            for rel in self.collection_files():
                ext = rel.rsplit(".", 1)[-1].lower()
                if ext not in ("md5", "sha1", "sha256"):
                    continue
                local = self.collection_local(rel)
                if not local:
                    continue
                with open(local, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line or " " not in line:
                            continue
                        digest, path = line.split(None, 1)
                        path = path.lstrip("*").strip()
                        if all(c in "0123456789abcdefABCDEF" for c in digest):
                            self._uac_hashes.setdefault(path, {})[ext] = digest.lower()
        return self._uac_hashes

    def _verify_against_uac(self, original: str, local: str) -> None:
        expected = self.uac_hashes().get(original)
        if not expected:
            return
        for algo, digest in expected.items():
            h = hashlib.new(algo)
            with open(local, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            self.integrity["checked"] += 1
            if h.hexdigest() == digest:
                self.integrity["matched"] += 1
            else:
                self.integrity["mismatched"].append({"path": original, "algorithm": algo})
            break
