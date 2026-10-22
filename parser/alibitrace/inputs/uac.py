"""A UAC collection: the uac-<host>-<os>-<timestamp>.tar.gz archive or its extracted directory.

Inside the archive, copied files live under "[root]/" at their original paths;
everything else (live_response/, bodyfile/, alibitrace/, uac.log ...) is
collector output. Archives are extracted once into the workspace. Names that
are invalid on Windows are sanitised, and a mapping keeps the original names.
"""

from __future__ import annotations

import os
import posixpath
import re
import tarfile
from typing import Optional

from .base import EvidenceSource

ROOT_DIR = "[root]"
_NAME_RE = re.compile(
    r"^uac-(?P<host>.+)-(?P<os>linux|macos|freebsd|netbsd|openbsd|solaris|aix|esxi|netscaler|android)-(?P<ts>\d{14})",
    re.I,
)
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


def find_root_dir(path: str) -> Optional[str]:
    """Return the directory that contains '[root]' (the collection base), if any."""
    if os.path.isdir(os.path.join(path, ROOT_DIR)):
        return path
    try:
        entries = os.listdir(path)
    except OSError:
        return None
    for e in entries:
        sub = os.path.join(path, e)
        if os.path.isdir(sub) and os.path.isdir(os.path.join(sub, ROOT_DIR)):
            return sub
    return None


def _safe_component(name: str) -> str:
    name = _BAD_CHARS.sub("_", name)
    name = name.rstrip(" .") or "_"
    if os.name == "nt" and name.split(".")[0].upper() in {
        "CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))
    }:
        name = "_" + name
    return name


class UacSource(EvidenceSource):
    kind = "uac"

    def __init__(self, path: str, workspace: str):
        super().__init__(os.path.abspath(path))
        self.archive = None
        self._renamed: dict[str, str] = {}   # member path relative to base -> local path (sanitised)
        self.links: dict[str, str] = {}      # original path -> link target
        if os.path.isfile(path):
            self.archive = os.path.abspath(path)
            dest = os.path.join(workspace, "uac_extract")
            renamed, links = self._extract(path, dest)
            base = find_root_dir(dest) or dest
            prefix = os.path.relpath(base, dest).replace(os.sep, "/")
            prefix = "" if prefix == "." else prefix + "/"
            for name, local in renamed.items():
                if name.startswith(prefix):
                    self._renamed[name[len(prefix):]] = local
            for name, target in links.items():
                rel = name[len(prefix):] if name.startswith(prefix) else name
                if rel.startswith(ROOT_DIR + "/"):
                    self.links[rel[len(ROOT_DIR):]] = target
        else:
            base = find_root_dir(path) or path
        self.base = os.path.abspath(base)
        self.root_local = os.path.join(self.base, ROOT_DIR)
        self._detect_identity(os.path.basename(path))

    # -- extraction -----------------------------------------------------------------
    @staticmethod
    def _extract(archive: str, dest: str) -> tuple[dict, dict]:
        renamed: dict[str, str] = {}
        links: dict[str, str] = {}
        os.makedirs(dest, exist_ok=True)
        with tarfile.open(archive, "r:*") as tar:
            for m in tar:
                name = m.name
                while name.startswith("./"):
                    name = name[2:]
                name = name.lstrip("/")
                if not name or ".." in name.split("/"):
                    continue
                parts = [_safe_component(p) for p in name.split("/")]
                local = os.path.join(dest, *parts)
                if parts != name.split("/"):
                    renamed[name] = local
                if m.isdir():
                    os.makedirs(local, exist_ok=True)
                elif m.isfile():
                    os.makedirs(os.path.dirname(local), exist_ok=True)
                    src = tar.extractfile(m)
                    if src is None:
                        continue
                    with open(local, "wb") as out:
                        while True:
                            chunk = src.read(1 << 20)
                            if not chunk:
                                break
                            out.write(chunk)
                    try:
                        os.utime(local, (m.mtime, m.mtime))
                    except OSError:
                        pass
                elif m.issym() or m.islnk():
                    links[name] = m.linkname
        return renamed, links

    def _detect_identity(self, filename: str) -> None:
        m = _NAME_RE.match(filename) or _NAME_RE.match(os.path.basename(self.base))
        if m:
            self.host = m.group("host")
            self.os = m.group("os").lower()
            self.collected_at = m.group("ts")
        else:
            self.collected_at = None
        if not self.host:
            for rel in ("alibitrace/system/hostname.txt", "live_response/network/hostname.txt"):
                lp = self.collection_local(rel)
                if lp:
                    with open(lp, "r", encoding="utf-8", errors="replace") as fh:
                        first = fh.readline().strip()
                    if first:
                        self.host = first
                        break
        if not self.host and self.isfile("/etc/hostname"):
            self.host = self.read_text("/etc/hostname").strip() or None

    # -- mapping -----------------------------------------------------------------------
    def local_path(self, original: str) -> Optional[str]:
        o = posixpath.normpath("/" + original.lstrip("/"))
        member = ROOT_DIR + o
        if member in self._renamed:
            return self._renamed[member]
        rel = o.lstrip("/")
        return os.path.join(self.root_local, *rel.split("/")) if rel else self.root_local

    def display_path(self, original: str) -> str:
        return ROOT_DIR + posixpath.normpath("/" + original.lstrip("/"))

    def collection_files(self, prefix: str = "") -> list[str]:
        out = []
        for dirpath, dirnames, filenames in os.walk(self.base):
            rel_dir = os.path.relpath(dirpath, self.base).replace(os.sep, "/")
            if rel_dir == ".":
                dirnames[:] = [d for d in dirnames if d != ROOT_DIR]
                rel_dir = ""
            for f in filenames:
                rel = f"{rel_dir}/{f}" if rel_dir else f
                if rel.startswith(prefix):
                    out.append(rel)
        return sorted(out)

    def collection_local(self, rel: str) -> Optional[str]:
        if rel in self._renamed:
            return self._renamed[rel]
        lp = os.path.join(self.base, *rel.split("/"))
        return lp if os.path.isfile(lp) else None

    def home_dirs(self) -> list[str]:
        homes = [posixpath.join("/home", n) for n in self.listdir("/home")]
        if self.isdir("/root"):
            homes.append("/root")
        if self.isdir("/Users"):
            homes += [posixpath.join("/Users", n) for n in self.listdir("/Users")]
        return homes
