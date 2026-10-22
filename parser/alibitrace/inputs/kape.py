"""Read recreated KAPE paths: <collection>/<drive>/Users/... (no live host access)."""
from __future__ import annotations

import os
import re
import posixpath
from pathlib import Path

from .base import EvidenceSource
from .rawdir import PRUNE_ANYWHERE, PRUNE_UNDER_HERMES


class KapeSource(EvidenceSource):
    kind = "kape"

    def __init__(self, root: str):
        super().__init__(os.path.abspath(root))
        self.root = Path(root).resolve()
        self.os = "windows"
        self.drives = {}
        for child in sorted(self.root.iterdir()):
            if (re.fullmatch(r"[A-Za-z]", child.name) and child.is_dir()
                    and not child.is_symlink() and not getattr(child, "is_junction", lambda: False)()):
                self.drives[child.name.upper()] = child

    def local_path(self, original: str) -> str | None:
        path = original.replace("\\", "/")
        if not re.match(r"^[A-Za-z]:/", path):
            return None
        parts = path[3:].split("/")
        if any(p in (".", "..") or ":" in p for p in parts):
            return None
        base = self.drives.get(path[0].upper())
        if base is None:
            return None
        current = base
        for part in filter(None, parts):
            if not current.is_dir():
                return None
            matches = [p for p in current.iterdir() if p.name.casefold() == part.casefold()]
            if len(matches) != 1:
                return None  # missing or ambiguous on a case-sensitive analysis filesystem
            current = matches[0]
            if current.is_symlink() or getattr(current, "is_junction", lambda: False)():
                return None
        try:
            current.resolve().relative_to(self.root)
        except ValueError:
            return None
        return str(current)

    def display_path(self, original: str) -> str:
        local = self.local_path(original)
        return Path(local).relative_to(self.root).as_posix() if local else original

    def link_metadata(self, original: str) -> dict | None:
        """Read a final symlink's stored target without following it (model adapter opt-in)."""
        original = original.replace("\\", "/")
        parent = self.local_path(posixpath.dirname(original))
        if parent is None:
            return None
        matches = [p for p in Path(parent).iterdir() if p.name.casefold() == posixpath.basename(original).casefold()]
        if len(matches) != 1 or not matches[0].is_symlink():
            return None
        return {"named_path": original, "stored_target": os.readlink(matches[0]),
                "origin": "collected filesystem link; acquisition preservation must be validated"}

    def home_dirs(self) -> list[str]:
        return [f"{drive}:/Users/{name}" for drive in sorted(self.drives)
                for name in self.listdir(f"{drive}:/Users")
                if self.isdir(f"{drive}:/Users/{name}")]

    def walk_prune(self, original_dir: str, name: str) -> bool:
        local = self.local_path(original_dir + "/" + name)
        hermes = re.search(r"/(?:\.hermes[\w.-]*|AppData/Local/hermes[\w.-]*)(?:/|$)", original_dir, re.I)
        return local is None or bool(hermes and name.casefold() in PRUNE_ANYWHERE | PRUNE_UNDER_HERMES)


def looks_like_kape(root: str) -> bool:
    """Conservative auto-detection; --input-format kape handles empty collections."""
    return any(re.fullmatch(r"[A-Za-z]", p.name) and p.is_dir()
               for p in Path(root).iterdir())
