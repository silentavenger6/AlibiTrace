"""A plain directory: a copied application home (e.g. ~/.hermes) or a mounted filesystem.

Used for development against copied samples and for offline analysis of a
mounted disk image. Directories that the UAC artifacts exclude (bundled source
code, runtimes, package caches) are skipped here too, so results match what a
UAC collection would contain.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
from collections import Counter
from typing import Optional

from .base import EvidenceSource

# Mirrors the Hermes exclude_path_pattern in Linux Solution/uac/artifacts/alibitrace/agents.yaml.
PRUNE_ANYWHERE = {"node_modules", "site-packages", "__pycache__", ".git"}
PRUNE_UNDER_HERMES = {"hermes-agent", "tools", "installs"}
PRUNE_UNDER_HERMES_CACHE = {"uv", "partials"}

# ~/.hermes, or a suffixed home such as ~/.hermes-work (HERMES_DATA_DIR_SUFFIX)
_HOME_RE = re.compile(r"(/(?:home/[^/\s'\"\\]+|root|Users/[^/\s'\"\\]+)/\.hermes[\w.\-]*)(?=[/'\"\s]|$)")


def looks_like_hermes_home(path: str) -> bool:
    """A copied Hermes home, whatever the copy is called."""
    names = set(os.listdir(path)) if os.path.isdir(path) else set()
    return os.path.basename(os.path.normpath(path)).startswith(".hermes") or (
        "state.db" in names and ("config.yaml" in names or "logs" in names)
    )


def guess_hermes_original_root(path: str) -> Optional[str]:
    """Recover the on-system path of a copied Hermes home from its own files."""
    votes: Counter = Counter()
    for name in ("gateway_state.json", "spawn-ledger.json", "state/gateway.lifecycle.json"):
        p = os.path.join(path, *name.split("/"))
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(1 << 16)
        except OSError:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        items = data if isinstance(data, list) else [data]
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("hermes_home"), str):
                votes[item["hermes_home"].rstrip("/")] += 3
        for m in _HOME_RE.finditer(text):
            votes[m.group(1)] += 1
    for name in ("logs/gateway.log", "logs/agent.log", "memories/MEMORY.md"):
        p = os.path.join(path, *name.split("/"))
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(1 << 20)
        except OSError:
            continue
        for m in _HOME_RE.finditer(text):
            votes[m.group(1)] += 1
    if not votes:
        return None
    return votes.most_common(1)[0][0]


class RawDirSource(EvidenceSource):
    kind = "rawdir"

    def __init__(self, root: str, original_root: Optional[str] = None):
        super().__init__(os.path.abspath(root))
        self.root = os.path.abspath(root)
        self.mode = "fsroot"
        if original_root is None and looks_like_hermes_home(self.root):
            self.mode = "hermes_home"
            original_root = guess_hermes_original_root(self.root) or "/home/unknown/.hermes"
        elif original_root is not None and original_root.rstrip("/") != "":
            self.mode = "mapped"
        self.original_root = (original_root or "/").rstrip("/") or "/"
        # When INPUT is itself a copied Hermes home, parse it whatever it (or its original) is named.
        self.hermes_root = self.original_root if self.mode == "hermes_home" else None
        self.host = None

    def local_path(self, original: str) -> Optional[str]:
        o = posixpath.normpath(original)
        base = self.original_root
        if base == "/":
            rel = o.lstrip("/")
        elif o == base:
            rel = ""
        elif o.startswith(base + "/"):
            rel = o[len(base) + 1:]
        else:
            return None
        return os.path.join(self.root, *rel.split("/")) if rel else self.root

    def display_path(self, original: str) -> str:
        lp = self.local_path(original)
        if not lp:
            return original
        rel = os.path.relpath(lp, self.root).replace(os.sep, "/")
        name = os.path.basename(os.path.normpath(self.root))
        return f"{name}/{rel}" if rel != "." else name

    def walk_prune(self, original_dir: str, name: str) -> bool:
        if name in PRUNE_ANYWHERE:
            return True
        d = original_dir.rstrip("/")
        base = posixpath.basename(d)
        if base.startswith(".hermes") and name in PRUNE_UNDER_HERMES:
            return True
        if base == "cache" and posixpath.basename(posixpath.dirname(d)).startswith(".hermes") \
                and name in PRUNE_UNDER_HERMES_CACHE:
            return True
        return False

    def home_dirs(self) -> list[str]:
        """Candidate user home directories (original paths)."""
        if self.mode in ("hermes_home", "mapped"):
            parent = posixpath.dirname(self.original_root)
            return [parent] if parent else []
        homes = [posixpath.join("/home", n) for n in self.listdir("/home")]
        if self.isdir("/root"):
            homes.append("/root")
        return homes
