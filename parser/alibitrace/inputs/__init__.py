"""Evidence inputs: a UAC collection (archive or extracted) or a plain directory."""

from __future__ import annotations

import os

from .base import EvidenceSource
from .rawdir import RawDirSource, looks_like_hermes_home
from .uac import UacSource, find_root_dir
from .kape import KapeSource, looks_like_kape


def open_input(path: str, workspace: str, original_root: str | None = None,
               input_format: str = "auto") -> EvidenceSource:
    """Pick the right reader for INPUT."""
    if input_format == "rawdir":
        if not os.path.isdir(path):
            raise ValueError("rawdir input must be a directory")
        return RawDirSource(path, original_root=original_root)
    if input_format == "kape":
        if not os.path.isdir(path):
            raise ValueError("KAPE input must be a directory containing recreated drive folders")
        return KapeSource(path)
    if os.path.isfile(path):
        return UacSource(path, workspace)
    if os.path.isdir(path):
        if find_root_dir(path):
            return UacSource(path, workspace)
        if input_format == "auto" and looks_like_kape(path):
            return KapeSource(path)
        if original_root is None:
            path = unwrap_agent_folder(path)
        return RawDirSource(path, original_root=original_root)
    raise FileNotFoundError(path)


def unwrap_agent_folder(path: str) -> str:
    """A zip of '.claude/' extracts to <dir>/.claude: read that folder, so its own name identifies the agent."""
    from ..apps.generic import known_agent
    for _ in range(3):
        try:
            entries = [e for e in os.listdir(path) if e not in ("__MACOSX", ".DS_Store", "Thumbs.db")]
        except OSError:
            return path
        child = os.path.join(path, entries[0]) if len(entries) == 1 else None
        if not child or not os.path.isdir(child):
            break
        name = entries[0]
        if not (name.startswith(".") or known_agent(name) or looks_like_hermes_home(child)):
            break
        path = child
    return path


__all__ = ["EvidenceSource", "RawDirSource", "UacSource", "open_input"]
