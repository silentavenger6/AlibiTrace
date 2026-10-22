"""Evidence inputs: a UAC collection (archive or extracted) or a plain directory."""

from __future__ import annotations

import os

from .base import EvidenceSource
from .rawdir import RawDirSource
from .uac import UacSource, find_root_dir


def open_input(path: str, workspace: str, original_root: str | None = None) -> EvidenceSource:
    """Pick the right reader for INPUT."""
    if os.path.isfile(path):
        return UacSource(path, workspace)
    if os.path.isdir(path):
        if find_root_dir(path):
            return UacSource(path, workspace)
        return RawDirSource(path, original_root=original_root)
    raise FileNotFoundError(path)


__all__ = ["EvidenceSource", "RawDirSource", "UacSource", "open_input"]
