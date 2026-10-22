"""Evidence inputs: a UAC collection (archive or extracted) or a plain directory."""

from __future__ import annotations

import os

from .base import EvidenceSource
from .rawdir import RawDirSource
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
        return RawDirSource(path, original_root=original_root)
    raise FileNotFoundError(path)


__all__ = ["EvidenceSource", "RawDirSource", "UacSource", "open_input"]
