"""State shared by all parser modules during one run."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional

from .inputs.base import EvidenceSource
from .redact import Redactor
from .schema import Record
from .timeutil import LocalTime

log = logging.getLogger("alibitrace")


@dataclass
class ParseContext:
    source: EvidenceSource
    workspace: str
    tz: Optional[LocalTime] = None
    tz_explicit: bool = False
    recover: bool = True
    redactor: Redactor = field(default_factory=Redactor)
    warnings: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    extra_hermes_homes: list = field(default_factory=list)
    signatures: dict = field(default_factory=dict)  # live table signatures for the carver
    ollama_homes: list = field(default_factory=list)
    ollama_desktop_dirs: list = field(default_factory=list)
    ollama_model_roots: list = field(default_factory=list)
    openclaw_homes: list = field(default_factory=list)
    lmstudio_homes: list = field(default_factory=list)
    output_dir: Optional[str] = None
    extract_attachments: bool = False
    claimed_roots: list = field(default_factory=list)   # roots owned by a dedicated parser
    agent_name: Optional[str] = None                     # label hint for an unrecognised agent folder

    def warn(self, message: str) -> None:
        log.warning(message)
        self.warnings.append(message)

    def record(self, app: str, artifact_type: str, **fields) -> Record:
        r = Record(app=app, artifact_type=artifact_type, host=self.source.host, os=self.source.os, **fields)
        return r

    def subdir(self, *parts: str) -> str:
        path = os.path.join(self.workspace, *parts)
        base = Path(self.workspace).resolve()
        destination = Path(path).resolve()
        if destination != base and base not in destination.parents:
            raise ValueError("working-copy directory escapes the workspace")
        os.makedirs(path, exist_ok=True)
        return path

    def local_tz(self) -> LocalTime:
        return self.tz or LocalTime.utc("no time zone evidence; local times treated as UTC")
