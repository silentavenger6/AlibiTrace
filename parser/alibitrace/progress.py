"""Parse progress for the web UI.

When ``ALIBITRACE_PROGRESS_FILE`` is set, the parser appends one JSON line to
that file as it moves through its stages: ``{"stage": ..., "percent": ...}``.
Without the variable every call does nothing. Progress is a convenience: a file
that cannot be written never stops a parse.

The percentage is the share of the planned stages that is done, each stage
weighted by roughly how long it takes on a typical collection.
"""

from __future__ import annotations

import json
import os
import time

ENV = "ALIBITRACE_PROGRESS_FILE"
INTERVAL = 0.25      # seconds between updates inside one stage

# stage -> relative duration per platform, in pipeline order (seconds measured on the sample
# collections: a 175 MB KAPE zip and a 12 MB UAC archive)
WEIGHTS = {
    "windows": {
        "open": 1,         # open (and unpack) the collection, find the time zone
        "kape": 84,        # KAPE modules on raw artifacts
        "read": 22,        # application databases, logs and histories
        "carve": 1,        # swap and unallocated images
        "link": 1,         # attribution
        "files": 30,       # file claims against the disk
        "execution": 1,    # Windows execution evidence
        "scan": 1,         # gaps, models, keywords
        "classify": 30,    # prompt classifier
        "write": 2,        # hashes and output files
    },
    "linux": {"open": 5, "read": 6, "carve": 12, "link": 1, "files": 2, "execution": 17, "scan": 1,
              "classify": 9, "write": 1},
}

_weights: dict = {}
_stage = None
_last = 0.0


def plan(os_name: str, skip=()) -> None:
    """Choose the platform's weights, leaving out the stages this run will not have."""
    global _weights
    table = WEIGHTS["windows" if os_name == "windows" else "linux"]
    _weights = {s: w for s, w in table.items() if s not in skip}


def stage(name: str) -> None:
    """A stage starts."""
    global _stage
    _stage = name
    _emit(0.0, force=True)


def step(done: float, total: float) -> None:
    """How far the current stage is."""
    if total > 0:
        _emit(min(1.0, max(0.0, done / total)))


def percent_at(name: str, fraction: float) -> float:
    total = sum(_weights.values())
    if name not in _weights or not total:
        return 0.0
    names = list(_weights)
    before = sum(_weights[s] for s in names[:names.index(name)])
    return round(100.0 * (before + _weights[name] * fraction) / total, 1)


def _emit(fraction: float, force: bool = False) -> None:
    global _last
    path = os.environ.get(ENV)
    if not path or _stage is None:
        return
    now = time.monotonic()
    if not force and now - _last < INTERVAL:
        return
    _last = now
    # "until" is where this stage ends: the UI may creep towards it, never past it
    line = {"stage": _stage, "percent": percent_at(_stage, fraction), "until": percent_at(_stage, 1.0),
            "stages": list(_weights)}
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")
    except OSError:
        pass
