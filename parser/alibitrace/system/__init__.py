"""Operating-system evidence of LLM tool installation and execution.

Linux has no registry, so installation and execution are evidenced by shell
history, package manager logs, service units, launchers and the journal.
"""

from __future__ import annotations

import re

from ..context import ParseContext
from . import packages, shell_history, systemd

# Commands, packages and units that concern local LLM clients, runtimes and agent frameworks.
LLM_KEYWORDS = re.compile(
    r"(?i)(\bhermes\b|hermes-agent|hermes_home|nousresearch|\bollama\b|openclaw|clawdbot|moltbot|llama\.cpp|"
    r"llama-server|lmstudio|\blms\b|\bvllm\b|koboldcpp|gpt4all|text-generation-webui|open-webui|:11434\b)"
)
INSTALL_HINT = re.compile(
    r"(?i)(\binstall\b|curl\s[^|]*\|\s*(ba|z)?sh|wget\s|git\s+clone|pip3?\s+install|\buv\s+(tool\s+)?install|"
    r"pipx\s+install|apt(-get)?\s+install|snap\s+install|npm\s+(i|install)\b)"
)


def prepass(ctx: ParseContext) -> None:
    """Evidence other parsers need first: relocated Hermes homes (HERMES_HOME)."""
    systemd.find_hermes_homes(ctx)


def collect(ctx: ParseContext) -> list:
    records = []
    records += shell_history.collect(ctx, LLM_KEYWORDS, INSTALL_HINT)
    records += packages.collect(ctx, LLM_KEYWORDS)
    records += systemd.collect(ctx, LLM_KEYWORDS)
    return records
