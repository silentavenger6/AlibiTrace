"""Credential redaction for parser output.

Agent conversations and configuration often contain live credentials (users
paste bot tokens into prompts, and .env files hold API keys). By default they
are replaced with a typed marker, so the presence of a credential is still
evidence while the output can be shared. Run with --show-secrets to keep the
original values.
"""

from __future__ import annotations

import re

PATTERNS = [
    ("telegram_bot_token", re.compile(r"\b\d{6,12}:AA[A-Za-z0-9_-]{30,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("openrouter_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
]

SECRET_KEY_NAME = re.compile(r"(?i)(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)")


class Redactor:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self.counts: dict = {}

    def text(self, value):
        if not self.enabled or not isinstance(value, str) or not value:
            return value
        out = value
        for name, rx in PATTERNS:
            out, n = rx.subn(f"[REDACTED:{name}]", out)
            if n:
                self.counts[name] = self.counts.get(name, 0) + n
        return out

    def value_for_key(self, key: str, value: str) -> str:
        """Redact a configuration value when its key names a credential."""
        if not self.enabled:
            return value
        if SECRET_KEY_NAME.search(key or "") and value:
            self.counts["config_secret"] = self.counts.get("config_secret", 0) + 1
            return "[REDACTED:config_secret]"
        return self.text(value)
