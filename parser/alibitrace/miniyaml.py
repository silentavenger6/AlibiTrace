"""A small YAML subset reader for application config files (standard library only).

It flattens block mappings and lists into dotted paths, e.g. ``model.base_url`` or
``custom_providers[0].name``. Flow collections, anchors and multi-line scalars are
kept as raw text. That is enough to pull settings out of a config file for
evidence; it is not a general YAML parser.
"""

from __future__ import annotations

import re

_KEY_RE = re.compile(r"^(?P<key>[^:#\s][^:#]*?|\"[^\"]*\"|'[^']*'):(?:\s+(?P<value>.*))?$")


def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _scalar(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def flatten(text: str) -> dict:
    """Return {dotted.path: scalar string} for the block-style content of TEXT."""
    result: dict = {}
    stack: list = []  # (indent, path)
    list_counters: dict = {}
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip() or line.strip() in ("---", "..."):
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        is_item = body.startswith("- ") or body == "-"
        # Leave deeper frames; at the same indent, a key closes everything and a new
        # list item closes the previous item (but not the key that owns the list).
        while stack and (stack[-1][0] > indent or (stack[-1][0] == indent and (not is_item or stack[-1][2]))):
            stack.pop()
        parent = stack[-1][1] if stack else ""
        if is_item:
            item = body[2:].strip() if body != "-" else ""
            n = list_counters.get(parent, 0)
            list_counters[parent] = n + 1
            path = f"{parent}[{n}]"
            m = _KEY_RE.match(item) if item else None
            if m:
                key = _scalar(m.group("key"))
                stack.append((indent, path, True))
                stack.append((indent + 2, f"{path}.{key}", False))
                if m.group("value") is not None and m.group("value").strip():
                    result[f"{path}.{key}"] = _scalar(m.group("value"))
                    stack.pop()
            elif item:
                result[path] = _scalar(item)
            else:
                stack.append((indent, path, True))
            continue
        m = _KEY_RE.match(body)
        if not m:
            continue
        key = _scalar(m.group("key"))
        path = f"{parent}.{key}" if parent else key
        value = m.group("value")
        if value is not None and value.strip():
            result[path] = _scalar(value)
        else:
            stack.append((indent, path, False))
    return result
