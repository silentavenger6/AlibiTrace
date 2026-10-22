"""Turn missing metadata requests into an exact-file, size-bounded KAPE target.

Creates a reviewable definition only. Does not acquire files or execute KAPE.
"""
import argparse
import json
from pathlib import Path
import re
import uuid

LIMIT = 2 * 1024 * 1024


def build(requests, output):
    items = json.loads(Path(requests).read_text(encoding="utf-8"))
    if not isinstance(items, list) or len(items) > 2048:
        raise ValueError("expected at most 2048 metadata requests")
    paths = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("request must be an object")
        path = item.get("original_path", "").replace("\\", "/")
        if not re.fullmatch(r"[A-Za-z]:/[^\r\n%]+/blobs/sha256-[0-9a-fA-F]{64}", path):
            raise ValueError("only exact Windows blob paths are permitted")
        if any(part in (".", "..") or ":" in part for part in path[3:].split("/")):
            raise ValueError("invalid path component")
        if item.get("media_type", "").endswith((".model", ".tensor", ".draft")):
            raise ValueError("model weight requests are excluded")
        paths.add(path)
    if not paths:
        raise ValueError("no metadata requests")
    lines = ["Description: AlibiTrace exact-file Ollama metadata second acquisition",
             "Author: AlibiTrace", "Version: 1.0",
             "Id: " + str(uuid.uuid5(uuid.NAMESPACE_URL, "alibitrace:ollama:" + "\n".join(sorted(paths)))),
             "RecreateDirectories: true", "Targets:"]
    for index, path in enumerate(sorted(paths), 1):
        parent, filename = path.rsplit("/", 1)
        quoted = (parent.replace("/", "\\") + "\\").replace("'", "''")
        lines += ["    -", f"        Name: Ollama metadata {index}", "        Category: Applications",
                  "        Path: '" + quoted + "'", "        Recursive: false",
                  f"        FileMask: '{filename}'", f"        MaxSize: {LIMIT}"]
    lines += ["# Documentation", "# Generated from parser metadata_requests.json; review scope before VM acquisition.",
              "# Exact paths only. Size cap can omit oversized metadata; retain acquisition logs.", ""]
    with Path(output).open("x", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))
    return len(paths)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("requests")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    print(f"Wrote {build(args.requests, args.output)} exact metadata target(s)")
