"""Writers for the parser output: JSONL (canonical), CSV (flattened) and a summary."""

from __future__ import annotations

import csv
import json
import os
from dataclasses import fields

from .schema import Record

CSV_CELL_LIMIT = 32000  # Excel's per-cell limit is 32,767 characters


def write_jsonl(records: list, path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in records:
            fh.write(json.dumps(r.to_dict(), ensure_ascii=False, default=str))
            fh.write("\n")


def _cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False, default=str) if value else ""
    elif isinstance(value, bool):
        value = "true" if value else "false"
    text = str(value)
    if "\x00" in text:  # the csv module cannot write NUL bytes (recovered rows can hold them); JSONL keeps them
        text = text.replace("\x00", "\\0")
    if len(text) > CSV_CELL_LIMIT:
        text = text[:CSV_CELL_LIMIT] + " [truncated in CSV; see records.jsonl]"
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        text = "'" + text
    return text


def write_csv(records: list, path: str) -> None:
    names = [f.name for f in fields(Record)]
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(names)
        for r in records:
            d = r.to_dict()
            writer.writerow([_cell(d[n]) for n in names])


def write_json(obj, path: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False, default=str)
        fh.write("\n")


def ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path
