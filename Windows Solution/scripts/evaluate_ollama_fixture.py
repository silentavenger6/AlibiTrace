"""Score the synthetic Ollama fixture's logical desktop records, not real-world recovery."""
import argparse
import json
from pathlib import Path


def key(row):
    return tuple(row.get(name) for name in ("source", "type", "table", "rowid", "content", "thinking"))


def metrics(expected, actual):
    matched = expected & actual
    return {"expected": len(expected), "emitted": len(actual), "correct": len(matched),
            "precision": len(matched) / len(actual) if actual else None,
            "recall": len(matched) / len(expected) if expected else None,
            "missing": [list(item) for item in sorted(expected - actual, key=repr)],
            "unexpected": [list(item) for item in sorted(actual - expected, key=repr)]}


def evaluate(facts_path, records_path):
    facts = json.loads(Path(facts_path).read_text(encoding="utf-8"))
    if facts.get("synthetic") is not True:
        raise ValueError("this scorer is only for the generated synthetic fixture")
    actual = {"intact": set(), "recovered": set(), "superseded": set()}
    with Path(records_path).open(encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            if row.get("app") != "ollama" or row.get("artifact_type") not in ("message", "session", "tool_call", "tool_result"):
                continue
            source = row.get("source_original_path") or ""
            if source.endswith("-wal"):
                source = source[:-4]
            group = "intact" if row["provenance"] == "intact" else "recovered"
            if row.get("extra", {}).get("recovery", {}).get("status") == "superseded":
                group = "superseded"
            actual[group].add((source, row["artifact_type"], row.get("sqlite_table"), row.get("sqlite_rowid"),
                               row.get("content"), row.get("extra", {}).get("thinking")))
    return {"synthetic_only": True, "unit": "distinct logical desktop records; physical duplicates retained in JSONL",
            "scenario": facts["recovery_scenario"],
            "intact": metrics({key(r) for r in facts["expected_intact"]}, actual["intact"]),
            "recovery": metrics({key(r) for r in facts["expected_recovered"]}, actual["recovered"]),
            "superseded_history": metrics({key(r) for r in facts["expected_superseded"]}, actual["superseded"])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ground_truth")
    parser.add_argument("records")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.ground_truth, args.records), indent=2))
