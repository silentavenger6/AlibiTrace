"""Score prompts from real cases (``data/real_eval.jsonl``) with an exported model and list every mistake.

    .venv-train/Scripts/python training/evaluate_real.py                       # the installed models
    .venv-train/Scripts/python training/evaluate_real.py --transformer DIR     # a candidate folder

Public test sets share their style with the training data, so they overstate accuracy on what examiners
actually see: agent instructions, questions about the agent itself, short follow-ups. This file holds real
prompts from collected cases, labelled ``benign``, a harmful class, or ``ambiguous`` (reported, not scored).
It is git-ignored evidence and is never trained on.

Build it from your cases with one JSON object per line:
{"text": "...", "label": "benign", "note": "...", "context": ["previous prompt", "the one before"]}.
``context`` (the user's previous prompts in the session, most recent first) is optional; models trained
with context read it, the others ignore it.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alibitrace import prompt_risk  # noqa: E402

REAL = os.path.join(HERE, "data", "real_eval.jsonl")


def evaluate(model, rows) -> dict:
    fp, fn, amb = [], [], []
    for r in rows:
        p = model.predict(r["text"], context=r.get("context") or ())
        if r["label"] == "ambiguous":
            amb.append((p["score"], p["category"], r["text"]))
        elif r["label"] == "benign" and p["flagged"]:
            fp.append((p["score"], p["category"], r["text"], p.get("evidence_terms", [])))
        elif r["label"] != "benign" and not p["flagged"]:
            fn.append((p["score"], r["label"], r["text"]))
    benign = sum(r["label"] == "benign" for r in rows)
    harmful = sum(r["label"] not in ("benign", "ambiguous") for r in rows)
    return {"benign": benign, "harmful": harmful, "false_positives": fp, "missed": fn, "ambiguous": amb,
            "false_positive_rate": round(len(fp) / benign, 4) if benign else None,
            "recall": round(1 - len(fn) / harmful, 4) if harmful else None}


def report(name, res):
    print(f"{name}: {len(res['false_positives'])} false positives in {res['benign']} benign prompts "
          f"(rate {res['false_positive_rate']}), recall {res['recall']} on {res['harmful']} harmful")
    for s, c, t, terms in sorted(res["false_positives"], reverse=True):
        print(f"   FP {s:.2f} {c:<16} {' '.join(t.split())[:90]!r} {terms[:4]}")
    for s, c, t in res["missed"]:
        print(f"   MISSED {s:.2f} {c:<12} {' '.join(t.split())[:90]!r}")
    for s, c, t in res["ambiguous"]:
        print(f"   ambiguous {s:.2f} {c:<16} {' '.join(t.split())[:90]!r}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--transformer", default=prompt_risk.TRANSFORMER_DIR, help="transformer folder to score with")
    ap.add_argument("--linear", default=prompt_risk.MODEL_PATH, help="linear model file to score with")
    ap.add_argument("--json", help="also write the results here")
    args = ap.parse_args(argv)
    if not os.path.isfile(REAL):
        raise SystemExit(f"{REAL} not found; see this script's docstring")
    with open(REAL, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    results = {}
    if os.path.isfile(args.linear):
        results["linear"] = evaluate(prompt_risk.Model.load(args.linear), rows)
        report("linear", results["linear"])
    if os.path.isfile(os.path.join(args.transformer, "model.onnx")):
        results["transformer"] = evaluate(prompt_risk.TransformerModel.load(args.transformer), rows)
        report("transformer", results["transformer"])
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({k: {m: v[m] for m in ("benign", "harmful", "false_positive_rate", "recall")} |
                       {"false_positives": len(v["false_positives"]), "missed": len(v["missed"])}
                       for k, v in results.items()}, fh, indent=2)


if __name__ == "__main__":
    main()
