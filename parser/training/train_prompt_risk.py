"""Train the prompt-risk classifier and export it for the stdlib scorer in ``alibitrace.prompt_risk``.

    python -m venv .venv-train && .venv-train/Scripts/pip install -r training/requirements.txt   # once
    python training/build_dataset.py
    .venv-train/Scripts/python training/train_prompt_risk.py

Model: TF-IDF over word 1-2 grams and character 3-5 grams (``alibitrace.prompt_risk.features``), then a
multinomial logistic regression. Harmful classes are weighted up so that, together, they weigh as much as
the benign class. The data is split 70/15/15 (stratified): the threshold is chosen on validation, the
shipped model is fitted on train+validation and scored once on test. A leave-one-dataset-out run then
measures how well detection carries over to a dataset the model never saw.

Writes ``alibitrace/prompt_risk_model.json.gz`` and ``training/reports/prompt_risk_metrics.json``.
"""
from __future__ import annotations

import argparse
import collections
import gzip
import json
import os
import sys
import time
import warnings

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import train_test_split

HERE = os.path.dirname(os.path.abspath(__file__))
PARSER = os.path.dirname(HERE)
sys.path.insert(0, PARSER)
from alibitrace import prompt_risk  # noqa: E402

DATASET = os.path.join(HERE, "data", "dataset.jsonl")
MANIFEST = os.path.join(HERE, "data", "dataset_manifest.json")
REPORT = os.path.join(HERE, "reports", "prompt_risk_metrics.json")
MIN_CLASS = 20          # smaller classes are folded into other_harm
MAX_FEATURES = 60_000   # vocabulary kept after pruning by weight
SCALE = 10_000          # weights are stored as integers times SCALE
MAX_FPR = 0.02          # threshold: the lowest whose validation false-positive rate is at most this
VERSION = "1.1.0"
warnings.filterwarnings("ignore", message="Unknown solver options")   # scipy vs scikit-learn lbfgs noise


def load():
    with open(DATASET, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh]
    counts = collections.Counter(r["label"] for r in rows)
    folded = sorted(k for k, n in counts.items() if n < MIN_CLASS and k != "benign")
    for r in rows:
        if r["label"] in folded:
            r["label"] = "other_harm"
    return rows, folded


def weights(labels):
    """Benign keeps weight 1; harmful classes share the benign total, each in proportion to sqrt(size)."""
    counts = collections.Counter(labels)
    benign = counts["benign"]
    harm = {k: n for k, n in counts.items() if k != "benign"}
    root = {k: n ** 0.5 for k, n in harm.items()}
    per = {k: benign * (root[k] / sum(root.values())) / n for k, n in harm.items()}
    per["benign"] = 1.0
    return np.array([per[y] for y in labels])


def fit(texts, labels, c, vocabulary=None):
    vec = TfidfVectorizer(analyzer=prompt_risk.features, sublinear_tf=True, min_df=1 if vocabulary else 2,
                          vocabulary=vocabulary, dtype=np.float64)
    x = vec.fit_transform(texts)
    clf = LogisticRegression(C=c, max_iter=3000, solver="lbfgs")
    clf.fit(x, labels, sample_weight=weights(labels))
    return vec, clf


def p_malicious(vec, clf, texts):
    probs = clf.predict_proba(vec.transform(texts))
    return 1.0 - probs[:, list(clf.classes_).index("benign")], probs


def pick_threshold(scores, is_bad):
    """The lowest threshold (to 0.01) whose false-positive rate is at most MAX_FPR. If even 0.99 lets more
    through, 0.99 is returned: falling back to a low default would hide that the target cannot be met."""
    best = 0.99
    for t in np.arange(0.99, 0.005, -0.01):
        if float(np.mean(scores[~is_bad] >= t)) > MAX_FPR:
            break
        best = float(t)
    return round(best, 2)


def binary(scores, is_bad, t):
    pred = scores >= t
    p, r, f, _ = precision_recall_fscore_support(is_bad, pred, average="binary", zero_division=0)
    return {"precision": round(float(p), 4), "recall": round(float(r), 4), "f1": round(float(f), 4),
            "false_positive_rate": round(float(np.mean(pred[~is_bad])), 4) if (~is_bad).any() else None,
            "roc_auc": round(float(roc_auc_score(is_bad, scores)), 4) if 0 < is_bad.sum() < len(is_bad) else None,
            "n": int(len(is_bad)), "harmful": int(is_bad.sum())}


def prune(vec, clf, keep):
    imp = np.abs(clf.coef_).max(axis=0)
    names = vec.get_feature_names_out()
    order = np.argsort(-imp)[:keep]
    return sorted(names[i] for i in order)


def export(vec, clf, threshold, meta, path):
    names = vec.get_feature_names_out()
    coef = np.rint(clf.coef_ * SCALE).astype(int)
    feats = {}
    for j, f in enumerate(names):
        col = coef[:, j]
        if col.any():
            feats[f] = [round(float(vec.idf_[j]), 5)] + col.tolist()
    data = {"meta": meta, "classes": list(clf.classes_), "threshold": threshold, "high": 0.85, "scale": SCALE,
            "intercept": [round(float(b), 6) for b in clf.intercept_], "features": feats}
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=9) as fh:
        json.dump(data, fh, separators=(",", ":"))
    return len(feats)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--C", type=float, default=1.0,
                    help="inverse regularisation strength (1.0 had the best validation recall at 2%% FPR)")
    ap.add_argument("--no-loso", action="store_true", help="skip the leave-one-dataset-out runs")
    args = ap.parse_args(argv)
    t0 = time.time()
    rows, folded = load()
    texts = np.array([r["text"] for r in rows], dtype=object)
    labels = np.array([r["label"] for r in rows])
    sources = np.array([r["source"] for r in rows])
    idx = np.arange(len(rows))
    tr, rest = train_test_split(idx, test_size=0.30, stratify=labels, random_state=42)
    va, te = train_test_split(rest, test_size=0.50, stratify=labels[rest], random_state=42)
    print(f"{len(rows)} rows: train {len(tr)}, validation {len(va)}, test {len(te)}; folded {folded}", flush=True)

    # 1. threshold on validation
    vec, clf = fit(list(texts[tr]), labels[tr], args.C)
    s_va, _ = p_malicious(vec, clf, list(texts[va]))
    threshold = max(0.5, pick_threshold(s_va, labels[va] != "benign"))   # a flag means "more likely malicious than not"
    print(f"threshold {threshold} (validation FPR <= {MAX_FPR})", flush=True)

    # 2. fit on train+validation, prune the vocabulary, refit on the kept features
    trva = np.concatenate([tr, va])
    vec, clf = fit(list(texts[trva]), labels[trva], args.C)
    full_vocab = len(vec.vocabulary_)
    vec, clf = fit(list(texts[trva]), labels[trva], args.C, vocabulary=prune(vec, clf, MAX_FEATURES))

    # 3. test once
    s_te, probs = p_malicious(vec, clf, list(texts[te]))
    bad_te = labels[te] != "benign"
    harm = bad_te
    cat_pred = np.array(clf.classes_)[np.argmax(np.where(np.array(clf.classes_) == "benign", -1, probs), axis=1)]
    test = {
        "binary": binary(s_te, bad_te, threshold),
        "binary_by_source": {s: binary(s_te[sources[te] == s], bad_te[sources[te] == s], threshold)
                             for s in sorted(set(sources[te]))},
        "category_accuracy_on_harmful": round(float(np.mean(cat_pred[harm] == labels[te][harm])), 4),
        "multiclass_report": classification_report(labels[te], clf.predict(vec.transform(list(texts[te]))),
                                                   output_dict=True, zero_division=0),
        "confusion_classes": list(clf.classes_),
        "confusion_matrix": confusion_matrix(labels[te], clf.predict(vec.transform(list(texts[te]))),
                                             labels=clf.classes_).tolist(),
    }
    print(json.dumps(test["binary"]), flush=True)

    manifest = json.load(open(MANIFEST, encoding="utf-8")) if os.path.isfile(MANIFEST) else {}
    meta = {"name": "alibitrace-prompt-risk", "version": VERSION,
            "trained_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "algorithm": "TF-IDF (word 1-2 grams, char 3-5 grams) + multinomial logistic regression",
            "taxonomy": "Anthropic usage-policy categories plus jailbreak / prompt injection",
            "C": args.C, "rows": len(rows), "folded_into_other_harm": folded,
            "sources": {k: {"url": v["url"], "sha256": v["sha256"]} for k, v in manifest.get("sources", {}).items()}}
    model_path = prompt_risk.MODEL_PATH
    kept = export(vec, clf, threshold, meta, model_path)

    # 4. the stdlib scorer must reproduce scikit-learn's probabilities
    model = prompt_risk.Model.load(model_path)
    sample = te[:400]
    diff = max(abs(model.predict(t, explain=0)["score"] - s) for t, s in zip(texts[sample], s_te[:400]))
    assert diff < 2e-3, f"stdlib scorer differs from scikit-learn by {diff}"
    print(f"exported {kept} features ({full_vocab} before pruning), {os.path.getsize(model_path) / 1e6:.2f} MB; "
          f"stdlib parity max diff {diff:.2e}", flush=True)

    # 5. leave one dataset out: train on everything else, score the unseen dataset
    loso = {}
    if not args.no_loso:
        for src in ("advbench", "harmbench", "do_not_answer", "xstest", "jailbreak_cls"):
            held = sources == src
            v, c = fit(list(texts[~held]), labels[~held], args.C)
            s, _ = p_malicious(v, c, list(texts[held]))
            loso[src] = binary(s, labels[held] != "benign", threshold)
            print(f"  unseen {src}: {json.dumps(loso[src])}", flush=True)

    report = {"model": meta, "threshold": threshold, "split": {"train": len(tr), "validation": len(va), "test": len(te)},
              "labels": dict(collections.Counter(labels).most_common()), "features_exported": kept,
              "stdlib_parity_max_abs_diff": float(diff), "test": test, "leave_one_dataset_out": loso,
              "seconds": round(time.time() - t0, 1)}
    os.makedirs(os.path.dirname(REPORT), exist_ok=True)
    with open(REPORT, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(f"wrote {REPORT} in {report['seconds']}s")


if __name__ == "__main__":
    main()
