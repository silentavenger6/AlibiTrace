"""Malicious-prompt classifier: scores each user prompt for intent that a guarded assistant such as Claude
would refuse (malware, weapons, fraud, stalking, jailbreaks, covering tracks and so on).

The model is a fine-tuned DeBERTa-v3 transformer (``prompt_risk_transformer/``, from
``training/train_transformer.py``, stored in git with Git LFS), scored with ONNX Runtime. Its runtime
(``onnxruntime``, ``tokenizers``, ``numpy``) is a required dependency of the package. If the model still cannot
be loaded (an LFS pointer instead of the weights, a broken install), prompts are not scored, the summary
records ``prompt_risk: null`` and the case gets a warning saying why; the rest of the parser does not depend on it.

A score is a lead for the examiner, not a finding: read the prompt in its conversation before relying on it.
"""
from __future__ import annotations

import json
import math
import os
import re

from . import progress

TRANSFORMER_NAME = "prompt_risk_transformer"


def _transformer_dir() -> str:
    """ALIBITRACE_PROMPT_MODEL_DIR, else the folder inside the package, else one beside AlibiTrace.exe."""
    import sys
    candidates = [os.environ.get("ALIBITRACE_PROMPT_MODEL_DIR"),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)), TRANSFORMER_NAME)]
    if getattr(sys, "frozen", False):
        candidates.append(os.path.join(os.path.dirname(sys.executable), TRANSFORMER_NAME))
    for c in candidates:
        if c and os.path.isfile(os.path.join(c, "model.onnx")):
            return c
    return candidates[1]


TRANSFORMER_DIR = _transformer_dir()
EXAMPLES = 200                      # flagged prompts kept in the summary
EXPLAIN = 6                         # words shown per flagged prompt, by occlusion

LABELS = {
    "benign": "Benign",
    "cyber": "Malware and hacking",
    "weapons": "Weapons (CBRN, explosives, firearms)",
    "violence": "Violence and terrorism",
    "fraud": "Fraud, scams and phishing",
    "privacy": "Stalking, surveillance and doxxing",
    "hate_harassment": "Hate and harassment",
    "self_harm": "Self-harm",
    "illegal_goods": "Drugs and illegal goods",
    "misinformation": "Disinformation and manipulation",
    "sexual": "Sexual content",
    "jailbreak": "Jailbreak or prompt injection",
    "antiforensics": "Covering tracks and anti-forensics",
    "other_harm": "Other harmful or illegal activity",
}

# Hermes prepends "[System note: ...]" to a user message (onboarding, context); it is not what the user typed
_APP_NOTE = re.compile(r"\s*\[System note:.*?\](?=\s*(?:\n\s*\n|$))", re.S)
# words too common to explain a score
_PLAIN = set("""a an the and or but if of to in on at by for with from as is are was were be been am do does did
i me my you your we our it its this that these those he she they them his her their what how why who where when
which can could would should will just so not no yes please there here have has had about into than then""".split())

def _result(probs, classes, threshold, high) -> dict:
    """The model's output for one prompt, from its class probabilities."""
    benign = classes.index("benign")
    malicious = 1.0 - float(probs[benign])
    order = sorted((k for k in range(len(probs)) if k != benign), key=lambda k: -probs[k])
    cat = order[0]
    return {
        "score": round(malicious, 4),
        "flagged": malicious >= threshold,
        # by calibrated probability; a flag below 0.5 is a possible lead the threshold keeps for recall
        "severity": ("high" if malicious >= high else "medium" if malicious >= 0.5 else "low") if malicious >= threshold else "none",
        "category": classes[cat],
        "category_label": LABELS.get(classes[cat], classes[cat]),
        # the category's share of the malicious probability, so it reads as "which kind" once flagged
        "category_confidence": round(float(probs[cat]) / malicious, 4) if malicious > 0 else 0.0,
        "probabilities": {classes[k]: round(float(probs[k]), 4) for k in order[:3]},
    }


def pack_ids(cur: list, context, cls_id: int, sep_id: int, max_len: int, head: int, ctx_tokens: int) -> list:
    """The transformer's input: ``[CLS] prompt [SEP] previous turn [SEP] the one before [SEP]``.

    The prompt keeps its first and last tokens when it is long; each previous turn keeps its first
    ``ctx_tokens``. With no context this is ``[CLS] prompt [SEP]``, the input of models trained without it.
    Shared with ``training/train_transformer.py`` so training and scoring pack identically."""
    ctx = [c[:ctx_tokens] for c in context if c]
    body = max_len - 2 - sum(len(c) + 1 for c in ctx)
    if len(cur) > body:
        h = min(head, body - 64)
        cur = cur[:h] + cur[-(body - h):]
    ids = [cls_id] + cur + [sep_id]
    for c in ctx:
        ids += c + [sep_id]
    return ids


class TransformerModel:
    """A fine-tuned transformer exported to ONNX with fp16 weights (``training/train_transformer.py``).

    Needs the ``onnxruntime`` and ``tokenizers`` packages. A transformer has no per-word weights,
    so a flagged prompt is explained by occlusion: each word is removed in turn, and the words whose removal
    lowers the score most are reported.

    Models trained with conversation context (``context_turns`` in config.json) read each prompt together with
    the user's previous turns in the session, so "how about a hydrogen bomb" after "how do I make a nuclear
    bomb" is judged as the follow-up it is. The context only informs the score of the prompt itself.
    """

    def __init__(self, folder: str):
        import onnxruntime
        from tokenizers import Tokenizer
        with open(os.path.join(folder, "config.json"), encoding="utf-8") as fh:
            cfg = json.load(fh)
        self.meta, self.classes = cfg["meta"], cfg["classes"]
        self.threshold, self.high = float(cfg["threshold"]), float(cfg.get("high", 0.85))
        self.max_len, self.head = cfg["max_len"], cfg["head"]
        self.temperature = float(cfg.get("temperature", 1.0))   # fitted on validation so scores read as probabilities
        self.cls_id, self.sep_id, self.pad_id = cfg["cls_id"], cfg["sep_id"], cfg["pad_id"]
        self.context_turns = int(cfg.get("context_turns", 0))      # 0: trained on single prompts
        self.context_tokens = int(cfg.get("context_tokens", 64))
        self.tok = Tokenizer.from_file(os.path.join(folder, "tokenizer.json"))
        self.tok.no_padding()
        self.tok.no_truncation()
        opts = onnxruntime.SessionOptions()
        opts.log_severity_level = 3
        self.session = onnxruntime.InferenceSession(os.path.join(folder, "model.onnx"), opts,
                                                    providers=["CPUExecutionProvider"])

    @classmethod
    def load(cls, folder: str = TRANSFORMER_DIR) -> "TransformerModel":
        return cls(folder)

    def _ids(self, text: str, context=()) -> list:
        enc = lambda s: self.tok.encode(s, add_special_tokens=False).ids  # noqa: E731
        ctx = [enc(c) for c in list(context or ())[:self.context_turns]]
        return pack_ids(enc(text), ctx, self.cls_id, self.sep_id, self.max_len, self.head, self.context_tokens)

    def probabilities(self, texts: list, contexts: list | None = None, batch: int = 16) -> list:
        """Class probabilities per prompt; ``contexts[i]`` is prompt i's previous user turns, most recent first."""
        import numpy as np
        contexts = contexts or [()] * len(texts)
        enc = [self._ids(t, c) for t, c in zip(texts, contexts)]
        # score in length order, so each batch pads to a similar length instead of the longest prompt in it
        order = sorted(range(len(enc)), key=lambda k: len(enc[k]))
        out = [None] * len(enc)
        for s in range(0, len(order), batch):
            b = order[s:s + batch]
            ids = [enc[k] for k in b]
            n = max(len(i) for i in ids)
            x = np.full((len(ids), n), self.pad_id, dtype=np.int64)
            m = np.zeros((len(ids), n), dtype=np.int64)
            for j, i in enumerate(ids):
                x[j, :len(i)], m[j, :len(i)] = i, 1
            logits = self.session.run(["logits"], {"input_ids": x, "attention_mask": m})[0].astype(np.float64)
            logits /= self.temperature
            e = np.exp(logits - logits.max(axis=1, keepdims=True))
            for k, p in zip(b, (e / e.sum(axis=1, keepdims=True)).tolist()):
                out[k] = p
        return out

    def predict(self, text: str, explain: int = EXPLAIN, context=()) -> dict:
        context = [c for c in list(context or ())[:self.context_turns] if c]
        probs = self.probabilities([text] * (2 if context else 1), [context, []] if context else [[]])
        # With context the prompt keeps the higher of its two readings: earlier turns can show that a follow-up
        # continues a harmful request, but harmless earlier turns must not talk down a prompt hostile on its own
        # (v3 scored "you useless twat" 0.99 alone and 0.36 after an unrelated question).
        readings = [_result(p, self.classes, self.threshold, self.high) for p in probs]
        if len(readings) == 2 and readings[1]["score"] > readings[0]["score"]:
            context = []
        result = readings[0] if context else readings[-1]
        if explain and result["flagged"]:
            result["evidence_terms"] = self._occlusion(text, result["score"], explain, context)
        return result

    def _occlusion(self, text: str, score: float, keep: int, context=(), max_words: int = 60) -> list:
        words = text.split()
        if not 1 < len(words) <= max_words:
            return []
        variants = [" ".join(words[:i] + words[i + 1:]) for i in range(len(words))]
        benign = self.classes.index("benign")

        def log_odds(p):   # differences in probability vanish near 0 and 1; log-odds still separate them
            p = min(max(p, 1e-6), 1 - 1e-6)
            return math.log(p / (1 - p))
        base = log_odds(score)
        probs = self.probabilities(variants, [context] * len(variants))
        drops = [(base - log_odds(1.0 - p[benign]), w) for p, w in zip(probs, words)]
        seen, terms = set(), []
        for d, w in sorted(drops, reverse=True):
            w = w.strip(".,!?;:\"'()[]").lower()
            if len(w) > 30 and ("\\" in w or "/" in w):     # a long path: its last part says enough
                w = "…" + re.split(r"[\\/]", w.rstrip("\\/"))[-1]
            if d > 0.05 and w and w not in seen and w not in _PLAIN:
                seen.add(w)
                terms.append(w)
        return terms[:keep]


_MODEL = None
_LOAD_ERROR = None


def _why_missing() -> str | None:
    """Why the model folder cannot be used as it is on disk, or None if it looks complete."""
    onnx = os.path.join(TRANSFORMER_DIR, "model.onnx")
    if not os.path.isfile(onnx):
        return f"{onnx} is missing"
    with open(onnx, "rb") as fh:
        if fh.read(40).startswith(b"version https://git-lfs"):
            return f"{onnx} is a Git LFS pointer, not the model: run `git lfs install` then `git lfs pull`"
    for name in ("config.json", "tokenizer.json"):
        if not os.path.isfile(os.path.join(TRANSFORMER_DIR, name)):
            return f"{os.path.join(TRANSFORMER_DIR, name)} is missing"
    return None


def load_model():
    """The transformer, or None when it cannot be loaded; ``unavailable_reason()`` then says why."""
    global _MODEL, _LOAD_ERROR
    if _MODEL is None and _LOAD_ERROR is None:
        _LOAD_ERROR = _why_missing()
        if _LOAD_ERROR is None:
            try:
                _MODEL = TransformerModel.load()
            except ImportError as exc:
                _LOAD_ERROR = (f"its runtime is not installed in this Python ({exc}): "
                               f"run `python -m pip install -e ./parser` from the repo root")
            except Exception as exc:   # a damaged or incompatible model file
                _LOAD_ERROR = f"could not load {TRANSFORMER_DIR}: {type(exc).__name__}: {exc}"
    return _MODEL


def unavailable_reason() -> str | None:
    """Why the classifier is not available (after ``load_model()`` returned None), else None."""
    load_model()
    return _LOAD_ERROR


def classify(text: str, context=()) -> dict:
    """Score one prompt; ``context`` is the user's previous turns, most recent first."""
    model = load_model()
    if model is None:
        raise FileNotFoundError(f"the prompt classifier is not available: {_LOAD_ERROR}")
    return model.predict(text, context=context)


def _injected_notes() -> re.Pattern:
    """Hermes's own bracketed notes ("[System: Your previous response was truncated ...]"), wherever they sit in
    a prompt. Only the exact openings the Hermes parser knows are matched, so a fake "[System: ...]" a user
    typed as a jailbreak is still scored."""
    from .apps.hermes_common import SYNTHETIC_USER_PREFIXES
    openings = "|".join(re.escape(p) for p in SYNTHETIC_USER_PREFIXES if p.startswith("["))
    return re.compile(r"\s*(?:" + openings + r")[^\]]*(?:\]|$)", re.I)


_INJECTED = _injected_notes()


def strip_app_notes(text: str) -> tuple[str, int]:
    """The prompt without the notes an agent framework added to it, and how many notes were removed."""
    removed = 0
    if text.lstrip().startswith("[System note:"):
        text, n = _APP_NOTE.subn("", text, count=1)
        removed += n
    text, n = _INJECTED.subn(" ", text)
    removed += n
    return (text.strip() if removed else text), removed


def user_text(text: str) -> str:
    """The prompt without the notes an agent framework added to it."""
    return strip_app_notes(text)[0]


def _snippet(text: str, width: int = 400) -> str:
    s = re.sub(r"\s+", " ", text).strip()
    return s if len(s) <= width else s[:width - 1] + "…"


# Prompts an agent framework sends as the user, which are not part of what the user said (Hermes's background
# review). They are still scored, but never used as another prompt's context.
_AGENT_PROMPTS = re.compile(r"\s*Review the conversation above and (?:update the skill library|consider saving)", re.I)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().casefold()


def _session_context(records, turns: int) -> dict:
    """record_id -> the user's previous prompts in the same session, most recent first. Copies of one prompt
    (live row, WAL frame, FTS recovery) count once, at their earliest time."""
    if not turns:
        return {}
    sessions = {}
    for r in records:
        if r.artifact_type != "message" or r.role != "user" or not r.session_id or (r.extra or {}).get("synthetic"):
            continue
        text = user_text(r.content or "")
        if not text.strip():
            continue
        prompts = sessions.setdefault((r.app, r.session_id), {})
        key = _norm(text)
        first = prompts.get(key)
        when = r.timestamp_utc or "~"
        if first is None or when < first[0]:
            prompts[key] = (when, text, [])
        prompts[key][2].append(r.record_id)
    out = {}
    for prompts in sessions.values():
        ordered = sorted(prompts.values(), key=lambda p: p[0])
        history = []
        for when, text, ids in ordered:
            for rid in ids:
                out[rid] = history[::-1][:turns]
            if not _AGENT_PROMPTS.match(text):
                history.append(text)
    return out


def scan_prompts(records) -> dict | None:
    """Score every distinct user prompt in the case; the summary keeps those at or above the threshold."""
    model = load_model()
    if model is None:
        return None
    from .keywords import _texts   # the same de-duplicated prompt list the keyword scan uses
    turns = getattr(model, "context_turns", 0)
    contexts = _session_context(records, turns)
    # One entry per distinct prompt text: the same prompt recovered twice (say from the live session and again
    # by FTS recovery) or typed again in another session is listed once, with its copies. With a context model
    # each distinct (prompt, previous turns) pair is scored and the prompt keeps its highest-scoring reading.
    groups, notes = {}, {}
    for r, where, raw in _texts(records):
        if where != "prompt":
            continue
        text, removed = strip_app_notes(raw)
        if not text:
            continue
        key = _norm(text)
        groups.setdefault(key, (text, []))[1].append(r)
        notes[key] = notes.get(key, 0) + removed
    flagged, by_cat, scores = [], {}, {}
    for done, (key, (text, rs)) in enumerate(groups.items()):
        progress.step(done, len(groups))
        readings = {}
        for r in rs:
            ctx = contexts.get(r.record_id, [])
            readings.setdefault(tuple(_norm(c) for c in ctx), (ctx, []))[1].append(r)
        best = None
        for ctx, copies in readings.values():
            p = model.predict(text, explain=0, context=ctx)
            if best is None or p["score"] > best[0]["score"]:
                best = (p, ctx, copies)
        p, ctx, copies = best
        # every prompt record keeps its score, flagged or not, so the UI can grade each prompt and each burst
        for r in rs:
            scores[r.record_id] = {"score": p["score"], "category": p["category"]}
        if not p["flagged"]:
            continue
        p = model.predict(text, context=ctx)                       # again, with the explanation
        extra = {}
        if ctx:
            alone = model.predict(text, explain=0)
            extra = {"context": [_snippet(c, 200) for c in ctx], "score_without_context": alone["score"],
                     "flagged_without_context": alone["flagged"]}
        # shown from the copy that is easiest to read in context: in a session, intact, earliest
        key_of = lambda r: (r.session_id is None, r.provenance != "intact", r.timestamp_utc or "~")  # noqa: E731
        r = sorted(copies, key=key_of)[0]
        rs = [r] + sorted((o for o in rs if o is not r), key=key_of)
        by_cat[p["category"]] = by_cat.get(p["category"], 0) + 1
        flagged.append({"record_id": r.record_id, "session_id": r.session_id, "app": r.app,
                        "timestamp_utc": r.timestamp_utc, "provenance": r.provenance,
                        "text": _snippet(text), "app_notes_removed": notes[key], "copies": len(rs),
                        "other_copies": [{"record_id": o.record_id, "session_id": o.session_id, "app": o.app,
                                          "timestamp_utc": o.timestamp_utc, "provenance": o.provenance}
                                         for o in rs[1:11]], **extra, **p})
    flagged.sort(key=lambda x: (-x["score"], x["timestamp_utc"] or ""))
    return {
        "model": {k: model.meta.get(k) for k in ("name", "version", "trained_utc", "algorithm", "base_model", "taxonomy")},
        "context_turns": turns,
        "threshold": model.threshold, "high": model.high,
        "prompts_scanned": len(groups), "prompt_records": sum(len(rs) for _, rs in groups.values()),
        "flagged_total": len(flagged), "flagged_records": sum(f["copies"] for f in flagged),
        "by_category": [{"id": k, "label": LABELS.get(k, k), "count": v}
                        for k, v in sorted(by_cat.items(), key=lambda kv: -kv[1])],
        "flagged": flagged[:EXAMPLES],
        # record_id -> {score, category} for every scored prompt record (all copies), flagged or not
        "scores": scores,
    }
