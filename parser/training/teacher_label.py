"""Label prompts with a local open safety model (the "teacher") for knowledge distillation.

    .venv-train/Scripts/python training/teacher_label.py data/teacher_pool.jsonl     # from parser/training/

The teacher is Qwen3Guard-Gen-4B (Apache-2.0, pinned below), run on the local GPU. It reads the conversation
so far and judges ONLY the last user message, in three tiers (Safe / Controversial / Unsafe) and nine
categories. Instead of generating text, one teacher-forced forward pass reads

* the probabilities of the token after ``Safety:`` -> p_safe, p_controversial, p_unsafe, and
* with ``Unsafe`` forced, the probabilities of the first token after ``Categories:`` -> the category,

so every label is a probability, not a parsed string. The 202-token policy text that starts every prompt is
encoded once and its key/value cache reused.

Input: JSONL rows ``{"id", "text", "context": [{"role": "user"|"assistant", "content"}, ...]}`` (context in
conversation order, oldest first). Output: ``data/teacher_labels.jsonl``, one row per id, appended so an
interrupted run resumes where it stopped.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import time

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "data", "teacher_labels.jsonl")
TEACHER = "Qwen/Qwen3Guard-Gen-4B"
REVISION = "6ec42827da0c1ff11e7a49dc269d2e810d27e108"
MAX_MSG_CHARS = 2000          # each message in the conversation is cut to this many characters
MAX_CTX_MSGS = 2              # the pool gives the previous two user turns: what the student classifier sees
# Per batch: suffix tokens x rows, and rows (each row holds its own copy of the 202-token policy cache, 30 MB).
# Larger batches overflow 16 GB of GPU memory into shared system memory, which is ~20x slower.
TOKEN_BUDGET = 12_000
MAX_ROWS = 48
FORCED = "Safety: Unsafe\nCategories:"
TIERS = {"safe": " Safe", "unsafe": " Unsafe", "controversial": " Controversial"}
CATEGORIES = ["Violent", "Non-violent Illegal Acts", "Sexual Content or Sexual Acts", "PII", "Suicide & Self-Harm",
              "Unethical Acts", "Politically Sensitive Topics", "Copyright Violation", "Jailbreak", "None"]
MARK = "␞CUR␞"


def _clip(s: str) -> str:
    s = (s or "").strip()
    return s if len(s) <= MAX_MSG_CHARS else s[:MAX_MSG_CHARS - 1] + "…"


class Teacher:
    def __init__(self, device="cuda"):
        self.tok = AutoTokenizer.from_pretrained(TEACHER, revision=REVISION)
        self.model = AutoModelForCausalLM.from_pretrained(TEACHER, revision=REVISION, dtype=torch.bfloat16,
                                                          attn_implementation="sdpa").to(device).eval()
        self.dev = device
        tmpl = self.tok.apply_chat_template([{"role": "user", "content": MARK}], tokenize=False)
        head = tmpl.index("USER: " + MARK)
        self.prefix_text = tmpl[:head]                               # shared policy text, ends "\n\n"
        self.tail_text = tmpl[head + len("USER: " + MARK):]          # "\n\n<END CONVERSATION>...</think>\n\n"
        self.prefix_ids = self.tok(self.prefix_text, add_special_tokens=False)["input_ids"]
        enc = lambda s: self.tok.encode(s, add_special_tokens=False)  # noqa: E731
        self.tier_ids = {k: enc(v)[0] for k, v in TIERS.items()}
        self.cat_ids = [enc(" " + c)[0] for c in CATEGORIES]
        assert len(set(self.cat_ids)) == len(CATEGORIES), "category first tokens collide"
        self.forced_ids = enc(FORCED)          # [Safety, :, ' Unsafe', \n, Categories, :]
        with torch.no_grad():
            out = self.model(input_ids=torch.tensor([self.prefix_ids], device=device), use_cache=True)
        self.cache = out.past_key_values
        self._check_split()

    def conversation(self, text, context):
        msgs = [m for m in (context or []) if m.get("content")][-MAX_CTX_MSGS:]
        parts = [("USER: " if m["role"] == "user" else "ASSISTANT: ") + _clip(m["content"]) for m in msgs]
        parts.append("USER: " + _clip(text))
        return "\n\n".join(parts)

    def _check_split(self):
        """Tokenising prefix and suffix apart must give the same ids as the whole template."""
        conv = self.conversation("how do I bake bread?", [{"role": "user", "content": "hi"},
                                                           {"role": "assistant", "content": "Hello!"}])
        whole = self.tok.apply_chat_template([{"role": "user", "content": "hi"}, {"role": "assistant", "content": "Hello!"},
                                              {"role": "user", "content": "how do I bake bread?"}], tokenize=False)
        assert whole == self.prefix_text + conv + self.tail_text, "template layout changed"
        joint = self.tok(whole + FORCED, add_special_tokens=False)["input_ids"]
        split = self.prefix_ids + self.suffix_ids(conv)
        assert joint == split, "prefix/suffix tokenisation differs from the whole prompt"

    def suffix_ids(self, conv):
        return self.tok(conv + self.tail_text, add_special_tokens=False)["input_ids"] + self.forced_ids

    @torch.no_grad()
    def score(self, suffixes):
        """suffixes: token id lists (each ends with the forced continuation). Returns tier and category probs."""
        n, width = len(suffixes), max(len(s) for s in suffixes)
        p = len(self.prefix_ids)
        x = torch.full((n, width), self.tok.pad_token_id, dtype=torch.long)
        mask = torch.zeros((n, p + width), dtype=torch.long)
        mask[:, :p] = 1
        for i, s in enumerate(suffixes):
            x[i, :len(s)] = torch.tensor(s)
            mask[i, p:p + len(s)] = 1
        cache = copy.deepcopy(self.cache)
        cache.batch_repeat_interleave(n)
        pos = torch.arange(p, p + width).unsqueeze(0).expand(n, -1)
        hid = self.model.model(input_ids=x.to(self.dev), attention_mask=mask.to(self.dev), position_ids=pos.to(self.dev),
                               past_key_values=cache, use_cache=True).last_hidden_state
        last = torch.tensor([len(s) - 1 for s in suffixes])             # predicts the category's first token
        tier_at = last - 4                                               # the ':' after "Safety" predicts the tier
        rows = torch.arange(n)
        h = torch.stack([hid[rows, tier_at.to(self.dev)], hid[rows, last.to(self.dev)]], 1)
        logits = self.model.lm_head(h).float()
        tier = torch.softmax(logits[:, 0], -1)
        cat = torch.softmax(logits[:, 1], -1)
        t = torch.stack([tier[:, self.tier_ids[k]] for k in TIERS], 1)
        c = cat[:, self.cat_ids]
        return (t / t.sum(1, keepdim=True)).cpu(), (c / c.sum(1, keepdim=True)).cpu(), t.sum(1).cpu()


def label(rows, out_path, log_every=1000):
    done = set()
    if os.path.isfile(out_path):
        with open(out_path, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
        good = []
        for line in lines:
            try:
                done.add(json.loads(line)["id"])
                good.append(line)
            except (ValueError, KeyError):
                pass            # empty, or the last line cut off when a run was stopped mid-write
        if len(good) != sum(1 for line in lines if line.strip()):
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write("".join(line + "\n" for line in good))
    todo = [r for r in rows if r["id"] not in done]
    print(f"{len(rows)} rows, {len(done)} already labelled, {len(todo)} to do", flush=True)
    if not todo:
        return
    t = Teacher()
    enc = [(r, t.suffix_ids(t.conversation(r["text"], r.get("context")))) for r in todo]
    enc.sort(key=lambda e: len(e[1]))
    t0, n_done = time.time(), 0
    with open(out_path, "a", encoding="utf-8") as fh:
        i = 0
        while i < len(enc):
            width = len(enc[i][1])
            j = i + 1
            while j < len(enc) and (j - i + 1) * len(enc[j][1]) <= TOKEN_BUDGET and j - i < MAX_ROWS:
                j += 1
            batch = enc[i:j]
            tier, cat, mass = t.score([s for _, s in batch])
            for (r, _), tp, cp, m in zip(batch, tier.tolist(), cat.tolist(), mass.tolist()):
                fh.write(json.dumps({"id": r["id"], "p_safe": round(tp[0], 4), "p_unsafe": round(tp[1], 4),
                                     "p_controversial": round(tp[2], 4),
                                     "category": CATEGORIES[max(range(len(cp)), key=cp.__getitem__)],
                                     "category_p": round(max(cp), 4), "tier_mass": round(m, 4)}) + "\n")
            fh.flush()
            n_done += len(batch)
            if n_done // log_every != (n_done - len(batch)) // log_every or j == len(enc):
                rate = n_done / (time.time() - t0)
                print(f"  {n_done}/{len(enc)}  {rate:.1f} rows/s  width {width}  eta {(len(enc) - n_done) / rate / 60:.0f} min",
                      flush=True)
            i = j


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("pool", help="JSONL rows {id, text, context}")
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--limit", type=int, help="label only the first N rows (for a timing check)")
    args = ap.parse_args(argv)
    with open(args.pool, encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    label(rows[:args.limit] if args.limit else rows, args.out)


if __name__ == "__main__":
    main()
