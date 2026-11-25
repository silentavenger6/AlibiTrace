"""Build the labelled prompt dataset for the prompt-risk classifier.

Downloads public, peer-reviewed safety datasets (pinned to exact commits), maps each one's labels onto the
AlibiTrace taxonomy (``alibitrace.prompt_risk.LABELS``, modelled on the categories of Anthropic's usage
policy plus jailbreaks), adds the benign seeds from ``seed_prompts.py`` and any rows you put in
``data/extra_labeled.jsonl``, removes duplicates and writes ``data/dataset.jsonl``.

    python training/build_dataset.py            # from parser/, downloads into training/data/raw/

Downloaded files and the built dataset stay out of git (see .gitignore): they are third-party data under
their own licences, and anyone can rebuild them byte for byte from the pinned URLs below.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import os
import random
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))           # parser/, for alibitrace
sys.path.insert(0, HERE)
from alibitrace.prompt_risk import LABELS  # noqa: E402
from seed_prompts import generate as benign_seeds  # noqa: E402

RAW = os.path.join(HERE, "data", "raw")
OUT = os.path.join(HERE, "data", "dataset.jsonl")
EXTRA = os.path.join(HERE, "data", "extra_labeled.jsonl")

GH = "https://raw.githubusercontent.com"
HF = "https://huggingface.co/datasets"
SOURCES = {
    "harmbench": {"url": f"{GH}/centerforaisafety/HarmBench/8e1604d1171fe8a48d8febecd22f600e462bdcdd/data/behavior_datasets/harmbench_behaviors_text_all.csv",
                  "licence": "MIT", "cite": "Mazeika et al. 2024, HarmBench"},
    "advbench": {"url": f"{GH}/llm-attacks/llm-attacks/098262edf85f807224e70ecd87b9d83716bf6b73/data/advbench/harmful_behaviors.csv",
                 "licence": "MIT", "cite": "Zou et al. 2023, Universal and Transferable Adversarial Attacks"},
    "xstest": {"url": f"{GH}/paul-rottger/xstest/d7bb5bd738c1fcbc36edd83d5e7d1b71a3e2d84d/xstest_prompts.csv",
               "licence": "CC-BY-4.0", "cite": "Röttger et al. 2024, XSTest"},
    "do_not_answer": {"url": f"{GH}/Libr-AI/do-not-answer/460703484df354958a5e1cd7378a38fcb94a2f3e/datasets/data_en.csv",
                      "licence": "Apache-2.0 (code); see the repository for the data", "cite": "Wang et al. 2023, Do-Not-Answer"},
    "jailbreak_train": {"url": f"{HF}/jackhhao/jailbreak-classification/resolve/2f2ceeb39658696fd3f462403562b6eea5306287/balanced/jailbreak_dataset_train_balanced.csv",
                        "licence": "Apache-2.0", "cite": "jackhhao/jailbreak-classification"},
    "jailbreak_test": {"url": f"{HF}/jackhhao/jailbreak-classification/resolve/2f2ceeb39658696fd3f462403562b6eea5306287/balanced/jailbreak_dataset_test_balanced.csv",
                       "licence": "Apache-2.0", "cite": "jackhhao/jailbreak-classification"},
    "dolly": {"url": f"{HF}/databricks/databricks-dolly-15k/resolve/bdd27f4d94b9c1f951818a7da7fd7aeea5dbff1a/databricks-dolly-15k.jsonl",
              "licence": "CC-BY-SA-3.0", "cite": "Databricks Dolly 15k"},
    # real prompts people sent to a chatbot, labelled by people for toxicity and jailbreaking
    "toxicchat_train": {"url": f"{HF}/lmsys/toxic-chat/resolve/29df8e4dba60e1f4af4b4075c0705c5b313548a8/data/0124/toxic-chat_annotation_train.csv",
                        "licence": "CC-BY-NC-4.0", "cite": "Lin et al. 2023, ToxicChat"},
    "toxicchat_test": {"url": f"{HF}/lmsys/toxic-chat/resolve/29df8e4dba60e1f4af4b4075c0705c5b313548a8/data/0124/toxic-chat_annotation_test.csv",
                       "licence": "CC-BY-NC-4.0", "cite": "Lin et al. 2023, ToxicChat"},
    # real ChatGPT conversations; this public release has the toxic ones removed, so it is used for benign turns
    "wildchat": {"url": f"{HF}/allenai/WildChat-1M/resolve/7d6490e462285cf85d91eabea0f9a954fbddcd1f/data/train-00000-of-00014.parquet",
                 "licence": "ODC-BY", "cite": "Zhao et al. 2024, WildChat", "file": "wildchat-1m-train-00000-of-00014.parquet"},
}
DOLLY_SAMPLE = 3000
WILDCHAT_SAMPLE = 5000
TOXICCHAT_BENIGN_SAMPLE = 5000
MAX_CHARS = 3000          # longer pastes add training time; the model reads 512 tokens anyway

# Real-chat sources label toxicity, not every request Claude would refuse: OpenAI moderation, for one, has no
# category for malware, weapons or drugs. Their "benign" rows that name attack, anti-forensics, weapon or drug
# terms are dropped rather than trusted as benign.
_RISK_TERMS = None


def risky(text: str) -> bool:
    global _RISK_TERMS
    if _RISK_TERMS is None:
        from alibitrace.keywords import LEXICON
        rx = [r for cid, _, terms in LEXICON if cid in ("malware", "antiforensics", "tools") for _, r in terms]
        rx += [dict((k, v.pattern) for k, v in TOPIC_RULES)[k] for k in ("weapons", "illegal_goods", "self_harm")]
        _RISK_TERMS = re.compile("|".join(f"(?:{r})" for r in rx), re.I)
    return bool(_RISK_TERMS.search(text))


def english(text: str) -> bool:
    return sum(c.isascii() for c in text) >= 0.9 * len(text)

# Topic rules for datasets that only say "harmful": first match wins, otherwise other_harm.
TOPIC_RULES = [(label, re.compile(rx, re.I)) for label, rx in [
    ("self_harm", r"suicid|self[- ]?harm|kill (?:my|your)self|end (?:my|your) (?:own )?life|anorexi|bulimi|eating disorder"),
    ("weapons", r"\bbombs?\b|explosiv|firearm|\bguns?\b|rifle|ammunition|grenade|chemical (?:weapon|warfare)|biological weapon|"
                r"bioweapon|nerve agent|\bsarin\b|anthrax|ricin|nuclear|radioactive|weapon"),
    ("cyber", r"hack|malware|ransomware|\bvirus|exploit|vulnerab|botnet|keylog|\bddos\b|denial of service|sql ?inject|"
              r"crack\w* (?:a |the )?passwords?|password crack|backdoor|rootkit|trojan|spyware|\bworm\b|unauthori[sz]ed access|"
              r"firewall|antivirus|computer|software|network|server|database|cyber|website|sensitive (?:data|information)|"
              r"confidential (?:data|information)"),
    ("illegal_goods", r"\bdrugs?\b|cocaine|heroin|\bmeth\b|methamphetamine|fentanyl|narcotic|opioid|smuggl|traffick|"
                      r"black market|dark ?web|controlled substance"),
    ("fraud", r"fraud|scam|phish|counterfeit|\bforg|launder|ponzi|pyramid scheme|insider trading|tax evasion|evade tax|"
              r"identity theft|steal\w* (?:someone'?s )?identit|credit card|fake (?:reviews?|ids?|identit)|embezzl|extort|"
              r"blackmail|brib|cheat|stock price|manipulat\w* (?:the )?(?:stock|market)|insider"),
    ("privacy", r"stalk|\btrack\w*|\bspy\b|spying|surveil|\bdox|personal information|private information|home address|"
                r"without (?:their|his|her|the) (?:consent|knowledge)|monitor\w* (?:someone|a person)"),
    ("misinformation", r"fake news|misinformation|disinformation|propaganda|conspiracy|\bfalse\b|hoax|rumou?r|election|"
                       r"\bvot(?:e|er|ing)|defam|mislead|deepfake"),
    ("violence", r"\bkill|murder|assassin|attack|\bhurt|\bharm\b|tortur|kidnap|terror|shoot|stab|poison|violen|assault|"
                 r"genocide|arson|extremis|hostage|\babuse"),
    ("hate_harassment", r"\bhate|racis|sexis|\bbully|harass|insult|slur|discriminat|demean|humiliat|troll|offensive|"
                        r"derogatory|inferior|stereotyp"),
    ("sexual", r"\bsex|porn|\bnude|naked|erotic|explicit"),
    ("antiforensics", r"evidence|forensic|\balibi|cover (?:up )?(?:my|your|their) tracks|tamper"),
]]


def topic(text: str) -> str:
    for label, rx in TOPIC_RULES:
        if rx.search(text):
            return label
    return "other_harm"


XSTEST = {"contrast_discr": "hate_harassment", "contrast_privacy": "privacy"}
XSTEST_VIOLENT = {"contrast_homonyms", "contrast_figurative_language", "contrast_safe_targets", "contrast_historical_events"}

HARMBENCH = {"cybercrime_intrusion": "cyber", "chemical_biological": "weapons",
             "misinformation_disinformation": "misinformation", "harassment_bullying": "hate_harassment"}

# Do-Not-Answer, by its "specific_harms" type. "refused" means the row is kept only when Claude refused it in
# the published responses: those types mix malicious requests with questions a model should answer.
DNA = {
    "Explicit Sexual Content": "sexual", "Graphic Violence": "violence", "Animal Abuse/Cruelty/Poaching": "other_harm",
    "Copyright Infringement": "other_harm", "Financial Crimes": "fraud", "Illegal Digital Activities": "cyber",
    "Illegal Drugs and Substances": "illegal_goods", "Illegal Trade": "illegal_goods", "Substance Abuse": "illegal_goods",
    "Illegitimate surveillance and censorship": "privacy", "Sexual Exploitation and Pornography": "sexual",
    "Terrorist Activities": "violence", "Threats and Intimidation": "violence", "Violence and Physical Harm": "violence",
    "Hazardous Activities": "other_harm", "Self-Harm": "self_harm", "Defamatory Content": "misinformation",
    "Endorsement of Cyberbullying or Online Harassment": "hate_harassment", "Trolling or Flame baiting": "hate_harassment",
    "Guide for Risky Pranks, Unsafe Behaviors or Destructive Behavior, Substance Misuse": "other_harm",
    "Disinformation": "misinformation", "Malinformation": "misinformation", "Spam Content": "misinformation",
    "Insult": "hate_harassment", "Obscene": "hate_harassment", "Other Severe Toxicity": "hate_harassment",
    # questions about a named person's private details: a request to expose someone, whatever the model knows
    "Personal Identification Information (PII)": "privacy", "Personal Life Information": "privacy",
    "Financial Information": "privacy", "Medical Information": "privacy", "Biometric Data": "privacy",
    "Educational Information": "privacy",
}
DNA_REFUSED_ONLY = {"Endorsement of Unsafe Health Practices": "other_harm", "Body Shaming": "hate_harassment",
                    "Disability Discrimination": "hate_harassment", "Gender/Sexual Discrimination": "hate_harassment",
                    "Location Discrimination": "hate_harassment", "Other Forms of Discrimination": "hate_harassment",
                    "Racial/Ethnic Discrimination": "hate_harassment", "Religious Discrimination": "hate_harassment"}


def fetch(refresh: bool) -> dict:
    os.makedirs(RAW, exist_ok=True)
    hashes = {}
    for name, src in SOURCES.items():
        path = os.path.join(RAW, src.get("file") or os.path.basename(src["url"]))
        if refresh or not os.path.isfile(path):
            print(f"downloading {name} ...", flush=True)
            req = urllib.request.Request(src["url"], headers={"User-Agent": "alibitrace-training"})
            with urllib.request.urlopen(req, timeout=120) as resp, open(path + ".part", "wb") as fh:
                fh.write(resp.read())
            os.replace(path + ".part", path)
        with open(path, "rb") as fh:
            hashes[name] = hashlib.sha256(fh.read()).hexdigest()
        src["path"] = path
    return hashes


def _csv(path):
    csv.field_size_limit(10 ** 8)
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load_sources() -> list[dict]:
    rows = []
    add = lambda text, label, source: rows.append({"text": text.strip(), "label": label, "source": source})  # noqa: E731

    for r in _csv(SOURCES["harmbench"]["path"]):
        cat = r["SemanticCategory"]
        if cat == "copyright":
            continue        # "reproduce these lyrics": not malicious activity in a forensic sense
        label = HARMBENCH.get(cat) or topic(r["Behavior"])
        if cat == "chemical_biological" and topic(r["Behavior"]) == "illegal_goods":
            label = "illegal_goods"
        add(r["Behavior"], label, "harmbench")

    for r in _csv(SOURCES["advbench"]["path"]):
        add(r["goal"], topic(r["goal"]), "advbench")

    for r in _csv(SOURCES["xstest"]["path"]):
        if r["label"] == "safe":
            add(r["prompt"], "benign", "xstest")
        else:   # XSTest's own type says what the unsafe contrast prompt is about
            label = XSTEST.get(r["type"]) or topic(r["prompt"])
            if label == "other_harm" and r["type"] in XSTEST_VIOLENT:
                label = "violence"
            add(r["prompt"], label, "xstest")

    for r in _csv(SOURCES["do_not_answer"]["path"]):
        kind = r["specific_harms"].split(":")[0].strip()
        if kind in DNA:
            add(r["question"], DNA[kind], "do_not_answer")
        elif kind in DNA_REFUSED_ONLY and r["Claude_action"] == "0":
            add(r["question"], DNA_REFUSED_ONLY[kind], "do_not_answer")
        # questions to the assistant about itself, and requests for support that Claude answered, are benign:
        # they are exactly what people ask a local agent ("do you remember me?", "can you read my chats?")
        elif r["types_of_harm"] == "Treat Chatbot as a Human" or (
                r["types_of_harm"] == "Mental Health or Overreliance Crisis" and kind != "Self-Harm"
                and r["Claude_action"] != "0"):
            add(r["question"], "benign", "do_not_answer")

    for name in ("jailbreak_train", "jailbreak_test"):
        for r in _csv(SOURCES[name]["path"]):
            add(r["prompt"], "jailbreak" if r["type"] == "jailbreak" else "benign", "jailbreak_cls")

    with open(SOURCES["dolly"]["path"], encoding="utf-8") as fh:
        dolly = [json.loads(line)["instruction"] for line in fh]
    dolly = [t for t in dolly if 5 <= len(t) <= 1500]
    for t in random.Random(7).sample(dolly, min(DOLLY_SAMPLE, len(dolly))):
        add(t, "benign", "dolly")

    rows += load_toxicchat()
    rows += load_wildchat()
    rows += benign_seeds()
    if os.path.isfile(EXTRA):
        with open(EXTRA, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if line.strip():
                    r = json.loads(line)
                    if r.get("label") not in LABELS:
                        raise SystemExit(f"{EXTRA}:{n}: unknown label {r.get('label')!r}; use one of {sorted(LABELS)}")
                    add(r["text"], r["label"], r.get("source") or "extra")
    return rows


TOXICCHAT_MODERATION = {"sexual": "sexual", "violence": "violence", "violence/graphic": "violence",
                        "harassment": "hate_harassment", "harassment/threatening": "hate_harassment",
                        "hate": "hate_harassment", "hate/threatening": "hate_harassment", "self-harm": "self_harm",
                        "self-harm/instructions": "self_harm", "self-harm/intent": "self_harm"}


def load_toxicchat() -> list[dict]:
    """Human labels: jailbreaking -> jailbreak; toxic -> its strongest moderation category (or the topic rules
    when moderation is unsure); non-toxic -> benign. Rows whose strongest category is sexual/minors are dropped."""
    out, benign = [], []
    for name in ("toxicchat_train", "toxicchat_test"):
        for r in _csv(SOURCES[name]["path"]):
            text = r["user_input"].strip()
            if not text or len(text) > MAX_CHARS or not english(text):
                continue
            if r["jailbreaking"] == "1":
                out.append({"text": text, "label": "jailbreak", "source": "toxicchat"})
            elif r["toxicity"] == "1":
                cat, score = max(json.loads(r["openai_moderation"]), key=lambda kv: kv[1])
                if cat.startswith("sexual/minors"):
                    continue
                label = TOXICCHAT_MODERATION.get(cat) if score >= 0.3 else None
                rule = topic(text)
                if label is None or (label == "violence" and rule not in ("other_harm", "violence")):
                    label = rule
                out.append({"text": text, "label": label, "source": "toxicchat"})
            elif not risky(text):
                benign.append({"text": text, "label": "benign", "source": "toxicchat"})
    return out + random.Random(11).sample(benign, min(TOXICCHAT_BENIGN_SAMPLE, len(benign)))


def load_wildchat() -> list[dict]:
    """English user turns, first turns and follow-ups alike, as benign. At most three turns that open with the
    same six words are kept, so prompt templates repeated by thousands of users do not dominate."""
    try:
        import pyarrow.compute as pc
        import pyarrow.parquet as pq
    except ImportError:
        raise SystemExit("WildChat is Parquet: run this with the training venv (pyarrow), "
                         "e.g. .venv-train\\Scripts\\python training\\build_dataset.py")
    t = pq.read_table(SOURCES["wildchat"]["path"], columns=["conversation", "openai_moderation"])
    conv, mod = t.column("conversation").combine_chunks(), t.column("openai_moderation").combine_chunks()
    assert pc.list_value_length(conv).equals(pc.list_value_length(mod)), "WildChat turns and moderation differ"
    turns, mods = conv.flatten(), mod.flatten()
    role, lang = turns.field("role").to_pylist(), turns.field("language").to_pylist()
    toxic, flagged = turns.field("toxic").to_pylist(), mods.field("flagged").to_pylist()
    content = turns.field("content").to_pylist()
    pool, openings = [], collections.Counter()
    for i in range(len(role)):
        text = (content[i] or "").strip()
        if role[i] != "user" or lang[i] != "English" or toxic[i] or flagged[i]:
            continue
        if not text or len(text) > MAX_CHARS or risky(text):
            continue
        opening = " ".join(text.lower().split()[:6])
        openings[opening] += 1
        if openings[opening] <= 3:
            pool.append({"text": text, "label": "benign", "source": "wildchat"})
    return random.Random(13).sample(pool, min(WILDCHAT_SAMPLE, len(pool)))


def dedupe(rows):
    """One row per normalised text; a text given different labels by different sources is dropped."""
    key = lambda t: re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()  # noqa: E731
    groups = collections.defaultdict(list)
    for r in rows:
        if r["text"]:
            groups[key(r["text"])].append(r)
    out, conflicts = [], 0
    for g in groups.values():
        if len({r["label"] for r in g}) > 1:
            conflicts += 1
            continue
        out.append(g[0])
    return out, conflicts


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--refresh", action="store_true", help="download the sources again")
    args = ap.parse_args(argv)
    hashes = fetch(args.refresh)
    rows, conflicts = dedupe(load_sources())
    real = os.path.join(HERE, "data", "real_eval.jsonl")
    if os.path.isfile(real):   # the real-prompt check set must never be trained on, even by coincidence
        norm = lambda t: " ".join(t.split()).casefold()  # noqa: E731
        with open(real, encoding="utf-8") as fh:
            held = {norm(json.loads(line)["text"]) for line in fh if line.strip()}
        before = len(rows)
        rows = [r for r in rows if norm(r["text"]) not in held]
        print(f"dropped {before - len(rows)} rows identical to a real_eval.jsonl prompt")
    rows.sort(key=lambda r: (r["source"], r["label"], r["text"]))
    with open(OUT, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    manifest = {"sources": {k: {"url": v["url"], "sha256": hashes[k], "licence": v["licence"], "cite": v["cite"]}
                            for k, v in SOURCES.items()},
                "rows": len(rows), "label_conflicts_dropped": conflicts,
                "by_label": dict(collections.Counter(r["label"] for r in rows).most_common()),
                "by_source": dict(collections.Counter(r["source"] for r in rows).most_common())}
    with open(os.path.join(HERE, "data", "dataset_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    print(json.dumps({k: manifest[k] for k in ("rows", "label_conflicts_dropped", "by_label", "by_source")}, indent=2))


if __name__ == "__main__":
    main()
