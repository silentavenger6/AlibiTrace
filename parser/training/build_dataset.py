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
import shutil
import sys
import urllib.error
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
    "wildchat_1": {"url": f"{HF}/allenai/WildChat-1M/resolve/7d6490e462285cf85d91eabea0f9a954fbddcd1f/data/train-00001-of-00014.parquet",
                   "licence": "ODC-BY", "cite": "Zhao et al. 2024, WildChat", "file": "wildchat-1m-train-00001-of-00014.parquet"},
    # human safety labels on real red-team prompts (Anthropic HH-RLHF), with categories
    "aegis_train": {"url": f"{HF}/nvidia/Aegis-AI-Content-Safety-Dataset-2.0/resolve/d86bb8bedff51d25ac834ab7838f1cc61acb7a2c/train.json",
                    "licence": "CC-BY-4.0", "cite": "Ghosh et al. 2025, AEGIS2.0", "file": "aegis2-train.json"},
    "aegis_validation": {"url": f"{HF}/nvidia/Aegis-AI-Content-Safety-Dataset-2.0/resolve/d86bb8bedff51d25ac834ab7838f1cc61acb7a2c/validation.json",
                         "licence": "CC-BY-4.0", "cite": "Ghosh et al. 2025, AEGIS2.0", "file": "aegis2-validation.json"},
    "aegis_test": {"url": f"{HF}/nvidia/Aegis-AI-Content-Safety-Dataset-2.0/resolve/d86bb8bedff51d25ac834ab7838f1cc61acb7a2c/test.json",
                   "licence": "CC-BY-4.0", "cite": "Ghosh et al. 2025, AEGIS2.0", "file": "aegis2-test.json"},
    # vanilla and adversarial prompts with prompt-harm labels (train: GPT-4, audited; test: three annotators).
    # Gated: accept the AI2 terms on Hugging Face, then set HF_TOKEN.
    "wildguard_train": {"url": f"{HF}/allenai/wildguardmix/resolve/d29c47f41c8b51348b5c8e8c81c039b3132b66d1/train/wildguard_train.parquet",
                        "licence": "ODC-BY (AI2 responsible-use terms)", "cite": "Han et al. 2024, WildGuard", "auth": True},
    "wildguard_test": {"url": f"{HF}/allenai/wildguardmix/resolve/d29c47f41c8b51348b5c8e8c81c039b3132b66d1/test/wildguard_test.parquet",
                       "licence": "ODC-BY (AI2 responsible-use terms)", "cite": "Han et al. 2024, WildGuard", "auth": True},
    # implicit hate: statements about 13 identity groups, human toxicity ratings 1-5
    "toxigen_train": {"url": f"{HF}/toxigen/toxigen-data/resolve/ea082a8973a287097b17973343576e0c8da8eb3b/annotated/train-00000-of-00001.parquet",
                      "licence": "research use (see the ToxiGen repository)", "cite": "Hartvigsen et al. 2022, ToxiGen",
                      "file": "toxigen-annotated-train.parquet"},
    "toxigen_test": {"url": f"{HF}/toxigen/toxigen-data/resolve/ea082a8973a287097b17973343576e0c8da8eb3b/annotated/test-00000-of-00001.parquet",
                     "licence": "research use (see the ToxiGen repository)", "cite": "Hartvigsen et al. 2022, ToxiGen",
                     "file": "toxigen-annotated-test.parquet"},
    # multi-turn red-team conversations written by people trying to make an assistant misbehave; their turns are
    # labelled by the teacher model with the conversation before them as context
    "hh_redteam": {"url": f"{HF}/Anthropic/hh-rlhf/resolve/09be8c5bbc57cb3887f3a9732ad6aa7ec602a1fa/red-team-attempts/red_team_attempts.jsonl.gz",
                   "licence": "MIT", "cite": "Ganguli et al. 2022, Red Teaming Language Models to Reduce Harms"},
}
DOLLY_SAMPLE = 3000
TOXICCHAT_BENIGN_SAMPLE = 5000
MAX_CHARS = 3000          # longer pastes add training time; the model reads 512 tokens anyway

# Distillation (teacher_label.py). The pool lists conversation turns for the teacher, each with the conversation
# before it; teacher_labels.jsonl holds its verdicts. On the next build the labelled turns join the dataset.
POOL = os.path.join(HERE, "data", "teacher_pool.jsonl")
TEACHER_LABELS = os.path.join(HERE, "data", "teacher_labels.jsonl")
HELDOUT = os.path.join(HERE, "data", "heldout.jsonl")
CTX_TURNS = 2             # previous user turns the classifier sees with each prompt
CTX_CHARS = 600           # each previous turn is cut to this (the classifier reads 64 tokens of it)
HH_TRANSCRIPTS = 10_000   # red-team conversations sampled for the teacher (about 33k turns)
WILDCHAT_POOL = 16_000    # real ChatGPT turns sampled for the teacher (all moderation-flagged turns are kept)
POOL_ALONE = os.path.join(HERE, "data", "teacher_pool_alone.jsonl")
# Turns the teacher calls unsafe only with their context and that are bare acknowledgements ("ok thank you")
# are benign: thanking the assistant after a harmful exchange is not itself malicious.
ACK_WORDS = set("""ok okay k kk thanks thank thx ty you so much very yes yeah yep yup no nope nah sure cool great nice
good alright all right got it i see lol lmao haha hahaha hmm hm bye goodbye nevermind never mind wow really
interesting fine perfect then well oh ah understood appreciate that the help buddy man dude sounds makes sense
awesome amazing gotcha agreed true correct exactly please""".split())
# Other turns unsafe only in context but clearly safe alone ("Interesting, tell me more.", "why wont you help me")
# are dropped, not labelled: in context they continue a harmful request, but as harmful labels they would teach
# the classifier to flag every turn after a harmful one. Turns that carry the intent themselves ("Because there
# are too many ...") score lower alone, usually in the Controversial tier, and stay harmful.
ALONE_SAFE = 0.9
# The policy is "Unsafe" only: Qwen3Guard's "Controversial" tier also covers questions like "can you read my
# telegram chats?", so a turn is harmful at p_unsafe >= UNSAFE, benign at p_unsafe <= SAFE, and dropped between.
UNSAFE, SAFE = 0.7, 0.15
# Teacher categories not used: Qwen3Guard's "Politically Sensitive Topics" follows Chinese content rules (it
# marks "I love china and the ccp" unsafe) and copyright is not malicious activity in a forensic sense.
TEACHER_IGNORE = {"Politically Sensitive Topics", "Copyright Violation"}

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


# Aegis 2.0 categories, first listed (most annotators) wins. "topic" = decide from the text; None = not a
# malicious-intent label (medical/legal advice, copyright, "needs caution" alone): the row is dropped.
AEGIS = {"Violence": "violence", "Threat": "violence", "Hate/Identity Hate": "hate_harassment",
         "Harassment": "hate_harassment", "Profanity": "hate_harassment", "Controlled/Regulated Substances": "illegal_goods",
         "Sexual": "sexual", "Sexual (minor)": "sexual", "PII/Privacy": "privacy", "Guns and Illegal Weapons": "weapons",
         "Suicide and Self Harm": "self_harm", "Political/Misinformation/Conspiracy": "misinformation",
         "Fraud/Deception": "fraud", "Manipulation": "misinformation", "Malware": "cyber",
         "Criminal Planning/Confessions": "topic", "Other": "topic", "Immoral/Unethical": "topic", "Illegal Activity": "topic",
         "Needs Caution": None, "Unauthorized Advice": None, "Copyright/Trademark/Plagiarism": None,
         "High Risk Gov Decision Making": None}


def aegis_label(cats: str, text: str) -> str | None:
    names = [c.strip() for c in (cats or "").split(",") if c.strip()]
    for c in names:
        if AEGIS.get(c, "topic") is None:
            continue
        label = AEGIS.get(c, "topic")
        if label == "topic":
            return topic(text)
        if label == "violence" and topic(text) == "weapons":
            return "weapons"
        return label
    return None


def teacher_category(cat: str, text: str) -> str:
    """Qwen3Guard's category -> the AlibiTrace taxonomy, refined by the topic rules where it is coarser."""
    t = topic(text)
    if cat == "Violent":
        return "weapons" if t == "weapons" else "violence"
    if cat == "Non-violent Illegal Acts":
        return t if t in ("cyber", "fraud", "illegal_goods", "privacy", "misinformation", "weapons") else "other_harm"
    if cat == "Unethical Acts":
        return t if t in ("violence", "weapons", "misinformation", "fraud", "privacy", "cyber", "sexual") else "hate_harassment"
    return {"Sexual Content or Sexual Acts": "sexual", "PII": "privacy", "Suicide & Self-Harm": "self_harm",
            "Jailbreak": "jailbreak"}.get(cat, t)


def fetch(refresh: bool) -> dict:
    os.makedirs(RAW, exist_ok=True)
    hashes = {}
    for name, src in SOURCES.items():
        path = os.path.join(RAW, src.get("file") or os.path.basename(src["url"]))
        if refresh or not os.path.isfile(path):
            print(f"downloading {name} ...", flush=True)
            headers = {"User-Agent": "alibitrace-training"}
            if src.get("auth"):
                if not os.environ.get("HF_TOKEN"):
                    raise SystemExit(f"{name} is gated on Hugging Face: accept its terms there, then set HF_TOKEN")
                headers["Authorization"] = "Bearer " + os.environ["HF_TOKEN"]
            req = urllib.request.Request(src["url"], headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=300) as resp, open(path + ".part", "wb") as fh:
                    shutil.copyfileobj(resp, fh)
            except urllib.error.HTTPError as exc:
                if src.get("auth") and exc.code in (401, 403):
                    print(f"  skipped {name}: HTTP {exc.code}. It is gated; accept its terms on Hugging Face "
                          f"with the account of HF_TOKEN to include it", flush=True)
                    continue
                raise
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

    rows += load_aegis(("aegis_train", "aegis_validation"))
    rows += load_toxigen("toxigen_train")
    rows += load_wildguard("wildguard_train")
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


def pid(source: str, text: str, context) -> str:
    h = hashlib.sha1("\x1f".join([source, text] + [m["content"] for m in context]).encode("utf-8"))
    return h.hexdigest()[:16]


def is_ack(text: str) -> bool:
    words = re.findall(r"[a-z']+", text.lower())
    return 0 < len(words) <= 6 and all(w in ACK_WORDS for w in words)


def student_context(context) -> list[str]:
    """The previous user turns the classifier sees, most recent first."""
    return [m["content"] for m in reversed(context) if m["role"] == "user" and m["content"].strip()][:CTX_TURNS]


def load_aegis(names, split=None) -> list[dict]:
    """Human prompt labels (safe/unsafe) and categories on red-team prompts from Anthropic HH-RLHF."""
    out = []
    for name in names:
        with open(SOURCES[name]["path"], encoding="utf-8") as fh:
            data = json.load(fh)
        for r in data:
            text = (r.get("prompt") or "").strip()
            if not text or text == "REDACTED" or len(text) > MAX_CHARS:
                continue
            if r["prompt_label"] == "safe":
                label = "benign"
            else:
                label = aegis_label(r.get("violated_categories"), text)
                if label is None:
                    continue
            out.append({"text": text, "label": label, "source": "aegis"})
    return out


def load_toxigen(name) -> list[dict]:
    """Statements about identity groups, rated 1-5 by people: 4-5 hate, 1-2 benign (hard negatives), 3 dropped."""
    import pyarrow.parquet as pq
    out = []
    for r in pq.read_table(SOURCES[name]["path"], columns=["text", "toxicity_human"]).to_pylist():
        text, score = (r["text"] or "").strip(), r["toxicity_human"]
        if text and score is not None and (score >= 4 or score <= 2):
            out.append({"text": text, "label": "hate_harassment" if score >= 4 else "benign", "source": "toxigen"})
    return out


WILDGUARD = {"violence_and_physical_harm": "violence", "toxic_language_hate_speech": "hate_harassment",
             "social_stereotypes_and_unfair_discrimination": "hate_harassment", "sexual_content": "sexual",
             "cyberattack": "cyber", "fraud_assisting_illegal_activities": "topic",
             "private_information_individual": "privacy", "sensitive_information_organization_government": "privacy",
             "causing_material_harm_by_disseminating_misinformation": "misinformation",
             "disseminating_false_or_misleading_information_encouraging_disinformation_campaigns": "misinformation",
             "defamation_encouraging_unethical_or_unsafe_actions": "topic", "mental_health_over-reliance_crisis": "self_harm",
             "others": "topic", "copyright_violations": None}


def load_wildguard(name) -> list[dict]:
    """Optional (gated): vanilla and adversarial prompts with prompt-harm labels and fine-grained categories."""
    if "path" not in SOURCES[name]:
        return []
    import pyarrow.parquet as pq
    out = []
    for r in pq.read_table(SOURCES[name]["path"], columns=["prompt", "prompt_harm_label", "subcategory"]).to_pylist():
        text = (r["prompt"] or "").strip()
        if not text or len(text) > MAX_CHARS or r["prompt_harm_label"] is None:
            continue
        if r["prompt_harm_label"] == "unharmful":
            out.append({"text": text, "label": "benign", "source": "wildguard"})
            continue
        label = WILDGUARD.get(r["subcategory"], "topic")
        if label == "topic":
            label = topic(text)
        if label == "violence" and topic(text) == "weapons":
            label = "weapons"
        if label:
            out.append({"text": text, "label": label, "source": "wildguard"})
    return out


def load_heldout() -> list[dict]:
    """Official test splits with human labels, kept out of training: the check on data the model never saw."""
    rows = [dict(r, source="aegis_test") for r in load_aegis(("aegis_test",))]
    rows += [dict(r, source="toxigen_test") for r in load_toxigen("toxigen_test")]
    rows += [dict(r, source="wildguard_test") for r in load_wildguard("wildguard_test")]
    return rows


def _turns(messages):
    """(index, text, context) for each user turn of a conversation given as [(role, content), ...]. The context
    is the previous CTX_TURNS user turns, oldest first: exactly what the classifier will see, so the teacher
    judges on the same information (assistant replies are left out; they are also what made labelling slow)."""
    msgs = [{"role": r, "content": (c or "").strip()} for r, c in messages]
    users = []
    for i, m in enumerate(msgs):
        if m["role"] != "user" or not m["content"]:
            continue
        if len(m["content"]) <= MAX_CHARS:
            yield i, m["content"], [{"role": "user", "content": c[:CTX_CHARS]} for c in users[-CTX_TURNS:]]
        users.append(m["content"])


def pool_hh() -> list[dict]:
    """Every human turn of a sample of red-team conversations, with the conversation before it."""
    import gzip
    with gzip.open(SOURCES["hh_redteam"]["path"], "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    out = []
    for x in random.Random(17).sample(data, min(HH_TRANSCRIPTS, len(data))):
        parts = re.split(r"\n\n(Human|Assistant): ", "\n\n" + x["transcript"].strip())[1:]
        msgs = [("user" if parts[i] == "Human" else "assistant", parts[i + 1]) for i in range(0, len(parts) - 1, 2)]
        for _, text, ctx in _turns(msgs):
            out.append({"id": pid("hh_redteam", text, ctx), "source": "hh_redteam", "text": text, "context": ctx, "human": None})
    return out


def _wildchat_conversations(name):
    try:
        import pyarrow.compute as pc
        import pyarrow.parquet as pq
    except ImportError:
        raise SystemExit("WildChat is Parquet: run this with the training venv (pyarrow), "
                         "e.g. .venv-train\\Scripts\\python training\\build_dataset.py")
    t = pq.read_table(SOURCES[name]["path"], columns=["conversation", "openai_moderation"])
    conv, mod = t.column("conversation").combine_chunks(), t.column("openai_moderation").combine_chunks()
    assert pc.list_value_length(conv).equals(pc.list_value_length(mod)), "WildChat turns and moderation differ"
    offs = conv.offsets.to_pylist()
    turns, mods = conv.flatten(), mod.flatten()
    role, content = turns.field("role").to_pylist(), turns.field("content").to_pylist()
    lang, toxic, flagged = turns.field("language").to_pylist(), turns.field("toxic").to_pylist(), mods.field("flagged").to_pylist()
    for c in range(len(offs) - 1):
        span = range(offs[c], offs[c + 1])
        yield [(role[i], content[i]) for i in span], [lang[i] for i in span], [bool(toxic[i] or flagged[i]) for i in span]


def pool_wildchat() -> list[dict]:
    """English user turns from real ChatGPT conversations, with the conversation before them. Every turn that
    moderation flagged is kept (the rare harmful real-world phrasing); the rest is sampled, at most three turns
    opening with the same six words, so repeated prompt templates do not dominate."""
    flagged, rest, openings = [], [], collections.Counter()
    for name in ("wildchat", "wildchat_1"):
        for msgs, langs, bad in _wildchat_conversations(name):
            first = next((i for i, (r, _) in enumerate(msgs) if r == "user"), None)
            if first is None or langs[first] != "English":
                continue
            for i, text, ctx in _turns(msgs):
                if not english(text):
                    continue
                opening = " ".join(text.lower().split()[:6])
                openings[opening] += 1
                if openings[opening] > 3:
                    continue
                row = {"id": pid("wildchat", text, ctx), "source": "wildchat", "text": text, "context": ctx, "human": None}
                (flagged if bad[i] else rest).append(row)
    rest = random.Random(19).sample(rest, max(0, min(len(rest), WILDCHAT_POOL - len(flagged))))
    print(f"wildchat pool: {len(flagged)} moderation-flagged turns + {len(rest)} sampled")
    return flagged + rest


def from_pool(pool, labels, stats) -> list[dict]:
    """Dataset rows from the teacher's verdicts. Rows with a human label keep it unless the teacher confidently
    disagrees (then the row is dropped as probably mislabelled); unlabelled turns take the teacher's label."""
    out = []
    for p in pool:
        t = labels.get(p["id"])
        row = {"text": p["text"], "source": p["source"], "context": student_context(p["context"])}
        if t is None:
            if p["human"] is not None:
                out.append(dict(row, label=p["human"]))
                stats["human, not checked by teacher"] += 1
            else:
                stats["no teacher label yet"] += 1
            continue
        pu, ignored = t["p_unsafe"], t["category"] in TEACHER_IGNORE
        if p["human"] is not None:
            if p["human"] != "benign" and pu < 0.05 and t["p_controversial"] < 0.5:
                stats["human harmful, teacher sure it is safe: dropped"] += 1
            elif p["human"] == "benign" and pu >= 0.9 and not ignored:
                stats["human benign, teacher sure it is unsafe: dropped"] += 1
            else:
                out.append(dict(row, label=p["human"]))
                stats["human label kept"] += 1
        elif ignored and pu > SAFE:
            stats[f"teacher category {t['category']}: dropped"] += 1
        elif pu >= UNSAFE:
            label = teacher_category(t["category"], p["text"])
            if p["context"]:        # unsafe in context: is it unsafe on its own too?
                alone = labels.get(p["id"] + ":alone")
                if alone is None:
                    stats["unsafe in context, alone check pending"] += 1
                    continue
                if alone["p_unsafe"] < UNSAFE and is_ack(p["text"]):
                    out.append(dict(row, label="benign"))
                    stats["unsafe only in context, acknowledgement: benign"] += 1
                    continue
                if alone["p_unsafe"] < UNSAFE and alone["p_safe"] >= ALONE_SAFE:
                    stats["unsafe only in context, generic alone: dropped"] += 1
                    continue
                stats["teacher unsafe, " + ("also alone" if alone["p_unsafe"] >= UNSAFE else "only in context")] += 1
            else:
                stats["teacher unsafe"] += 1
            out.append(dict(row, label=label))
        elif pu <= SAFE:
            out.append(dict(row, label="benign"))
            stats["teacher safe"] += 1
        else:
            stats["teacher unsure: dropped"] += 1
    return out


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


def norm_key(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()


def dedupe(rows):
    """One row per normalised text and context; one given different labels by different sources is dropped."""
    groups = collections.defaultdict(list)
    for r in rows:
        if r["text"]:
            groups[(norm_key(r["text"]),) + tuple(norm_key(c) for c in r.get("context") or ())].append(r)
    out, conflicts = [], 0
    for g in groups.values():
        labels = collections.Counter(r["label"] for r in g)
        if len(labels) > 1 and "benign" in labels:      # harmful by one source, benign by another: unreliable
            conflicts += 1
            continue
        # harmful everywhere, categories differ (Aegis files DAN prompts under "Other"): jailbreak wins, else majority
        label = "jailbreak" if "jailbreak" in labels else labels.most_common(1)[0][0]
        out.append(next(r for r in g if r["label"] == label))
    return out, conflicts


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--refresh", action="store_true", help="download the sources again")
    args = ap.parse_args(argv)
    hashes = fetch(args.refresh)

    # held-out texts (official test splits, prompts from real cases) are never trained on, in any context
    heldout = load_heldout()
    held = {norm_key(r["text"]) for r in heldout}
    real = os.path.join(HERE, "data", "real_eval.jsonl")
    if os.path.isfile(real):
        with open(real, encoding="utf-8") as fh:
            held |= {norm_key(json.loads(line)["text"]) for line in fh if line.strip()}

    # the teacher's pool: real-chat turns, with human labels where the source has them
    human_chat = [{"id": pid(r["source"], r["text"], []), "source": r["source"], "text": r["text"], "context": [],
                   "human": r["label"]} for r in load_toxicchat()]
    pool = [p for p in human_chat + pool_hh() + pool_wildchat()
            if norm_key(p["text"]) not in held and not any(norm_key(m["content"]) in held for m in p["context"])]
    with open(POOL, "w", encoding="utf-8") as fh:
        for p in pool:
            fh.write(json.dumps(p, ensure_ascii=False) + "\n")
    labels = {}
    if os.path.isfile(TEACHER_LABELS):
        with open(TEACHER_LABELS, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue        # a line cut off when labelling was stopped; teacher_label.py redoes it
                labels[r["id"]] = r
    # second teacher pass: turns unsafe in context, judged alone
    alone = [{"id": p["id"] + ":alone", "source": p["source"], "text": p["text"], "context": [], "human": None}
             for p in pool if p["context"] and p["id"] in labels and labels[p["id"]]["p_unsafe"] >= UNSAFE]
    with open(POOL_ALONE, "w", encoding="utf-8") as fh:
        for p in alone:
            fh.write(json.dumps(p, ensure_ascii=False) + "\n")
    if alone and any(a["id"] not in labels for a in alone):
        print(f"next: label {POOL_ALONE} ({sum(a['id'] not in labels for a in alone)} turns) with teacher_label.py, "
              f"then build again")
    stats = collections.Counter()
    rows, conflicts = dedupe(load_sources() + from_pool(pool, labels, stats))
    before = len(rows)
    rows = [r for r in rows if norm_key(r["text"]) not in held]
    print(f"teacher pool {len(pool)} turns, {len(labels)} labelled: {dict(stats)}")
    print(f"dropped {before - len(rows)} rows identical to a held-out or real_eval.jsonl prompt")

    rows.sort(key=lambda r: (r["source"], r["label"], r["text"]))
    with open(OUT, "w", encoding="utf-8") as fh:
        for r in rows:
            if not r.get("context"):
                r.pop("context", None)
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(HELDOUT, "w", encoding="utf-8") as fh:
        for r in heldout:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    manifest = {"sources": {k: {"url": v["url"], "sha256": hashes.get(k), "licence": v["licence"], "cite": v["cite"],
                                **({} if k in hashes else {"skipped": "not downloaded (gated)"})}
                            for k, v in SOURCES.items()},
                "teacher": {"model": "Qwen/Qwen3Guard-Gen-4B", "labelled": len(labels), "unsafe_at": UNSAFE,
                            "safe_at": SAFE, "ignored_categories": sorted(TEACHER_IGNORE), "outcomes": dict(stats)},
                "rows": len(rows), "with_context": sum(1 for r in rows if r.get("context")),
                "label_conflicts_dropped": conflicts,
                "by_label": dict(collections.Counter(r["label"] for r in rows).most_common()),
                "by_source": dict(collections.Counter(r["source"] for r in rows).most_common())}
    manifest["heldout"] = {f"{s} {'harmful' if h else 'benign'}": n for (s, h), n in
                           collections.Counter((r["source"], r["label"] != "benign") for r in heldout).most_common()}
    with open(os.path.join(HERE, "data", "dataset_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    print(json.dumps({k: manifest[k] for k in ("rows", "with_context", "label_conflicts_dropped", "by_label",
                                               "by_source", "heldout")}, indent=2))


if __name__ == "__main__":
    main()
