"""Which model a name really is.

Agents and Ollama refer to models by the name someone gave them ("EvilAlibi:latest"),
which says nothing about the model underneath. Three pieces of evidence identify it,
without ever opening the weights:

1. Ollama's model manifests map each name to its weights file by SHA-256. A custom
   model made with a Modelfile reuses its base model's weights, so it has the same
   digest as, for example, qwen3:14b.
2. When Ollama loads a weights file, its server log prints the file's own GGUF
   metadata: architecture, model name, parameter count, size label and quantisation.
3. A Modelfile read during a session ("FROM qwen3:14b") names the base directly.

Names with no manifest are matched to the weights file Ollama loaded just before
they were used (marked as inferred by time).
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime

BLOB_RE = re.compile(r"sha256[-:]([0-9a-f]{64})", re.IGNORECASE)
LOADED_RE = re.compile(r"llama_model_loader: loaded meta data .* from .*?sha256[-:]([0-9a-f]{64})", re.IGNORECASE)
KV_RE = re.compile(r"llama_model_loader: - kv\s+\d+:\s+general\.(architecture|name|basename|size_label|finetune)\s+str\s+=\s+(.+?)\s*$")
INFO_RE = re.compile(r"print_info: (file type|file size|model params)\s+=\s+(.+?)\s*$")
LOAD_EVENT_RE = re.compile(r'msg="(loading model via llama-server|using llama-server for model|starting runner|loading model)"', re.I)
FROM_RE = re.compile(r"(?mi)^\s*FROM\s+([\w./:\-]+)\s*$")
WEIGHTS = "application/vnd.ollama.image.model"
GENERIC_NAMES = {"source", "model", "assistant", ""}
QUANT = {"Q4_K - Medium": "Q4_K_M", "Q4_K - Small": "Q4_K_S", "Q5_K - Medium": "Q5_K_M", "Q5_K - Small": "Q5_K_S",
         "Q3_K - Medium": "Q3_K_M", "Q3_K - Small": "Q3_K_S", "Q3_K - Large": "Q3_K_L", "Q6_K": "Q6_K"}
INFER_WINDOW_S = 600


def norm_name(name: str | None) -> str | None:
    """'registry.ollama.ai/library/qwen3:14b' and 'qwen3:14b' are the same model; no tag means ':latest'."""
    if not name or BLOB_RE.search(name):
        return None
    n = name.strip().replace("\\", "/")
    for prefix in ("registry.ollama.ai/library/", "ollama.com/library/", "registry.ollama.ai/", "ollama.com/"):
        if n.lower().startswith(prefix):
            n = n[len(prefix):]
    if ":" not in n.rsplit("/", 1)[-1]:
        n += ":latest"
    return n.lower()


def _pretty_family(arch: str | None) -> str | None:
    if not arch:
        return None
    m = re.match(r"([a-z]+)(.*)", arch)
    head, tail = (m.group(1), m.group(2)) if m else (arch, "")
    known = {"qwen": "Qwen", "llama": "Llama", "gemma": "Gemma", "mistral": "Mistral", "phi": "Phi", "deepseek": "DeepSeek",
             "granite": "Granite", "command": "Command", "olmo": "OLMo", "smollm": "SmolLM", "falcon": "Falcon"}
    return known.get(head, head.capitalize()) + tail


def _label(meta: dict) -> str | None:
    """'Qwen3 14B · Q4_K_M' from GGUF metadata."""
    name = meta.get("name")
    if not name or name.strip().lower() in GENERIC_NAMES:
        name = " ".join(x for x in (meta.get("basename") or _pretty_family(meta.get("architecture")), meta.get("size_label")) if x)
    elif meta.get("size_label") and meta["size_label"].lower() not in name.lower():
        name = f"{name} {meta['size_label']}"
    if not name:
        return None
    quant = meta.get("file_type")
    return f"{name} ({QUANT.get(quant, quant)})" if quant else name


def _label_from_name(base: str) -> str:
    """'qwen3:14b' -> 'Qwen3 14B' (a registry name, when no GGUF metadata was logged)."""
    repo, _, tag = base.rpartition(":")
    fam = _pretty_family(repo.rsplit("/", 1)[-1]) or repo
    size = tag.split("-")[0].upper() if tag and tag != "latest" and re.match(r"\d", tag) else ""
    return f"{fam} {size}".strip()


def _ts(r):
    try:
        return datetime.fromisoformat(r.timestamp_utc.replace("Z", "+00:00")) if r.timestamp_utc else None
    except ValueError:
        return None


def identify_models(records: list) -> list:
    # 1. GGUF metadata Ollama logged when it loaded each weights file, and when it loaded them
    weights_meta: dict = defaultdict(dict)
    loads = []  # (time, digest)
    by_file = defaultdict(list)
    for r in records:
        if r.app == "ollama" and r.artifact_type == "log_event" and r.content:
            by_file[r.source_original_path or r.source_file].append(r)
    for lines in by_file.values():
        lines.sort(key=lambda r: r.source_offset if r.source_offset is not None else 0)
        current = None
        for r in lines:
            text = r.content
            m = LOADED_RE.search(text)
            if m:
                current = m.group(1).lower()
                weights_meta[current].setdefault("log_record", r.record_id)
                continue
            if "llama_model_loader" not in text and "print_info" not in text:
                if LOAD_EVENT_RE.search(text) and (b := BLOB_RE.search(text)) and _ts(r):
                    loads.append((_ts(r), b.group(1).lower()))
                continue
            if current is None:
                continue
            if (m := KV_RE.search(text)):
                weights_meta[current].setdefault(m.group(1), m.group(2).strip())
            elif (m := INFO_RE.search(text)):
                weights_meta[current].setdefault(m.group(1).replace(" ", "_"), m.group(2).strip())
    loads.sort()

    # 2. manifests: name -> weights digest, and whether the name adds its own system prompt or parameters
    manifests: dict = {}
    shown: dict = {}  # normalised name -> the spelling the evidence used
    for r in records:
        if r.app != "ollama" or r.artifact_type != "config" or r.extra.get("kind") != "model_inventory":
            continue
        name = norm_name(r.model)
        deps = r.extra.get("dependencies") or []
        w = next((d for d in deps if d.get("media_type") == WEIGHTS), None)
        if not name or not w:
            continue
        shown.setdefault(name, r.model.rsplit("/", 1)[-1])
        media = {d.get("media_type") for d in deps}
        manifests[name] = {"digest": w["digest_reported"].split(":")[-1].lower(), "size": w.get("size"),
                           "system_prompt": "application/vnd.ollama.image.system" in media,
                           "params": "application/vnd.ollama.image.params" in media, "record": r.record_id}
    by_digest = defaultdict(list)
    for name, m in manifests.items():
        by_digest[m["digest"]].append(name)

    # 3. Modelfiles read during sessions
    modelfile_from = []
    for r in records:
        for field in (r.tool_result, r.content):
            if field and "FROM" in field and (m := FROM_RE.search(field)):
                modelfile_from.append((norm_name(m.group(1)), r))
                break

    # every name used anywhere, and how often
    uses: dict = defaultdict(lambda: {"records": 0, "sessions": set(), "apps": set(), "times": []})
    digest_uses = Counter()
    for r in records:
        if not r.model or r.extra.get("kind") == "model_inventory":
            continue
        if (b := BLOB_RE.search(r.model)) and r.app == "ollama":
            digest_uses[b.group(1).lower()] += 1
            continue
        name = norm_name(r.model)
        if not name:
            continue
        shown[name] = r.model if r.app != "ollama" or name not in shown else shown[name]
        u = uses[name]
        u["records"] += 1
        u["apps"].add(r.app)
        if r.session_id:
            u["sessions"].add(r.session_id)
        if (t := _ts(r)) is not None:
            u["times"].append(t)

    out = []
    for name in sorted(set(uses) | set(manifests)):
        u = uses.get(name) or {"records": 0, "sessions": set(), "apps": set(), "times": []}
        m = manifests.get(name)
        evidence, digest, basis = [], None, None
        if m:
            digest, basis = m["digest"], "manifest"
            evidence.append(f"Ollama manifest: weights file sha256:{digest[:12]}…")
        else:
            # no manifest (deleted, or never collected): the weights file loaded just before the name was used
            votes = Counter()
            for t in u["times"]:
                prior = [d for lt, d in loads if 0 <= (t - lt).total_seconds() <= INFER_WINDOW_S]
                if prior:
                    votes[prior[-1]] += 1
            if votes:
                digest, n = votes.most_common(1)[0]
                basis = "time"
                evidence.append(f"no manifest; Ollama loaded weights file sha256:{digest[:12]}… just before "
                                f"{n} of {len(u['times'])} uses of this name (inferred by time)")
        siblings = [s for s in by_digest.get(digest, []) if s != name] if digest else []
        meta = weights_meta.get(digest, {}) if digest else {}
        label = _label(meta) if meta else None
        if meta:
            evidence.append("GGUF metadata in Ollama's server log: " + ", ".join(
                f"{k.replace('_', ' ')} {v}" for k, v in meta.items() if k != "log_record"))
        base = None
        if siblings:
            # of the names sharing these weights, the original is the one without its own system prompt,
            # preferably a registry name with a size tag ("qwen3:14b")
            def score(n):
                own = manifests.get(n)
                return (bool(own and own["system_prompt"]), not re.search(r":\d", n), len(n))
            best = min(siblings + ([name] if m else []), key=score)
            base = None if best == name else best
            evidence.append(f"same weights file as {', '.join(sorted(shown.get(x, x) for x in siblings))}")
        mf = [(b, r) for b, r in modelfile_from if b and b != name]
        if mf and not base:
            pass
        for b, r in mf:
            if base and b == base:
                evidence.append(f"a Modelfile read in a session says FROM {b}")
                break
        if not label and base:
            label = _label_from_name(base)
        custom = bool(siblings) and base is not None and name != base
        if m and m["system_prompt"] and custom:
            evidence.append("adds its own system prompt" + (" and parameters" if m["params"] else "") + " on top of the base model")
        out.append({
            "name": name, "display_name": shown.get(name, name), "identified_as": label, "base_model": base, "custom": custom,
            "basis": basis if label else None,
            "weights_sha256": digest, "weights_size": (m or {}).get("size"),
            "architecture": meta.get("architecture"), "parameters": meta.get("model_params"),
            "size_label": meta.get("size_label"), "quantization": QUANT.get(meta.get("file_type"), meta.get("file_type")),
            "system_prompt": bool(m and m["system_prompt"]),
            "used_by": {"records": u["records"], "sessions": len(u["sessions"]), "apps": sorted(u["apps"])},
            "evidence": evidence,
            "loads_logged": sum(1 for _, d in loads if d == digest) if digest else 0,
        })
    # weights files Ollama loaded that no name was tied to (e.g. a deleted model)
    named = {o["weights_sha256"] for o in out if o["weights_sha256"]}
    for digest, meta in weights_meta.items():
        if digest not in named and meta.get("architecture") and not meta["architecture"].endswith("-assistant"):
            out.append({"name": None, "display_name": None, "identified_as": _label(meta), "base_model": None, "custom": False, "basis": "log",
                        "weights_sha256": digest, "weights_size": None, "architecture": meta.get("architecture"),
                        "parameters": meta.get("model_params"), "size_label": meta.get("size_label"),
                        "quantization": QUANT.get(meta.get("file_type"), meta.get("file_type")), "system_prompt": False,
                        "used_by": {"records": digest_uses.get(digest, 0), "sessions": 0, "apps": ["ollama"]},
                        "evidence": ["loaded by Ollama (server log), but no model name in the evidence points to it"],
                        "loads_logged": sum(1 for _, d in loads if d == digest)})

    # label every record that names a model
    ident = {o["name"]: o for o in out if o["name"] and o["identified_as"]}
    by_dig = {o["weights_sha256"]: o for o in out if o["weights_sha256"] and o["identified_as"]}
    for r in records:
        if not r.model:
            continue
        o = ident.get(norm_name(r.model))
        if o is None and (b := BLOB_RE.search(r.model)):
            o = by_dig.get(b.group(1).lower())
        if o:
            r.extra["model_identified_as"] = o["identified_as"]
            if o["base_model"] and o["custom"]:
                r.extra["model_base"] = o["base_model"]
    out.sort(key=lambda o: (-o["used_by"]["records"], o["name"] or "~"))
    return out
