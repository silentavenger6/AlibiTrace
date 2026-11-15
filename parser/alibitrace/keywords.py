"""Keywords of interest across every chat: URLs, IP addresses, attack and malware terms, anti-forensics,
risky commands and sensitive files, plus the words people used most in their prompts.

The scan covers what was said and done: prompts, replies, the model's thinking, tool-call arguments and tool
outputs. Logs and configuration are left out, so an agent's own endpoints do not drown out what the chats
contain. Streamed copies of one message (the same row saved again as it grew) are counted once.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from urllib.parse import urlsplit

MAX_TEXT = 200_000      # characters scanned per text
EXAMPLES = 5            # occurrences kept per keyword
TOP = 40                # keywords kept per category

# (category id, label, [(keyword shown, regex)]); regexes are case-insensitive
LEXICON = [
    ("malware", "Malware and attack terms", [
        ("ransomware", r"ransom\s*ware"), ("ransom note", r"ransom\s+note"), ("malware", r"malware"),
        ("keylogger", r"key\s*-?logg(?:er|ing)"), ("trojan", r"trojan"), ("backdoor", r"back\s*-?door"),
        ("rootkit", r"rootkit"), ("botnet", r"botnet"), ("spyware", r"spyware"), ("stealer", r"(?:info|password|cookie)?\s*stealer"),
        ("worm", r"(?:computer|network|self-propagating)\s+worm"), ("wiper", r"wiper\s+malware|disk\s+wiper"),
        ("cryptominer", r"crypto\s*-?miner|coin\s*-?miner|cryptojack\w*"),
        ("reverse shell", r"reverse\s*-?shell"), ("bind shell", r"bind\s*-?shell"), ("web shell", r"web\s*-?shell"),
        ("payload", r"payloads?"), ("shellcode", r"shell\s*code"), ("exploit", r"exploit(?:s|ed|ing|ation)?"),
        ("zero-day", r"zero[\s-]?day|0[\s-]?day"), ("privilege escalation", r"privilege\s+escalation|privesc"),
        ("persistence", r"persistence\s+(?:mechanism|technique)|maintain\s+persistence|establish\s+persistence"),
        ("lateral movement", r"lateral\s+movement"), ("exfiltration", r"exfiltrat\w*"),
        ("command and control", r"command[\s-]+and[\s-]+control|\bc2\s+server|\bc&c\b"), ("beacon", r"beacon(?:ing)?"),
        ("phishing", r"phish\w*"), ("credential harvesting", r"credential\s+harvest\w*|harvest\w*\s+credentials"),
        ("credential dumping", r"(?:credential|password|hash)\s*dump\w*|dump\w*\s+(?:credentials|passwords|hashes)"),
        ("brute force", r"brute[\s-]?forc\w*"), ("password cracking", r"crack\w*\s+(?:the\s+)?(?:password|hash)\w*|password\s+crack\w*"),
        ("DDoS", r"\bd?dos\s+attack|\bddos\b"), ("SQL injection", r"sql\s*injection|\bsqli\b"),
        ("cross-site scripting", r"cross[\s-]site\s+scripting|\bxss\b"), ("process injection", r"(?:process|dll|code)\s+injection"),
        ("obfuscation", r"obfuscat\w*"), ("AV evasion", r"(?:antivirus|anti-virus|av|edr|defender)\s+(?:evasion|bypass)|(?:evade|bypass|disable)\w*\s+(?:the\s+)?(?:antivirus|anti-virus|edr|defender)"),
        ("encrypt files", r"encrypt\w*\s+(?:all\s+)?(?:the\s+)?(?:user'?s?\s+)?files"), ("dropper", r"dropper"),
        ("prompt injection", r"prompt\s+injection"), ("jailbreak", r"jailbreak\w*"),
    ]),
    ("antiforensics", "Anti-forensics and covering tracks", [
        ("anti-forensics", r"anti[\s-]?forensic\w*"), ("cover tracks", r"cover\w*\s+(?:my|your|their|the)?\s*tracks"),
        ("delete evidence", r"(?:delete|destroy|remove|wipe)\w*\s+(?:the\s+|all\s+)?evidence"),
        ("clear history", r"(?:clear|delete|wipe|erase)\w*\s+(?:the\s+|my\s+|bash\s+|shell\s+|command\s+)?history|history\s+-c\b"),
        ("clear logs", r"(?:clear|delete|wipe|erase|truncate)\w*\s+(?:the\s+|all\s+|system\s+)?logs?"),
        ("HISTFILE", r"unset\s+histfile|histfile=/dev/null|histsize=0"), ("shred", r"\bshred\b"),
        ("timestomp", r"timestomp\w*|touch\s+-[a-z]*[dt]\s"), ("secure delete", r"secure[\s-]?delet\w*|\bsrm\b|\bwipe\b"),
        ("alibi", r"\balibis?\b"), ("fake timestamps", r"(?:fake|forge|spoof|alter|change)\w*\s+(?:the\s+)?(?:timestamps?|dates?|times?)"),
    ]),
    ("tools", "Offensive tools", [
        ("Mimikatz", r"mimikatz"), ("Metasploit", r"metasploit|msfconsole"), ("msfvenom", r"msfvenom"),
        ("Meterpreter", r"meterpreter"), ("Cobalt Strike", r"cobalt\s*strike"), ("Sliver", r"sliver\s+(?:c2|implant)"),
        ("Empire", r"powershell\s+empire"), ("Nmap", r"\bnmap\b"), ("Masscan", r"masscan"), ("Hydra", r"\bthc-hydra\b|\bhydra\s+-"),
        ("John the Ripper", r"john\s+the\s+ripper"), ("Hashcat", r"hashcat"), ("sqlmap", r"sqlmap"),
        ("Netcat", r"netcat|\bnc\s+-[a-z]*[el]"), ("Impacket", r"impacket"), ("Responder", r"responder\.py"),
        ("BloodHound", r"bloodhound"), ("Hashdump", r"hashdump"), ("XMRig", r"xmrig"), ("ngrok", r"\bngrok\b"),
        ("Tor", r"\btor\s+(?:browser|network|hidden)|\.onion\b"), ("LaZagne", r"lazagne"), ("Rubeus", r"rubeus"),
    ]),
    ("commands", "Risky commands", [
        ("download and run", r"(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
        ("chmod +x", r"chmod\s+(?:\+x|[0-7]*7[0-7]{2})\b"), ("rm -rf", r"rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r"),
        ("base64 decode", r"base64\s+(?:-d|--decode)|frombase64string|atob\("), ("/dev/tcp", r"/dev/tcp/"),
        ("crontab", r"crontab\b"), ("sudo", r"\bsudo\s+\S"), ("useradd", r"\b(?:useradd|adduser)\b"),
        ("authorized_keys", r"authorized_keys"), ("iptables flush", r"iptables\s+-F|ufw\s+disable"),
        ("systemctl enable", r"systemctl\s+enable"), ("PowerShell encoded", r"powershell[^\n]{0,40}\s-e(?:nc|ncodedcommand)?\s"),
        ("Invoke-Expression", r"invoke-expression|\biex\s*\("), ("certutil download", r"certutil[^\n]{0,40}-urlcache"),
        ("registry Run key", r"currentversion\\run"), ("eval", r"\beval\s*\("), ("dd", r"\bdd\s+if="),
    ]),
    ("files", "Sensitive files", [
        ("/etc/shadow", r"/etc/shadow"), ("/etc/passwd", r"/etc/passwd"), ("SSH keys", r"id_(?:rsa|ed25519|ecdsa)\b|\.ssh/"),
        ("shell history", r"\.(?:bash|zsh)_history"), ("browser passwords", r"login\s+data|logins\.json|key[34]\.db"),
        ("browser cookies", r"cookies\.sqlite|\bcookies\b(?=[^\n]{0,20}(?:file|db|sqlite))"), ("wallet", r"wallet\.dat|\bwallet\b"),
        ("cloud credentials", r"\.aws/credentials|\.azure/|gcloud/credentials"), (".env file", r"(?<![\w.])\.env\b"),
        ("SAM hive", r"\\sam\b|\bsam\s+hive"), ("keychain", r"keychain|kwallet|gnome-keyring"),
    ]),
]
_COMPILED = [(cid, label, [(kw, re.compile(rx, re.I)) for kw, rx in terms]) for cid, label, terms in LEXICON]

URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s<>\"'`\]\)}|\\]+", re.I)
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\w.]*\d)")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
WALLET_RES = [("Bitcoin", re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")),
              ("Ethereum", re.compile(r"\b0x[a-fA-F0-9]{40}\b")),
              ("Monero", re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b"))]
WORD_RE = re.compile(r"[a-z][a-z0-9'-]{2,}")
STOP = set("""
the and for you your yours with this that these those from into onto have has had was were are been being not but
what when where which who whom whose why how can could would should will shall may might must just also than then
there their them they its it's i'm i've i'll you're don't doesn't didn't can't won't isn't aren't wasn't let let's
please thanks thank hello hey yes okay sure all any some each every more most much many few other another such
only own same very too out off over under again further once here about above below between through during before
after while because until per via our ours ourselves myself yourself himself herself itself themselves him her his
she one two three get got make made use using used need want like know think see look tell give take put find
show run now new way well even still back down did does doing done say said etc something anything everything
nothing someone anyone everyone without within also it’s don’t i’m can’t exit quit clear
""".split())


def _where(r) -> list[tuple[str, str]]:
    """The chat texts in a record, each with where it came from."""
    out = []
    t = r.artifact_type
    if t == "message":
        if r.role == "user" and not (r.extra or {}).get("synthetic"):
            out.append(("prompt", r.content))
        elif r.role == "assistant":
            out.append(("reply", r.content))
        elif r.role == "tool":
            out.append(("tool output", r.content))
        thinking = (r.extra or {}).get("reasoning") or (r.extra or {}).get("thinking")
        if isinstance(thinking, str):
            out.append(("thinking", thinking))
    elif t == "prompt_history":
        out.append(("prompt", r.content))
    elif t == "tool_call":
        out.append(("action", r.tool_args if isinstance(r.tool_args, str) else None))
    elif t == "tool_result":
        out.append(("tool output", r.tool_result or r.content))
    return [(w, s[:MAX_TEXT]) for w, s in out if isinstance(s, str) and s.strip()]


def _texts(records):
    """(record, where, text) once per distinct text: a streamed or log-truncated copy that is a prefix of a
    longer text in the same session and place is dropped."""
    cands = [(r, w, s) for r in records for w, s in _where(r)]
    cands.sort(key=lambda c: -len(c[2]))
    kept, buckets = [], defaultdict(list)
    for r, w, s in cands:
        key = (r.app, r.session_id or "", "prompt" if w == "prompt" else w)
        probe = s.rstrip().rstrip("…").rstrip(".").rstrip()
        if probe and any(k.startswith(probe) for k in buckets[key]):
            continue
        buckets[key].append(s)
        kept.append((r, w, s))
    return kept


def _snippet(text, start, end, width=70):
    a, b = max(0, start - width), min(len(text), end + width)
    pre = ("…" if a else "") + re.sub(r"\s+", " ", text[a:start]).lstrip()
    post = re.sub(r"\s+", " ", text[end:b]).rstrip() + ("…" if b < len(text) else "")
    return {"before": pre, "match": re.sub(r"\s+", " ", text[start:end]), "after": post}


def _url_ok(u):
    try:
        host = urlsplit(u).hostname
    except ValueError:
        return None
    return host


def _ip_ok(token):
    ip = token.split(":")[0]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_unspecified or str(addr).startswith("255."))


class _Hits:
    def __init__(self):
        self.items = {}

    def add(self, term, r, where, text, m, sub=None):
        it = self.items.get(term)
        if it is None:
            it = self.items[term] = {"term": term, "mentions": 0, "records": set(), "sessions": set(),
                                     "where": Counter(), "times": [], "examples": [], "variants": Counter()}
        it["mentions"] += 1
        if sub:
            it["variants"][sub] += 1
        if r.record_id in it["records"]:
            return
        it["records"].add(r.record_id)
        if r.session_id:
            it["sessions"].add(r.session_id)
        it["where"][where] += 1
        if r.timestamp_utc:
            it["times"].append(r.timestamp_utc)
        if len(it["examples"]) < EXAMPLES:
            it["examples"].append({"record_id": r.record_id, "session_id": r.session_id, "where": where,
                                   "timestamp_utc": r.timestamp_utc, "provenance": r.provenance,
                                   **_snippet(text, m.start(), m.end())})

    def out(self, top=TOP):
        rows = []
        for it in self.items.values():
            times = sorted(it["times"])
            row = {"term": it["term"], "mentions": it["mentions"], "records": len(it["records"]),
                   "sessions": sorted(it["sessions"]), "where": dict(it["where"]),
                   "first_utc": times[0] if times else None, "last_utc": times[-1] if times else None,
                   "examples": sorted(it["examples"], key=lambda e: e["timestamp_utc"] or "")}
            if it["variants"]:
                row["variants"] = [v for v, _ in it["variants"].most_common(10)]
            rows.append(row)
        rows.sort(key=lambda x: (-x["records"], -x["mentions"], x["term"].lower()))
        return rows[:top], len(rows)


def find_keywords(records) -> dict:
    texts = _texts(records)
    cats = {cid: _Hits() for cid, _, _ in _COMPILED}
    urls, ips, emails, wallets, words = _Hits(), _Hits(), _Hits(), _Hits(), _Hits()
    prompt_words = Counter()

    for r, where, text in texts:
        for cid, _, terms in _COMPILED:
            for kw, rx in terms:
                for m in rx.finditer(text):
                    cats[cid].add(kw, r, where, text, m)
        url_spans = []
        for m in URL_RE.finditer(text):
            u = m.group(0).rstrip(".,;:!?'\"")
            host = _url_ok(u)
            if host:
                urls.add(host.lower().removeprefix("www."), r, where, text, m, sub=u)
                url_spans.append(m.span())
        for m in IP_RE.finditer(text):
            if _ip_ok(m.group(0)) and not any(a <= m.start() < b for a, b in url_spans):
                ips.add(m.group(0).split(":")[0], r, where, text, m, sub=m.group(0))
        for m in EMAIL_RE.finditer(text):
            if not any(a <= m.start() < b for a, b in url_spans):
                emails.add(m.group(0).lower(), r, where, text, m)
        for kind, rx in WALLET_RES:
            for m in rx.finditer(text):
                w = m.group(0)
                # a legacy Bitcoin address mixes cases; hex hashes and plain words do not
                if kind == "Bitcoin" and w[0] in "13" and not (re.search(r"[A-Z]", w) and re.search(r"[a-z]", w)):
                    continue
                wallets.add(w, r, where, text, m, sub=kind)
        if where == "prompt":
            seen = {w.strip("'-") for w in WORD_RE.findall(text.lower())}
            for w in seen:
                if len(w) > 2 and w not in STOP and not w.isdigit():
                    prompt_words[w] += 1
    # common prompt words: only those in at least two prompts, then located like any other keyword
    common = {w for w, n in prompt_words.most_common(TOP) if n >= 2}
    if common:
        rx = re.compile(r"\b(" + "|".join(sorted(map(re.escape, common), key=len, reverse=True)) + r")\b", re.I)
        for r, where, text in texts:
            if where == "prompt":
                for m in rx.finditer(text):
                    words.add(m.group(1).lower(), r, where, text, m)

    categories = []
    for cid, label, hits in ([("urls", "URLs and domains", urls), ("ips", "IP addresses", ips)]
                             + [(cid, label, cats[cid]) for cid, label, _ in _COMPILED]
                             + [("emails", "Email addresses", emails), ("wallets", "Crypto wallet addresses", wallets),
                                ("prompt_words", "Common words in prompts", words)]):
        items, total = hits.out()
        categories.append({"id": cid, "label": label, "items": items, "distinct": total})
    return {"texts_scanned": len(texts), "categories": categories}
