"""Any AI agent's data folder: learn where its evidence is, then read it.

Hermes, Ollama and OpenClaw have dedicated parsers. Every other agent is read
here, without knowing its layout in advance:

1. Find the agent folders. A plain uploaded folder is one agent. In a UAC or
   KAPE collection, agent folders are the ones in a user's home or app-data
   directories whose name is a known agent, or whose files hold chat data.
2. Classify every file by its content, not its path: SQLite databases (by
   their header), JSON and JSON Lines, Markdown and text, prompt history, logs
   and configuration. Model weights, media, code and caches are skipped.
3. Find conversations by their shape (see generic_shapes): turns with a role
   and text, tool calls and tool results, wherever they are nested, in files
   or inside database rows and JSON cells. Deleted rows in message tables are
   recovered from SQLite free space and the write-ahead log.
4. Report the layout that was learned: which file patterns hold which
   evidence and in what format (summary.json, "generic_agents"), so an
   investigator can check what was read and what was skipped, and why.

Attribution is by turn order in the stored transcript only: an action made in
the agent's first turn after a user message is user_requested, one made after
reading a tool result is autonomous. Nothing is executed or trusted.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import sqlite3
from collections import Counter, defaultdict

from .registry import Discovery
from .ollama import clean, read_bounded, text, where
from .generic_shapes import (Turn, as_turn, dumps, find_conversations, find_time, first, is_dialogue,
                             maybe_json, path_pattern, session_meta, to_utc)
from .hermes_common import FILE_PATH_ARGS, FILE_TOOL_OPS, PROVENANCE
from ..attribution import EXTERNAL_TOOL_RE
from ..timeutil import epoch_to_iso

ADAPTER = "generic"
RESERVED_APPS = {"hermes", "ollama", "openclaw", "lmstudio", "system"}
SQLITE_MAGIC = b"SQLite format 3\x00"
MAX_TEXT = 32 * 1024 * 1024
MAX_DATABASE = 256 * 1024 * 1024
MAX_CONFIG = 1024 * 1024
MAX_ROWS = 100_000
MAX_LOG_LINES = 5_000
MAX_FILES_WALKED = 50_000
MAX_EVIDENCE_FILES = 20_000
MAX_LINE_EVENTS = 2_000
CONFIG_CONTENT = 64 * 1024
LOG_CONTENT = 4_000
SNIFF = 64 * 1024

# Folder names of agents with no dedicated parser: only the label, never how to parse.
KNOWN_AGENTS = {
    ".claude": "claude_code", "claude": "claude_desktop", ".codex": "codex", ".gemini": "gemini_cli",
    ".qwen": "qwen_code", ".continue": "continue", ".aider": "aider", ".cursor": "cursor", "cursor": "cursor",
    "jan": "jan", ".jan": "jan", "open-webui": "open_webui", ".open-webui": "open_webui", "open_webui": "open_webui",
    "goose": "goose", ".goose": "goose", "opencode": "opencode", ".opencode": "opencode", ".cline": "cline",
    "anythingllm-desktop": "anythingllm", "anythingllm": "anythingllm", "gpt4all": "gpt4all", "nomic.ai": "gpt4all",
    ".openhands": "openhands", ".openhands-state": "openhands", "openhands": "openhands", ".kiro": "kiro",
    ".windsurf": "windsurf", ".codeium": "windsurf", ".roo": "roo_code", "msty": "msty", "chatbox": "chatbox",
    "xyz.chatboxapp.app": "chatbox", ".copilot": "copilot", "github-copilot": "copilot", ".amp": "amp",
    ".letta": "letta", ".crewai": "crewai", "crewai": "crewai", ".open-interpreter": "open_interpreter",
    "open-interpreter": "open_interpreter", "open_interpreter": "open_interpreter", "librechat": "librechat",
    "sillytavern": "sillytavern", "text-generation-webui": "text_generation_webui", "autogpt": "autogpt",
    ".autogpt": "autogpt", "agent-zero": "agent_zero", "localai": "localai", ".localai": "localai",
    "privategpt": "privategpt", "koboldcpp": "koboldcpp", ".tabby": "tabby", "tabby": "tabby",
}
# Names that say nothing about which agent a folder belongs to.
GENERIC_FOLDER_NAMES = {"", "extracted", "evidence", "upload", "uploads", "collection", "tmp", "temp", "data",
                        "export", "exports", "backup", "files", "folder", "archive", "input", "agent", "agents",
                        "home", "root", "c", "d", "out", "copy", "sample", "samples", "case"}
# Home and app-data entries that are never an agent (skipped when probing collections).
NOT_AGENTS = {".cache", ".npm", ".cargo", ".rustup", ".nvm", ".pyenv", ".gradle", ".m2", ".docker", ".git",
              ".ssh", ".gnupg", ".mozilla", ".thunderbird", ".local", ".config", ".pki", ".dotnet", ".nuget",
              ".vscode", ".vscode-server", ".oh-my-zsh", ".bash_sessions", ".zsh_sessions", ".java", ".android",
              ".ipython", ".jupyter", ".conda", ".matplotlib", ".wine", ".steam", ".var", ".icons", ".themes",
              "microsoft", "packages", "temp", "google", "mozilla", "nvidia", "nvidia corporation", "pip", "npm",
              "node_modules", "crashdumps", "d3dscache", "connecteddevicesplatform", "fontconfig", "pulse",
              "dconf", "gtk-3.0", "gtk-4.0", "ibus", "gvfs-metadata", "trash", "keyrings", "comms", "programs",
              "apple", "com.apple", "caches", "virtualstore", "history", "inetcache", "fontcache", "systemd",
              "autostart", "menus", "applications", "recently-used.xbel", "user-dirs.dirs", "mime",
              # dedicated parsers own these
              ".hermes", "hermes", ".ollama", "ollama", ".openclaw", ".lmstudio", "lm studio", "lm-studio",
              "lmstudio"}
PRUNE_DIRS = {"node_modules", "site-packages", "dist-packages", "__pycache__", ".git", ".venv", "venv", ".tox",
              ".mypy_cache", ".pytest_cache", "bower_components", "cache", "code cache", "gpucache", "dawncache",
              "dawngraphitecache", "dawnwebgpucache", "grshadercache", "shadercache", "crashpad", "blob_storage",
              "service worker", "component_crx_cache", "extensions_crx_cache", "blobs", "models", "hub",
              "snapshots", "dictionaries", "logs-archive-too-old"}
SKIP_EXT = {".gguf", ".ggml", ".safetensors", ".bin", ".pt", ".pth", ".onnx", ".ckpt", ".h5", ".npy", ".npz",
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".icns", ".svg", ".bmp", ".tif", ".tiff", ".heic",
            ".mp3", ".mp4", ".wav", ".webm", ".ogg", ".m4a", ".mov", ".avi", ".flac",
            ".zip", ".gz", ".tgz", ".tar", ".7z", ".xz", ".bz2", ".zst", ".rar", ".asar",
            ".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".pyc", ".pyo", ".class", ".jar", ".o", ".a",
            ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".lock", ".map", ".ldb", ".pak", ".dat",
            ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".go", ".rs", ".java", ".c", ".h", ".cpp",
            ".css", ".scss", ".html", ".htm", ".sh", ".ps1", ".bat", ".cmd"}
SKIP_NAMES = {"license", "license.md", "license.txt", "changelog.md", "contributing.md", "code_of_conduct.md",
              "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "tsconfig.json", ".ds_store",
              "thumbs.db", "desktop.ini", "lock", "lockfile", ".gitignore", ".gitattributes", "readme.md"}
TEXT_EXT = {".md", ".markdown", ".mdc", ".txt", ".rst", ".prompt", ".org"}
CONFIG_EXT = {".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".plist"}
JSON_EXT = {".json", ".json5", ".jsonc"}
JSONL_EXT = {".jsonl", ".ndjson", ".jsonlines"}
SIDE_SUFFIXES = ("-wal", "-shm", "-journal")

EXTRA_PATH_ARGS = ("file", "notebook_path", "target_file", "absolute_path", "relative_workspace_path", "filePath",
                   "file_name", "fileName", "output_path", "input_path", "dest", "src", "cwd", "workdir")
PATCH_FILE_RE = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+)$", re.M)
PATCH_OPS = {"Add": "write", "Update": "modify", "Delete": "delete"}
EXTRA_TOOL_OPS = (("create", "write"), ("str_replace", "modify"), ("apply_patch", "modify"), ("view", "read"),
                  ("cat", "read"), ("glob", "search"), ("grep", "search"), ("ls", "list"), ("mkdir", "write"),
                  ("rm", "delete"), ("save", "write"), ("upload", "write"), ("download", "write"))

LOG_TS_RE = re.compile(r"^\[?(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\]?")
LOG_LEVEL_RE = re.compile(r"\b(TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|CRITICAL|FATAL)\b")
HISTORY_TS_RE = re.compile(r"^#\s*(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?)\s*$")
ZSH_RE = re.compile(r"^: (\d{9,11}):\d+;(.*)$")
AIDER_START_RE = re.compile(r"^# aider chat started at (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", re.M)
_MD_ROLES = (r"(user|human|you|me|prompt|assistant|ai|model|bot|agent|system|claude|chatgpt|gpt[-\w.]*|"
             r"gemini|copilot|llama|qwen|response|answer|question)")
# "## User" / "**Assistant**" alone on a line, or "User: text" / "**User:** text"
MD_HEADING_RE = re.compile(r"^(?:#{1,6}\s*|\*\*|__)\s*" + _MD_ROLES + r"\s*(?:\*\*|__)?\s*[:：]?\s*(?:\*\*|__)?\s*()$", re.I)
MD_INLINE_RE = re.compile(r"^(?:\*\*|__)?" + _MD_ROLES + r"(?:\*\*|__)?\s*[:：]\s*(?:\*\*|__)?\s*(.*)$", re.I)
HISTORY_TEXT_KEYS = ("display", "prompt", "text", "input", "command", "query", "content", "message", "cmd", "line")
SECRET_LINE_RE = re.compile(r"""^(\s*["']?)([\w.\-]+)(["']?\s*[:=]\s*)(.+?)(\s*,?\s*)$""")
MODEL_LINE_RE = re.compile(r"""(?im)["']?(\w*model\w*)["']?\s*[:=]\s*["']?([\w./:@\-]{2,120})""")
URL_RE = re.compile(r"""https?://[^\s"'<>`)\]]{3,300}""")


def key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:24]


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.casefold()).strip("_")[:40]


# -- 1. agent folders -----------------------------------------------------------------------

class Root:
    def __init__(self, path: str, app: str, named_by: str, folder: str):
        self.path, self.app, self.named_by, self.folder = path, app, named_by, folder
        self.files: dict = {}        # original path -> kind
        self.ignored: Counter = Counter()


def known_agent(name: str):
    n = name.casefold().strip()
    for cand in (n, n.lstrip("."), "." + n.lstrip(".")):
        if cand in KNOWN_AGENTS:
            return KNOWN_AGENTS[cand]
    head = re.split(r"[-_ ]", n.lstrip("."), maxsplit=1)[0]
    for cand in ("." + head, head):
        if cand in KNOWN_AGENTS and len(head) >= 4:
            return KNOWN_AGENTS[cand]
    return None


def name_root(ctx, path: str, folder: str):
    """Which agent a folder belongs to: a known name, else the folder's own name, else the upload's."""
    for name, why in ((folder, "folder name"), (ctx.agent_name or "", "upload name")):
        if not name or slug(name) in GENERIC_FOLDER_NAMES:
            continue
        app = known_agent(name) or slug(name.lstrip(".")) or None
        if app:
            if app in RESERVED_APPS:
                app += "_generic"
            return app, ("known agent folder" if known_agent(name) else why)
    return "unknown_agent", "no telling name"


def route_known(ctx) -> None:
    """A copied .ollama, .openclaw or .lmstudio folder goes to its dedicated parser, not the generic one."""
    src = ctx.source
    if getattr(src, "kind", None) != "rawdir" or getattr(src, "mode", None) != "fsroot" or src.home_dirs():
        return
    folder = os.path.basename(os.path.normpath(src.root)).casefold()
    names = set(src.listdir("/"))
    if folder == ".ollama" or ({"models", "history"} <= names) or ("models" in names and "id_ed25519.pub" in names):
        if "/" not in ctx.ollama_homes:
            ctx.ollama_homes.append("/")
    elif folder.startswith(".openclaw") or "openclaw.json" in names or "openclaw.json5" in names:
        if "/" not in ctx.openclaw_homes:
            ctx.openclaw_homes.append("/")
    elif folder in (".lmstudio", "lm-studio", "lm studio", "lmstudio") or (
            "conversations" in names and ".internal" in names):
        if "/" not in ctx.lmstudio_homes:
            ctx.lmstudio_homes.append("/")


def _claimed(path: str, claimed: list) -> bool:
    return any(path == c or path.startswith(c.rstrip("/") + "/") for c in claimed if c)


def _prune(claimed):
    def prune(odir: str, name: str) -> bool:
        child = posixpath.join(odir, name)
        return name.casefold() in PRUNE_DIRS or _claimed(child, claimed)
    return prune


def _probe(src, path: str, claimed: list) -> bool:
    """Cheap look for chat data in a folder whose name is not a known agent."""
    walked = sniffed = 0
    for f in src.walk(path, prune=_prune(claimed)):
        walked += 1
        if walked > 400 or sniffed > 40:
            break
        name = posixpath.basename(f).casefold()
        ext = posixpath.splitext(name)[1]
        if ext in SKIP_EXT or name.endswith(SIDE_SUFFIXES):
            continue
        if ext not in JSON_EXT | JSONL_EXT | {".db", ".sqlite", ".sqlite3", ""} and \
                not re.search(r"chat|conversation|session|messages|history|transcript", name):
            continue
        try:
            if not 0 < src.size(f) <= MAX_DATABASE:
                continue
            head = src.read_bytes(f, SNIFF)
        except OSError:
            continue
        sniffed += 1
        if head.startswith(SQLITE_MAGIC):
            if re.search(rb"(?i)create table[^(]{0,80}(message|chat|conversation|turn|thread)", head):
                return True
        elif b'"role"' in head and (b'"user"' in head or b'"assistant"' in head):
            return True
    return False


def _candidates(ctx, claimed: list) -> list:
    src = ctx.source
    homes = list(getattr(src, "home_dirs", lambda: [])())
    kind, mode = getattr(src, "kind", None), getattr(src, "mode", None)
    if kind == "rawdir" and mode == "fsroot" and not homes:
        return [("/", os.path.basename(os.path.normpath(src.root)))]
    if kind == "rawdir" and mode == "mapped":
        root = src.original_root
        parent = posixpath.dirname(root)
        if parent not in ("/home", "/Users") and root != "/root" and not re.match(r"^[A-Za-z]:/Users/[^/]+$", root):
            return [(root, posixpath.basename(root))]
        homes = [root]
    out = []
    for h in homes:
        bases = [(h, True)] + [(posixpath.join(h, sub), False) for sub in
                               (".config", ".local/share", "AppData/Roaming", "AppData/Local", "Library/Application Support")]
        for base, dot_only in bases:
            for n in src.listdir(base):
                p = posixpath.join(base, n)
                if (dot_only and not n.startswith(".")) or n.casefold() in NOT_AGENTS or _claimed(p, claimed):
                    continue
                if not src.isdir(p):
                    continue
                if known_agent(n) or _probe(src, p, claimed):
                    out.append((p, n))
    return out


# -- 2. classify files by content ------------------------------------------------------------

def classify(src, path: str):
    """(kind, None) for an evidence file, or (None, reason it is skipped)."""
    name = posixpath.basename(path)
    low = name.casefold()
    ext = posixpath.splitext(low)[1]
    if low in SKIP_NAMES:
        return None, "package or repository file"
    if low.endswith(SIDE_SUFFIXES):
        base = path[: path.rfind("-")]
        return ("sqlite_sidecar", None) if src.isfile(base) else (None, "SQLite side file without its database")
    if ext in SKIP_EXT:
        return None, f"{ext} file (weights, media, archive, binary or code)"
    try:
        size = src.size(path)
        if size == 0:
            return None, "empty"
        head = src.read_bytes(path, SNIFF)
    except OSError:
        return None, "unreadable"
    if head.startswith(SQLITE_MAGIC):
        return ("sqlite", None) if size <= MAX_DATABASE else (None, "database over the size limit")
    if b"\x00" in head[:8192]:
        return None, "binary"
    if size > MAX_TEXT:
        return None, "text file over the size limit"
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    in_logs = any(seg.casefold() in ("logs", "log") for seg in path.split("/")[:-1])
    if ext in JSONL_EXT:
        return "jsonl", None
    if ext in JSON_EXT or stripped[:1] in (b"{", b"["):
        lines = [l for l in stripped.split(b"\n")[:3] if l.strip()]
        if len(lines) > 1 and all(l.strip()[:1] == b"{" and l.rstrip()[-1:] == b"}" for l in lines[:2]):
            try:
                json.loads(lines[0])
                return "jsonl", None
            except ValueError:
                pass
        return "json", None
    if "history" in low and ext in ("", ".txt", ".history"):
        return "history", None
    if ext == ".log" or re.search(r"\.log(\.\d+)?$", low) or (in_logs and ext in ("", ".txt", ".out", ".err")):
        return "log", None
    if ext in CONFIG_EXT or low in (".env", "config", "settings", "credentials"):
        return "config", None
    if ext in TEXT_EXT:
        return "markdown", None
    return None, "unrecognised text file"


def discover(ctx) -> Discovery:
    if getattr(ctx, "_generic_roots", None) is not None:
        roots = ctx._generic_roots
    else:
        claimed = [c for c in ctx.claimed_roots if c]
        roots = []
        for path, folder in _candidates(ctx, claimed):
            if _claimed(path, claimed):
                continue
            app, why = name_root(ctx, path, folder)
            root = Root(path, app, why, folder)
            walked = 0
            for f in ctx.source.walk(path, prune=_prune(claimed)):
                walked += 1
                if walked > MAX_FILES_WALKED or len(root.files) >= MAX_EVIDENCE_FILES:
                    ctx.warn(f"{path}: generic agent scan stopped after {walked:,} files (limit)")
                    break
                kind, reason = classify(ctx.source, f)
                if kind:
                    root.files[f] = kind
                else:
                    root.ignored[reason] += 1
            if any(k != "sqlite_sidecar" for k in root.files.values()):
                roots.append(root)
        ctx._generic_roots = roots
    files = sorted({f for r in roots for f in r.files})
    dbs = sorted({f for r in roots for f, k in r.files.items() if k == "sqlite"})
    return Discovery(files, dbs, [r.path for r in roots])


# -- 3. read the evidence --------------------------------------------------------------------

class AgentParser:
    def __init__(self, ctx, root: Root):
        self.ctx, self.root, self.app = ctx, root, root.app
        self.records: list = []
        self.sessions: dict = {}       # sid -> session Record
        self.seq: Counter = Counter()
        self.call_names: dict = {}
        self.layout: dict = {}
        self.duplicates = 0
        self.tz = ctx.local_tz()

    # -- record helpers
    def rel(self, path: str) -> str:
        base = self.root.path.rstrip("/")
        return path[len(base) + 1:] if base and path.startswith(base + "/") else path.lstrip("/")

    def learn(self, path: str, kind: str, what: str, records: int) -> None:
        k = (path_pattern(self.rel(path)), kind, what)
        entry = self.layout.setdefault(k, {"files": 0, "records": 0, "example": self.rel(path)})
        entry["files"] += 1
        entry["records"] += records

    def emit(self, path: str, artifact_type: str, extra: dict | None = None, **fields):
        details = {"adapter": ADAPTER, "agent": self.app, "agent_root": self.root.path, **(extra or {})}
        r = self.ctx.record(self.app, artifact_type, extra=details, **where(self.ctx, path), **fields)
        self.records.append(r)
        return r

    def time(self, value, field_name=None):
        ts = to_utc(value, self.tz)
        if ts is None:
            return None, None
        naive = isinstance(value, str) and not re.search(r"(Z|[+-]\d{2}:?\d{2})\s*$", value.strip()) \
            and not re.fullmatch(r"[\d.]+", value.strip())
        origin = f"{field_name or 'stored'} field" + (f" (local time, {self.ctx.local_tz().description})" if naive else "")
        return ts, origin

    def file_time(self, path):
        t = self.ctx.source.file_times(path)
        return (epoch_to_iso(t["mtime"]), f"file modification time ({t.get('origin')})") if t.get("mtime") else (None, None)

    def session(self, path: str, sid: str, meta: dict | None = None, loc: dict | None = None, native=None):
        meta = meta or {}
        r = self.sessions.get(sid)
        title = text(self.ctx, meta.get("title"))[0] if meta.get("title") else None
        ts, origin = self.time(meta.get("time"), meta.get("time_key"))
        if r is None:
            r = self.emit(path, "session", extra={"native_session_id": native or meta.get("native_id"),
                                                  "locator": f"session:{sid}"},
                          session_id=sid, content=title, timestamp_utc=ts, timestamp_origin=origin,
                          model=meta.get("model"), **(loc or {}))
            self.sessions[sid] = r
        else:
            r.content = r.content or title
            r.model = r.model or meta.get("model")
            if r.timestamp_utc is None and ts:
                r.timestamp_utc, r.timestamp_origin = ts, origin
        return r

    def turns(self, path: str, sid: str, items: list, base_loc: dict | None = None) -> int:
        """Emit records for [(Turn, locator dict)] in stored order; returns how many."""
        times = [self.time(t.time, t.time_key) for t, _ in items]
        known = [i for i, (ts, _) in enumerate(times) if ts]
        if known:   # borrow a neighbour's time so turns without one keep their place
            for i, (ts, _) in enumerate(times):
                if ts is None:
                    j = max((k for k in known if k < i), default=None)
                    j = j if j is not None else min(k for k in known if k > i)
                    times[i] = (times[j][0], "estimated from the neighbouring turn (no time stored)")
        before = len(self.records)
        recent: list = []
        for (t, loc), (ts, origin) in zip(items, times):
            sig = (t.role, t.text) if t.text and not t.calls and not t.results else None
            if sig and any(sig == s and t.shape != shape for s, shape in recent):
                self.duplicates += 1    # the same turn logged twice (event stream and transcript)
                continue
            recent = (recent + [(sig, t.shape)])[-2:]
            self.seq[sid] += 1
            self.turn(path, sid, t, self.seq[sid], ts, origin, {**(base_loc or {}), **loc})
        session = self.sessions.get(sid)
        if session is not None and session.timestamp_utc is None and known:
            session.timestamp_utc = min(ts for ts, _ in times if ts)
            session.timestamp_origin = "first turn in the session"
        return len(self.records) - before

    def turn(self, path, sid, t: Turn, seq, ts, origin, loc: dict) -> None:
        locator = loc.pop("locator", "")
        prov = loc.pop("provenance", "intact")
        recovery = loc.pop("recovery", None)
        common = dict(session_id=sid, sequence=seq, timestamp_utc=ts, timestamp_origin=origin,
                      provenance=prov, model=t.model, **loc)
        details = {"native_message_id": t.native_id, "native_parent_id": t.parent_id, "shape": t.shape}
        if recovery:
            details["recovery"] = recovery
            if recovery.get("status") == "superseded":
                details["version"] = "superseded"
        as_results = t.role == "tool" or (t.role == "user" and t.results and not t.text)
        if not as_results and (t.text or t.thinking or t.attachments or not t.calls):
            content, cut = text(self.ctx, t.text)
            extra = dict(details, locator=f"{locator}:m")
            if t.thinking:
                extra["reasoning"] = text(self.ctx, t.thinking)[0]
            if t.attachments:
                extra["attachments"] = t.attachments
            if t.role == "user":
                extra["content_origin"] = "user_input"
            self.emit(path, "message", extra=extra, role=t.role, content=content, content_truncated=cut, **common)
        for i, c in enumerate([] if as_results else t.calls):
            args, cut = text(self.ctx, clean(self.ctx, c["args"])) if c["args"] is not None else (None, False)
            call = self.emit(path, "tool_call", extra=dict(details, call_index=i, locator=f"{locator}:c{i}"),
                             role="assistant", tool_name=c["name"], tool_call_id=c["id"], tool_args=args,
                             content_truncated=cut, **common)
            if c["id"]:
                self.call_names[(sid, c["id"])] = c["name"]
            self.file_operations(path, call, c["name"], c["args"], common, details)
        for i, res in enumerate(t.results):
            out, cut = text(self.ctx, res["output"])
            name = res["name"] or self.call_names.get((sid, res["id"]))
            self.emit(path, "tool_result", extra=dict(details, call_index=i, locator=f"{locator}:r{i}"),
                      role="tool", tool_call_id=res["id"], tool_name=name if isinstance(name, str) else None,
                      tool_result=out, content=out, content_truncated=cut,
                      tool_status="error" if res["is_error"] else None, **common)

    def file_operations(self, path, call, name, args, common, details) -> None:
        data = maybe_json(args)
        paths = []
        if isinstance(data, dict):
            for k in FILE_PATH_ARGS + EXTRA_PATH_ARGS:
                v = data.get(k)
                if isinstance(v, str) and 0 < len(v) <= 1024 and "\n" not in v and k not in ("cwd", "workdir"):
                    paths.append((v, None))
        for s in _strings(data):
            if "*** " in s:
                paths += [(p.strip(), PATCH_OPS[op]) for op, p in PATCH_FILE_RE.findall(s)]
        low = (name or "").casefold()
        default = next((o for k, o in FILE_TOOL_OPS + EXTRA_TOOL_OPS if k in low), "access")
        for i, (p, op) in enumerate(paths[:20]):
            times = self.ctx.source.bodyfile().get(p)
            extra = dict(details, path=p, operation=op or default, locator=f"{call.extra.get('locator')}:f{i}")
            if times:
                extra["file_times"] = {k: epoch_to_iso(times[k]) for k in ("atime", "mtime", "ctime", "crtime") if times.get(k)}
            self.emit(path, "file_operation", extra=extra, tool_name=name, tool_call_id=call.tool_call_id,
                      content=p, **{k: v for k, v in common.items() if k != "model"})

    # -- conversations found in a JSON value (a file, a JSONL line or a database cell)
    def conversations(self, path, value, scope: str, loc: dict, outer_meta: dict | None = None) -> tuple:
        count = shapes = 0
        found = find_conversations(value)
        for conv in found:
            meta = session_meta(conv.meta)
            if outer_meta:
                meta = {k: meta.get(k) or outer_meta.get(k) for k in set(meta) | set(outer_meta)}
            groups: dict = {}
            sessions_in_turns = {t.session for t, _ in conv.turns if t.session}
            for t, k in conv.turns:
                native = meta.get("native_id") or (t.session if len(sessions_in_turns) > 1 else None) \
                    or (next(iter(sessions_in_turns)) if len(sessions_in_turns) == 1 else None)
                groups.setdefault(native, []).append((t, {**loc, "locator": f"{loc.get('locator', '')}{conv.json_path}[{k}]"}))
            for native, items in groups.items():
                sid = key(scope + "\0" + (native or conv.json_path))
                self.session(path, sid, meta if native == meta.get("native_id") or len(groups) == 1 else {},
                             {k: v for k, v in loc.items() if k in ("sqlite_table", "sqlite_rowid", "source_offset")},
                             native=native)
                count += self.turns(path, sid, items)
            shapes += 1
        return count, shapes, found

    # -- file readers
    def json_file(self, path):
        raw = read_bounded(self.ctx, path, MAX_TEXT)
        try:
            data = json.loads(raw.decode("utf-8-sig", errors="replace"))
        except (ValueError, RecursionError):
            if posixpath.splitext(path)[1].casefold() in JSON_EXT:
                self.ctx.warn(f"{path}: not valid JSON; inventoried only")
            return self.text_fallback(path, raw)
        n, convs, found = self.conversations(path, data, self.root.path, {"locator": ""})
        if found:
            shape = Counter(t.shape for c in found for t, _ in c.turns).most_common(1)[0][0]
            return self.learn(path, "conversations", f"JSON, {convs} conversation(s), turns as {shape}", n)
        entries = history_entries(data) if "history" in path.casefold() else None
        if entries:
            return self.learn(path, "prompt_history", "JSON prompt history", self.history_records(path, entries))
        self.config(path, raw.decode("utf-8", errors="replace"), "JSON")

    def jsonl_file(self, path):
        raw = read_bounded(self.ctx, path, MAX_TEXT)
        rows, bad, offset = [], 0, 0
        for n, line in enumerate(raw.splitlines(keepends=True)):
            if n >= MAX_ROWS:
                self.ctx.warn(f"{path}: JSONL row limit reached")
                break
            s = line.strip()
            if s:
                try:
                    rows.append((offset, json.loads(s.decode("utf-8-sig", errors="replace"))))
                except (ValueError, RecursionError):
                    bad += 1
            offset += len(line)
        if bad:
            self.ctx.warn(f"{path}: {bad} JSONL line(s) unreadable or cut off")
        parsed = [(off, obj, as_turn(obj)) for off, obj in rows if isinstance(obj, dict)]
        turns = [(off, obj, t) for off, obj, t in parsed if t is not None]
        if turns and is_dialogue(t for _, _, t in turns):
            file_meta, metas = {}, {}
            for off, obj, t in parsed:
                if t is None and (m := line_meta(obj)):
                    native = m.get("native_id") or first(obj, ("sessionId", "session_id"), str)[0]
                    if native:
                        metas.setdefault(native, {}).update({k: v for k, v in m.items() if v})
                    for k, v in m.items():
                        if v:
                            file_meta.setdefault(k, v)
            default_native = file_meta.get("native_id")
            groups: dict = {}
            for off, obj, t in turns:
                groups.setdefault(t.session or default_native, []).append((t, {"source_offset": off, "locator": f"@{off}"}))
            sids = {}
            for native, items in groups.items():
                sid = key(self.root.path + "\0" + native) if native else key(path)
                sids[native] = sid
                meta = metas.get(native) or (file_meta if len(groups) == 1 else {})
                self.session(path, sid, meta, native=native)
                self.turns(path, sid, items)
            events = 0
            for off, obj, t in parsed:
                if t is not None or events >= MAX_LINE_EVENTS:
                    continue
                native = first(obj, ("sessionId", "session_id"), str)[0] or default_native
                sid = sids.get(native) or next(iter(sids.values()))
                events += self.event(path, obj, off, sid)
            shape = Counter(t.shape for _, _, t in turns).most_common(1)[0][0]
            return self.learn(path, "conversations", f"JSON Lines transcript, one event per line, turns as {shape}",
                              sum(len(g) for g in groups.values()) + events)
        if "history" in posixpath.basename(path).casefold() and rows and all(
                isinstance(o, str) or (isinstance(o, dict) and first(o, HISTORY_TEXT_KEYS)[0]) for _, o in rows[:20]):
            entries = [(o, off) for off, o in rows]
            return self.learn(path, "prompt_history", "JSON Lines prompt history", self.history_records(path, entries))
        total = convs = 0
        for off, obj in rows:
            n, c, _ = self.conversations(path, obj, self.root.path, {"source_offset": off, "locator": f"@{off}"})
            total, convs = total + n, convs + c
        if convs:
            return self.learn(path, "conversations", f"JSON Lines, one conversation per line ({convs})", total)
        events = sum(self.event(path, obj, off, None) for off, obj in rows[:MAX_LOG_LINES] if isinstance(obj, dict))
        self.learn(path, "log_events", "JSON Lines event log", events)

    def event(self, path, obj, offset, sid) -> int:
        ts_raw, ts_key = find_time(obj)
        ts, origin = self.time(ts_raw, ts_key)
        if ts is None and isinstance(obj.get("payload"), dict):
            ts, origin = self.time(*find_time(obj["payload"]))
        content, cut = text(self.ctx, clean(self.ctx, obj))
        if content and len(content) > LOG_CONTENT:
            content, cut = content[:LOG_CONTENT], True
        typ = obj.get("type") if isinstance(obj.get("type"), str) else None
        self.emit(path, "log_event", extra={"event_type": typ, "locator": f"@{offset}"}, session_id=sid,
                  source_offset=offset, timestamp_utc=ts, timestamp_origin=origin, content=content, content_truncated=cut)
        return 1

    def history_records(self, path, entries) -> int:
        n = 0
        for value, loc in entries:
            if isinstance(value, dict):
                s = first(value, HISTORY_TEXT_KEYS)[0]
                ts, origin = self.time(*find_time(value))
                project = first(value, ("project", "cwd", "workspace", "directory"))[0]
            else:
                s, ts, origin, project = value, None, None, None
            if not isinstance(s, str) or not s.strip():
                continue
            content, cut = text(self.ctx, s)
            extra = {"locator": f"h{loc}"}
            if project:
                extra["project"] = project
            self.emit(path, "prompt_history", extra=extra, content=content, content_truncated=cut,
                      timestamp_utc=ts, timestamp_origin=origin, sequence=n,
                      source_offset=loc if isinstance(loc, int) else None)
            n += 1
        return n

    def history_file(self, path):
        data = read_bounded(self.ctx, path, MAX_TEXT).decode("utf-8", errors="replace")
        entries, ts, offset, aider = [], None, 0, False
        for line in data.splitlines(keepends=True):
            s = line.rstrip("\r\n")
            start, offset = offset, offset + len(line.encode("utf-8"))
            if not s.strip():
                continue
            if (m := HISTORY_TS_RE.match(s)):
                ts, aider = m.group(1), True
                continue
            if (m := ZSH_RE.match(s)):
                entries.append(({"text": m.group(2), "timestamp": int(m.group(1))}, start))
                continue
            if aider and s.startswith("+"):
                if entries and entries[-1][0].get("_ts_block") == ts and entries[-1][0].get("_aider"):
                    entries[-1][0]["text"] += "\n" + s[1:]
                else:
                    entries.append(({"text": s[1:], "timestamp": ts, "_ts_block": ts, "_aider": True}, start))
                continue
            entries.append(({"text": s, "timestamp": ts} if ts else {"text": s}, start))
        n = self.history_records(path, [({k: v for k, v in e.items() if not k.startswith("_")}, o) for e, o in entries])
        self.learn(path, "prompt_history", "line-per-prompt history", n)

    def markdown_file(self, path):
        raw = read_bounded(self.ctx, path, MAX_TEXT).decode("utf-8", errors="replace")
        sessions = md_transcripts(raw)
        if sessions:
            n = 0
            for i, (started, items) in enumerate(sessions):
                sid = key(path + f"\0md{i}")
                self.session(path, sid, {"time": started, "time_key": "chat started"})
                n += self.turns(path, sid, [(t, {"locator": f"md{i}:{j}"}) for j, t in enumerate(items)])
            return self.learn(path, "conversations", "Markdown chat transcript", n)
        self.memory(path, raw)

    def memory(self, path, raw):
        low = posixpath.basename(path).casefold()
        kind = ("memory" if re.search(r"memor|persona|soul|profile|user|identity|facts", low) else
                "instructions" if re.search(r"agent|claude|gemini|rule|instruction|system|prompt|guideline|skill|mode", low) else
                "plan" if re.search(r"todo|plan|task|checklist", low) else "document")
        content, cut = text(self.ctx, raw)
        ts, origin = self.file_time(path)
        self.emit(path, "memory", extra={"kind": kind, "file_name": posixpath.basename(path), "locator": "doc"},
                  content=content, content_truncated=cut, timestamp_utc=ts, timestamp_origin=origin)
        self.learn(path, "memory", f"text document ({kind})", 1)

    def log_file(self, path):
        data = read_bounded(self.ctx, path, MAX_TEXT).decode("utf-8", errors="replace")
        n = offset = 0
        current = None
        lines = data.splitlines(keepends=True)
        for line in lines:
            start, offset = offset, offset + len(line.encode("utf-8"))
            s = line.rstrip("\r\n")
            if not s.strip():
                continue
            obj = maybe_json(s) if s.lstrip().startswith("{") else None
            if isinstance(obj, dict):
                ts, origin = self.time(*find_time(obj))
                msg = first(obj, ("msg", "message", "event", "text"))[0] or dumps(obj)
                level = first(obj, ("level", "severity", "levelname"))[0]
            else:
                m = LOG_TS_RE.match(s.lstrip())
                if not m and current is not None and len(current.content or "") < LOG_CONTENT:
                    current.content = (current.content or "") + "\n" + text(self.ctx, s)[0]   # continuation line
                    continue
                ts, origin = self.time(m.group(1), "log line") if m else (None, None)
                msg = s
                lv = LOG_LEVEL_RE.search(s[:80])
                level = lv.group(1) if lv else None
            if n >= MAX_LOG_LINES:
                self.ctx.warn(f"{path}: only the first {MAX_LOG_LINES:,} log lines were read")
                break
            content, cut = text(self.ctx, msg)
            if content and len(content) > LOG_CONTENT:
                content, cut = content[:LOG_CONTENT], True
            current = self.emit(path, "log_event", extra={"level": level, "locator": f"@{start}"}, source_offset=start,
                                timestamp_utc=ts, timestamp_origin=origin, content=content, content_truncated=cut)
            n += 1
        self.learn(path, "log_events", "text log, one event per line", n)

    def config(self, path, raw: str | None = None, fmt: str | None = None):
        if raw is None:
            raw = read_bounded(self.ctx, path, MAX_TEXT)[:MAX_CONFIG].decode("utf-8", errors="replace")
        redacted = redact_config(self.ctx, raw[:MAX_CONFIG])
        models = sorted({v for k, v in MODEL_LINE_RE.findall(raw[:MAX_CONFIG]) if not re.fullmatch(r"\d+|true|false|null", v, re.I)})[:20]
        endpoints = sorted(set(URL_RE.findall(raw[:MAX_CONFIG])))[:20]
        ts, origin = self.file_time(path)
        content = redacted[:CONFIG_CONTENT]
        self.emit(path, "config", extra={"kind": "config_file", "format": fmt or posixpath.splitext(path)[1].lstrip(".") or "text",
                                         "models": models, "endpoints": [self.ctx.redactor.text(e) for e in endpoints],
                                         "locator": "config"},
                  content=content, content_truncated=len(redacted) > CONFIG_CONTENT, timestamp_utc=ts, timestamp_origin=origin)
        self.learn(path, "config", f"{fmt or 'configuration'} settings", 1)

    def text_fallback(self, path, raw: bytes):
        s = raw.decode("utf-8", errors="replace")
        if posixpath.splitext(path)[1].casefold() in JSON_EXT:
            return self.config(path, s, "JSON (unparsed)")
        return self.memory(path, s)

    # -- SQLite
    def sqlite_file(self, path):
        work = self.ctx.subdir("generic", key(path))
        copy = os.path.join(work, "db.sqlite")
        for suffix in ("", "-wal", "-shm", "-journal"):
            if os.path.lexists(copy + suffix):
                os.unlink(copy + suffix)
        db_bytes = read_bounded(self.ctx, path, MAX_DATABASE)
        with open(copy, "wb") as fh:
            fh.write(db_bytes)
        wal_bytes = None
        if self.ctx.source.isfile(path + "-wal"):
            wal_bytes = read_bounded(self.ctx, path + "-wal", MAX_DATABASE)
            with open(copy + "-wal", "wb") as fh:
                fh.write(wal_bytes)
        if self.ctx.source.isfile(path + "-journal"):
            self.ctx.warn(f"{path}: rollback journal inventoried; replay unsupported")
        conn = sqlite3.connect(copy)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema=OFF")
            budget = [0]

            def progress():
                budget[0] += 1
                return int(budget[0] > 2_000_000)
            conn.set_progress_handler(progress, 1000)
            master = conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table'").fetchall()
            virtual = [n for n, sql in master if (sql or "").upper().startswith("CREATE VIRTUAL")]
            tables = [n for n, _ in master if not n.startswith("sqlite_") and n not in virtual
                      and not any(n.startswith(v + "_") for v in virtual)]
            message_tables = []
            for table in tables:
                try:
                    kind = self.table(path, conn, table)
                except sqlite3.DatabaseError as exc:
                    self.ctx.warn(f"{path}: table {table} unreadable ({exc})")
                    continue
                if kind == "messages":
                    message_tables.append(table)
            if self.ctx.recover and message_tables:
                self.recover(path, conn, db_bytes, wal_bytes, message_tables)
        finally:
            conn.close()

    def rows(self, conn, table):
        try:
            cur = conn.execute(f'SELECT rowid AS "_rowid_", * FROM "{table}" LIMIT {MAX_ROWS + 1}')
        except sqlite3.DatabaseError:
            cur = conn.execute(f'SELECT * FROM "{table}" LIMIT {MAX_ROWS + 1}')
        for i, row in enumerate(cur):
            if i >= MAX_ROWS:
                self.ctx.warn(f"{table}: row limit reached")
                break
            d = {k: maybe_json(row[k]) for k in row.keys()}
            yield d.pop("_rowid_", None), d

    def table(self, path, conn, table) -> str | None:
        rows = list(self.rows(conn, table))
        turns = [(rowid, d, as_turn(d)) for rowid, d in rows]
        hits = [(rowid, d, t) for rowid, d, t in turns if t is not None]
        cols = [c[1] for c in conn.execute(f'PRAGMA table_info("{table}")')]
        if hits and is_dialogue(t for _, _, t in hits) and len(hits) * 3 >= len(rows):
            groups: dict = {}
            for rowid, d, t in hits:
                groups.setdefault(t.session, []).append(
                    (t, {"sqlite_table": table, "sqlite_rowid": rowid, "locator": f"{table}:{rowid}"}))
            n = 0
            for native, items in groups.items():
                sid = key(path + "\0" + (native or table))
                self.session(path, sid, {}, {"sqlite_table": table}, native=native)
                n += self.turns(path, sid, items)
            sample = hits[0][2]
            self.learn(path, "conversations", f"SQLite table {table}: one turn per row "
                       f"(columns {', '.join(cols[:12])}{'…' if len(cols) > 12 else ''}; turns as {sample.shape})", n)
            return "messages"
        n = convs = 0
        for rowid, d in rows:
            meta = session_meta(d)
            c, k, _ = self.conversations(path, d, path + "\0" + table,
                                         {"sqlite_table": table, "sqlite_rowid": rowid, "locator": f"{table}:{rowid}"},
                                         outer_meta=meta)
            n, convs = n + c, convs + k
        if convs:
            self.learn(path, "conversations", f"SQLite table {table}: conversations stored as JSON in a row "
                       f"({convs} found)", n)
            return "conversations"
        idcol = next((c for c in ("id", "uuid", "session_id", "conversation_id", "chat_id", "thread_id") if c in cols), None)
        if re.search(r"session|conversation|chat|thread|topic", table, re.I) and idcol and \
                any(c in cols for c in ("title", "name", "summary", "created_at", "createdAt", "started_at", "timestamp")):
            for rowid, d in rows:
                native = d.get(idcol)
                if native is None:
                    continue
                self.session(path, key(path + "\0" + str(native)), session_meta(d),
                             {"sqlite_table": table, "sqlite_rowid": rowid}, native=str(native))
            self.learn(path, "sessions", f"SQLite table {table}: session list", len(rows))
            return "sessions"
        self.root.ignored[f"SQLite table without conversation data ({table})"] += 1
        return None

    def recover(self, path, conn, db_bytes, wal_bytes, tables):
        from ..sqlite.recover import recover

        def valid(values):
            return as_turn({k: maybe_json(v) for k, v in values.items()}) is not None
        specs = {}
        for t in tables:
            ncols = len(conn.execute(f'PRAGMA table_info("{t}")').fetchall())
            specs[t] = (max(2, ncols // 2), valid)
        try:
            versions, stats = recover(db_bytes, wal_bytes, conn, specs)
        except Exception as exc:  # recovery must never stop the intact parse
            self.ctx.warn(f"{path}: deleted-row recovery failed: {exc}")
            return
        n = 0
        for v in versions:
            t = as_turn({k: maybe_json(val) for k, val in v.values.items()})
            if t is None:
                continue
            sid = key(path + "\0" + (t.session or v.table))
            self.session(path, sid, {}, {"sqlite_table": v.table}, native=t.session)
            loc = {"sqlite_table": v.table, "sqlite_rowid": v.rowid, "sqlite_page": v.pgno, "wal_frame": v.wal_frame,
                   "wal_salt_generation": v.wal_generation, "source_offset": v.file_offset,
                   "provenance": PROVENANCE[v.source], "locator": f"{v.table}:{v.rowid}:{v.source}:{v.file_offset}",
                   "recovery": {"status": v.status, "where": v.where(), "complete": v.complete, "notes": v.notes}}
            ts, origin = self.time(t.time, t.time_key)
            before = len(self.records)
            self.turn(path, sid, t, None, ts, origin, loc)
            for r in self.records[before:]:
                r.content_truncated = r.content_truncated or not v.complete
            n += len(self.records) - before
        if n:
            self.learn(path, "recovered", f"deleted or changed rows recovered from {', '.join(tables)}", n)

    def parse(self) -> None:
        readers = {"sqlite": self.sqlite_file, "json": self.json_file, "jsonl": self.jsonl_file,
                   "history": self.history_file, "markdown": self.markdown_file, "log": self.log_file,
                   "config": lambda p: self.config(p)}
        for path, kind in sorted(self.root.files.items()):
            reader = readers.get(kind)
            if reader is None:
                continue
            try:
                reader(path)
            except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, RecursionError) as exc:
                self.ctx.warn(f"{path}: {self.app} evidence not read ({type(exc).__name__}: {exc})")

    def summary(self) -> dict:
        counts = Counter(r.artifact_type for r in self.records)
        evidence = [{"pattern": pat, "evidence": kind, "how": what, **v}
                    for (pat, kind, what), v in sorted(self.layout.items(), key=lambda kv: (-kv[1]["records"], kv[0]))]
        return {"root": self.root.path, "app": self.app, "named_by": self.root.named_by, "folder": self.root.folder,
                "records": len(self.records), "sessions": counts.get("session", 0),
                "messages": counts.get("message", 0), "tool_calls": counts.get("tool_call", 0),
                "files_read": len([f for f, k in self.root.files.items() if k != "sqlite_sidecar"]),
                "duplicate_turns_merged": self.duplicates,
                "learned_layout": evidence, "skipped": dict(self.root.ignored.most_common())}


# -- format helpers -----------------------------------------------------------------------

def _strings(value, depth=0):
    """String values of tool arguments, a few levels deep (patches hide inside command lists)."""
    if isinstance(value, str):
        yield value
    elif depth < 3 and isinstance(value, dict):
        for v in value.values():
            yield from _strings(v, depth + 1)
    elif depth < 3 and isinstance(value, list):
        for v in value[:50]:
            yield from _strings(v, depth + 1)


def line_meta(obj: dict) -> dict | None:
    typ = obj.get("type") if isinstance(obj.get("type"), str) else ""
    if not re.search(r"session|summary|title|meta|header|conversation|thread|init", typ, re.I):
        return None
    inner = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
    m = session_meta(inner)
    if typ.casefold() == "summary" and isinstance(obj.get("summary"), str):
        m["title"] = obj["summary"]
        m["native_id"] = None
    return m


def history_entries(value):
    if isinstance(value, dict):
        for v in value.values():
            if isinstance(v, list):
                value = v
                break
    if not isinstance(value, list) or not value:
        return None
    entries = [(v, i) for i, v in enumerate(value) if isinstance(v, str) or (isinstance(v, dict) and first(v, HISTORY_TEXT_KEYS)[0])]
    return entries if len(entries) * 2 >= len(value) else None


def md_transcripts(raw: str) -> list:
    """Chat transcripts saved as Markdown: aider's '#### prompt' files or 'User:'/'Assistant:' sections."""
    out = []
    if AIDER_START_RE.search(raw):
        for block in re.split(r"(?m)^(?=# aider chat started at )", raw):
            m = AIDER_START_RE.match(block)
            if not m:
                continue
            turns, role, buf = [], None, []

            def flush():
                body = "\n".join(buf).strip()
                if role and body:
                    turns.append(Turn(role=role, text=body, shape="aider transcript"))
            for line in block.splitlines()[1:]:
                is_user = line.startswith("#### ")
                r = "user" if is_user else "assistant"
                if r != role:
                    flush()
                    role, buf = r, []
                buf.append(line[5:] if is_user else line)
            flush()
            if is_dialogue(turns) and any(t.role == "user" for t in turns):
                out.append((m.group(1), turns))
        return out
    turns, role, buf, switches = [], None, [], 0
    roles = {"user": "user", "human": "user", "you": "user", "me": "user", "prompt": "user", "question": "user",
             "system": "system"}
    for line in raw.splitlines():
        m = (MD_HEADING_RE.match(line) or MD_INLINE_RE.match(line)) if len(line) < 400 else None
        if m:
            if role and "\n".join(buf).strip():
                turns.append(Turn(role=role, text="\n".join(buf).strip(), shape="Markdown role headings"))
            new = roles.get(m.group(1).casefold(), "assistant")
            switches += new != role
            role, buf = new, [m.group(2)] if m.group(2) else []
        elif role:
            buf.append(line)
    if role and "\n".join(buf).strip():
        turns.append(Turn(role=role, text="\n".join(buf).strip(), shape="Markdown role headings"))
    if switches >= 3 and {"user", "assistant"} <= {t.role for t in turns}:
        out.append((None, turns))
    return out


def redact_config(ctx, raw: str) -> str:
    lines = []
    for line in raw.splitlines():
        m = SECRET_LINE_RE.match(line)
        if m:
            value = m.group(4)
            quoted = value[:1] in "\"'" and value[-1:] == value[:1] and len(value) > 1
            red = ctx.redactor.value_for_key(m.group(2), value[1:-1] if quoted else value)
            if quoted:
                red = value[0] + red + value[0]
            line = m.group(1) + m.group(2) + m.group(3) + red + m.group(5)
        lines.append(ctx.redactor.text(line))
    return "\n".join(lines)


# -- adapter interface --------------------------------------------------------------------

def collect(ctx) -> list:
    discover(ctx)
    ctx.summary["generic_agents"] = []
    records = []
    for root in ctx._generic_roots:
        parser = AgentParser(ctx, root)
        parser.parse()
        if not any(r.artifact_type in ("message", "tool_call", "prompt_history", "memory") for r in parser.records):
            ctx.warn(f"{root.path}: read as an unrecognised agent folder ({root.app}), but no conversations, "
                     f"prompts or memories were found in it")
        records += parser.records
        ctx.summary["generic_agents"].append(parser.summary())
    return records


ORDER = {"message": 0, "tool_call": 1, "file_operation": 2, "tool_result": 3}


def link_records(records: list) -> dict:
    """Attribution by turn order inside one stored transcript (intact records only)."""
    stats = Counter()
    by_sid = defaultdict(list)
    for r in records:
        if r.extra.get("adapter") == ADAPTER and r.session_id and r.artifact_type in ORDER:
            if r.provenance == "intact":
                by_sid[r.session_id].append(r)
            elif r.artifact_type in ("tool_call", "tool_result"):
                r.attribution = "unattributed"
    for items in by_sid.values():
        items.sort(key=lambda r: (r.sequence is None, r.sequence or 0, ORDER[r.artifact_type], r.extra.get("call_index", 0)))
        instr, last, calls = None, None, {}
        for r in items:
            kind = r.artifact_type
            if kind == "message":
                if r.role == "user" and (r.content or "").strip():
                    instr, last = r, None
                continue
            if kind == "tool_call":
                r.extra["attribution_method"] = "turn order in the stored transcript"
                if instr is None:
                    r.attribution = "unattributed"
                else:
                    r.originating_instruction_id = instr.record_id
                    r.originating_instruction_text = (instr.content or "")[:500]
                    r.attribution_basis = "db_link"
                    if last is None:
                        r.attribution = "user_requested"
                    else:
                        r.attribution = "autonomous"
                        r.proximate_trigger_id = last.record_id
                        r.trigger_is_external_content = bool(EXTERNAL_TOOL_RE.search(last.tool_name or ""))
                if r.tool_call_id:
                    calls[r.tool_call_id] = r
                stats[f"tool_calls_{r.attribution}"] += 1
                continue
            call = calls.get(r.tool_call_id) if r.tool_call_id else None
            if call is not None:
                for f in ("attribution", "attribution_basis", "originating_instruction_id", "originating_instruction_text"):
                    setattr(r, f, getattr(call, f))
                if kind == "tool_result":
                    r.proximate_trigger_id = call.record_id
                    r.extra["tool_link_status"] = "native_id_link"
                    stats["results_linked_to_calls"] += 1
                else:
                    r.proximate_trigger_id = call.proximate_trigger_id
                    r.trigger_is_external_content = call.trigger_is_external_content
                    r.corroborated_by.append(call.record_id)
            elif kind == "tool_result":
                r.attribution = "unattributed"
                r.extra["tool_link_status"] = "unresolved"
            if kind == "tool_result":
                last = r
    stats["policy"] = "turn_order_within_one_stored_transcript"
    return dict(stats)
