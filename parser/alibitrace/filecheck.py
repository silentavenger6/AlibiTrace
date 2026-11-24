"""Check the files an agent's tool calls touched against the collected file system.

Three things happen here, all on records alone plus the UAC bodyfile (path, size and
MAC(B) times of every file present at collection, no contents):

1. Every file_operation gets an explicit ``extra.on_disk`` status: ``present``,
   ``not_found`` or ``not_checked`` (with ``extra.on_disk_reason``), so "not found" is
   never confused with "no bodyfile in this collection".
2. Paths are resolved before the lookup: ``~``, ``$HOME`` and relative paths (against
   the session's recorded working directory, or a ``cd`` earlier in the same command).
3. Shell and code tool calls (terminal, execute_code ...) get file_operation records
   too, from two independent methods:
     - command parsing: redirections, touch/cp/mv/tee/sed -i/rm/mkdir..., Python
       open()/Path.write_text()/shutil/os calls, subprocess shell strings;
     - the time window: files the bodyfile shows created or modified between the call
       and its result.
   Both are labelled candidates (``extra.detection``); a path found by both is the
   strongest. Neither proves who changed a file: anything else running in the same
   seconds also falls inside the window.
4. Each file record gets ``extra.disk_verdict``: confirmed, exists, changed_later (with
   ``changed_later_by`` when a later recorded action explains it), not_changed, missing,
   deleted, still_present, group or not_checked. Writes with known content also carry
   ``expected_size`` so the UI can compare it with the size on disk.
"""

from __future__ import annotations

import ast
import bisect
import json
import posixpath
import re
import shlex
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

from .schema import Record
from .timeutil import epoch_to_iso

SHELL_TOOLS = ("terminal", "shell", "bash", "run_command", "run_shell", "exec", "execute_command",
               "process", "command")
CODE_TOOLS = ("execute_code", "python", "run_python", "code_interpreter", "run_code")
SHELL_ARG_KEYS = ("command", "cmd", "script", "commands")
CODE_ARG_KEYS = ("code", "source", "python")
CWD_ARG_KEYS = ("workdir", "cwd", "working_directory", "directory")

WINDOW_BEFORE_S = 1      # bodyfile times are whole seconds
WINDOW_AFTER_S = 2       # the result is stored a moment after the command finishes
MAX_WINDOW_S = 900       # longer windows are capped (and noted) to keep the match meaningful
MAX_WINDOW_ENTRIES = 10  # time-window hits per call are merged into directories down to this many
MAX_RECORDS_PER_CALL = 40

NOISE_PREFIXES = ("/proc/", "/sys/", "/dev/", "/run/", "/tmp/", "/var/tmp/", "/var/cache/", "/var/lib/",
                  "/var/log/", "/snap/", "/var/snap/", "/var/spool/")
NOISE_PARTS = ("/.cache/", "/__pycache__/", "/.npm/_logs/", "/.npm/_cacache/", "/.npm/_update-notifier-last-checked", "/node_modules/.cache/",
               "/snap/firefox/", "/.mozilla/", "/.config/google-chrome/", "/.config/chromium/",
               "/.local/share/recently-used.xbel", "/.local/state/wireplumber/", "/.config/pulse/",
               "/.local/share/gvfs-metadata/", "/.local/share/tracker/")
# The agent's own bookkeeping changes during every call; user-relevant files in its home
# (.env, config.yaml, memories, skills) are kept.
AGENT_STATE_RE = re.compile(
    r"/\.(?:hermes|openclaw)(?:/profiles/[^/]+)?/(?:state\.db(?:-wal|-shm|-journal)?|logs/|sessions/|cache/|state/|"
    r"cron/ticker|gateway_state\.json|gateway\.lock|\.hermes_history|\.skills_prompt_snapshot\.json|"
    r"[^/]*\.lock$|auth\.json$)")
CONTENT_ARG_KEYS = ("content", "contents", "text", "data", "body", "file_text")
READ_OPS = ("read", "list", "search", "access")
WRITE_OPS = ("write", "append", "create", "modify", "copy", "move", "mkdir", "changed")
SKIP_TARGETS = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty")


# ---------------------------------------------------------------- paths
def home_of(path: Optional[str]) -> Optional[str]:
    """The user home that holds an agent's data file, e.g. /home/keng/.hermes/state.db -> /home/keng."""
    if not path:
        return None
    m = re.match(r"^(/home/[^/]+|/root)(?:/|$)", path.replace("\\", "/"))
    return m.group(1) if m else None


def resolve(raw: str, home: Optional[str], cwd: Optional[str]) -> tuple[Optional[str], str]:
    """(absolute path or None, how it was resolved)."""
    p = raw.strip().strip("'\"")
    if not p:
        return None, "empty"
    if any(c in p for c in "*?[") or re.search(r"\$(?!HOME\b|\{HOME\})", p) or "`" in p or "$(" in p:
        return None, "contains a shell variable or pattern"
    p = p.replace("${HOME}", "~").replace("$HOME", "~")
    if p == "~" or p.startswith("~/"):
        if not home:
            return None, "home directory unknown"
        return posixpath.normpath(home + p[1:]), "expanded ~"
    if p.startswith("~"):
        return None, "another user's ~ is not expanded"
    if p.startswith("/"):
        return posixpath.normpath(p), "absolute"
    base = cwd
    if base and (base == "~" or base.startswith("~/")):
        base = (home + base[1:]) if home else None
    if base and base.startswith("/"):
        return posixpath.normpath(posixpath.join(base, p)), "relative to the working directory"
    return None, "relative path and the working directory is unknown"


def is_noise(path: str) -> bool:
    if path.startswith(NOISE_PREFIXES):
        return True
    if any(part in path + "/" for part in NOISE_PARTS):
        return True
    return bool(AGENT_STATE_RE.search(path))


# ---------------------------------------------------------------- shell parsing
_REDIR = {">", ">>", "&>", "&>>", ">|"}
_SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", ";;", "|&"}
_WRAPPERS = {"sudo", "nohup", "time", "command", "builtin", "exec", "nice", "stdbuf", "timeout", "doas"}


def _tokens(cmd: str) -> Optional[list]:
    lex = shlex.shlex(cmd.replace("\r", "").replace("\n", " ; "), posix=True, punctuation_chars="();<>|&")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:
        return None


def _options_and_args(args: list) -> tuple[list, list]:
    opts, rest, done = [], [], False
    for a in args:
        if not done and a == "--":
            done = True
        elif not done and a.startswith("-") and a != "-":
            opts.append(a)
        else:
            rest.append(a)
    return opts, rest


def parse_shell(cmd: str, depth: int = 0) -> list:
    """[(raw_path, operation, cwd_change_or_None)] in command order; cd is returned as ('', 'cd', dir)."""
    toks = _tokens(cmd)
    if toks is None:  # unbalanced quotes: redirections only, by regex
        return [(m.group(2), "append" if m.group(1).endswith(">>") else "write", None)
                for m in re.finditer(r"(?<![<&0-9])(>>?)\s*([^\s;&|<>()]+)", cmd)
                if not m.group(2).startswith("&")]
    out, words = [], []

    def flush():
        if words:
            out.extend(_command_ops(words, depth))
            words.clear()

    i = 0
    while i < len(toks):
        t = toks[i]
        if t in _SEPARATORS:
            flush()
        elif t in _REDIR or t == "<":
            if words and words[-1].isdigit():
                words.pop()  # "2>" -> fd number is not an argument
            target = toks[i + 1] if i + 1 < len(toks) else ""
            if t != "<" and target and not target.startswith("&") and target not in SKIP_TARGETS \
                    and target not in _SEPARATORS:
                out.append((target, "append" if t.endswith(">>") else "write", None))
            i += 1
        elif t in (">&", "<&", "<<", "<<<"):
            if words and words[-1].isdigit():
                words.pop()
            i += 1  # skip the fd / heredoc word
        else:
            words.append(t)
        i += 1
    flush()
    return out


def _command_ops(words: list, depth: int) -> list:
    while words and ("=" in words[0] and not words[0].startswith("=") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0])):
        words = words[1:]  # VAR=value prefixes
    while words and (words[0] in _WRAPPERS or words[0] == "env"):
        words = words[1:]
        while words and (words[0].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0])
                         or words[0].replace(".", "").isdigit()):
            words = words[1:]
    if not words:
        return []
    prog = posixpath.basename(words[0])
    opts, args = _options_and_args(words[1:])
    if prog in ("bash", "sh", "zsh", "dash") and "-c" in opts and args and depth < 3:
        return parse_shell(args[0], depth + 1)
    if prog == "cd":
        return [("", "cd", args[0] if args else "~")]
    if prog == "touch":
        return [(a, "create", None) for a in args]
    if prog == "mkdir":
        return [(a, "mkdir", None) for a in args]
    if prog == "tee":
        return [(a, "append" if any(o in ("-a", "--append") for o in opts) else "write", None) for a in args]
    if prog in ("rm", "unlink", "shred"):
        return [(a, "delete", None) for a in args]
    if prog == "rmdir":
        return [(a, "delete", None) for a in args]
    if prog in ("cp", "install", "rsync", "scp") and len(args) >= 2:
        return [(args[-1], "copy", None)]
    if prog == "mv" and len(args) >= 2:
        return [(a, "delete", None) for a in args[:-1]] + [(args[-1], "move", None)]
    if prog == "ln" and args:
        return [(args[-1], "create", None)]
    if prog in ("chmod", "chown", "chgrp") and len(args) >= 2:
        return [(a, "modify", None) for a in args[1:]]
    if prog == "sed" and any(o.startswith("-i") or o.startswith("--in-place") for o in opts):
        has_e = any(o in ("-e", "--expression") or o.startswith("-e") for o in opts)
        return [(a, "modify", None) for a in (args if has_e else args[1:])]
    if prog in ("curl",):
        for j, w in enumerate(words):
            if w in ("-o", "--output") and j + 1 < len(words):
                return [(words[j + 1], "write", None)]
    if prog in ("wget",):
        for j, w in enumerate(words):
            if w in ("-O", "--output-document") and j + 1 < len(words):
                return [(words[j + 1], "write", None)]
    if prog == "dd":
        return [(w[3:], "write", None) for w in words[1:] if w.startswith("of=")]
    if prog in ("unzip",):
        for j, w in enumerate(words):
            if w == "-d" and j + 1 < len(words):
                return [(words[j + 1], "write", None)]
    if prog == "tar" and any("x" in o.lstrip("-") for o in opts[:1]) and "-C" in words:
        return [(words[words.index("-C") + 1], "write", None)] if words.index("-C") + 1 < len(words) else []
    return []


# ---------------------------------------------------------------- python parsing
_WRITE_MODE = re.compile(r"[wax+]")


def _const_path(node, env: dict) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.JoinedStr):
        return None
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("expanduser", "resolve", "absolute") \
                and not node.args:
            return _const_path(node.func.value, env)  # Path("~/x").expanduser(), p.resolve()
        fn = _dotted(node.func)
        if fn in ("os.path.expanduser", "expanduser", "os.path.abspath", "str", "Path", "pathlib.Path",
                  "os.path.normpath") and node.args:
            return _const_path(node.args[0], env)
        if fn in ("os.path.join", "posixpath.join") and node.args:
            parts = [_const_path(a, env) for a in node.args]
            return posixpath.join(*parts) if all(parts) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):  # Path(...) / "name"
        a, b = _const_path(node.left, env), _const_path(node.right, env)
        return posixpath.join(a, b) if a and b else None
    return None


def _dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def parse_python(code: str) -> list:
    """[(raw_path, operation, None)] found in Python source; shell strings handed to the shell parser."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return [(m.group(1), "write", None) for m in
                re.finditer(r"open\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"][^'\"]*[wax+][^'\"]*['\"]", code)]
    env: dict = {}
    out: list = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            v = _const_path(node.value, env)
            if v:
                env[node.targets[0].id] = v
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = _dotted(node.func)
        a = node.args
        if fn in ("open", "io.open", "codecs.open") and a:
            mode = a[1] if len(a) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            mode_s = mode.value if isinstance(mode, ast.Constant) and isinstance(mode.value, str) else "r"
            if _WRITE_MODE.search(mode_s):
                p = _const_path(a[0], env)
                if p:
                    out.append((p, "append" if "a" in mode_s else "write", None))
        elif isinstance(node.func, ast.Attribute) and node.func.attr in (
                "write_text", "write_bytes", "touch", "mkdir", "unlink", "rmdir", "open"):
            p = _const_path(node.func.value, env)
            if p:
                attr = node.func.attr
                if attr == "open":
                    mode = a[0] if a else next((k.value for k in node.keywords if k.arg == "mode"), None)
                    mode_s = mode.value if isinstance(mode, ast.Constant) and isinstance(mode.value, str) else "r"
                    if not _WRITE_MODE.search(mode_s):
                        continue
                op = {"write_text": "write", "write_bytes": "write", "touch": "create", "mkdir": "mkdir",
                      "unlink": "delete", "rmdir": "delete", "open": "write"}[attr]
                out.append((p, op, None))
        elif fn in ("os.makedirs", "os.mkdir") and a:
            p = _const_path(a[0], env)
            if p:
                out.append((p, "mkdir", None))
        elif fn in ("os.remove", "os.unlink", "os.rmdir", "shutil.rmtree") and a:
            p = _const_path(a[0], env)
            if p:
                out.append((p, "delete", None))
        elif fn in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree") and len(a) >= 2:
            p = _const_path(a[1], env)
            if p:
                out.append((p, "copy", None))
        elif fn in ("shutil.move", "os.rename", "os.replace") and len(a) >= 2:
            src, dst = _const_path(a[0], env), _const_path(a[1], env)
            if src:
                out.append((src, "delete", None))
            if dst:
                out.append((dst, "move", None))
        elif fn in ("subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
                    "subprocess.Popen", "os.system", "os.popen") and a:
            arg = a[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                out.extend(parse_shell(arg.value))
            elif isinstance(arg, (ast.List, ast.Tuple)) and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str) for e in arg.elts):
                out.extend(parse_shell(" ".join(shlex.quote(e.value) for e in arg.elts)))
    return out


def parse_tool_args(args: dict) -> tuple[list, Optional[str]]:
    """(ops, cwd from the arguments) for a shell or code tool call."""
    cwd = next((args[k] for k in CWD_ARG_KEYS if isinstance(args.get(k), str) and args.get(k)), None)
    ops: list = []
    for k in SHELL_ARG_KEYS:
        v = args.get(k)
        if isinstance(v, list):
            v = " ; ".join(x for x in v if isinstance(x, str))
        if isinstance(v, str) and v:
            ops.extend(parse_shell(v))
    for k in CODE_ARG_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v:
            ops.extend(parse_python(v))
    return ops, cwd


# ---------------------------------------------------------------- bodyfile index
class BodyfileIndex:
    def __init__(self, bodyfile: dict):
        # symlinks are listed as "link -> target"
        self.by_path = {k.split(" -> ", 1)[0]: v for k, v in bodyfile.items()}
        changes = []
        for path, e in self.by_path.items():
            is_dir = str(e.get("mode") or "").split("/")[-1].startswith("d")
            times = {e.get("crtime")} if is_dir else {e.get("mtime"), e.get("crtime")}
            for t in times:
                if isinstance(t, int) and t > 0:
                    changes.append((t, path))
        changes.sort()
        self.changes = changes
        self.keys = [t for t, _ in changes]

    def changed_between(self, a: int, b: int) -> set:
        lo, hi = bisect.bisect_left(self.keys, a), bisect.bisect_right(self.keys, b)
        return {p for _, p in self.changes[lo:hi]}


def _epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(ts, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _times(entry: dict) -> dict:
    return {k: epoch_to_iso(entry[k]) for k in ("atime", "mtime", "ctime", "crtime") if entry.get(k)}


def _in_window(entry: dict, window) -> bool:
    if not window:
        return False
    a, b = window
    return any(isinstance(entry.get(k), int) and a <= entry[k] <= b for k in ("mtime", "crtime"))


def collapse(paths: list, limit: int) -> list:
    """Merge paths into common directories until at most LIMIT entries remain.

    Returns [(path, [])] for single files and [(directory, [member files])] for merged groups.
    The deepest directory that holds two or more entries is merged first, so a pip install
    collapses into its package folders (then site-packages) while a lone config file stays."""
    entries = {p: [] for p in paths}
    while len(entries) > limit:
        under = defaultdict(list)
        for p in entries:
            d = posixpath.dirname(p)
            while d and d != "/":
                under[d].append(p)
                d = posixpath.dirname(d)
        candidates = [(d, kids) for d, kids in under.items() if len(kids) >= 2 or d in entries]
        candidates = [(d, kids) for d, kids in candidates if len(kids) + (d in entries) >= 2]
        if not candidates:
            break
        d, kids = max(candidates, key=lambda kv: (kv[0].count("/"), len(kv[1])))
        members = entries.pop(d, [])
        for k in kids:
            members += entries.pop(k) or [k]
        entries[d] = members
    return sorted(entries.items())


# ---------------------------------------------------------------- main entry
def check_files(records: list, bodyfile: Optional[dict], os_name: Optional[str]) -> dict:
    """Annotate and add file_operation records in place; returns summary statistics."""
    has_bf = bool(bodyfile)
    index = BodyfileIndex(bodyfile) if has_bf else None
    posix = (os_name or "").lower() != "windows"
    stats = defaultdict(int)
    stats["bodyfile_entries"] = len(bodyfile or {})

    sessions = {}
    for r in records:
        if r.artifact_type == "session" and r.session_id:
            sessions[(r.app, r.session_id)] = r
    results = {}
    for r in records:
        if r.artifact_type == "tool_result" and r.tool_call_id:
            results[(r.app, r.session_id, r.tool_call_id)] = r

    def window_for(call: Record):
        start = _epoch(call.timestamp_utc)
        if start is None:
            return None, None
        res = results.get((call.app, call.session_id, call.tool_call_id))
        end = _epoch(res.timestamp_utc) if res is not None else None
        if end is None and isinstance(call.extra.get("duration_s"), (int, float)):
            end = start + call.extra["duration_s"]
        if end is None or end < start:
            end = start
        note = None
        if end - start > MAX_WINDOW_S:
            end, note = start + MAX_WINDOW_S, f"window capped at {MAX_WINDOW_S} s"
        return (int(start) - WINDOW_BEFORE_S, int(end) + WINDOW_AFTER_S), note

    def context(call: Record):
        home = home_of(call.source_original_path)
        sess = sessions.get((call.app, call.session_id))
        cwd = (sess.extra.get("cwd") if sess is not None else None) or None
        return home, cwd

    def annotate(f: Record, raw: str, home, cwd, window) -> None:
        f.extra.setdefault("path", raw)
        if not has_bf:
            f.extra["on_disk"] = "not_checked"
            f.extra["on_disk_reason"] = ("Windows collections have no bodyfile" if not posix
                                         else "no bodyfile in this collection")
            stats["not_checked"] += 1
            return
        path, how = resolve(raw, home, cwd) if posix else (None, "not a POSIX path")
        if path is None:
            f.extra["on_disk"] = "not_checked"
            f.extra["on_disk_reason"] = f"path not resolved: {how}"
            stats["not_checked"] += 1
            return
        if path != raw:
            f.extra["resolved_path"] = path
            f.extra["path_resolution"] = how
        entry = index.by_path.get(path)
        if entry is None:
            f.extra["on_disk"] = "not_found"
            stats["not_found"] += 1
            return
        f.extra["on_disk"] = "present"
        f.extra["file_times"] = _times(entry)
        if entry.get("size") is not None:
            f.extra["file_size"] = entry["size"]
        f.extra["changed_during_call"] = _in_window(entry, window)
        stats["present"] += 1

    calls = {}
    for r in records:
        if r.artifact_type == "tool_call" and r.tool_call_id:
            calls[(r.app, r.session_id, r.tool_call_id)] = r

    # 1 + 3: existing file_operation records (file tools)
    for f in records:
        if f.artifact_type != "file_operation" or "on_disk" in f.extra:
            continue
        call = calls.get((f.app, f.session_id, f.tool_call_id))
        home, cwd = context(call) if call is not None else (home_of(f.source_original_path), None)
        window = window_for(call)[0] if call is not None else None
        raw = f.extra.get("path") or f.content or ""
        f.extra.setdefault("detection", ["tool_arguments"])
        annotate(f, raw, home, cwd, window)
        if call is not None and f.extra.get("operation") == "write":
            try:
                args = json.loads(call.tool_args) if call.tool_args else {}
            except (ValueError, TypeError):
                args = {}
            body = next((args[k] for k in CONTENT_ARG_KEYS if isinstance(args, dict) and isinstance(args.get(k), str)), None)
            if body is not None:
                f.extra["expected_size"] = len(body.encode("utf-8"))

    # 2: shell and code tool calls
    new: list = []
    window_owners = defaultdict(int)
    shell_calls = []
    for call in calls.values():
        name = (call.tool_name or "").lower()
        if not (name in SHELL_TOOLS or name in CODE_TOOLS):
            continue
        shell_calls.append(call)
        w, _ = window_for(call) if has_bf else (None, None)
        if w:
            for s in range(w[0], w[1] + 1):
                window_owners[s] += 1
    for call in shell_calls:
        stats["shell_and_code_calls"] += 1
        try:
            args = json.loads(call.tool_args) if call.tool_args else {}
        except (ValueError, TypeError):
            args = {}
        if not isinstance(args, dict):
            args = {}
        home, cwd = context(call)
        ops, arg_cwd = parse_tool_args(args) if posix else ([], None)
        cwd = arg_cwd or cwd
        window, wnote = window_for(call) if has_bf else (None, None)

        found: dict = {}  # resolved or raw path -> info
        cur = cwd
        for raw, op, cd in ops:
            if op == "cd":
                p, _ = resolve(cd, home, cur)
                cur = p or cur
                continue
            p, how = resolve(raw, home, cur)
            k = p or raw
            info = found.setdefault(k, {"raw": raw, "ops": [], "detection": set(), "cwd": cur})
            if op not in info["ops"]:
                info["ops"].append(op)
            info["detection"].add("command")

        if window and index is not None:
            hits = {p for p in index.changed_between(*window) if not is_noise(p)}
            # a new directory whose files also changed adds nothing on its own
            ancestors = set()
            for p in hits:
                d = posixpath.dirname(p)
                while d and d != "/" and d not in ancestors:
                    ancestors.add(d)
                    d = posixpath.dirname(d)
            hits = {p for p in hits if p not in ancestors or p in found}
            loose = []
            for p in sorted(hits):
                if p in found:
                    found[p]["detection"].add("time_window")
                else:
                    loose.append(p)
            for entry, members in collapse(loose, MAX_WINDOW_ENTRIES):
                if members:
                    found[entry + "/"] = {"raw": entry, "ops": ["changed"], "detection": {"time_window"},
                                          "group": members, "cwd": cur}
                else:
                    found[entry] = {"raw": entry, "ops": ["changed"], "detection": {"time_window"}, "cwd": cur}

        shared = bool(window) and max(window_owners.get(s, 0) for s in range(window[0], window[1] + 1)) > 1
        emitted = 0
        for k, info in sorted(found.items(), key=lambda kv: (0 if "command" in kv[1]["detection"] else 1, kv[0])):
            if emitted >= MAX_RECORDS_PER_CALL:
                stats["omitted_over_cap"] += 1
                continue
            det = sorted(info["detection"])
            op = info["ops"][0] if info["ops"] else "changed"
            group = info.get("group")
            content = info["raw"]
            f = Record(app=call.app, artifact_type="file_operation", provenance=call.provenance,
                       host=call.host, os=call.os, timestamp_utc=call.timestamp_utc,
                       timestamp_origin=call.timestamp_origin, session_id=call.session_id,
                       sequence=call.sequence, channel=call.channel, tool_name=call.tool_name,
                       tool_call_id=call.tool_call_id, content=content,
                       sqlite_table=call.sqlite_table, sqlite_rowid=call.sqlite_rowid,
                       source_file=call.source_file, source_original_path=call.source_original_path,
                       source_sha256=call.source_sha256)
            f.extra = {"path": content, "operation": op, "operations": info["ops"], "detection": det,
                       "confidence": "strong" if len(det) == 2 else "candidate",
                       "locator": f"filecheck|{call.tool_call_id}|{k}"}
            if wnote:
                f.extra["window_note"] = wnote
            if shared and "time_window" in det:
                f.extra["window_shared"] = True
            if group:
                f.extra["operation"] = "changed"
                f.extra["group_count"] = len(group)
                f.extra["group_sample"] = group[:10]
                f.extra["on_disk"] = "present"
                f.extra["changed_during_call"] = True
                stats["present"] += 1
            else:
                annotate(f, info["raw"], home, info["cwd"], window)
            f.notes = ("Found by both parsing the command and the files changed while it ran" if len(det) == 2
                       else "Parsed from the command; not confirmed by file times" if det == ["command"]
                       else "Changed on disk while this call ran; the command does not name it, so another "
                            "process may have changed it")
            new.append(f)
            emitted += 1
            for d in det:
                stats[f"detected_by_{d}"] += 1
            if len(det) == 2:
                stats["detected_by_both"] += 1
    records.extend(new)
    stats["file_operations_added"] = len(new)
    _verdicts(records, calls, window_for, index, stats)
    return dict(stats)


def _verdicts(records: list, calls: dict, window_for, index, stats) -> None:
    """One verdict per file record, and the later changes to the same file with the recorded
    action (if any) whose run explains each of them."""
    ops = [f for f in records if f.artifact_type == "file_operation"]
    windows = {}
    for f in ops:
        call = calls.get((f.app, f.session_id, f.tool_call_id))
        w = window_for(call)[0] if call is not None else None
        windows[id(f)] = w
        if w:
            f.extra["call_window_utc"] = [epoch_to_iso(w[0] + WINDOW_BEFORE_S), epoch_to_iso(w[1] - WINDOW_AFTER_S)]
    by_path = defaultdict(list)
    for f in ops:
        p = f.extra.get("resolved_path") or f.extra.get("path") or f.content
        if p and f.extra.get("on_disk") == "present":
            by_path[p].append(f)

    def explain(f, path, t):
        """The latest other recorded action on PATH whose run contains time T."""
        hits = [g for g in by_path.get(path, []) if g is not f and windows.get(id(g))
                and windows[id(g)][0] <= t <= windows[id(g)][1]]
        if not hits:
            return None
        g = max(hits, key=lambda g: windows[id(g)][0])
        return {"session_id": g.session_id, "tool_call_id": g.tool_call_id, "tool_name": g.tool_name,
                "timestamp_utc": g.timestamp_utc, "operation": g.extra.get("operation")}

    def later_events(f, path, entry, w):
        """Changes after this call's run: the file replaced (new creation time) and/or modified."""
        events = []
        cr, mt = entry.get("crtime"), entry.get("mtime")
        if isinstance(cr, int) and cr > w[1]:
            events.append({"kind": "replaced", "time_utc": epoch_to_iso(cr), "by": explain(f, path, cr)})
        if isinstance(mt, int) and mt > w[1] and not (isinstance(cr, int) and cr > w[1] and mt - cr <= WINDOW_AFTER_S):
            events.append({"kind": "modified", "time_utc": epoch_to_iso(mt), "by": explain(f, path, mt)})
        return events

    for f in ops:
        e = f.extra
        op = e.get("operation") or "access"
        status = e.get("on_disk")
        path = e.get("resolved_path") or e.get("path") or f.content
        entry = index.by_path.get(path) if (index is not None and status == "present") else None
        w = windows.get(id(f))
        if status == "not_checked" or status is None:
            v = "not_checked"
        elif status == "not_found":
            v = "deleted" if op == "delete" else "missing"
        elif e.get("group_count"):
            v = "group"
        elif op == "delete":
            v = "still_present"
        elif e.get("changed_during_call"):
            v = "confirmed"
        elif op in READ_OPS or w is None or entry is None:
            v = "exists"
        else:
            last = max([t for t in (entry.get("mtime"), entry.get("crtime")) if isinstance(t, int)] or [0])
            if last and last > w[1]:
                v = "changed_later"
            elif last and last < w[0]:
                v = "not_changed"
                e["last_change_utc"] = epoch_to_iso(last)
            else:
                v = "confirmed"
        if entry is not None and w and v in ("changed_later", "confirmed", "still_present"):
            events = later_events(f, path, entry, w)
            if events:
                e["later_events"] = events
                if events[-1]["by"]:
                    e["changed_later_by"] = events[-1]["by"]
        if v == "confirmed" and e.get("expected_size") is not None and e.get("file_size") is not None \
                and e["expected_size"] != e["file_size"] and not e.get("later_events"):
            e["size_mismatch"] = True
        e["disk_verdict"] = v
        stats[f"verdict_{v}"] += 1
