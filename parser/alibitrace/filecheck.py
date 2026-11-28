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

from . import ntfs as _ntfs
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
MAX_WORD_MATCHES = 5     # paths kept per call rebuilt from full-text index words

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
ATTRIBUTION_FIELDS = ("run_id", "attribution", "attribution_basis", "originating_instruction_id",
                      "originating_instruction_text", "proximate_trigger_id", "trigger_is_external_content")
PERMISSION_OPS = ("permissions",)  # chmod/chown/icacls: only the metadata-change time (ctime) moves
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


# ---------------------------------------------------------------- Windows paths (KAPE + MFTECmd)
_WIN_HOME = re.compile(r"^([A-Za-z]:/Users/[^/]+)(?:/|$)", re.I)
_WIN_ABS = re.compile(r"^[A-Za-z]:/")
_GITBASH_DRIVE = re.compile(r"^/(?:mnt/)?([A-Za-z])(?:/|$)")
_WIN_HOME_VARS = re.compile(r"%USERPROFILE%|\$env:USERPROFILE(?![A-Za-z0-9_])|\$\{env:USERPROFILE\}|\$\{HOME\}|\$HOME(?![A-Za-z0-9_])", re.I)
# Keys are case-folded 'c:/...' paths; only the time-window detection uses this filter.
WIN_NOISE_PREFIXES = ("windows/", "programdata/microsoft/", "$extend/", "system volume information/",
                      "$logfile", "$mft", "pagefile.sys", "swapfile.sys", "hiberfil.sys")
WIN_NOISE_PARTS = ("/appdata/local/temp/", "/appdata/local/microsoft/", "/appdata/roaming/microsoft/",
                   "/appdata/local/packages/", "/appdata/locallow/", "/appdata/local/google/",
                   "/appdata/local/mozilla/", "/appdata/roaming/mozilla/", "/appdata/local/d3dscache/",
                   "/appdata/local/crashdumps/", "/appdata/local/connecteddevicesplatform/",
                   "/__pycache__/", "/node_modules/.cache/", "/.cache/")
WIN_AGENT_STATE_RE = re.compile(
    r"/(?:\.hermes|appdata/local/hermes[^/]*|\.openclaw)(?:/profiles/[^/]+)?/(?:state\.db(?:-wal|-shm|-journal)?|"
    r"logs/|sessions/|cache/|state/|cron/ticker|gateway_state\.json|gateway\.lock|gateway\.pid|\.hermes_history|"
    r"\.skills_prompt_snapshot\.json|[^/]*\.lock$|auth\.json$|kanban\.db|models_dev_cache|spawn-ledger\.json)")


def home_of_windows(path: Optional[str]) -> Optional[str]:
    """C:/Users/bob/AppData/Local/hermes/state.db -> C:/Users/bob."""
    m = _WIN_HOME.match((path or "").replace("\\", "/"))
    return m.group(1) if m else None


def resolve_windows(raw: str, home: Optional[str], cwd: Optional[str]) -> tuple[Optional[str], str]:
    """(absolute 'C:/dir/file' or None, how it was resolved) for a path written on Windows.

    Accepts C:\\x, C:/x, doubled backslashes from re-escaped JSON, Git Bash /c/x and WSL /mnt/c/x,
    ~ and %USERPROFILE% / $env:USERPROFILE / $HOME, and relative paths against the working directory."""
    p = raw.strip().strip("'\"").strip()
    if not p:
        return None, "empty"
    if p.startswith(("\\\\", "//")) and not re.match(r"^[\\/]{2,}[A-Za-z]:", p):
        return None, "network (UNC) path"
    if any(c in p for c in "*?"):
        return None, "contains a wildcard"
    how = None
    if _WIN_HOME_VARS.search(p):
        if not home:
            return None, "home directory unknown"
        p, how = _WIN_HOME_VARS.sub("~", p, count=1), "expanded the home variable"
    if "%" in p or re.search(r"\$(?:env:|\{|[A-Za-z_])", p) or "`" in p or "$(" in p:
        return None, "contains an environment variable"
    p = re.sub(r"/{2,}", "/", p.replace("\\", "/"))
    if p == "~" or p.startswith("~/"):
        if not home:
            return None, "home directory unknown"
        p, how = home + p[1:], how or "expanded ~"
    elif p.startswith("~"):
        return None, "another user's ~ is not expanded"
    m = _GITBASH_DRIVE.match(p)
    if m:
        p, how = f"{m.group(1).upper()}:/" + p[m.end():], "Git Bash / WSL drive path"
    if _WIN_ABS.match(p):
        return p[0].upper() + posixpath.normpath(p)[1:], how or "absolute"
    if p.startswith("/"):
        return None, "POSIX path with no Windows drive"
    if re.match(r"^[A-Za-z]:(?!/)", p):
        return None, "drive-relative path"
    base, _ = resolve_windows(cwd, home, None) if cwd else (None, "")
    if base:
        return posixpath.normpath(posixpath.join(base, p)), "relative to the working directory"
    return None, "relative path and the working directory is unknown"


def is_noise_windows(key: str) -> bool:
    k = key.casefold()
    rest = k[3:] if _WIN_ABS.match(k) else k
    if rest.startswith(WIN_NOISE_PREFIXES):
        return True
    if any(part in k + "/" for part in WIN_NOISE_PARTS):
        return True
    return bool(WIN_AGENT_STATE_RE.search(k))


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


def parse_shell(cmd: str, depth: int = 0, ops_fn=None) -> list:
    """[(raw_path, operation, cwd_change_or_None)] in command order; cd is returned as ('', 'cd', dir).
    OPS_FN replaces the per-command parser (the Windows one adds PowerShell and cmd)."""
    toks = _tokens(cmd)
    if toks is None:  # unbalanced quotes: redirections only, by regex
        return [(m.group(2), "append" if m.group(1).endswith(">>") else "write", None)
                for m in re.finditer(r"(?<![<&0-9])(>>?)\s*([^\s;&|<>()]+)", cmd)
                if not m.group(2).startswith("&")]
    out, words = [], []

    def flush():
        if words:
            out.extend((ops_fn or _command_ops)(words, depth))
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
        return [(a, "permissions", None) for a in args[1:]]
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


# ---------------------------------------------------------------- Windows command parsing
# Hermes on Windows runs commands through Git Bash (["bash", "-lc", "..."]); PowerShell and cmd
# commands are recognised too. Backslashes are path separators there, so they become "/" before
# the POSIX tokenizer runs (PowerShell escapes with `, cmd with ^).
_SHELLS = {"bash", "sh", "zsh", "dash"}
_PS_OPS = {"set-content": "write", "sc": "write", "out-file": "write", "add-content": "append", "ac": "append",
           "new-item": "create", "ni": "create", "remove-item": "delete", "ri": "delete", "del": "delete",
           "erase": "delete", "rd": "delete", "copy-item": "copy", "copy": "copy", "cpi": "copy",
           "move-item": "move", "move": "move", "mi": "move", "rename-item": "rename", "ren": "rename",
           "rni": "rename", "md": "mkdir", "invoke-webrequest": "download", "iwr": "download",
           "expand-archive": "extract", "start-bitstransfer": "download", "icacls": "permissions",
           "set-acl": "permissions", "attrib": "permissions"}
_PS_PATH_PARAMS = {"-path": "path", "-literalpath": "path", "-filepath": "path", "-destination": "dest",
                   "-outfile": "dest", "-destinationpath": "dest", "-newname": "newname", "-name": "name",
                   "-source": "path"}
_PS_VALUE_PARAMS = {"-value", "-encoding", "-itemtype", "-type", "-uri", "-inputobject", "-filter", "-include",
                    "-exclude", "-credential", "-method", "-body", "-headers", "-width", "-stream"}


def _win_command_ops(words: list, depth: int) -> list:
    prog = posixpath.basename(words[0]).lower()
    prog = prog[:-4] if prog.endswith(".exe") else prog
    rest = words[1:]
    if prog in _SHELLS and depth < 3:
        opts, args = _options_and_args(rest)
        if args and any(o.startswith("-") and not o.startswith("--") and "c" in o[1:] for o in opts):
            return parse_windows_shell(args[0], depth + 1)  # bash -c / -lc "..."
    if prog in ("powershell", "pwsh") and depth < 3:
        for j, w in enumerate(rest):
            if w.lower() in ("-command", "-c") and j + 1 < len(rest):
                return parse_windows_shell(" ".join(rest[j + 1:]), depth + 1)
        return []
    if prog == "cmd" and depth < 3:
        for j, w in enumerate(rest):
            if w.lower() in ("/c", "/k") and j + 1 < len(rest):
                return parse_windows_shell(" ".join(rest[j + 1:]), depth + 1)
        return []
    op = _PS_OPS.get(prog)
    if op is None:
        return _command_ops(words, depth)
    named, positional, j = {}, [], 0
    lowered = [w.lower() for w in rest]
    if prog in ("md", "rd", "del", "erase", "copy", "move", "ren"):  # cmd switches are /x
        rest = [w for w in rest if not re.match(r"^/[A-Za-z?]$", w)]
        lowered = [w.lower() for w in rest]
    while j < len(rest):
        w, lw = rest[j], lowered[j]
        name, _, inline = lw.partition(":")
        if name in _PS_PATH_PARAMS:
            value = rest[j][len(name) + 1:] if inline else (rest[j + 1] if j + 1 < len(rest) else None)
            if value:
                named.setdefault(_PS_PATH_PARAMS[name], value)
            j += 1 if inline else 2
        elif name in _PS_VALUE_PARAMS:
            j += 1 if inline else 2
        elif w.startswith("-") and len(w) > 1:
            j += 1  # a switch such as -Force or -Recurse
        else:
            positional.append(w)
            j += 1
    src = named.get("path") or (positional[0] if positional else None)
    if prog == "attrib":
        targets = [w for w in positional if not re.match(r"^[+-][rahsil]$", w, re.I)]
        return [(targets[-1], "permissions", None)] if targets else []
    if op in ("write", "append", "delete", "mkdir", "permissions"):
        return [(src, op, None)] if src else []
    if op == "create":
        if not src:
            return []
        if named.get("name"):
            src = src.rstrip("/") + "/" + named["name"]
        kind = next((rest[k + 1].lower() for k, lw in enumerate(lowered)
                     if lw in ("-itemtype", "-type") and k + 1 < len(rest)), "")
        return [(src, "mkdir" if kind.startswith("dir") else "create", None)]
    if op in ("copy", "move"):
        dest = named.get("dest") or (positional[1] if len(positional) > 1 else None)
        out = [(dest, op, None)] if dest else []
        return ([(src, "delete", None)] + out) if op == "move" and src else out
    if op == "rename":
        new = named.get("newname") or (positional[1] if len(positional) > 1 else None)
        if not src or not new:
            return []
        dest = new if "/" in new else posixpath.join(posixpath.dirname(src.replace("\\", "/")) or ".", new)
        return [(src, "delete", None), (dest, "move", None)]
    if op in ("download", "extract"):
        dest = named.get("dest")
        return [(dest, "write", None)] if dest else []
    return []


def parse_windows_shell(cmd: str, depth: int = 0) -> list:
    return parse_shell(cmd.replace("\\", "/"), depth, ops_fn=_win_command_ops)


def parse_tool_args_windows(args: dict) -> tuple[list, Optional[str]]:
    """parse_tool_args for a Windows host: argv lists are joined as one command, not split on ';'."""
    cwd = next((args[k] for k in CWD_ARG_KEYS if isinstance(args.get(k), str) and args.get(k)), None)
    ops: list = []
    for k in SHELL_ARG_KEYS:
        v = args.get(k)
        if isinstance(v, list) and all(isinstance(x, str) for x in v) and v:
            v = shlex.join(x.replace("\\", "/") for x in v)
        if isinstance(v, str) and v:
            ops.extend(parse_windows_shell(v))
    for k in CODE_ARG_KEYS:
        v = args.get(k)
        if isinstance(v, str) and v:
            ops.extend(parse_python(v))
    return ops, cwd


class _Platform:
    """Path rules of the evidence host: lookup key, resolution, noise and command parsing."""

    def __init__(self, windows: bool):
        self.windows = windows
        self.resolve = resolve_windows if windows else resolve
        self.home = home_of_windows if windows else home_of
        self.is_noise = is_noise_windows if windows else is_noise
        self.parse = parse_tool_args_windows if windows else parse_tool_args
        self.key = (lambda p: p.casefold()) if windows else (lambda p: p)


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

    def add_changes(self, pairs) -> None:
        """More (time, path) changes, e.g. from the NTFS $J, for the time-window detection."""
        self.changes = sorted(self.changes + [(int(t), p) for t, p in pairs])
        self.keys = [t for t, _ in self.changes]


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


def _call_key(r: Record) -> Optional[tuple]:
    """Key joining a tool call with its file records. Calls rebuilt from agent.log have no tool
    call id (the log holds no arguments either); their file records point at the call's record id."""
    if r.tool_call_id:
        return (r.app, r.session_id, r.tool_call_id)
    ref = r.record_id if r.artifact_type == "tool_call" else r.extra.get("call_record_id")
    return (r.app, r.session_id, "record:" + ref) if ref else None


def _estimated(r: Record) -> bool:
    return (r.timestamp_origin or "").startswith("estimated")


def _words_only(call: Record) -> bool:
    """A tool call whose arguments survive only as full-text index words (no JSON)."""
    if call.provenance != "recovered_fts" or not call.tool_args:
        return False
    try:
        json.loads(call.tool_args)
        return False
    except (ValueError, TypeError):
        return True


def _widest_matches(words: list, paths: list) -> list:
    """The paths whose words sit in WORDS, dropping those inside a longer match (C:/lab/work
    inside C:/lab/work/hello.txt). Returns [(path, ambiguous)]: ambiguous when another path
    has exactly the same words at the same place (the index cannot tell them apart)."""
    spans = []
    for p in paths:
        pw = _ntfs.index_words(p)
        s = _ntfs.find_run(words, pw)
        if s is not None:
            spans.append((s, s + len(pw), p))
    keep = [(a, b, p) for a, b, p in spans
            if not any(a2 <= a and b <= b2 and (a2, b2) != (a, b) for a2, b2, _ in spans)]
    return [(p, sum(1 for a2, b2, _ in keep if (a2, b2) == (a, b)) > 1) for a, b, p in sorted(keep)]


def _derived_file_record(call: Record, path: str, op: str, det: list, locator: str) -> Record:
    """A file record the check adds for CALL. The check runs after attribution, so the record
    carries its call's attribution, as attribution does for file records parsed from file tools."""
    f = Record(app=call.app, artifact_type="file_operation", provenance=call.provenance,
               host=call.host, os=call.os, timestamp_utc=call.timestamp_utc,
               timestamp_origin=call.timestamp_origin, session_id=call.session_id,
               sequence=call.sequence, channel=call.channel, tool_name=call.tool_name,
               tool_call_id=call.tool_call_id, content=path,
               sqlite_table=call.sqlite_table, sqlite_rowid=call.sqlite_rowid,
               source_file=call.source_file, source_original_path=call.source_original_path,
               source_sha256=call.source_sha256)
    f.extra = {"path": path, "operation": op, "detection": list(det),
               "confidence": "strong" if len(det) >= 2 else "candidate", "locator": locator}
    if not call.tool_call_id:
        f.extra["call_record_id"] = call.record_id
    for name in ATTRIBUTION_FIELDS:
        setattr(f, name, getattr(call, name))
    if call.record_id:
        f.corroborated_by.append(call.record_id)
    return f


def _detection_note(det: list, ambiguous: bool = False) -> str:
    d = set(det)
    if d == {"command", "time_window"}:
        note = "Found by both parsing the command and the files changed while it ran"
    elif d == {"command"}:
        note = "Parsed from the command; not confirmed by file times"
    elif d == {"time_window"}:
        note = ("Changed on disk while this call ran; the command does not name it, so another "
                "process may have changed it")
    elif "index_words" in d:
        note = ("Path matched from the words the full-text index kept of the call's arguments (punctuation "
                "and case are lost), against the paths on disk"
                + ("; also changed on disk while the call ran" if "time_window" in d else ""))
    else:
        note = "Found by " + ", ".join(sorted(d))
    if ambiguous:
        note += "; other paths have the same words, so the index cannot tell which one the call named"
    return note


def _recycle_verdicts(records: list, stats) -> None:
    """A file found only in the Recycle Bin: what the action did still holds (the write verdict
    is kept in verdict_before_recycle), and the deletion to the Recycle Bin is a later change."""
    for f in records:
        e = f.extra
        rv = e.get("recycled") if f.artifact_type == "file_operation" else None
        if not rv:
            continue
        old = e.get("disk_verdict")
        op = e.get("operation") or "access"
        e["verdict_before_recycle"] = old
        v = "deleted" if op == "delete" else "recycled"
        t = _epoch(rv.get("deleted_utc"))
        events = [ev for ev in e.get("later_events") or []
                  if not (t is not None and ev.get("kind") in ("renamed", "moved_in")
                          and abs((_epoch(ev.get("time_utc")) or 0) - t) <= 2)]
        if rv.get("deleted_utc"):
            events.append({"kind": "recycled", "time_utc": rv["deleted_utc"], "by": None,
                           "source": "Recycle Bin $I"})
        events.sort(key=lambda ev: ev.get("time_utc") or "")
        if events:
            e["later_events"] = events
        if v != old:
            e["disk_verdict"] = v
            if old:
                stats[f"verdict_{old}"] -= 1
            stats[f"verdict_{v}"] += 1
    for k in [k for k, n in stats.items() if k.startswith("verdict_") and n <= 0]:
        del stats[k]


def _change_keys(op: Optional[str]) -> tuple:
    """The file times an operation moves: a permission change only moves ctime."""
    return ("ctime",) if op in PERMISSION_OPS else ("mtime", "crtime")


def _in_window(entry: dict, window, op: Optional[str] = None) -> bool:
    if not window:
        return False
    a, b = window
    return any(isinstance(entry.get(k), int) and a <= entry[k] <= b for k in _change_keys(op))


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
def check_files(records: list, bodyfile: Optional[dict], os_name: Optional[str], ntfs_loader=None) -> dict:
    """Annotate and add file_operation records in place; returns summary statistics.

    On Windows the bodyfile's place is taken by NTFS evidence: NTFS_LOADER(wanted_keys, call_windows,
    is_noise) returns an ntfs.NtfsEvidence (or None when the collection has no MFTECmd CSVs). It is
    called once the paths and run times of every call are known, so only those are kept."""
    has_bf = bool(bodyfile)
    index = BodyfileIndex(bodyfile) if has_bf else None
    posix = (os_name or "").lower() != "windows"
    plat = _Platform(windows=not posix)
    ntfs = None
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
    # Times of records whose time was stored, per session: a call rebuilt from a full-text index
    # has only an estimated time, so its run is taken to last until the next stored time.
    known_times = defaultdict(list)
    for r in records:
        if r.artifact_type in ("message", "tool_call", "tool_result") and r.session_id \
                and not _estimated(r):
            t = _epoch(r.timestamp_utc)
            if t is not None:
                known_times[(r.app, r.session_id)].append(t)
    for v in known_times.values():
        v.sort()

    def window_for(call: Record):
        start = _epoch(call.timestamp_utc)
        if start is None:
            return None, None
        res = results.get((call.app, call.session_id, call.tool_call_id))
        end = _epoch(res.timestamp_utc) if res is not None else None
        if end is None and isinstance(call.extra.get("duration_s"), (int, float)):
            end = start + call.extra["duration_s"]
        note = None
        if end is None and _estimated(call):
            known = known_times.get((call.app, call.session_id), [])
            i = bisect.bisect_right(known, start)
            sess = sessions.get((call.app, call.session_id))
            end = known[i] if i < len(known) else _epoch((sess.extra or {}).get("ended_utc") if sess is not None else None)
            if end is not None and end > start:
                note = ("the full-text index keeps no times: the run is taken to last until the next "
                        "message with a stored time")
        if end is None or end < start:
            end = start
        if end - start > MAX_WINDOW_S:
            end, note = start + MAX_WINDOW_S, "; ".join(filter(None, [note, f"window capped at {MAX_WINDOW_S} s"]))
        return (int(start) - WINDOW_BEFORE_S, int(end) + WINDOW_AFTER_S), note

    def context(call: Record):
        home = plat.home(call.source_original_path)
        sess = sessions.get((call.app, call.session_id))
        cwd = (sess.extra.get("cwd") if sess is not None else None) or None
        return home, cwd

    def annotate(f: Record, raw: str, home, cwd, window) -> None:
        f.extra.setdefault("path", raw)
        if not has_bf:
            f.extra["on_disk"] = "not_checked"
            f.extra["on_disk_reason"] = ("Windows collections need MFTECmd CSV output of $MFT and $J; none was found"
                                         if not posix else "no bodyfile in this collection")
            stats["not_checked"] += 1
            return
        path, how = plat.resolve(raw, home, cwd)
        if path is None:
            f.extra["on_disk"] = "not_checked"
            f.extra["on_disk_reason"] = f"path not resolved: {how}"
            stats["not_checked"] += 1
            return
        entry = index.by_path.get(plat.key(path))
        if ntfs is not None:
            path = (entry or {}).get("display") or ntfs.display.get(plat.key(path)) or path
        if path != raw:
            f.extra["resolved_path"] = path
            f.extra["path_resolution"] = how
        if entry is None:
            f.extra["on_disk"] = "not_found"
            gone = ntfs.deleted.get(plat.key(path)) if ntfs is not None else None
            if gone:
                f.extra["mft_deleted_entry"] = _times(gone)
            stats["not_found"] += 1
            return
        f.extra["on_disk"] = "present"
        f.extra["file_times"] = _times(entry)
        if entry.get("flags"):
            f.extra["timestamp_flags"] = list(entry["flags"])
        if entry.get("times_exact"):
            f.extra["file_times_exact"] = dict(entry["times_exact"])
        if entry.get("size") is not None:
            f.extra["file_size"] = entry["size"]
        f.extra["changed_during_call"] = _in_window(entry, window, f.extra.get("operation"))
        if entry.get("recycled"):
            f.extra["recycled"] = dict(entry["recycled"])
            stats["in_recycle_bin"] += 1
        stats["present"] += 1

    calls = {}
    for r in records:
        k = _call_key(r) if r.artifact_type == "tool_call" else None
        if k:
            calls[k] = r

    # Calls rebuilt from a full-text index keep only the words of their arguments; those words
    # are matched against real paths once the file system evidence is loaded.
    from .apps.hermes_common import FILE_TOOL_OPS
    linked = {_call_key(f) for f in records if f.artifact_type == "file_operation"}
    word_calls = {}
    for k, c in calls.items():
        name = (c.tool_name or "").lower()
        if k in linked or not c.record_id or not _words_only(c):
            continue
        if not (name in SHELL_TOOLS or name in CODE_TOOLS or any(t in name for t, _ in FILE_TOOL_OPS)):
            continue
        w = _ntfs.index_words(c.tool_args)
        if w:
            word_calls[c.record_id] = (c, w)
    word_hits: dict = {}
    stats["index_word_calls"] = len(word_calls)

    def is_shell(call: Record) -> bool:
        name = (call.tool_name or "").lower()
        return name in SHELL_TOOLS or name in CODE_TOOLS

    def call_args(call: Record) -> dict:
        try:
            args = json.loads(call.tool_args) if call.tool_args else {}
        except (ValueError, TypeError):
            args = {}
        return args if isinstance(args, dict) else {}

    # Windows: load only the NTFS evidence the calls below can use (their paths and run times).
    if not posix and ntfs_loader is not None:
        wanted, ranges = set(), []
        for c in calls.values():
            w, _ = window_for(c)
            if w:
                ranges.append(w)
        for f in records:
            if f.artifact_type != "file_operation":
                continue
            c = calls.get(_call_key(f))
            home, cwd = context(c) if c is not None else (plat.home(f.source_original_path), None)
            p, _ = plat.resolve(f.extra.get("path") or f.content or "", home, cwd)
            if p:
                wanted.add(plat.key(p))
        for c in calls.values():
            if not is_shell(c):
                continue
            home, cwd = context(c)
            ops, arg_cwd = plat.parse(call_args(c))
            cur = arg_cwd or cwd
            for raw, op, cd in ops:
                p, _ = plat.resolve(cd if op == "cd" else raw, home, cur)
                if op == "cd":
                    cur = p or cur
                elif p:
                    wanted.add(plat.key(p))
        queries = {rid: w for rid, (_c, w) in word_calls.items()}
        ntfs = (ntfs_loader(wanted, ranges, plat.is_noise, queries) if queries
                else ntfs_loader(wanted, ranges, plat.is_noise)) or None
        if ntfs is not None:
            # a file in the Recycle Bin is also known by its original path, marked as recycled
            for k, rv in ntfs.recycled.items():
                if k not in ntfs.entries:
                    entry = dict(rv["entry"], display=rv["original_path"])
                    entry["recycled"] = {x: rv[x] for x in ("recycle_path", "deleted_utc", "i_file", "recycled_item")}
                    ntfs.entries[k] = entry
            word_hits = {q: {ntfs.display.get(k, k) for k in keys} for q, keys in ntfs.word_hits.items()}
            bodyfile, has_bf = ntfs.entries, True
            index = BodyfileIndex(bodyfile)
            index.add_changes((t, k) for k, evs in ntfs.journal.items() for t, reasons in evs
                              if _ntfs.WRITE_REASONS.intersection(reasons))
            stats["bodyfile_entries"] = 0
            stats["mft_entries_kept"] = len(bodyfile)
            stats["journal_paths_kept"] = len(ntfs.journal)

    def shown(key: str) -> str:
        return ntfs.display.get(key, key) if ntfs is not None else key

    # Index words on Linux: the bodyfile is already in memory.
    if posix and index is not None and word_calls:
        wq = _ntfs.WordQueries({rid: w for rid, (_c, w) in word_calls.items()})
        for p in index.by_path:
            for q in wq.match(p):
                word_hits.setdefault(q, set()).add(p)
    word_paths = {rid: _widest_matches(word_calls[rid][1], sorted(paths))[:MAX_WORD_MATCHES]
                  for rid, paths in word_hits.items() if rid in word_calls}
    # File tools rebuilt from index words: one file record per matched path.
    for rid, (call, _w) in word_calls.items():
        name = (call.tool_name or "").lower()
        if name in SHELL_TOOLS or name in CODE_TOOLS:
            continue  # handled with the other shell calls below
        op = next((o for t, o in FILE_TOOL_OPS if t in name), "access")
        for p, ambiguous in word_paths.get(rid, []):
            f = _derived_file_record(call, p, op, ["index_words"], f"filecheck|words|{rid}|{plat.key(p)}")
            if ambiguous:
                f.extra["ambiguous_words"] = True
            f.notes = _detection_note(["index_words"], ambiguous)
            records.append(f)
            stats["detected_by_index_words"] += 1

    # 1 + 3: existing file_operation records (file tools)
    for f in records:
        if f.artifact_type != "file_operation" or "on_disk" in f.extra:
            continue
        call = calls.get(_call_key(f))
        home, cwd = context(call) if call is not None else (plat.home(f.source_original_path), None)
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
        if w and not _estimated(call):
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
        ops, arg_cwd = plat.parse(args)
        cwd = arg_cwd or cwd
        window, wnote = window_for(call) if has_bf else (None, None)

        found: dict = {}  # resolved or raw path -> info
        for p, ambiguous in word_paths.get(call.record_id, []):
            info = found.setdefault(plat.key(p), {"raw": p, "ops": [], "detection": set(), "cwd": None})
            info["detection"].add("index_words")
            info["ambiguous"] = ambiguous
        cur = cwd
        for raw, op, cd in ops:
            if op == "cd":
                p, _ = plat.resolve(cd, home, cur)
                cur = p or cur
                continue
            p, how = plat.resolve(raw, home, cur)
            k = plat.key(p) if p else raw
            info = found.setdefault(k, {"raw": raw, "ops": [], "detection": set(), "cwd": cur})
            if op not in info["ops"]:
                info["ops"].append(op)
            info["detection"].add("command")

        # an estimated run (index-rebuilt call) is too loose to name files by their times alone
        if window and index is not None and not _estimated(call):
            hits = {p for p in index.changed_between(*window) if not plat.is_noise(p)}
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
                    found[entry + "/"] = {"raw": shown(entry), "ops": ["changed"], "detection": {"time_window"},
                                          "group": [shown(m) for m in members], "cwd": cur}
                else:
                    found[entry] = {"raw": shown(entry), "ops": ["changed"], "detection": {"time_window"}, "cwd": cur}

        shared = bool(window) and max(window_owners.get(s, 0) for s in range(window[0], window[1] + 1)) > 1
        emitted = 0
        prio = lambda d: 0 if "command" in d else 1 if "index_words" in d else 2  # noqa: E731
        for k, info in sorted(found.items(), key=lambda kv: (prio(kv[1]["detection"]), kv[0])):
            if emitted >= MAX_RECORDS_PER_CALL:
                stats["omitted_over_cap"] += 1
                continue
            det = sorted(info["detection"])
            op = info["ops"][0] if info["ops"] else ("changed" if "time_window" in det else "access")
            group = info.get("group")
            content = info["raw"]
            f = _derived_file_record(call, content, op, det, f"filecheck|{call.tool_call_id or call.record_id}|{k}")
            f.extra["operations"] = info["ops"]
            if info.get("ambiguous"):
                f.extra["ambiguous_words"] = True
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
            f.notes = _detection_note(det, info.get("ambiguous"))
            new.append(f)
            emitted += 1
            for d in det:
                stats[f"detected_by_{d}"] += 1
            if len(det) == 2:
                stats["detected_by_both"] += 1
    records.extend(new)
    stats["file_operations_added"] = len(new)
    _verdicts(records, calls, window_for, index, stats, plat)
    if ntfs is not None:
        _journal_verdicts(records, calls, window_for, ntfs, plat, stats)
        _recycle_verdicts(records, stats)
    return dict(stats)


def _verdicts(records: list, calls: dict, window_for, index, stats, plat=None) -> None:
    """One verdict per file record, and the later changes to the same file with the recorded
    action (if any) whose run explains each of them."""
    ops = [f for f in records if f.artifact_type == "file_operation"]
    windows = {}
    for f in ops:
        call = calls.get(_call_key(f))
        w = window_for(call)[0] if call is not None else None
        windows[id(f)] = w
        if w:
            f.extra["call_window_utc"] = [epoch_to_iso(w[0] + WINDOW_BEFORE_S), epoch_to_iso(w[1] - WINDOW_AFTER_S)]
    key = plat.key if plat is not None else (lambda p: p)
    by_path = defaultdict(list)
    for f in ops:
        p = f.extra.get("resolved_path") or f.extra.get("path") or f.content
        if p and f.extra.get("on_disk") == "present":
            by_path[key(p)].append(f)

    def explain(f, path, t):
        """The latest other recorded action on PATH whose run contains time T."""
        hits = [g for g in by_path.get(path, []) if g is not f and windows.get(id(g))
                and windows[id(g)][0] <= t <= windows[id(g)][1]]
        if not hits:
            return None
        g = max(hits, key=lambda g: windows[id(g)][0])
        return {"session_id": g.session_id, "tool_call_id": g.tool_call_id, "tool_name": g.tool_name,
                "timestamp_utc": g.timestamp_utc, "operation": g.extra.get("operation"),
                "call_record_id": g.extra.get("call_record_id")}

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
        path = key(e.get("resolved_path") or e.get("path") or f.content or "")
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
            last = max([t for t in (entry.get(k) for k in _change_keys(op)) if isinstance(t, int) and t > 0] or [0])
            if not last:
                v = "exists"  # no usable time on disk: present, but not confirmed either way
                e["no_file_times"] = True
            elif last > w[1]:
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


# ---------------------------------------------------------------- Windows: the NTFS change journal
JOURNAL_GAP_S = 2        # $J writes several records per change; records this close together are one change
MAX_JOURNAL_EVENTS = 12  # later changes listed per file record


def _journal_changes(events: list) -> list:
    """Group raw $J records [(epoch, reasons)] into changes [{start, end, reasons}]."""
    out: list = []
    for t, reasons in events:
        rs = set(reasons)
        if not _ntfs.CHANGE_REASONS & rs:
            if out and t - out[-1]["end"] <= JOURNAL_GAP_S:
                out[-1]["end"] = t  # a Close or attribute record that ends the change
            continue
        if out and t - out[-1]["end"] <= JOURNAL_GAP_S and not (out[-1]["reasons"] & _ntfs.DELETE_REASONS):
            out[-1]["end"] = t
            out[-1]["reasons"] |= rs
        else:
            out.append({"start": t, "end": t, "reasons": rs})
    return out


def _change_kind(reasons: set) -> str:
    if reasons & _ntfs.DELETE_REASONS:
        return "deleted"
    if reasons & _ntfs.RENAME_OLD:
        return "renamed"      # moved or renamed away from this path
    if reasons & _ntfs.CREATE_REASONS:
        return "replaced"     # created (again) at this path
    if reasons & _ntfs.RENAME_NEW:
        return "moved_in"     # another file renamed onto this path
    return "modified"


def _journal_verdicts(records: list, calls: dict, window_for, ntfs, plat, stats) -> None:
    """Refine the snapshot verdicts with the $J history of each path.

    The $MFT, like a bodyfile, only holds a file's latest times, so a file changed again after
    the agent wrote it can only be 'changed later'. The $J keeps each change: a write inside the
    call's run is confirmed even when later changes follow, and when the journal reaches back
    before the call and shows nothing during it, the call did not change the file."""
    ops = [f for f in records if f.artifact_type == "file_operation"]
    windows, by_key = {}, defaultdict(list)
    for f in ops:
        call = calls.get(_call_key(f))
        w = window_for(call)[0] if call is not None else None
        windows[id(f)] = w
        p = f.extra.get("resolved_path") or f.extra.get("path") or f.content
        if p and w:
            by_key[plat.key(p)].append(f)

    def explain(f, key, t):
        hits = [g for g in by_key.get(key, []) if g is not f and windows[id(g)][0] <= t <= windows[id(g)][1]]
        if not hits:
            return None
        g = max(hits, key=lambda g: windows[id(g)][0])
        return {"session_id": g.session_id, "tool_call_id": g.tool_call_id, "tool_name": g.tool_name,
                "timestamp_utc": g.timestamp_utc, "operation": g.extra.get("operation"),
                "call_record_id": g.extra.get("call_record_id")}

    for f in ops:
        e = f.extra
        w = windows.get(id(f))
        if e.get("on_disk") not in ("present", "not_found") or e.get("group_count") or not w:
            continue
        path = e.get("resolved_path") or e.get("path") or f.content
        key = plat.key(path)
        cov = ntfs.drive_coverage(key)
        covered = bool(cov and cov[0] <= w[0] + WINDOW_BEFORE_S and cov[1] >= w[1] - WINDOW_AFTER_S)
        changes = _journal_changes(ntfs.journal.get(key, []))
        during = [c for c in changes if c["start"] <= w[1] and c["end"] >= w[0]]
        after = [c for c in changes if c["start"] > w[1]]
        j = {"covered": covered,
             "starts_utc": _ntfs.iso(cov[0]) if cov else None, "ends_utc": _ntfs.iso(cov[1]) if cov else None,
             "during": [{"time_utc": _ntfs.iso(c["start"]), "kind": _change_kind(c["reasons"]),
                         "reasons": sorted(c["reasons"])} for c in during]}
        op = e.get("operation") or "access"
        old = v = e.get("disk_verdict")
        reasons_during = set().union(*(c["reasons"] for c in during)) if during else set()
        if op in PERMISSION_OPS:
            raw = [r for t, rs in ntfs.journal.get(key, []) if w[0] <= t <= w[1] for r in rs]
            if _ntfs.PERMISSION_REASONS.intersection(raw):
                v, j["confirms"] = "confirmed", True
                j["during"] += [{"time_utc": _ntfs.iso(t), "kind": "permissions", "reasons": list(rs)}
                                for t, rs in ntfs.journal.get(key, [])
                                if w[0] <= t <= w[1] and _ntfs.PERMISSION_REASONS.intersection(rs)][:1]
            elif covered and v in ("confirmed", "changed_later"):
                if v == "confirmed":
                    e["journal_disagrees"] = True
                else:
                    v = "not_changed"
        elif op in WRITE_OPS:
            if reasons_during & _ntfs.WRITE_REASONS:
                v, j["confirms"] = "confirmed", True
            elif covered and v in ("confirmed", "changed_later"):
                if v == "confirmed":
                    e["journal_disagrees"] = True  # times fall in the run but the journal saw no write
                else:
                    v = "not_changed"
        elif op == "delete":
            if reasons_during & (_ntfs.DELETE_REASONS | _ntfs.RENAME_OLD):
                v, j["confirms"] = "deleted", True
            elif covered and v == "deleted":
                j["confirms"] = False  # absent at collection, but not removed while this call ran
        if after and (op in WRITE_OPS or op == "delete") and (covered or not e.get("later_events")):
            events = [{"kind": _change_kind(c["reasons"]), "time_utc": _ntfs.iso(c["start"]),
                       "by": explain(f, key, int(c["start"])), "source": "$J"} for c in after]
            e["later_events"] = events[:MAX_JOURNAL_EVENTS]
            if len(events) > MAX_JOURNAL_EVENTS:
                e["later_events_more"] = len(events) - MAX_JOURNAL_EVENTS
            e.pop("changed_later_by", None)
            if events[-1]["by"]:
                e["changed_later_by"] = events[-1]["by"]
        if v == "confirmed" and e.get("later_events"):
            e.pop("size_mismatch", None)
        e["journal"] = j
        if v != old:
            e["disk_verdict"] = v
            stats[f"verdict_{old}"] -= 1
            stats[f"verdict_{v}"] += 1
        stats["journal_confirmed"] += 1 if j.get("confirms") else 0
        stats["journal_not_covered"] += 0 if covered else 1
    for k in [k for k, n in stats.items() if k.startswith("verdict_") and n <= 0]:
        del stats[k]
