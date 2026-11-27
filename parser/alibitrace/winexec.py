"""Windows execution evidence: Prefetch, Amcache and SRUM, matched to the agent's tool calls.

The parser does not read .pf files, Amcache.hve or SRUDB.dat itself. KAPE collects them and
Eric Zimmerman's PECmd, AmcacheParser and SrumECmd turn them into CSV; this module reads that
CSV. Files are recognised by their header row wherever they sit, the same way ntfs.py finds
MFTECmd output (the collection, ``--fs-evidence`` folders, KAPE's module output folders).

What each source says, and how far it can be trusted:

- Prefetch (PECmd): a program started at a given time (the last eight start times per
  program, plus a run count). The recorded time can lag the real start by about ten seconds.
- Amcache (AmcacheParser file entries): a program file was present (and usually run) on the
  host, with its SHA-1 and the time its entry was written, which approximates first sight.
- SRUM (SrumECmd): per program, CPU time, disk bytes and network bytes, summed over about one
  hour. The row time is the end of that hour.

They are matched to tool calls by time, like filecheck.py matches file changes: a Prefetch run
inside a call's run window (``time_window``) and, when the call's command names the program, by
the command too (``command``). SRUM rows only say "in that hour", so they are tied to a call only
for programs the call is already known to have run. Three things come out of it:

1. tool calls logged without arguments (rebuilt from agent.log) get the programs that started
   while they ran (``extra.execution.inferred``);
2. programs the agent wrote to disk (downloads, copies) are flagged when they ran or appear in
   Amcache or SRUM (``extra.agent_download``);
3. runs and SRUM activity of the agent programs themselves (Hermes, Ollama, OpenClaw, LM Studio)
   at times no surviving chat covers (``extra.no_chat``).

Every source has an explicit status in the summary (``found``, ``empty`` or ``missing``) and every
tool call an ``extra.execution.status`` (``matched``, ``none`` or ``not_checked`` with a reason),
so "no program ran" is never confused with "Prefetch was not collected".
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Iterable, Optional

from . import ntfs as _ntfs
from .schema import Record

csv.field_size_limit(1 << 24)

PECMD_COLUMNS = {"ExecutableName", "RunCount", "LastRun", "FilesLoaded"}
PECMD_TIMELINE_COLUMNS = {"RunTime", "ExecutableName"}
AMCACHE_FILE_COLUMNS = {"FullPath", "SHA1", "FileKeyLastWriteTimestamp"}
SRUM_APP_COLUMNS = {"ExeInfo", "ForegroundCycleTime", "BackgroundCycleTime"}
SRUM_NET_COLUMNS = {"ExeInfo", "BytesReceived", "BytesSent"}

SOURCES = ("prefetch", "amcache", "srum")
SOURCE_LABEL = {"prefetch": "Prefetch", "amcache": "Amcache", "srum": "SRUM"}
SOURCE_TOOL = {"prefetch": "PECmd", "amcache": "AmcacheParser", "srum": "SrumECmd"}
SOURCE_PATH = {"prefetch": "C:/Windows/Prefetch/*.pf", "amcache": "C:/Windows/appcompat/Programs/Amcache.hve",
               "srum": "C:/Windows/System32/sru/SRUDB.dat"}
MISSING_MEANS = {
    "prefetch": "program start times cannot be matched to tool calls. Prefetch may also be turned off on the "
                "host (EnablePrefetcher = 0, common on servers and some SSD installs)",
    "amcache": "no file hashes or first-seen times for the programs that ran",
    "srum": "no per-program CPU or network use; hours of agent activity without a chat cannot be found",
}

WINDOW_BEFORE_S = 1
PREFETCH_LAG_S = 10      # the recorded run time can be up to ~10 s after the process started
AMCACHE_LAG_S = 60       # the entry is written shortly after the first run
MAX_WINDOW_S = 900       # as filecheck: long calls are capped to keep the match meaningful
SRUM_INTERVAL_S = 3600   # SRUM sums about one hour per row; the row time ends the hour
CHAT_MARGIN_S = 600      # a run this close to a chat record counts as covered by the chat
MAX_RUNS_PER_CALL = 20

# Agent programs by path or name, and the app whose chats would explain them.
AGENT_PROGRAMS = (
    ("hermes", re.compile(r"(?i)hermes")),
    ("ollama", re.compile(r"(?i)ollama")),
    ("openclaw", re.compile(r"(?i)openclaw|clawdbot|moltbot")),
    ("lmstudio", re.compile(r"(?i)lm[ -]?studio|(?:^|/)lms\.exe$|llmster")),
    ("other", re.compile(r"(?i)llama-server|llama-cli|koboldcpp|gpt4all|text-generation-webui|open-webui|vllm")),
)
EXECUTABLE_EXT = (".exe", ".dll", ".msi", ".msix", ".appx", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs",
                  ".hta", ".jar", ".sys", ".cpl")
WRITE_OPS = ("write", "append", "create", "copy", "move", "changed", "download", "extract")
CHAT_TYPES = ("message", "tool_call", "tool_result")
# Windows background programs that start on their own every few minutes. A run of one of these
# inside a call's window is dropped unless the call's command names it.
BACKGROUND = {
    "svchost", "backgroundtaskhost", "runtimebroker", "searchprotocolhost", "searchfilterhost", "searchindexer",
    "wmiprvse", "dllhost", "taskhostw", "mpcmdrun", "msmpeng", "sppsvc", "smartscreen", "werfault", "wermgr",
    "compattelrunner", "tiworker", "trustedinstaller", "mousocoreworker", "sihclient", "usoclient", "audiodg",
    "consent", "backgroundtransferhost", "musnotification", "musnotifyicon", "devicecensus", "sdiagnhost",
    "msiexec", "wuauclt", "taskeng", "rundll32", "conhost", "ctfmon", "smss", "csrss", "wininit", "lsass",
    "upfc", "sgrmbroker", "securityhealthservice", "securityhealthhost", "msedgewebview2", "microsoftedgeupdate",
    "googleupdate", "onedrive", "filecoauth", "officeclicktorun", "sppextcomobj", "slui", "provtool",
    "aggregatorhost", "tabtip", "textinputhost", "startmenuexperiencehost", "searchapp", "searchhost",
    "shellexperiencehost", "applicationframehost", "systemsettings", "useroobebroker", "lockapp", "dashost",
    "fontdrvhost", "dwm", "sihost", "explorer", "userinit", "logonui", "winlogon", "vssvc", "spoolsv",
}


# ---------------------------------------------------------------- paths and names
_VOLUME = re.compile(r"^/*(?:volume\{[^}]*\}|device/harddiskvolume\d+|\?\?/[a-z]:|[a-z]:)/", re.I)


def exe_key(path: Optional[str]) -> str:
    """A volume-free, case-folded key for a program path, so the forms the tools write agree:
    '\\VOLUME{01d..}\\USERS\\BOB\\X.EXE' (PECmd), 'c:\\users\\bob\\x.exe' (AmcacheParser),
    '\\Device\\HarddiskVolume3\\Users\\bob\\x.exe' (SrumECmd) -> 'users/bob/x.exe'.
    The drive is dropped because Prefetch and SRUM do not record it as a letter."""
    p = (path or "").strip().strip('"').replace("\\", "/").casefold()
    p = _VOLUME.sub("", p)
    return re.sub(r"/{2,}", "/", p).strip("/")


def basename(path: Optional[str]) -> str:
    return exe_key(path).rsplit("/", 1)[-1]


def stem(name: str) -> str:
    n = basename(name)
    return n[:-4] if n.endswith(".exe") else n


def agent_app(path: Optional[str]) -> Optional[str]:
    """The agent the program belongs to ('hermes', 'ollama', ...), or None."""
    key = exe_key(path)
    if not key:
        return None
    for app, rx in AGENT_PROGRAMS:
        if rx.search(key):
            return app
    return None


def is_background(path: Optional[str]) -> bool:
    return stem(path or "") in BACKGROUND


def parse_time(value: Optional[str]) -> Optional[float]:
    """EZ tools times ('2026-11-18 14:06:25', optionally fractional or with 'T'/'Z'), UTC."""
    if not value:
        return None
    return _ntfs.parse_time(value.strip().replace("T", " ").rstrip("Z"))


iso = _ntfs.iso


def _int(v) -> Optional[int]:
    try:
        return int(float(str(v).strip()))
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- finding the CSVs
def find_csvs(dirs: Iterable[str]) -> dict:
    """{'prefetch': [...], 'prefetch_timeline': [...], 'amcache': [...], 'srum_app': [...], 'srum_net': [...]}:
    EZ tools CSVs below DIRS, recognised by their header row."""
    found = {"prefetch": [], "prefetch_timeline": [], "amcache": [], "srum_app": [], "srum_net": []}
    seen = set()
    for d in dirs:
        if not d or not os.path.isdir(d):
            continue
        for dirpath, _dirnames, filenames in os.walk(d):
            for name in sorted(filenames):
                if not name.lower().endswith(".csv"):
                    continue
                path = os.path.join(dirpath, name)
                real = os.path.realpath(path)
                if real in seen:
                    continue
                seen.add(real)
                cols = _ntfs._header(path)
                if PECMD_COLUMNS <= cols:
                    found["prefetch"].append(path)
                elif PECMD_TIMELINE_COLUMNS <= cols and "RunCount" not in cols:
                    found["prefetch_timeline"].append(path)
                elif AMCACHE_FILE_COLUMNS <= cols:
                    found["amcache"].append(path)
                elif SRUM_APP_COLUMNS <= cols:
                    found["srum_app"].append(path)
                elif SRUM_NET_COLUMNS <= cols:
                    found["srum_net"].append(path)
    return found


def _rows(path: str):
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        yield from csv.DictReader(fh)


# ---------------------------------------------------------------- reading the sources
class ExecEvidence:
    def __init__(self):
        self.runs: list = []      # {exe, key, path, time, run_count, prefetch_file, csv}
        self.amcache: list = []   # {key, path, time, sha1, size, product, version, description, csv}
        self.srum: list = []      # {kind, key, path, time, user, ... counters, csv}
        self.csvs: dict = {}
        self.warnings: list = []
        self.stats = defaultdict(int)

    def status(self, source: str) -> str:
        files = {"prefetch": ("prefetch", "prefetch_timeline"), "amcache": ("amcache",),
                 "srum": ("srum_app", "srum_net")}[source]
        if not any(self.csvs.get(k) for k in files):
            return "missing"
        rows = {"prefetch": self.runs, "amcache": self.amcache, "srum": self.srum}[source]
        return "found" if rows else "empty"


def _exe_path(exe: str, files_loaded: str) -> Optional[str]:
    """The full path of the program from PECmd's FilesLoaded list (Prefetch stores the
    name only, cut to 29 characters)."""
    name = exe.casefold()
    for item in re.split(r",\s*|\r?\n", files_loaded or ""):
        b = item.strip().replace("\\", "/").rsplit("/", 1)[-1].casefold()
        if b and (b == name or (len(name) >= 29 and b.startswith(name))):
            return item.strip()
    return None


def load(csvs: dict) -> ExecEvidence:
    ev = ExecEvidence()
    ev.csvs = {k: list(v) for k, v in csvs.items()}
    runs: dict = {}  # (exe stem cut to 29, whole second) -> run

    def add_run(exe, path, t, csv_path, run_count=None, pf=None, last=False):
        k = (basename(exe)[:29], int(t))
        r = runs.get(k)
        if r is None:
            r = runs[k] = {"exe": basename(exe) or exe, "path": path, "key": exe_key(path) if path else basename(exe),
                           "time": t, "run_count": run_count, "prefetch_file": pf, "csv": csv_path,
                           "last_run": last}
        else:  # PECmd main output and its timeline name the same run
            if path and "/" in exe_key(path) and "/" not in r["key"]:
                r["path"], r["key"] = path, exe_key(path)
            r["run_count"] = r["run_count"] or run_count
            r["prefetch_file"] = r["prefetch_file"] or pf
            r["last_run"] = r["last_run"] or last

    for path in csvs.get("prefetch", []):
        for row in _rows(path):
            ev.stats["prefetch_rows"] += 1
            exe = (row.get("ExecutableName") or "").strip()
            if not exe:
                continue
            full = _exe_path(exe, row.get("FilesLoaded") or "")
            count = _int(row.get("RunCount"))
            pf = row.get("SourceFilename") or None
            for col in ["LastRun"] + [f"PreviousRun{i}" for i in range(7)]:
                t = parse_time(row.get(col))
                if t is not None:
                    add_run(exe, full, t, path, count, pf, col == "LastRun")
            if _ntfs._true(row.get("ParsingError")):
                ev.warnings.append(f"{os.path.basename(path)}: PECmd could not parse {pf or exe}")
    for path in csvs.get("prefetch_timeline", []):
        for row in _rows(path):
            ev.stats["prefetch_timeline_rows"] += 1
            exe_path = (row.get("ExecutableName") or "").strip()
            t = parse_time(row.get("RunTime"))
            if exe_path and t is not None:
                add_run(basename(exe_path), exe_path if "/" in exe_key(exe_path) else None, t, path)
    ev.runs = sorted(runs.values(), key=lambda r: (r["time"], r["key"]))

    seen_am = set()
    for path in csvs.get("amcache", []):
        for row in _rows(path):
            ev.stats["amcache_rows"] += 1
            full = (row.get("FullPath") or "").strip()
            t = parse_time(row.get("FileKeyLastWriteTimestamp"))
            if not full:
                continue
            sha1 = (row.get("SHA1") or "").strip().lower()
            sha1 = sha1[4:] if sha1.startswith("0000") and len(sha1) == 44 else sha1
            k = (exe_key(full), sha1, t)
            if k in seen_am:  # the same file listed as associated and unassociated
                continue
            seen_am.add(k)
            ev.amcache.append({"key": exe_key(full), "path": full, "time": t, "sha1": sha1 or None,
                               "size": _int(row.get("Size")), "product": row.get("ProductName") or None,
                               "version": row.get("Version") or row.get("ProductVersion") or None,
                               "description": row.get("Description") or None,
                               "os_component": _ntfs._true(row.get("IsOsComponent")), "csv": path})
    ev.amcache.sort(key=lambda a: (a["time"] or 0, a["key"]))

    for kind, files in (("app", csvs.get("srum_app", [])), ("net", csvs.get("srum_net", []))):
        for path in files:
            for row in _rows(path):
                ev.stats[f"srum_{kind}_rows"] += 1
                exe = (row.get("ExeInfo") or "").strip()
                t = parse_time(row.get("Timestamp"))
                if not exe or t is None:
                    continue
                s = {"kind": kind, "key": exe_key(exe), "path": exe, "time": t, "csv": path,
                     "user": row.get("UserName") or row.get("Sid") or None}
                if kind == "app":
                    for col in ("ForegroundCycleTime", "BackgroundCycleTime", "ForegroundBytesRead",
                                "ForegroundBytesWritten", "BackgroundBytesRead", "BackgroundBytesWritten", "FaceTime"):
                        s[col] = _int(row.get(col)) or 0
                else:
                    s["BytesSent"], s["BytesReceived"] = _int(row.get("BytesSent")) or 0, _int(row.get("BytesReceived")) or 0
                    s["interface"] = row.get("InterfaceType") or None
                    s["profile"] = row.get("ProfileName") or None
                ev.srum.append(s)
    ev.srum.sort(key=lambda s: (s["time"], s["key"], s["kind"]))
    return ev


# ---------------------------------------------------------------- tool calls
def _epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(ts, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _no_args(call: Record) -> bool:
    a = (call.tool_args or "").strip()
    return a in ("", "{}", "null", "[]", '""')


_WORD = re.compile(r"[A-Za-z0-9_.+-]+")


def named_programs(call: Record) -> set:
    """Program stems a call's arguments mention ('curl', 'python', 'setup'), for the command match."""
    if _no_args(call):
        return set()
    try:
        args = json.loads(call.tool_args)
        text = json.dumps(args) if not isinstance(args, str) else args
    except (ValueError, TypeError):
        text = call.tool_args or ""
    text = text.replace("\\\\", "/").replace("\\", "/")
    out = set()
    for w in _WORD.findall(text):
        w = w.casefold().rsplit("/", 1)[-1]
        out.add(w[:-4] if w.endswith(".exe") else w)
    return out


class _Calls:
    """Tool calls with their run windows, for 'which calls ran at time T'."""

    def __init__(self, records: list):
        results = {(r.app, r.session_id, r.tool_call_id): r for r in records
                   if r.artifact_type == "tool_result" and r.tool_call_id}
        self.items = []
        for c in records:
            if c.artifact_type != "tool_call" or (c.extra or {}).get("compaction_replay"):
                continue
            start = _epoch(c.timestamp_utc)
            if start is None:
                continue
            res = results.get((c.app, c.session_id, c.tool_call_id)) if c.tool_call_id else None
            end = _epoch(res.timestamp_utc) if res is not None else None
            if end is None and isinstance(c.extra.get("duration_s"), (int, float)):
                end = start + c.extra["duration_s"]
            if end is None or end < start:
                end = start
            capped = end - start > MAX_WINDOW_S
            end = min(end, start + MAX_WINDOW_S)
            self.items.append((start, end, capped, c))
        self.items.sort(key=lambda x: x[0])
        self.starts = [x[0] for x in self.items]

    def during(self, t: float, lag: float) -> list:
        """Calls whose window [start - 1 s, end + LAG] holds T."""
        hi = bisect.bisect_right(self.starts, t + WINDOW_BEFORE_S)
        lo = bisect.bisect_left(self.starts, t - MAX_WINDOW_S - lag - 1)
        return [x for x in self.items[lo:hi] if x[0] - WINDOW_BEFORE_S <= t <= x[1] + lag]

    def starting_in(self, a: float, b: float) -> list:
        lo, hi = bisect.bisect_right(self.starts, a), bisect.bisect_right(self.starts, b)
        return self.items[lo:hi]


def _call_ref(c: Record, how: list, extra: Optional[dict] = None) -> dict:
    ref = {"record_id": c.record_id, "app": c.app, "session_id": c.session_id, "tool_call_id": c.tool_call_id,
           "tool_name": c.tool_name, "timestamp_utc": c.timestamp_utc, "detection": sorted(how)}
    if extra:
        ref.update(extra)
    return ref


def _chat_spans(records: list) -> dict:
    """app -> Spans of times covered by a surviving chat (each session's first to last message,
    tool call or result, widened by CHAT_MARGIN_S). Key None holds every app's spans."""
    by_session = defaultdict(list)
    for r in records:
        if r.artifact_type in CHAT_TYPES:
            t = _epoch(r.timestamp_utc)
            if t is not None:
                by_session[(r.app, r.session_id)].append(t)
    ranges = defaultdict(list)
    for (app, _sid), ts in by_session.items():
        span = (min(ts) - CHAT_MARGIN_S, max(ts) + CHAT_MARGIN_S)
        ranges[app].append(span)
        ranges[None].append(span)
    return {app: _ntfs.Spans(r) for app, r in ranges.items()}


def _overlaps(spans, a: float, b: float) -> bool:
    if spans is None or not spans.ranges:
        return False
    i = bisect.bisect_right(spans.starts, b) - 1
    return i >= 0 and spans.ranges[i][1] >= a


def _downloads(records: list) -> dict:
    """exe_key -> the agent's file record that wrote that program (the latest one)."""
    out = {}
    for f in records:
        if f.artifact_type != "file_operation":
            continue
        e = f.extra or {}
        path = e.get("resolved_path") or e.get("path") or f.content or ""
        ops = set(e.get("operations") or [e.get("operation")])
        if not path or not ops & set(WRITE_OPS) or e.get("group_count"):
            continue
        if not path.casefold().endswith(EXECUTABLE_EXT):
            continue
        if not re.match(r"^[A-Za-z]:[\\/]", path) and not path.startswith(("/", "\\")):
            continue  # unresolved relative path: no reliable key
        k = exe_key(path)
        t = _epoch(f.timestamp_utc)
        prev = out.get(k)
        if prev is None or (t or 0) >= (prev["t"] or 0):
            out[k] = {"t": t, "path": path, "file_record_id": f.record_id, "app": f.app,
                      "session_id": f.session_id, "tool_call_id": f.tool_call_id, "tool_name": f.tool_name,
                      "timestamp_utc": f.timestamp_utc,
                      "call_record_id": e.get("call_record_id"), "on_disk": e.get("on_disk"),
                      "operation": e.get("operation")}
    return out


def _download_ref(d: dict) -> dict:
    return {k: d[k] for k in ("path", "file_record_id", "app", "session_id", "tool_call_id", "tool_name",
                              "timestamp_utc", "call_record_id", "operation") if d.get(k) is not None}


_SHA_CACHE: dict = {}


def _csv_sha256(path: str) -> Optional[str]:
    key = (os.path.realpath(path), os.path.getsize(path), os.path.getmtime(path))
    if key not in _SHA_CACHE:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        _SHA_CACHE[key] = h.hexdigest()
    return _SHA_CACHE[key]


# ---------------------------------------------------------------- main entry
def check_execution(records: list, csvs: Optional[dict], host: Optional[str] = None,
                    os_name: Optional[str] = "windows") -> dict:
    """Add 'execution' records (app 'windows') for Prefetch runs, Amcache entries and SRUM rows that
    concern the agent, and annotate every tool call with extra.execution. Returns the summary."""
    csvs = csvs or {}
    ev = load(csvs)
    status = {s: ev.status(s) for s in SOURCES}
    calls = _Calls(records)
    chats = _chat_spans(records)
    downloads = _downloads(records)
    stats = defaultdict(int)
    new: list = []
    by_call = defaultdict(list)       # call record id -> [(kind, record)]
    named_cache: dict = {}

    def named(c):
        if id(c) not in named_cache:
            named_cache[id(c)] = named_programs(c)
        return named_cache[id(c)]

    def make(source, t, content, original, extra, locator) -> Record:
        r = Record(app="windows", artifact_type="execution", host=host, os=os_name,
                   timestamp_utc=iso(t) if t is not None else None,
                   timestamp_origin={"prefetch": "Prefetch run time (UTC; can lag the start by ~10 s)",
                                     "amcache": "Amcache file key last write (UTC; approximates first sight)",
                                     "srum": "SRUM row time (UTC; ends a period of about one hour)"}[source],
                   content=content)
        csv_path = extra.pop("_csv")
        # Provenance is the CSV the record was read from; the original artifact is named in extra.
        r.source_file = os.path.basename(csv_path)
        r.source_sha256 = _csv_sha256(csv_path)
        r.extra = {"source": source, "locator": locator, "artifact_path": original, "csv": csv_path, **extra}
        return r

    # ---- Prefetch runs
    run_programs = defaultdict(set)   # call record id -> exe keys it ran (for SRUM)
    for run in ev.runs:
        t = run["time"]
        app = agent_app(run["path"] or run["exe"])
        hits = calls.during(t, PREFETCH_LAG_S)
        refs = []
        for start, end, capped, c in hits:
            how = ["time_window"]
            if stem(run["exe"]) in named(c) or stem(run["exe"])[:25] in {n[:25] for n in named(c)}:
                how.append("command")
            elif is_background(run["exe"]):
                continue
            refs.append(_call_ref(c, how, {"window_capped": True} if capped else None))
        dl = downloads.get(run["key"])
        dl_ok = dl is not None and (dl["t"] is None or t >= dl["t"] - WINDOW_BEFORE_S)
        if not refs and not app and not dl_ok:
            continue
        no_chat = False
        if app:
            spans = chats.get(app) if app != "other" else chats.get(None)
            no_chat = not (spans and spans.contains(t))
        extra = {"_csv": run["csv"], "executable": run["exe"], "path": run["path"], "path_key": run["key"],
                 "run_time_utc": iso(t), "run_count": run["run_count"], "last_run": run["last_run"],
                 "prefetch_file": run["prefetch_file"], "calls": refs}
        if len(refs) > 1:
            extra["window_shared"] = True
        if app:
            extra["agent_program"] = app
            extra["no_chat"] = no_chat
            stats["agent_program_runs"] += 1
            stats["agent_runs_no_chat"] += 1 if no_chat else 0
        if dl_ok:
            extra["agent_download"] = _download_ref(dl)
            stats["downloaded_program_runs"] += 1
        label = run["path"] or run["exe"]
        r = make("prefetch", t, f"{run['exe']} started", (run["prefetch_file"] or "").replace("\\", "/") or None,
                 extra, f"prefetch|{run['key']}|{int(t)}")
        if refs and any("command" in x["detection"] for x in refs):
            r.notes = "Started while the agent's tool call ran, and the command names it"
        elif refs:
            r.notes = ("Started while the agent's tool call ran; the command does not name it, so another "
                       "process may have started it")
        elif no_chat:
            r.notes = "Agent program started with no surviving chat around this time"
        elif dl_ok:
            r.notes = "Program the agent wrote to disk, run later"
        else:
            r.notes = f"{label} started"
        if refs:
            stats["runs_matched_to_calls"] += 1
        new.append(r)
        for ref in refs:
            by_call[ref["record_id"]].append(("run", r))
            run_programs[ref["record_id"]].add(run["key"])
            run_programs[ref["record_id"]].add(basename(run["exe"]))

    # ---- Amcache entries
    kept_keys = {r.extra["path_key"] for r in new}
    for am in ev.amcache:
        t = am["time"]
        app = agent_app(am["path"])
        dl = downloads.get(am["key"])
        hits = [] if t is None or am["os_component"] or am["key"].startswith("windows/") else calls.during(t, AMCACHE_LAG_S)
        refs = [_call_ref(c, ["time_window"] + (["command"] if stem(am["path"]) in named(c) else []),
                          {"window_capped": True} if capped else None) for start, end, capped, c in hits]
        ran = am["key"] in kept_keys
        if not (refs or app or dl or ran):
            continue
        extra = {"_csv": am["csv"], "path": am["path"], "path_key": am["key"], "sha1": am["sha1"], "size": am["size"],
                 "product": am["product"], "version": am["version"], "description": am["description"],
                 "first_seen_utc": iso(t), "calls": refs}
        if app:
            extra["agent_program"] = app
        if dl:
            extra["agent_download"] = _download_ref(dl)
            stats["downloaded_programs_in_amcache"] += 1
        r = make("amcache", t, am["path"], "C:/Windows/appcompat/Programs/Amcache.hve", extra,
                 f"amcache|{am['key']}|{am['sha1']}|{int(t or 0)}")
        r.notes = ("First recorded while the agent's tool call ran" if refs else
                   "Program the agent wrote to disk, recorded by Amcache" if dl else
                   "Program file recorded by Amcache (presence; usually run)")
        stats["amcache_entries_kept"] += 1
        new.append(r)
        for ref in refs:
            by_call[ref["record_id"]].append(("amcache", r))

    # ---- SRUM rows
    for s in ev.srum:
        t = s["time"]
        a = t - SRUM_INTERVAL_S
        app = agent_app(s["path"])
        dl = downloads.get(s["key"])
        refs = []
        for start, end, capped, c in calls.starting_in(a, t):
            progs = run_programs.get(c.record_id, set())
            how = []
            if s["key"] in progs or basename(s["path"]) in progs:
                how.append("prefetch_run")
            if stem(s["path"]) in named(c):
                how.append("command")
            # The agent's own program is busy in every hour it works: that alone links nothing.
            if dl and dl.get("tool_call_id") == c.tool_call_id and dl.get("session_id") == c.session_id:
                how.append("agent_download")
            if how:
                refs.append(_call_ref(c, how + ["same_hour"]))
        if not (refs or app or dl):
            continue
        spans = chats.get(app) if app and app != "other" else chats.get(None)
        extra = {"_csv": s["csv"], "path": s["path"], "path_key": s["key"], "table": s["kind"],
                 "interval_start_utc": iso(a), "interval_end_utc": iso(t), "user": s["user"], "calls": refs}
        if s["kind"] == "app":
            extra.update({"cpu_foreground_cycles": s["ForegroundCycleTime"], "cpu_background_cycles": s["BackgroundCycleTime"],
                          "bytes_read": s["ForegroundBytesRead"] + s["BackgroundBytesRead"],
                          "bytes_written": s["ForegroundBytesWritten"] + s["BackgroundBytesWritten"],
                          "face_time": s["FaceTime"]})
            content = f"{basename(s['path']) or s['path']}: CPU and disk use"
        else:
            extra.update({"bytes_sent": s["BytesSent"], "bytes_received": s["BytesReceived"],
                          "interface": s["interface"], "profile": s["profile"]})
            content = f"{basename(s['path']) or s['path']}: network use"
        if app:
            extra["agent_program"] = app
            extra["no_chat"] = not _overlaps(spans, a, t)
            stats["agent_srum_rows"] += 1
            stats["agent_srum_rows_no_chat"] += 1 if extra["no_chat"] else 0
        if dl:
            extra["agent_download"] = _download_ref(dl)
            stats["downloaded_programs_in_srum"] += 1
        r = make("srum", t, content, "C:/Windows/System32/sru/SRUDB.dat", extra,
                 f"srum|{s['kind']}|{s['key']}|{int(t)}|{s['user'] or ''}")
        r.notes = ("Activity of an agent program in an hour with no surviving chat" if extra.get("no_chat")
                   else "Resource use in the hour the tool call ran (SRUM sums about an hour)" if refs
                   else "Resource use of an agent program" if app else "Resource use of a program the agent wrote")
        stats["srum_rows_kept"] += 1
        new.append(r)
        for ref in refs:
            by_call[ref["record_id"]].append(("srum", r))

    # ---- annotate every tool call
    missing = [SOURCE_LABEL[k] for k in SOURCES if status[k] != "found"]
    for start, end, capped, c in calls.items:
        hits = by_call.get(c.record_id, [])
        runs = [r for kind, r in hits if kind == "run"]
        info = {"status": "matched" if hits else ("none" if status["prefetch"] == "found" else "not_checked"),
                "prefetch_runs": len(runs), "amcache_entries": sum(1 for k, _ in hits if k == "amcache"),
                "srum_rows": sum(1 for k, _ in hits if k == "srum")}
        if info["status"] == "not_checked":
            info["reason"] = ("no Prefetch (PECmd CSV) in this collection" if status["prefetch"] == "missing"
                              else "the Prefetch CSV holds no runs")
        if missing:
            info["missing_sources"] = missing
        if runs:
            progs = []
            for r in sorted(runs, key=lambda r: r.timestamp_utc or ""):
                if r.extra["executable"] not in progs:
                    progs.append(r.extra["executable"])
            info["programs"] = progs[:MAX_RUNS_PER_CALL]
            if any(r.extra.get("agent_download") for r in runs):
                info["ran_agent_download"] = True
        if _no_args(c):
            info["arguments_logged"] = False
            if runs:
                info["inferred"] = True
                stats["calls_without_arguments_filled"] += 1
            stats["calls_without_arguments"] += 1
        if capped:
            info["window_capped"] = f"window capped at {MAX_WINDOW_S} s"
        c.extra["execution"] = info
        stats[f"calls_{info['status']}"] += 1

    # ---- programs the agent wrote: did they run?
    dl_summary = []
    for k, d in sorted(downloads.items(), key=lambda kv: kv[1]["t"] or 0):
        runs = [r for r in new if r.extra["source"] == "prefetch" and r.extra["path_key"] == k
                and r.extra.get("agent_download")]
        am = [r for r in new if r.extra["source"] == "amcache" and r.extra["path_key"] == k]
        sr = [r for r in new if r.extra["source"] == "srum" and r.extra["path_key"] == k]
        dl_summary.append({**_download_ref(d), "runs": len(runs),
                           "first_run_utc": min((r.timestamp_utc for r in runs), default=None),
                           "sha1": next((r.extra["sha1"] for r in am if r.extra.get("sha1")), None),
                           "in_amcache": bool(am), "srum_rows": len(sr),
                           "ran": "yes" if runs or sr else ("unknown" if status["prefetch"] != "found" else "no")})
    records.extend(new)

    sources = {}
    for s in SOURCES:
        files = [p for k in ({"prefetch": ("prefetch", "prefetch_timeline"), "amcache": ("amcache",),
                              "srum": ("srum_app", "srum_net")}[s]) for p in csvs.get(k, [])]
        sources[s] = {"status": status[s], "tool": SOURCE_TOOL[s], "artifact": SOURCE_PATH[s],
                      "csvs": [os.path.basename(p) for p in files]}
        if status[s] != "found":
            sources[s]["means"] = MISSING_MEANS[s]
            sources[s]["note"] = ("no %s CSV found" % SOURCE_TOOL[s]) if status[s] == "missing" else \
                ("the %s CSV has no usable rows" % SOURCE_TOOL[s])
    if status["srum"] == "found" and not csvs.get("srum_net"):
        sources["srum"]["note"] = "no SRUM NetworkUsages CSV: network use is not shown"
    if status["srum"] == "found" and not csvs.get("srum_app"):
        sources["srum"]["note"] = "no SRUM AppResourceUseInfo CSV: CPU use is not shown"
    coverage = {}
    if ev.runs:
        coverage["prefetch_utc"] = [iso(ev.runs[0]["time"]), iso(ev.runs[-1]["time"])]
    if ev.srum:
        coverage["srum_utc"] = [iso(ev.srum[0]["time"] - SRUM_INTERVAL_S), iso(ev.srum[-1]["time"])]
    out = {"sources": sources, "coverage": coverage, "downloads": dl_summary,
           "records_added": len(new), **dict(stats), **{k: v for k, v in ev.stats.items()}}
    out["warnings"] = ev.warnings
    return out
