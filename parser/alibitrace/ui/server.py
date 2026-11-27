"""The AlibiTrace web UI: a local server for uploading collections and browsing parsed cases.

Each upload becomes a case folder under the cases directory:

    <cases>/<case id>/case.json        name, uploaded file, hash, status, options
    <cases>/<case id>/evidence/<file>  the uploaded collection, unchanged
    <cases>/<case id>/out/             the parser output (records.jsonl, summary.json ...)

Cases are parsed one at a time by running ``python -m alibitrace parse`` in a
subprocess, so a large carve cannot take the server down with it.

The server binds to 127.0.0.1 only: cases hold evidence and, unless redacted,
credentials. Requests must name this server in the Host header (no DNS
rebinding), and every request that changes state must carry the
``X-AlibiTrace`` header, which a cross-site page cannot send without a CORS
preflight this server never grants.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import queue
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser
import zipfile
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

from .. import __version__, progress
from ..inputs.uac import _safe_component
from ..schema import ARTIFACT_TYPE_HELP, ATTRIBUTION_BASIS_HELP, ATTRIBUTION_HELP, PROVENANCE_HELP

log = logging.getLogger("alibitrace.ui")

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PACKAGE_PARENT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_CASES_DIR = os.path.join(os.path.expanduser("~"), "alibitrace-cases")
DEFAULT_PORT = 8765

ACCEPTED_SUFFIXES = (".tar.gz", ".tgz", ".tar", ".zip")
OUTPUT_FILES = {
    "records.jsonl": "application/x-ndjson",
    "records.csv": "text/csv",
    "summary.json": "application/json",
    "README.md": "text/markdown",
    "parser.log": "text/plain",
    "timeline.csv": "text/csv",
    "evidence_manifest.json": "application/json",
    "errors.jsonl": "application/x-ndjson",
    "metadata_requests.json": "application/json",
    "correlations.jsonl": "application/x-ndjson",
}
STATIC_TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}
CASE_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
CHUNK = 1 << 20

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_filename(name: str) -> str:
    name = os.path.basename(name.replace("\\", "/")).strip()
    return _safe_component(name) if name else ""


def accepted(filename: str) -> bool:
    return filename.lower().endswith(ACCEPTED_SUFFIXES)


def _parser_command(input_path: str, out: str) -> list[str]:
    # In a PyInstaller build sys.executable is AlibiTrace.exe, not Python.
    prefix = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "alibitrace"]
    return prefix + ["parse", input_path, "-o", out]


def extract_zip(archive: str, dest: str, on_progress=None) -> int:
    """Extract a zip collection, refusing members that would land outside ``dest``."""
    root = os.path.abspath(dest)
    count = 0
    with zipfile.ZipFile(archive) as zf:
        members = zf.infolist()
        total, done = sum(i.file_size for i in members), 0
        for info in members:
            if on_progress and total:
                on_progress(done / total)
            done += info.file_size
            name = info.filename.replace("\\", "/")
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts or re.match(r"^[A-Za-z]:", parts[0]):
                raise ValueError(f"unsafe path in zip: {info.filename!r}")
            target = os.path.abspath(os.path.join(root, *[_safe_component(p) for p in parts]))
            if os.path.commonpath([root, target]) != root:
                raise ValueError(f"unsafe path in zip: {info.filename!r}")
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, CHUNK)
            count += 1
    return count


EXTRACT_SHARE = 3.0      # percent of the progress bar for unpacking a zip, before the parser starts
EXTRAPOLATE_FROM = 30.0  # percent done after which this run's own pace predicts the rest


def _utc_seconds(stamp: Optional[str]) -> Optional[float]:
    try:
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def parse_duration(case: dict) -> Optional[float]:
    """How long this case's last successful parse took."""
    if case.get("parse_seconds"):
        return case["parse_seconds"]
    if case.get("status") != "ready":
        return None
    start, end = _utc_seconds(case.get("parse_started_utc")), _utc_seconds(case.get("parse_finished_utc"))
    return end - start if start is not None and end is not None and end > start else None


def expected_duration(case: dict, cases: list) -> Optional[float]:
    """A first guess from earlier parses: the same evidence if it was parsed before, else the usual
    time per byte of the other cases."""
    others = [c for c in cases if c.get("id") != case.get("id")]
    timed = [(c, parse_duration(c)) for c in [case] + others]
    timed = [(c, d) for c, d in timed if d]
    for c, d in timed:
        if c.get("sha256") == case.get("sha256"):
            return d
    rates = sorted(d / c["size"] for c, d in timed if c.get("size"))
    return rates[len(rates) // 2] * case.get("size", 0) if rates else None


def seconds_left(percent: float, elapsed: float, expected: Optional[float]) -> Optional[int]:
    """Estimated seconds until the parse finishes, or None while there is nothing to go on."""
    if expected and elapsed < expected and percent < EXTRAPOLATE_FROM:
        return round(expected - elapsed)
    if percent >= EXTRAPOLATE_FROM or (percent >= 8 and elapsed >= 5):
        return round(elapsed * (100 - percent) / percent)
    return None


AGENT_TYPES = ("session", "message", "tool_call", "prompt_history")
SUPPORTED_TEXT = ("AlibiTrace reads a UAC collection (uac-<host>-<os>-<time>.tar.gz, as UAC wrote it, "
                  "or that archive zipped), KAPE target output (a zip of the folder with the drive "
                  "folders such as C/), or a copied Hermes, OpenClaw, Ollama or LM Studio data folder.")


def describe_upload(path: str, limit: int = 12) -> str:
    """The top of an extracted upload, so the user can see what was actually in it."""
    try:
        names = sorted(os.listdir(path))
    except OSError:
        return ""
    shown = [n + ("/" if os.path.isdir(os.path.join(path, n)) else "") for n in names[:limit]]
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(shown) + more


def single_archive(path: str) -> Optional[str]:
    """A zip that only wraps one collection archive (a zipped uac-*.tar.gz): that archive."""
    found = []
    for dirpath, _dirs, files in os.walk(path):
        for name in files:
            if name.lower().endswith((".tar.gz", ".tgz", ".tar")):
                found.append(os.path.join(dirpath, name))
            elif not name.startswith(".") and name.lower() not in ("readme.txt", "readme.md"):
                return None
    return found[0] if len(found) == 1 else None


def unsupported_message(case: dict, summary: dict, contents: str) -> str:
    """Why a parse that finished found nothing to show, in terms of what was uploaded."""
    records = summary.get("records", 0)
    kind = (summary.get("input") or {}).get("kind")
    read_as = {"uac": "a UAC collection", "kape": "KAPE target output"}.get(kind, "a plain folder of files, not a UAC or KAPE collection")
    lines = [f"No agent activity was found in {case['file']}."]
    if records:
        lines.append(f"It was read as {read_as} and gave {records:,} records, but no sessions, messages, "
                     "tool calls or prompts from a supported agent.")
    else:
        lines.append(f"It was read as {read_as}, and nothing in it is recognised.")
    if contents:
        lines.append(f"The upload contains: {contents}")
    lines.append(SUPPORTED_TEXT)
    warnings = summary.get("warnings") or []
    if warnings:
        lines.append("Parser warnings:\n" + "\n".join(f"- {w}" for w in warnings[:5]))
    return "\n\n".join(lines)


def failure_message(tail: str, code: int) -> str:
    """The parser's last line, with a plain explanation for the usual unreadable-archive errors."""
    low = (tail or "").lower()
    if any(k in low for k in ("readerror", "not a gzip file", "truncated", "unexpected end of data", "bad checksum")):
        return ("The archive could not be read: it is damaged, incomplete, or not really a .tar.gz/.tar. "
                f"Upload the file UAC wrote, unchanged.\n\nParser: {tail}")
    return tail or f"the parser exited with code {code}"


class ParseStopped(Exception):
    """The user stopped the parse under way."""


def kill_tree(proc: subprocess.Popen) -> None:
    """End the parser and every tool it started (KAPE's modules run as its children)."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=30)
        else:
            os.killpg(proc.pid, signal.SIGKILL)     # the parser leads its own process group
    except (OSError, subprocess.SubprocessError):
        log.warning("could not end the parser's process tree", exc_info=True)
    if proc.poll() is None:
        proc.kill()


class CaseStore:
    """Case folders on disk plus a single background worker that parses them in order."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self._lock = threading.Lock()
        self._running: dict = {}      # case id -> timing and unpacking state of the parse under way
        self._queue: "queue.Queue[str]" = queue.Queue()
        for case in self.list():
            if case.get("status") in ("queued", "parsing"):
                shutil.rmtree(self.path(case["id"], "tmp"), ignore_errors=True)
                self._update(case["id"], status="interrupted",
                             error="The UI stopped before this case finished parsing. Parse it again.")
        threading.Thread(target=self._worker, name="alibitrace-parse", daemon=True).start()

    # -- storage ----------------------------------------------------------------------
    def path(self, cid: str, *parts: str) -> str:
        if not CASE_ID_RE.match(cid or ""):
            raise KeyError(cid)
        return os.path.join(self.root, cid, *parts)

    def get(self, cid: str) -> dict:
        path = self.path(cid, "case.json")
        for attempt in range(5):
            try:
                with open(path, encoding="utf-8") as fh:
                    return json.load(fh)
            except PermissionError as exc:   # Windows: case.json is being replaced by the worker right now
                if attempt == 4:
                    raise KeyError(cid) from exc
                time.sleep(0.05)
            except (OSError, ValueError) as exc:
                raise KeyError(cid) from exc
        raise KeyError(cid)

    def list(self) -> list:
        cases = []
        for name in os.listdir(self.root):
            if CASE_ID_RE.match(name):
                try:
                    cases.append(self.get(name))
                except KeyError:
                    continue
        return sorted(cases, key=lambda c: c.get("created_utc", ""), reverse=True)

    def summary(self, cid: str) -> Optional[dict]:
        try:
            with open(self.path(cid, "out", "summary.json"), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def _write(self, case: dict) -> None:
        path = self.path(case["id"], "case.json")
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(case, fh, indent=2)
        for attempt in range(20):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:      # Windows: a request is reading case.json at this moment
                if attempt == 19:
                    raise
                time.sleep(0.05)

    def _update(self, cid: str, **changes) -> dict:
        with self._lock:
            case = self.get(cid)
            case.update(changes)
            self._write(case)
            return case

    # -- operations --------------------------------------------------------------------
    def create(self, filename: str, stream, length: int, name: str = "", tz: str = "",
               show_secrets: bool = False) -> dict:
        filename = _safe_filename(filename)
        if not filename or not accepted(filename):
            raise ValueError("upload a UAC collection: .tar.gz, .tgz, .tar or .zip")
        cid = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        evidence_dir = self.path(cid, "evidence")
        os.makedirs(evidence_dir)
        target = os.path.join(evidence_dir, filename)
        digest = hashlib.sha256()
        remaining = length
        try:
            with open(target, "wb") as fh:
                while remaining > 0:
                    chunk = stream.read(min(CHUNK, remaining))
                    if not chunk:
                        raise ValueError("the upload stopped before the whole file arrived")
                    fh.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
        except Exception:
            shutil.rmtree(self.path(cid), ignore_errors=True)
            raise
        case = {
            "id": cid, "name": (name or "").strip()[:200] or filename, "file": filename, "size": length,
            "sha256": digest.hexdigest(), "created_utc": _now(), "status": "queued", "error": None,
            "options": {"tz": (tz or "").strip() or None, "show_secrets": bool(show_secrets)},
        }
        with self._lock:
            self._write(case)
        self._queue.put(cid)
        return case

    def reparse(self, cid: str, tz: Optional[str] = None, show_secrets: Optional[bool] = None) -> dict:
        case = self.get(cid)
        if case.get("status") in ("queued", "parsing"):
            raise ValueError("this case is already being parsed")
        options = dict(case.get("options") or {})
        if tz is not None:
            options["tz"] = tz.strip() or None
        if show_secrets is not None:
            options["show_secrets"] = bool(show_secrets)
        case = self._update(cid, status="queued", error=None, options=options)
        self._queue.put(cid)
        return case

    def stop(self, cid: str) -> dict:
        """Take a case out of the queue, or end its parse. A running parse becomes "stopped" once the
        worker has seen it end and cleared what it had written."""
        with self._lock:
            case = self.get(cid)
            if case.get("status") == "queued":
                case.update(status="stopped", error=None)
                self._write(case)
                return case
            run = self._running.get(cid)
            if case.get("status") != "parsing" or run is None:
                raise ValueError("this case is not being parsed")
            run["stop"].set()
            proc = run.get("proc")
        if proc:
            kill_tree(proc)
        return case

    def stop_all(self) -> None:
        """End the parse under way, so closing the UI leaves no parser running."""
        for cid in list(self._running):
            try:
                self.stop(cid)
            except (KeyError, ValueError):
                pass

    def delete(self, cid: str) -> None:
        case = self.get(cid)
        if case.get("status") in ("queued", "parsing"):
            raise ValueError("wait for parsing to finish before deleting this case")
        shutil.rmtree(self.path(cid))

    def progress(self, cid: str) -> dict:
        """Where the running parse is: stage, percent, time taken and left, and the parser's last line."""
        run = self._running.get(cid) or {}
        state = {"stage": "open", "percent": 0.0, "until": 0.0, "stages": []}
        try:
            with open(self.path(cid, "progress.jsonl"), "rb") as fh:
                fh.seek(0, os.SEEK_END)
                fh.seek(max(0, fh.tell() - 4096))
                for line in reversed(fh.read().split(b"\n")):
                    try:
                        state = json.loads(line)
                        break
                    except ValueError:        # empty, or still being written
                        continue
        except OSError:
            pass
        share = EXTRACT_SHARE if run.get("zip") else 0.0
        if run.get("extracted") is not None and run["extracted"] < 1:
            state.update(stage="extract", percent=share * run["extracted"], until=share)
        else:
            for key in ("percent", "until"):
                state[key] = share + state[key] * (100 - share) / 100
        if share:
            state["stages"] = ["extract"] + state["stages"]
        elapsed = time.monotonic() - run["started"] if run else 0.0
        state.update(percent=round(state["percent"], 1), until=round(state["until"], 1),
                     elapsed_seconds=round(elapsed),
                     eta_seconds=seconds_left(state["percent"], elapsed, run.get("expected")),
                     line=self.last_line(cid))
        return state

    def last_line(self, cid: str) -> Optional[str]:
        """Last line the parser wrote, shown while a case is parsing."""
        try:
            with open(self.path(cid, "console.txt"), "rb") as fh:
                fh.seek(0, os.SEEK_END)
                fh.seek(max(0, fh.tell() - 4096))
                lines = [l.strip() for l in fh.read().decode("utf-8", "replace").splitlines() if l.strip()]
            return lines[-1][:300] if lines else None
        except OSError:
            return None

    # -- parsing ------------------------------------------------------------------------
    def _worker(self) -> None:
        while True:
            cid = self._queue.get()
            try:
                self._parse(cid)
            except Exception as exc:  # keep the worker alive whatever one case does
                log.exception("parsing case %s failed", cid)
                try:
                    self._update(cid, status="failed", error=str(exc))
                except KeyError:
                    pass

    def _claim(self, cid: str) -> Optional[tuple]:
        """Move a queued case to parsing. None if it was stopped (or already parsed) while it waited."""
        others = self.list()
        with self._lock:
            before = self.get(cid)
            if before.get("status") != "queued":
                return None
            run = {"started": time.monotonic(), "expected": expected_duration(before, others),
                   "zip": before["file"].lower().endswith(".zip"), "extracted": None, "stop": threading.Event(),
                   "proc": None}
            if run["zip"]:
                run["extracted"] = 0.0
            progress_file = self.path(cid, "progress.jsonl")
            if os.path.exists(progress_file):
                os.remove(progress_file)
            self._running[cid] = run
            before.update(status="parsing", parse_started_utc=_now(), error=None)
            self._write(before)
            return before, run

    def _parse(self, cid: str) -> None:
        claimed = self._claim(cid)
        if claimed is None:
            return
        case, run = claimed
        try:
            self._run_parse(case, run)
        except ParseStopped:
            # half-written results and unpacked copies are no use; the uploaded evidence stays
            shutil.rmtree(self.path(cid, "out"), ignore_errors=True)
            shutil.rmtree(self.path(cid, "evidence", "extracted"), ignore_errors=True)
            self._update(cid, status="stopped", parse_finished_utc=_now(), error=None)
        finally:
            shutil.rmtree(self.path(cid, "tmp"), ignore_errors=True)
            self._running.pop(cid, None)

    def _run_parse(self, case: dict, run: dict) -> None:
        cid = case["id"]

        def unpacking(fraction: float) -> None:
            if run["stop"].is_set():
                raise ParseStopped()
            run["extracted"] = fraction

        evidence = self.path(cid, "evidence", case["file"])
        out = self.path(cid, "out")
        shutil.rmtree(out, ignore_errors=True)
        input_path = evidence
        if case["file"].lower().endswith(".zip"):
            extracted = self.path(cid, "evidence", "extracted")
            shutil.rmtree(extracted, ignore_errors=True)
            try:
                count = extract_zip(evidence, extracted, unpacking)
            except zipfile.BadZipFile:
                self._update(cid, status="failed", parse_finished_utc=_now(),
                             error="This is not a valid zip file (it may be damaged or another format renamed "
                                   ".zip). " + SUPPORTED_TEXT)
                return
            except (ValueError, OSError) as exc:
                self._update(cid, status="failed", parse_finished_utc=_now(), error=f"could not extract the zip: {exc}")
                return
            if not count:
                self._update(cid, status="unsupported", parse_finished_utc=_now(),
                             error="The zip is empty: it contains no files. " + SUPPORTED_TEXT)
                return
            input_path = single_archive(extracted) or extracted
            run["extracted"] = 1.0

        options = case.get("options") or {}
        cmd = _parser_command(input_path, out)
        if options.get("tz"):
            cmd += ["--tz", options["tz"]]
        if options.get("show_secrets"):
            cmd.append("--show-secrets")
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        env[progress.ENV] = self.path(cid, "progress.jsonl")
        # The parser's temporary copies of the evidence go in the case folder: a stopped parser cannot
        # delete them itself, so they are removed from there.
        tmp = self.path(cid, "tmp")
        os.makedirs(tmp, exist_ok=True)
        env.update(TMPDIR=tmp, TEMP=tmp, TMP=tmp)
        env["PYTHONPATH"] = PACKAGE_PARENT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        with open(self.path(cid, "console.txt"), "wb") as console:
            with self._lock:       # so a stop either prevents the start or finds the process
                if run["stop"].is_set():
                    raise ParseStopped()
                run["proc"] = subprocess.Popen(cmd, stdout=console, stderr=subprocess.STDOUT, env=env,
                                               stdin=subprocess.DEVNULL, start_new_session=os.name != "nt")
            code = run["proc"].wait()
        if code != 0 and run["stop"].is_set():     # a parse that had already finished keeps its results
            raise ParseStopped()
        summary = self.summary(cid) if code == 0 else None
        if summary is None:
            self._update(cid, status="failed", error=failure_message(self.last_line(cid), code), parse_finished_utc=_now())
            return
        hermes = summary.get("hermes") or []
        by_type = summary["counts"]["by_artifact_type"]
        if not any(by_type.get(t) for t in AGENT_TYPES):
            contents = describe_upload(input_path) if os.path.isdir(input_path) else os.path.basename(input_path)
            self._update(cid, status="unsupported", parse_finished_utc=_now(),
                         error=unsupported_message(case, summary, contents),
                         result={"records": summary.get("records", 0), "kind": summary["input"].get("kind")})
            return
        self._update(cid, status="ready", parse_finished_utc=_now(),
                     parse_seconds=round(time.monotonic() - run["started"], 1), result={
            "host": summary["input"].get("host"), "os": summary["input"].get("os"),
            "kind": summary["input"].get("kind"), "records": summary.get("records", 0),
            "sessions": summary["counts"]["by_artifact_type"].get("session", sum(h.get("sessions", 0) for h in hermes)),
            "tool_calls": summary["counts"]["by_artifact_type"].get("tool_call", 0),
            "warnings": len(summary.get("warnings") or []), "timezone": summary["timezone"]["used"],
        })


class Handler(BaseHTTPRequestHandler):
    server_version = f"AlibiTrace/{__version__}"
    store: CaseStore  # set on the server-specific subclass

    # -- plumbing ------------------------------------------------------------------------
    def log_message(self, fmt, *args):  # quiet by default; the console is for the user
        log.debug("%s - %s", self.address_string(), fmt % args)

    def _headers(self, status: int, ctype: str, length: Optional[int] = None, extra: Optional[dict] = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _json(self, obj, status: int = 200) -> None:
        body = json.dumps(obj).encode("utf-8")
        self._headers(status, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def _error(self, status: int, message: str) -> None:
        self._json({"error": message}, status)

    def _file(self, path: str, ctype: str, download: Optional[str] = None) -> None:
        try:
            size = os.path.getsize(path)
            fh = open(path, "rb")
        except OSError:
            self._error(404, "not found")
            return
        extra = {"Content-Disposition": f'attachment; filename="{download}"'} if download else None
        with fh:
            self._headers(200, ctype, size, extra)
            shutil.copyfileobj(fh, self.wfile, CHUNK)

    def _allowed(self, state_changing: bool) -> bool:
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host", "") not in hosts:
            self._error(403, "requests must be addressed to this machine's AlibiTrace server")
            return False
        if not state_changing:
            return True
        origin = self.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] not in hosts:
            self._error(403, "cross-origin requests are not accepted")
            return False
        if self.headers.get("X-AlibiTrace") != "1":
            self._error(403, "missing X-AlibiTrace header")
            return False
        return True

    def _route(self):
        url = urlparse(self.path)
        parts = [unquote(p) for p in url.path.split("/") if p]
        return parts, parse_qs(url.query)

    # -- methods -----------------------------------------------------------------------
    def do_GET(self):
        if not self._allowed(state_changing=False):
            return
        parts, _ = self._route()
        store = self.store
        if not parts:
            return self._file(os.path.join(STATIC_DIR, "index.html"), "text/html; charset=utf-8")
        if parts[0] == "static" and len(parts) == 2:
            name = parts[1]
            ext = os.path.splitext(name)[1]
            if name in os.listdir(STATIC_DIR) and ext in STATIC_TYPES:
                return self._file(os.path.join(STATIC_DIR, name), STATIC_TYPES[ext] + "; charset=utf-8")
            return self._error(404, "not found")
        if parts[0] != "api":
            return self._error(404, "not found")
        if parts[1:] == ["info"]:
            return self._json({"version": __version__, "cases_dir": store.root,
                               "accepted": list(ACCEPTED_SUFFIXES), "help": {
                                   "artifact_type": ARTIFACT_TYPE_HELP, "provenance": PROVENANCE_HELP,
                                   "attribution": ATTRIBUTION_HELP, "attribution_basis": ATTRIBUTION_BASIS_HELP}})
        if parts[1:] == ["cases"]:
            cases = store.list()
            for c in cases:
                if c.get("status") == "parsing":
                    c["progress"] = store.progress(c["id"])
            return self._json(cases)
        if len(parts) >= 3 and parts[1] == "cases":
            cid = parts[2]
            try:
                case = store.get(cid)
            except KeyError:
                return self._error(404, "no such case")
            if len(parts) == 3:
                if case.get("status") == "parsing":
                    case["progress"] = store.progress(cid)
                return self._json({"case": case, "summary": store.summary(cid)})
            if parts[3:] == ["records"]:
                return self._file(store.path(cid, "out", "records.jsonl"), "application/x-ndjson; charset=utf-8")
            if len(parts) == 5 and parts[3] == "files" and parts[4] in OUTPUT_FILES:
                name = parts[4]
                return self._file(store.path(cid, "out", name), OUTPUT_FILES[name] + "; charset=utf-8",
                                  download=f"{cid}-{name}")
        return self._error(404, "not found")

    def do_POST(self):
        if not self._allowed(state_changing=True):
            return
        parts, query = self._route()
        store = self.store
        if parts == ["api", "cases"]:
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._error(411, "Content-Length required")
            if length <= 0:
                return self._error(400, "the file is empty")
            q = {k: v[0] for k, v in query.items()}
            try:
                case = store.create(unquote(self.headers.get("X-Filename", "")), self.rfile, length,
                                    name=q.get("name", ""), tz=q.get("tz", ""),
                                    show_secrets=q.get("show_secrets") == "1")
            except ValueError as exc:
                self.close_connection = True
                return self._error(400, str(exc))
            return self._json(case, 201)
        if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "stop":
            try:
                return self._json(store.stop(parts[2]))
            except KeyError:
                return self._error(404, "no such case")
            except ValueError as exc:
                return self._error(409, str(exc))
        if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "reparse":
            body = self._read_json()
            if body is None:
                return
            try:
                case = store.reparse(parts[2], tz=body.get("tz"), show_secrets=body.get("show_secrets"))
            except KeyError:
                return self._error(404, "no such case")
            except ValueError as exc:
                return self._error(409, str(exc))
            return self._json(case)
        return self._error(404, "not found")

    def do_DELETE(self):
        if not self._allowed(state_changing=True):
            return
        parts, _ = self._route()
        if len(parts) == 3 and parts[:2] == ["api", "cases"]:
            try:
                self.store.delete(parts[2])
            except KeyError:
                return self._error(404, "no such case")
            except ValueError as exc:
                return self._error(409, str(exc))
            return self._json({"deleted": parts[2]})
        return self._error(404, "not found")

    def _read_json(self) -> Optional[dict]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length) or b"{}") if 0 <= length <= 65536 else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            self._error(400, "expected a JSON object")
            return None
        return data


def make_server(cases_dir: str = DEFAULT_CASES_DIR, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    store = CaseStore(cases_dir)
    handler = type("BoundHandler", (Handler,), {"store": store})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    server.store = store
    return server


def serve(cases_dir: str = DEFAULT_CASES_DIR, port: int = DEFAULT_PORT, open_browser: bool = True) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        server = make_server(cases_dir, port)
    except OSError as exc:
        print(f"alibitrace ui: cannot listen on 127.0.0.1:{port} ({exc}); try --port", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"AlibiTrace UI {__version__} at {url}\n  cases are stored in {server.store.root}\n  press Ctrl+C to stop")
    if open_browser:
        threading.Timer(0.5, webbrowser.open, (url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.store.stop_all()
        server.server_close()
    return 0
