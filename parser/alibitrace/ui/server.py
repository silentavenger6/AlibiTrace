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
import subprocess
import sys
import threading
import webbrowser
import zipfile
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

from .. import __version__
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


def extract_zip(archive: str, dest: str) -> int:
    """Extract a zip collection, refusing members that would land outside ``dest``."""
    root = os.path.abspath(dest)
    count = 0
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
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


class CaseStore:
    """Case folders on disk plus a single background worker that parses them in order."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self._lock = threading.Lock()
        self._queue: "queue.Queue[str]" = queue.Queue()
        for case in self.list():
            if case.get("status") in ("queued", "parsing"):
                self._update(case["id"], status="interrupted",
                             error="The UI stopped before this case finished parsing. Parse it again.")
        threading.Thread(target=self._worker, name="alibitrace-parse", daemon=True).start()

    # -- storage ----------------------------------------------------------------------
    def path(self, cid: str, *parts: str) -> str:
        if not CASE_ID_RE.match(cid or ""):
            raise KeyError(cid)
        return os.path.join(self.root, cid, *parts)

    def get(self, cid: str) -> dict:
        try:
            with open(self.path(cid, "case.json"), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError) as exc:
            raise KeyError(cid) from exc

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
        os.replace(tmp, path)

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

    def delete(self, cid: str) -> None:
        case = self.get(cid)
        if case.get("status") in ("queued", "parsing"):
            raise ValueError("wait for parsing to finish before deleting this case")
        shutil.rmtree(self.path(cid))

    def progress(self, cid: str) -> Optional[str]:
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

    def _parse(self, cid: str) -> None:
        case = self._update(cid, status="parsing", parse_started_utc=_now(), error=None)
        evidence = self.path(cid, "evidence", case["file"])
        out = self.path(cid, "out")
        shutil.rmtree(out, ignore_errors=True)
        input_path = evidence
        if case["file"].lower().endswith(".zip"):
            extracted = self.path(cid, "evidence", "extracted")
            shutil.rmtree(extracted, ignore_errors=True)
            try:
                extract_zip(evidence, extracted)
            except (ValueError, zipfile.BadZipFile, OSError) as exc:
                self._update(cid, status="failed", error=f"could not extract the zip: {exc}")
                return
            input_path = extracted

        options = case.get("options") or {}
        cmd = _parser_command(input_path, out)
        if options.get("tz"):
            cmd += ["--tz", options["tz"]]
        if options.get("show_secrets"):
            cmd.append("--show-secrets")
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        env["PYTHONPATH"] = PACKAGE_PARENT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        with open(self.path(cid, "console.txt"), "wb") as console:
            code = subprocess.call(cmd, stdout=console, stderr=subprocess.STDOUT, env=env,
                                   stdin=subprocess.DEVNULL)
        summary = self.summary(cid) if code == 0 else None
        if summary is None:
            tail = self.progress(cid) or f"the parser exited with code {code}"
            self._update(cid, status="failed", error=tail, parse_finished_utc=_now())
            return
        hermes = summary.get("hermes") or []
        self._update(cid, status="ready", parse_finished_utc=_now(), result={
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
        server.server_close()
    return 0
