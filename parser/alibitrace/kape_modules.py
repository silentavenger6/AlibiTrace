"""Run KAPE's parsing modules (never targets) on a collected Windows evidence folder.

A KAPE collection made with targets only holds the raw artifacts (Prefetch ``*.pf``, ``Amcache.hve``,
``SRUDB.dat``, ``$MFT``, ``$J``) but none of Eric Zimmerman's CSVs that the execution check
(winexec.py) and the Windows file check (ntfs.py) read. This module produces those CSVs.

``kape.exe`` refuses to run without Administrator rights, even in module-only mode, and the web UI
is not elevated. So the tools KAPE's modules call (``KAPE\\Modules\\bin\\PECmd.exe`` and so on) are
run directly, with the same arguments as KAPE's ``.mkape`` files. The output is the same CSVs.

Evidence is never written to: Amcache and SRUM are copied into the workspace first (a dirty hive or
ESE database may be replayed or repaired, and that happens on the copy); Prefetch, ``$MFT`` and
``$J`` are only read. Standard library only.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Callable, Iterable, Optional

from . import progress

log = logging.getLogger("alibitrace")

SOURCES = ("prefetch", "amcache", "srum", "mft", "usn")
MODULE = {"prefetch": "PECmd", "amcache": "AmcacheParser", "srum": "SrumECmd",
          "mft": "MFTECmd_$MFT", "usn": "MFTECmd_$J"}
TOOL = {"prefetch": "PECmd.exe", "amcache": "AmcacheParser.exe", "srum": "SrumECmd.exe",
        "mft": "MFTECmd.exe", "usn": "MFTECmd.exe"}
# KAPE's output folder (<mdest>/<category>) for each module.
CATEGORY = {"prefetch": "ProgramExecution", "amcache": "ProgramExecution", "srum": "SRUMDatabase",
            "mft": "FileSystem", "usn": "FileSystem"}
RAW_LABEL = {"prefetch": "Prefetch (*.pf)", "amcache": "Amcache.hve", "srum": "SRUDB.dat",
             "mft": "$MFT", "usn": "$J (USN journal)"}
TARGET = {"prefetch": "AlibiTrace_Execution", "amcache": "AlibiTrace_Execution", "srum": "AlibiTrace_Execution",
          "mft": "AlibiTrace_FileSystem", "usn": "AlibiTrace_FileSystem"}
# Which CSV kinds (winexec.find_csvs / ntfs.find_csvs keys) each source produces.
CSV_KINDS = {"prefetch": ("prefetch", "prefetch_timeline"), "amcache": ("amcache",),
             "srum": ("srum_app", "srum_net"), "mft": ("mft",), "usn": ("usn",)}

TIMEOUT_S = 30 * 60
ENV_VAR = "ALIBITRACE_KAPE"
OUTPUT_FOLDER = "kape_modules"

STATUS_TEXT = {
    "csv_in_zip": "CSV already in the collection; not run again",
    "generated": "generated from the collected raw files",
    "not_collected": "raw file not collected",
    "kape_not_found": "raw file collected, but KAPE was not found",
    "kape_failed": "raw file collected, but the tool could not be started",
    "tool_failed": "raw file collected, but the tool failed",
    "disabled": "raw file collected, but KAPE modules were turned off",
}

Runner = Callable[[list, Optional[str], int], tuple]  # (argv, cwd, timeout) -> (exit code, console text)


# ---------------------------------------------------------------- finding KAPE
def _repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def default_locations() -> list:
    """Where KAPE is looked for when neither --kape nor ALIBITRACE_KAPE is given."""
    roots = [_repo_root()]
    if getattr(sys, "frozen", False):  # PyInstaller build: next to AlibiTrace.exe
        roots.insert(0, os.path.dirname(sys.executable))
    out = []
    for r in roots:
        out += [os.path.join(r, "Windows Solution", "kape", "tools", "kape"), os.path.join(r, "tools", "kape")]
    return out


def _kape_dir(path: str) -> Optional[str]:
    """The KAPE folder for PATH (kape.exe, the KAPE folder, or its Modules\\bin), or None."""
    path = os.path.abspath(os.path.expandvars(os.path.expanduser(path.strip().strip('"'))))
    if os.path.isfile(path):
        path = os.path.dirname(path)
    if os.path.basename(path).lower() == "bin" and os.path.basename(os.path.dirname(path)).lower() == "modules":
        path = os.path.dirname(os.path.dirname(path))
    return path if os.path.isdir(os.path.join(path, "Modules", "bin")) else None


def find_kape(explicit: Optional[str] = None) -> tuple:
    """(KAPE folder or None, where it was looked for): --kape PATH, then $ALIBITRACE_KAPE, then
    <repo>/Windows Solution/kape/tools/kape (where the project keeps it) and <repo>/tools/kape. An explicit path that is not a
    KAPE folder is not silently replaced by the default."""
    if explicit:
        return _kape_dir(explicit), [explicit]
    if os.environ.get(ENV_VAR):
        return _kape_dir(os.environ[ENV_VAR]), [f"${ENV_VAR}={os.environ[ENV_VAR]}"]
    tried = default_locations()
    for p in tried:
        found = _kape_dir(p)
        if found:
            return found, tried
    return None, tried


# ---------------------------------------------------------------- raw artifacts in the collection
def find_raw(root: str) -> dict:
    """Raw artifacts below ROOT: {'prefetch': [dir, ...], 'amcache': [file], 'srum': [file],
    'mft': [file], 'usn': [file], 'software': [file]}. Names are matched case-insensitively."""
    found = {k: [] for k in SOURCES + ("software",)}
    pf_dirs = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        parent = os.path.basename(dirpath).lower()
        for name in sorted(filenames):
            low = name.lower()
            path = os.path.join(dirpath, name)
            if low.endswith(".pf"):
                pf_dirs.add(dirpath)
            elif low == "amcache.hve":
                found["amcache"].append(path)
            elif low == "srudb.dat":
                found["srum"].append(path)
            elif low == "$mft":
                found["mft"].append(path)
            elif low == "$j" or (low.endswith("$j") and "usnjrnl" in low):
                found["usn"].append(path)
            elif low == "software" and parent == "config":
                found["software"].append(path)
    found["prefetch"] = sorted(pf_dirs)
    return found


def _rel(path: str, root: str) -> str:
    try:
        return os.path.relpath(path, root).replace("\\", "/")
    except ValueError:
        return path.replace("\\", "/")


def _drive_of(path: str, root: str) -> str:
    """The collection's top folder for PATH (KAPE's drive letter folder, e.g. 'C')."""
    return _rel(path, root).split("/", 1)[0]


def _tag(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_")[:60] or "x"


# ---------------------------------------------------------------- running the tools
def _default_runner(argv: list, cwd: Optional[str], timeout: int) -> tuple:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          stdin=subprocess.DEVNULL, timeout=timeout, creationflags=flags)
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def _tail(text: str, n: int = 6) -> str:
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    return " | ".join(lines[-n:])[:600]


def _csvs_of(source: str, folder: str) -> list:
    from . import ntfs, winexec
    found = ntfs.find_csvs([folder]) if source in ("mft", "usn") else winexec.find_csvs([folder])
    return [p for k in CSV_KINDS[source] for p in found.get(k, [])]


def existing_csvs(dirs: Iterable[str]) -> dict:
    """Per source, the EZ tools CSVs already present in DIRS (the collection, --fs-evidence, ...)."""
    from . import ntfs, winexec
    dirs = list(dirs)
    found = {**winexec.find_csvs(dirs), **ntfs.find_csvs(dirs)}
    return {s: [p for k in CSV_KINDS[s] for p in found.get(k, [])] for s in SOURCES}


class _Run:
    """One tool run's console log, kept in <mdest>/logs."""

    def __init__(self, runner: Runner, logs: str, timeout: int):
        self.runner, self.logs, self.timeout = runner, logs, timeout
        self.console: list = []

    def __call__(self, name: str, argv: list, cwd: Optional[str] = None) -> tuple:
        os.makedirs(self.logs, exist_ok=True)
        code, text = self.runner(argv, cwd, self.timeout)
        with open(os.path.join(self.logs, f"{_tag(name)}.txt"), "a", encoding="utf-8") as fh:
            fh.write("> " + subprocess.list2cmdline(argv) + "\n" + (text or "") + f"\n[exit code {code}]\n\n")
        self.console.append(text or "")
        return code, text


def _tool_version(run: _Run, exe: str) -> Optional[str]:
    try:
        _code, text = run(os.path.basename(exe) + "_version", [exe, "--version"])
    except Exception:  # noqa: BLE001 - a version is nice to have, never required
        return None
    m = re.search(r"\d+\.\d+(?:\.\d+){0,2}", text or "")
    return m.group(0) if m else None


def _copy_with_logs(src: str, dest_dir: str, patterns: tuple) -> str:
    """Copy SRC and the files beside it whose lower-case names start with one of PATTERNS (hive
    transaction logs, ESE logs) to DEST_DIR. Returns the copied SRC."""
    os.makedirs(dest_dir, exist_ok=True)
    folder = os.path.dirname(src)
    for name in os.listdir(folder):
        p = os.path.join(folder, name)
        if os.path.isfile(p) and (p == src or name.lower().startswith(patterns)):
            shutil.copy2(p, os.path.join(dest_dir, name))
    return os.path.join(dest_dir, os.path.basename(src))


def _run_source(source: str, raw: dict, root: str, bin_dir: str, out_root: str, work: str,
                run: _Run) -> dict:
    """Run the tool for SOURCE on every collected raw file; returns status, csvs, error, repairs."""
    exe = os.path.join(bin_dir, TOOL[source])
    out_cat = os.path.join(out_root, CATEGORY[source])
    errors, repairs, made = [], [], []
    inputs = raw[source]
    for i, item in enumerate(inputs, 1):
        tag = f"{MODULE[source]}_{_tag(_rel(item, root))}"
        out = os.path.join(out_cat, tag)
        os.makedirs(out, exist_ok=True)
        if source == "prefetch":
            run(MODULE[source], [exe, "-d", item, "--csv", out, "--mp", "-q"])
        elif source == "amcache":
            copy = _copy_with_logs(item, os.path.join(work, tag), ("amcache.hve.",))
            run(MODULE[source], [exe, "-f", copy, "--csv", out, "-i", "--mp"])
            if not _csvs_of(source, out):
                # Dirty hive and its transaction logs not collected: parse without replaying them.
                run(MODULE[source], [exe, "-f", copy, "--csv", out, "-i", "--mp", "--nl"])
                if _csvs_of(source, out):
                    repairs.append("Amcache.hve was dirty: parsed without its transaction logs (--nl)")
        elif source == "srum":
            copy_dir = os.path.join(work, tag)
            copy = _copy_with_logs(item, copy_dir, ("sru", "edb", "res", "tmp"))
            drive = _drive_of(item, root)
            software = next((s for s in raw["software"] if _drive_of(s, root) == drive), None)
            argv = [exe, "-f", copy, "--csv", out] + (["-r", software] if software else [])
            run(MODULE[source], argv)
            if not _csvs_of(source, out) and os.name == "nt" and shutil.which("esentutl"):
                # A SRUDB.dat copied from a running system is usually "dirty". Replay its logs on the
                # copy (never the evidence), then try again.
                run("esentutl", ["esentutl", "/r", "sru", "/i"], cwd=copy_dir)
                run(MODULE[source], argv)
                if _csvs_of(source, out):
                    repairs.append("SRUDB.dat was dirty: recovered on a copy with esentutl /r sru /i")
                else:
                    # Log files missing from the collection: soft recovery cannot finish. Repair the
                    # copy (/o: no confirmation prompt); it can drop damaged pages, so say so.
                    run("esentutl", ["esentutl", "/p", os.path.basename(copy), "/o"], cwd=copy_dir)
                    run(MODULE[source], argv)
                    if _csvs_of(source, out):
                        repairs.append("SRUDB.dat was dirty and its logs incomplete: repaired on a copy "
                                       "with esentutl /p (damaged pages, if any, are dropped)")
        elif source == "mft":
            run(MODULE[source], [exe, "-f", item, "--csv", out, "--csvf", f"{_tag(_drive_of(item, root))}_MFT_Output.csv"])
        elif source == "usn":
            drive = _drive_of(item, root)
            mft = next((m for m in raw["mft"] if _drive_of(m, root) == drive), None)
            run(MODULE[source], [exe, "-f", item, "--csv", out, "--csvf", f"{_tag(drive)}_J_Output.csv"]
                + (["-m", mft] if mft else []))
        csvs = _csvs_of(source, out)
        if csvs:
            made += csvs
        else:
            reason = _plain_error(source, run.console[-1] if run.console else "")
            if reason not in errors:
                errors.append(reason)
    return {"csvs": made, "errors": errors, "repairs": repairs}


def _plain_error(source: str, text: str) -> str:
    """One readable sentence for a tool's failure; the full output stays in <mdest>/logs."""
    text = text or ""
    versions = sorted(set(re.findall(r"Unknown version '([0-9A-Fa-f]+)'", text)))
    if versions:
        nums = ", ".join(str(int(v, 16)) for v in versions)
        return (f"this PECmd cannot read Prefetch format version {nums} (newer Windows builds); "
                "update PECmd in KAPE\\Modules\\bin (Get-ZimmermanTools) and parse again")
    if source == "srum" and re.search(r"not shutdown cleanly|DirtyShutdown|dirty", text, re.I):
        return "SRUDB.dat is dirty and could not be repaired on a copy (logs missing or damaged)"
    if source == "amcache" and re.search(r"dirty", text, re.I):
        return "Amcache.hve is dirty and could not be parsed even without its transaction logs"
    last = _tail(text, 1)
    return last[:160] or "no CSV written"


def note_for(source: str, info: dict) -> str:
    """One line on why a source has, or has no, CSV: shown in the UI and the summary."""
    st, raw, mod = info["status"], RAW_LABEL[source], MODULE[source]
    if st == "csv_in_zip":
        return f"{mod} CSV already in the collection; KAPE module not run"
    if st == "generated":
        n = info.get("pf_files") or 0
        what = f"{n} Prefetch file{'s' if n != 1 else ''}" if source == "prefetch" else raw
        return f"generated by {mod} (KAPE Modules\\bin) from the collected {what}"
    if st == "not_collected":
        return f"{raw} not collected (collect with the {TARGET[source]} KAPE target)"
    if st == "kape_not_found":
        if info.get("error"):
            return f"raw {raw} collected, but {info['error']}"
        return f"raw {raw} collected, but KAPE was not found (put it in Windows Solution/kape/tools/kape, or set --kape or {ENV_VAR})"
    if st == "disabled":
        return f"raw {raw} collected, but KAPE modules were turned off (--no-kape)"
    detail = f": {info['error']}" if info.get("error") else ""
    if st == "kape_failed":
        return f"raw {raw} collected, but {TOOL[source]} could not be run{detail}"
    return f"raw {raw} collected, but {mod} produced no CSV{detail}"


def run_modules(root: str, mdest: str, existing: dict, kape: Optional[str] = None, enabled: bool = True,
                runner: Optional[Runner] = None, timeout: int = TIMEOUT_S) -> dict:
    """Produce the missing EZ tools CSVs for the collection at ROOT into MDEST (<mdest>/<category>/...).

    EXISTING maps each source to the CSVs already found (``existing_csvs``); a source with CSVs, or
    without its raw file, is not run. Returns ``{"sources": {source: {status, module, note, ...}},
    "kape_dir", "modules_run", "output_dir"}``; status is one of csv_in_zip, generated, not_collected,
    kape_not_found, kape_failed, tool_failed, disabled. Never raises for a tool failure."""
    started = time.time()
    raw = find_raw(root) if root and os.path.isdir(root) else {k: [] for k in SOURCES + ("software",)}
    result = {"method": "EZ tools from KAPE\\Modules\\bin, run directly with the KAPE modules' arguments "
                        "(kape.exe needs Administrator)",
              "kape_dir": None, "looked_in": [], "output_dir": mdest, "modules_run": [], "tool_versions": {},
              "sources": {}}
    todo = []
    for s in SOURCES:
        info = {"module": MODULE[s], "tool": TOOL[s], "raw": [_rel(p, root) for p in raw[s]],
                "raw_count": len(raw[s])}
        if s == "prefetch":
            info["pf_files"] = sum(1 for d in raw[s] for n in os.listdir(d) if n.lower().endswith(".pf"))
        if existing.get(s):
            info["status"] = "csv_in_zip"
            info["csvs"] = [os.path.basename(p) for p in existing[s]]
        elif not raw[s]:
            info["status"] = "not_collected"
        elif not enabled:
            info["status"] = "disabled"
        else:
            todo.append(s)
            info["status"] = "pending"
        result["sources"][s] = info

    if todo:
        kape_dir, tried = find_kape(kape)
        result["kape_dir"], result["looked_in"] = kape_dir, tried
        bin_dir = os.path.join(kape_dir, "Modules", "bin") if kape_dir else None
        if runner is None and os.name != "nt":
            for s in todo:
                result["sources"][s].update(status="kape_failed", error="KAPE's tools run on Windows only")
            todo = []
        for s in list(todo):
            if not bin_dir:
                result["sources"][s]["status"] = "kape_not_found"
                todo.remove(s)
            elif not os.path.isfile(os.path.join(bin_dir, TOOL[s])):
                result["sources"][s].update(status="kape_not_found",
                                            error=f"{TOOL[s]} is not in {bin_dir} (download it with Get-KAPEUpdate.ps1 "
                                                  f"or from Eric Zimmerman's tools page)")
                todo.remove(s)
        if todo:
            modules = list(dict.fromkeys(MODULE[s] for s in todo))
            log.info("Running KAPE modules: %s", ", ".join(modules))
            run = _Run(runner or _default_runner, os.path.join(mdest, "logs"), timeout)
            work = os.path.join(mdest, "_copies")
            for done, s in enumerate(todo):
                progress.step(done, len(todo))
                info = result["sources"][s]
                exe = os.path.join(bin_dir, TOOL[s])
                if TOOL[s] not in result["tool_versions"]:
                    result["tool_versions"][TOOL[s]] = _tool_version(run, exe)
                log.info("Running KAPE module %s on %s", MODULE[s], ", ".join(info["raw"][:3])
                         + (f" and {len(info['raw']) - 3} more" if len(info["raw"]) > 3 else ""))
                t0 = time.time()
                try:
                    got = _run_source(s, raw, root, bin_dir, mdest, work, run)
                except subprocess.TimeoutExpired:
                    info.update(status="kape_failed", error=f"{TOOL[s]} did not finish within {timeout // 60} minutes")
                except OSError as exc:
                    info.update(status="kape_failed", error=f"{TOOL[s]}: {exc}")
                else:
                    info["csvs"] = [os.path.basename(p) for p in got["csvs"]]
                    if got["repairs"]:
                        info["repairs"] = got["repairs"]
                    if got["csvs"]:
                        info["status"] = "generated"
                        if got["errors"]:
                            info["error"] = "; ".join(got["errors"])
                    else:
                        info.update(status="tool_failed", error="; ".join(got["errors"]) or "no CSV written")
                info["seconds"] = round(time.time() - t0, 1)
                result["modules_run"].append(MODULE[s])
                if info["status"] != "generated":
                    log.warning("KAPE module %s: %s", MODULE[s], info.get("error"))
            shutil.rmtree(work, ignore_errors=True)
    for s, info in result["sources"].items():
        info["note"] = note_for(s, info)
    result["seconds"] = round(time.time() - started, 1)
    return result
