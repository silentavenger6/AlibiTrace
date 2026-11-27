"""Executable identity (the Linux counterpart of Amcache): what a program file is, who owns it, what it hashes to.

Sources, all read statically (nothing in the evidence is executed):

- the collected file itself (when UAC copied it): ELF header (class, byte order, machine, type, interpreter,
  GNU build ID) or script shebang and interpreter; SHA-256 of the *collected copy* (``hashes.current``);
- UAC hash lists (``*.md5`` / ``*.sha1`` outputs): the hash UAC computed on the endpoint at collection
  (``hashes.recorded_at_collection``), available even when the file was not copied;
- dpkg: ``/var/lib/dpkg/info/*.list`` (which package owns a path), ``*.md5sums`` (the MD5 the package
  shipped: ``hashes.package_shipped_md5``, compared with UAC's MD5 when both exist), ``/var/lib/dpkg/status``
  (version, install state) and ``dpkg.log`` (install/upgrade/remove history, including removed packages);
- RPM: the ``rpm_files.txt`` / ``rpm_installtime.txt`` lists from the AlibiTrace UAC artifact (the RPM
  database itself is not parsed: reported as unsupported when present without those lists);
- the bodyfile: size, owner, mode (setuid/setgid), MACB times, inode; ``getcap.txt``: file capabilities;
- desktop entries (``*.desktop`` ``Exec=``) naming the program.

Ownership is ``package`` (a collected manifest lists the path), ``standalone`` (manifests were collected and
none lists it) or ``unknown`` (no manifest to check against). Unknown ownership is not evidence of malice,
and presence, installation, access and execution are separate claims.
"""

from __future__ import annotations

import gzip
import hashlib
import posixpath
import re
import struct
from typing import Optional

from .common import read_evidence

ELF_MACHINES = {3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390", 40: "arm", 62: "x86_64", 183: "aarch64",
                243: "riscv", 258: "loongarch"}
ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object / PIE", 4: "core"}
SCRIPT_EXT = (".sh", ".bash", ".py", ".pl", ".rb", ".js", ".php", ".zsh", ".ps1")


def parse_elf(head: bytes) -> Optional[dict]:
    """Static ELF identity from the first bytes of a file (program headers, PT_INTERP and the
    NT_GNU_BUILD_ID note when they are inside HEAD). Every offset is bounds-checked."""
    if len(head) < 52 or head[:4] != b"\x7fELF":
        return None
    cls, data_enc, version = head[4], head[5], head[6]
    if cls not in (1, 2) or data_enc not in (1, 2):
        return {"format": "ELF", "valid": False, "reason": "unknown ELF class or byte order"}
    bo = "<" if data_enc == 1 else ">"
    out = {"format": "ELF", "class": "64-bit" if cls == 2 else "32-bit",
           "byte_order": "little" if data_enc == 1 else "big", "abi": head[7], "elf_version": version}
    e_type, e_machine = struct.unpack_from(bo + "HH", head, 16)
    out["type"] = ELF_TYPES.get(e_type, f"type {e_type}")
    out["machine"] = ELF_MACHINES.get(e_machine, f"machine {e_machine}")
    try:
        if cls == 2:
            e_phoff, = struct.unpack_from(bo + "Q", head, 32)
            e_phentsize, e_phnum = struct.unpack_from(bo + "HH", head, 54)
        else:
            e_phoff, = struct.unpack_from(bo + "I", head, 28)
            e_phentsize, e_phnum = struct.unpack_from(bo + "HH", head, 42)
        for i in range(min(e_phnum, 64)):
            p = e_phoff + i * e_phentsize
            if p + e_phentsize > len(head):
                break
            if cls == 2:
                p_type, _f, p_offset, _v, _pa, p_filesz = struct.unpack_from(bo + "IIQQQQ", head, p)
            else:
                p_type, p_offset, _v, _pa, p_filesz = struct.unpack_from(bo + "IIIII", head, p)
            if p_offset + p_filesz > len(head) or p_filesz > 1 << 16:
                continue
            seg = head[p_offset:p_offset + p_filesz]
            if p_type == 3:                         # PT_INTERP
                out["interpreter"] = seg.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            elif p_type == 4:                       # PT_NOTE
                bid = _build_id(seg, bo)
                if bid:
                    out["build_id"] = bid
        out["linking"] = "dynamic" if out.get("interpreter") else "static or not in the first bytes read"
    except struct.error:
        out["partial"] = True
    return out


def _build_id(notes: bytes, bo: str) -> Optional[str]:
    p = 0
    while p + 12 <= len(notes):
        namesz, descsz, ntype = struct.unpack_from(bo + "III", notes, p)
        p += 12
        name = notes[p:p + namesz]
        p += (namesz + 3) & ~3
        desc = notes[p:p + descsz]
        p += (descsz + 3) & ~3
        if ntype == 3 and name.rstrip(b"\x00") == b"GNU" and desc:
            return desc.hex()
    return None


def parse_script(head: bytes) -> Optional[dict]:
    if not head.startswith(b"#!"):
        return None
    line = head[2:head.find(b"\n") if b"\n" in head else 256].decode("utf-8", errors="replace").strip()
    parts = line.split()
    interp = parts[0] if parts else None
    if interp and posixpath.basename(interp) == "env" and len(parts) > 1:
        rest = [p for p in parts[1:] if not p.startswith("-")]
        interp = rest[0] if rest else interp
    return {"format": "script", "shebang": "#!" + line, "interpreter": interp}


def mode_flags(mode: Optional[str]) -> dict:
    """setuid/setgid/executable bits from a bodyfile mode string ('-rwsr-xr-x' or 'r/rrwxr-xr-x')."""
    m = (mode or "").split("/")[-1]
    if len(m) < 10:
        return {}
    return {"setuid": m[3] in "sS", "setgid": m[6] in "sS", "executable": any(c in "xsSt" for c in (m[3], m[6], m[9])),
            "file_type": {"-": "file", "d": "directory", "l": "symlink"}.get(m[0], m[0])}


class PackageDb:
    """dpkg/RPM ownership, shipped hashes, state and history, loaded once."""

    def __init__(self, src, tz=None):
        self.src = src
        self.owner: dict = {}          # path -> package
        self.md5: dict = {}            # path -> shipped md5
        self.packages: dict = {}       # package -> {version, status, arch}
        self.history: dict = {}        # package -> [{time_local, action, version}]
        self.sources: dict = {}
        self.tz = tz
        self._load_dpkg()
        self._load_rpm_lists()

    @property
    def manifests_available(self) -> bool:
        return bool(self.owner)

    def _load_dpkg(self) -> None:
        src = self.src
        info_dir = "/var/lib/dpkg/info"
        lists = md5s = 0
        for name in src.listdir(info_dir):
            path = posixpath.join(info_dir, name)
            if name.endswith(".list"):
                pkg = name[:-5].split(":", 1)[0]
                for line in src.read_text(path).splitlines():
                    if line.startswith("/") and line not in self.owner:
                        self.owner[line] = pkg
                lists += 1
            elif name.endswith(".md5sums"):
                for line in src.read_text(path).splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{32}", parts[0]):
                        self.md5["/" + parts[1].lstrip("/")] = parts[0]
                md5s += 1
        status = "/var/lib/dpkg/status"
        if src.isfile(status):
            pkg = {}
            for line in src.read_text(status).splitlines() + [""]:
                if not line.strip():
                    if pkg.get("Package"):
                        self.packages[pkg["Package"]] = {"version": pkg.get("Version"), "status": pkg.get("Status"),
                                                         "arch": pkg.get("Architecture")}
                    pkg = {}
                elif ":" in line and not line.startswith(" "):
                    k, _, v = line.partition(":")
                    pkg[k] = v.strip()
        for path in sorted(src.listdir("/var/log")):
            if not re.fullmatch(r"dpkg\.log(\.\d+)?(\.gz)?", path):
                continue
            res = read_evidence(src, "/var/log/" + path)
            for line in res.data.decode("utf-8", errors="replace").splitlines():
                m = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)", line)
                if m:
                    pkg = m.group(3).split(":", 1)[0]
                    self.history.setdefault(pkg, []).append({"time_local": m.group(1), "action": m.group(2),
                                                             "old_version": m.group(4), "version": m.group(5),
                                                             "log": "/var/log/" + path})
        self.sources["dpkg"] = {"manifests": lists, "md5sums": md5s, "status_file": src.isfile(status),
                                "packages": len(self.packages)}

    def _load_rpm_lists(self) -> None:
        src = self.src
        n = 0
        for rel in src.collection_files("alibitrace/system_logs/"):
            if rel.endswith(("rpm_files.txt", "rpm_files.txt.gz")):
                local = src.collection_local(rel)
                opener = gzip.open if local.endswith(".gz") else open
                with opener(local, "rt", encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        path, _, pkg = line.rstrip("\n").rpartition(" ")
                        if path.startswith("/"):
                            self.owner.setdefault(path, pkg)
                            n += 1
        rpm_db = src.isdir("/var/lib/rpm") or src.isdir("/usr/lib/sysimage/rpm")
        self.sources["rpm"] = {"file_list_entries": n, "rpm_database_present": rpm_db,
                               "note": ("RPM database present but not parsed; ownership needs the rpm_files.txt list "
                                        "from the AlibiTrace UAC artifact") if rpm_db and not n else None}

    def lookup(self, path: str) -> dict:
        pkg = self.owner.get(path)
        out = {"ownership": "package" if pkg else ("standalone" if self.manifests_available else "unknown")}
        if pkg:
            meta = self.packages.get(pkg, {})
            out.update(package=pkg, version=meta.get("version"), install_status=meta.get("status"),
                       architecture=meta.get("arch"))
            hist = self.history.get(pkg)
            if hist:
                out["package_history"] = hist[-10:]
        return out

    def history_for_name(self, name: str) -> list:
        """Package history entries for a package named like the program (removed packages keep only this)."""
        return self.history.get(name, [])[-10:]


def capabilities(src) -> dict:
    out = {}
    for rel in src.collection_files("alibitrace/system_logs/"):
        if rel.endswith("getcap.txt"):
            with open(src.collection_local(rel), "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = re.match(r"^(/\S+)\s+(?:=\s+)?(cap_\S+.*)$", line.strip())
                    if m:
                        out[m.group(1)] = m.group(2)
    return out


def desktop_entries(src, homes: list) -> dict:
    """executable path or name -> [desktop file]."""
    out: dict = {}
    dirs = ["/usr/local/share/applications", "/usr/share/applications"] + \
           [posixpath.join(h, ".local/share/applications") for h in homes]
    for d in dirs:
        for name in src.listdir(d):
            if not name.endswith(".desktop"):
                continue
            path = posixpath.join(d, name)
            for line in src.read_text(path, 64 << 10).splitlines():
                if line.startswith("Exec="):
                    prog = line[5:].strip().strip('"').split(" ", 1)[0]
                    if prog:
                        out.setdefault(prog, []).append(path)
                        out.setdefault(posixpath.basename(prog), []).append(path)
                    break
    return out


def identify(src, path: str, pkgdb: PackageDb, caps: dict, desktop: dict, bodyfile: dict) -> dict:
    """Everything statically known about the program at PATH (original path)."""
    out: dict = {"path": path, "name": posixpath.basename(path)}
    bf = bodyfile.get(path)
    if bf:
        out["metadata"] = {k: bf.get(k) for k in ("size", "mode", "uid", "gid", "inode") if bf.get(k) is not None}
        out["macb"] = {"modified": bf.get("mtime") or None, "accessed": bf.get("atime") or None,
                       "changed": bf.get("ctime") or None, "born": bf.get("crtime") or None}
        out["metadata"].update(mode_flags(bf.get("mode")))
        out["metadata_source"] = "bodyfile (stat at collection)"
    collected = src.isfile(path)
    out["content_collected"] = collected
    out["present_at_collection"] = bool(bf) or collected
    if collected:
        head = src.read_bytes(path, 1 << 16)
        elf = parse_elf(head)
        script = parse_script(head) if not elf else None
        out["file_type"] = "ELF" if elf else ("script" if script else ("empty" if not head else "data/other"))
        if elf:
            out["elf"] = elf
        if script:
            out["script"] = script
        h = hashlib.sha256()
        md5 = hashlib.md5()
        with src.open(path) as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
                md5.update(chunk)
        out.setdefault("hashes", {})["current_sha256"] = h.hexdigest()
        out["hashes"]["current_md5"] = md5.hexdigest()
        out["hashes"]["current_meaning"] = "hash of the copy in this collection (the file as it was when collected)"
    else:
        out["file_type"] = "unknown (content not collected)"
        if path.endswith(SCRIPT_EXT):
            out["file_type_hint"] = "script by extension only"
    recorded = src.uac_hashes().get(path)
    if recorded:
        out.setdefault("hashes", {})["recorded_at_collection"] = dict(recorded)
    shipped = pkgdb.md5.get(path)
    if shipped:
        hashes = out.setdefault("hashes", {})
        hashes["package_shipped_md5"] = shipped
        now = hashes.get("current_md5") or (recorded or {}).get("md5")
        if now:
            hashes["matches_package"] = now == shipped
    out["package"] = pkgdb.lookup(path)
    if out["package"]["ownership"] != "package":
        hist = pkgdb.history_for_name(out["name"])
        if hist:
            out["package"]["history_by_name"] = hist
    if path in caps:
        out["capabilities"] = caps[path]
    entries = desktop.get(path) or desktop.get(out["name"])
    if entries:
        out["desktop_entries"] = sorted(set(entries))[:5]
    return out
