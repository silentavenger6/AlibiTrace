"""Static checks of the UAC artifact and profile files (UAC itself only runs on the target)."""

import glob
import os
import unittest

UAC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                       "Linux Solution", "uac")
COLLECTORS = {"command", "file", "find", "hash", "stat"}
OSES = {"all", "aix", "esxi", "freebsd", "linux", "macos", "netbsd", "netscaler", "openbsd", "solaris"}


def uac_load(path):
    """Read an artifact or profile the way UAC's parse_artifact.sh does, not as YAML:
    everything after '#' is dropped, each line is 'key value', '-' starts an artifact,
    and values are kept verbatim (UAC's own files are not valid YAML: %user_home%...)."""
    doc, current = {}, None
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line == "-":
                current = {}
                doc["artifacts"].append(current)
                continue
            if line.startswith("- "):
                doc["artifacts"].append(line[2:].strip())
                continue
            key, _, value = line.partition(":")
            value = value.strip()
            if value.startswith("[") and value.endswith("]"):
                value = [v.strip().strip('"') for v in value[1:-1].split(",") if v.strip()]
            elif value in ("true", "false"):
                value = value == "true"
            elif value.isdigit():
                value = int(value)
            if key == "artifacts" and value == "":
                doc["artifacts"] = []
            else:
                (current if current is not None else doc)[key] = value
    return doc


class UacArtifactTests(unittest.TestCase):
    def artifacts(self):
        files = sorted(glob.glob(os.path.join(UAC_DIR, "artifacts", "alibitrace", "*.yaml")))
        self.assertTrue(files)
        for path in files:
            yield path, uac_load(path)

    def test_artifact_structure(self):
        for path, doc in self.artifacts():
            name = os.path.basename(path)
            self.assertIn("version", doc, name)
            self.assertTrue(doc.get("artifacts"), name)
            for a in doc["artifacts"]:
                self.assertTrue(a.get("description"), name)
                self.assertTrue(set(a["supported_os"]) <= OSES, name)
                self.assertIn(a["collector"], COLLECTORS, name)
                if a["collector"] == "command":
                    self.assertTrue(a.get("command"), name)
                    self.assertTrue(a.get("output_file"), name)
                    self.assertTrue(a.get("output_directory") or doc.get("output_directory"), name)
                else:
                    self.assertTrue(a.get("path"), name)
                if a["collector"] in ("stat", "hash"):
                    self.assertTrue(a.get("output_file"), name)

    def agents(self):
        return uac_load(os.path.join(UAC_DIR, "artifacts", "alibitrace", "agents.yaml"))["artifacts"]

    def test_paths_are_unquoted(self):
        # UAC reads values verbatim: a quoted path keeps its quotes through eval,
        # which stops %user_home% globs such as .hermes* from expanding.
        for path, doc in self.artifacts():
            for a in doc["artifacts"]:
                for key in ("path", "output_directory"):
                    self.assertNotRegex(str(a.get(key, "")), r"^['\"]", f"{path}: {a['description']}")

    def test_hermes_artifact_keeps_wal_logs_and_history(self):
        hermes = [a for a in self.agents() if "%user_home%/.hermes*" in a.get("path", "")]
        files = [a for a in hermes if a["collector"] == "file"][0]
        self.assertNotIn("name_pattern", files, "a name_pattern would drop state.db-wal, logs and history")
        excluded = files["exclude_path_pattern"]
        for d in ("hermes-agent", "tools", "installs"):
            self.assertIn(f"*/.hermes*/{d}/*", excluded)
        self.assertTrue(any(a["collector"] == "stat" for a in hermes))

    def test_each_agent_has_its_own_output_directory(self):
        # The Hermes parser reads every journal under hermes_execution/ as a Hermes log.
        for a in self.agents():
            self.assertTrue(a.get("output_directory"), a["description"])
            if a["output_directory"] == "/alibitrace/hermes_execution":
                self.assertNotRegex(a.get("command", "") + a.get("path", ""), "ollama|openclaw")

    def test_openclaw_and_ollama_keep_sqlite_sidecars_and_skip_blobs(self):
        names = [n for a in self.agents() if a["collector"] == "file" for n in a.get("name_pattern", [])]
        self.assertIn("openclaw.sqlite*", names)
        self.assertIn("openclaw-agent.sqlite*", names)
        ollama_files = [a for a in self.agents() if a["collector"] == "file" and ".ollama" in a["path"]]
        self.assertTrue(ollama_files)
        for a in ollama_files:
            self.assertNotIn("blobs", a["path"])
            self.assertTrue(a.get("max_depth") == 1 or "manifests" in a["path"], a["description"])

    def system_logs(self):
        return uac_load(os.path.join(UAC_DIR, "artifacts", "alibitrace", "system_logs.yaml"))

    def test_system_logs_does_not_duplicate_builtins(self):
        # /var/log (journals, audit, wtmp, pacct, sysstat) and /etc come from UAC's var_log.yaml and etc.yaml.
        doc = self.system_logs()
        self.assertEqual(doc["output_directory"], "/alibitrace/system_logs")
        for a in doc["artifacts"]:
            for p in str(a.get("path", "")).split():
                self.assertFalse(p.startswith(("/var/log", "/etc", "/run/log")), f"{p} is collected by a UAC built-in")

    def test_system_logs_only_reads(self):
        # Nothing may be installed, enabled or reconfigured on the investigated endpoint.
        forbidden = r"(?i)\b(apt(-get)?|yum|dnf|pip|snap)\s+install|systemctl\s+(start|enable|restart)|auditctl\s+-[aeDw]|" \
                    r"\baccton\b|journalctl\s+--(vacuum|rotate|flush)|\brm\s|(?<![0-9])>\s*/(?!dev/null)"
        for a in self.system_logs()["artifacts"]:
            if a["collector"] == "command":
                self.assertNotRegex(a["command"], forbidden, a["description"])

    def test_system_logs_collects_package_manifests_and_dropped_executables(self):
        arts = self.system_logs()["artifacts"]
        self.assertTrue(any(a.get("path") == "/var/lib/dpkg/info" and "*.list" in a.get("name_pattern", []) for a in arts))
        drops = [a for a in arts if a["collector"] == "file" and "/tmp" in str(a.get("path", "")).split()]
        self.assertTrue(drops and drops[0].get("max_file_size"), "dropped executables must be size-limited")
        self.assertTrue(any("journalctl --header" in a.get("command", "") for a in arts))

    def test_profile_adds_logging_coverage_builtins(self):
        prof = uac_load(os.path.join(UAC_DIR, "profiles", "alibitrace.yaml"))["artifacts"]
        for builtin in ("files/logs/var_log.yaml", "files/logs/run_log.yaml", "files/logs/journal.yaml",
                        "live_response/system/journalctl.yaml", "live_response/system/auditctl.yaml",
                        "live_response/storage/findmnt.yaml", "files/packages/dpkg.yaml", "bodyfile/bodyfile.yaml"):
            self.assertIn(builtin, prof)

    def test_profile_references_existing_artifacts(self):
        prof = uac_load(os.path.join(UAC_DIR, "profiles", "alibitrace.yaml"))
        self.assertEqual(prof["name"], "alibitrace")
        self.assertIn("alibitrace/*", prof["artifacts"])
        for builtin in ("hermes", "openclaw"):
            self.assertNotIn(f"files/applications/ai_tools/{builtin}.yaml", prof["artifacts"])


if __name__ == "__main__":
    unittest.main()
