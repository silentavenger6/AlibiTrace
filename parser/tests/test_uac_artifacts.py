"""Static checks of the UAC artifact and profile files (UAC itself only runs on the target)."""

import glob
import os
import unittest

try:
    import yaml
except ImportError:  # dev-only dependency
    yaml = None

UAC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                       "Linux Solution", "uac")
COLLECTORS = {"command", "file", "find", "hash", "stat"}
OSES = {"all", "aix", "esxi", "freebsd", "linux", "macos", "netbsd", "netscaler", "openbsd", "solaris"}


@unittest.skipIf(yaml is None, "PyYAML not installed")
class UacArtifactTests(unittest.TestCase):
    def artifacts(self):
        files = sorted(glob.glob(os.path.join(UAC_DIR, "artifacts", "alibitrace", "*.yaml")))
        self.assertTrue(files)
        for path in files:
            with open(path, encoding="utf-8") as fh:
                yield path, yaml.safe_load(fh)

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

    def test_hermes_artifact_keeps_wal_logs_and_history(self):
        with open(os.path.join(UAC_DIR, "artifacts", "alibitrace", "hermes.yaml"), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        files = [a for a in doc["artifacts"] if a["collector"] == "file"][0]
        self.assertNotIn("name_pattern", files, "a name_pattern would drop state.db-wal, logs and history")
        excluded = files["exclude_path_pattern"]
        for d in ("hermes-agent", "tools", "installs"):
            self.assertIn(f"*/.hermes*/{d}/*", excluded)
        self.assertTrue(any(a["collector"] == "stat" for a in doc["artifacts"]))

    def test_profile_references_existing_artifacts(self):
        with open(os.path.join(UAC_DIR, "profiles", "alibitrace.yaml"), encoding="utf-8") as fh:
            prof = yaml.safe_load(fh)
        self.assertEqual(prof["name"], "alibitrace")
        self.assertIn("alibitrace/*", prof["artifacts"])
        self.assertNotIn("files/applications/ai_tools/hermes.yaml", prof["artifacts"])


if __name__ == "__main__":
    unittest.main()
