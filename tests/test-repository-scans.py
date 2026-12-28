#!/usr/bin/env python3
"""The scans of the public repository read what they claim to read, and no answer is not a pass."""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOREIGN = ".".join(("5", "6", "7", "8"))
NEXT_TO_DOC_RANGE = ".".join(("192", "0", "3", "0"))


class Scans(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "repo"
        (self.root / "scripts").mkdir(parents=True)
        for name in ("secret-scan.sh", "check-public-metadata.sh"):
            shutil.copy(ROOT / "scripts" / name, self.root / "scripts")

    def run_scan(self, name):
        done = subprocess.run(["bash", str(self.root / "scripts" / name)], capture_output=True, text=True, timeout=120)
        return done.returncode, done.stdout + done.stderr

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def write(self, path, text="x\n"):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def test_the_secret_scan_needs_an_answer_from_git(self):
        code, text = self.run_scan("secret-scan.sh")
        self.assertNotEqual(code, 0)
        self.assertNotIn("SECRET_SCAN=PASS", text)

    def test_the_secret_scan_sees_the_top_folder_and_encrypted_keys(self):
        self.write("docs/a.md")
        self.git("init", "-q")
        self.git("add", "-A")
        self.assertEqual(self.run_scan("secret-scan.sh")[0], 0)
        self.write("frpc.toml")
        self.git("add", "-A")
        self.assertIn("runtime secret/config is tracked: frpc.toml", self.run_scan("secret-scan.sh")[1])
        self.git("rm", "-qf", "frpc.toml")
        self.write("k.txt", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----\n")
        self.git("add", "-A")
        self.assertIn("private key material", self.run_scan("secret-scan.sh")[1])

    def test_the_secret_scan_rejects_agent_keys_control_db_and_inventory(self):
        self.write("docs/a.md")
        self.git("init", "-q")
        self.git("add", "-A")
        self.assertEqual(self.run_scan("secret-scan.sh")[0], 0)
        for path in ("runtime/client-identity.mac", "runtime/drlink.db", "runtime/client-inventory.json"):
            with self.subTest(path=path):
                self.write(path)
                self.git("add", "-A")
                code, output = self.run_scan("secret-scan.sh")
                self.assertNotEqual(code, 0)
                self.assertIn("runtime secret/config is tracked: " + path, output)
                self.git("rm", "-qf", path)

    def test_the_metadata_scan_reads_every_kind_of_file_it_names(self):
        for path in ("docs/a.md", "README.md", "README.ko.md", "AGENTS.md", ".engineering/project.yaml",
                     "native/src/a.rs", "examples/a.json", "schemas/a.json", "experiments/a.md",
                     "packaging/a", "dist/a", "tests/a.py", "a.sh", "lib/a.sh", "server/a.service",
                     "tools/a", "client/a", "windows/a.ps1", ".github/workflows/a.yml"):
            self.write(path)
        self.assertEqual(self.run_scan("check-public-metadata.sh")[0], 0, self.run_scan("check-public-metadata.sh")[1])
        for path in ("README.ko.md", "native/src/b.rs", "examples/b.json", "schemas/b.json",
                     "tests/b.sh", "lib/b.py", "server/b.py", "scripts/b.py", ".github/workflows/b.yaml", "windows/b.ps1"):
            with self.subTest(path=path):
                self.write(path, "address = %s\n" % FOREIGN)
                code, text = self.run_scan("check-public-metadata.sh")
                self.assertNotEqual(code, 0)
                self.assertIn("%s:%s" % (path, FOREIGN), text)
                (self.root / path).unlink()
        rust = "native/drlink-egress/src/"
        for path, address, accepted in (("router_tests.rs", "1.1.1.1", True), ("router_source_cases.json", NEXT_TO_DOC_RANGE, True),
                                        ("router_tests.rs", FOREIGN, False), ("router.rs", "1.1.1.1", False),
                                        ("router.rs", NEXT_TO_DOC_RANGE, False)):
            with self.subTest(path=path, address=address):
                self.write(rust + path, "address = %s\n" % address)
                self.assertEqual(self.run_scan("check-public-metadata.sh")[0] == 0, accepted)
                (self.root / rust / path).unlink()
        # Build output that git ignores is not published. A new file that git does not know yet may be.
        self.write(".gitignore", "native/*/target/\n")
        self.git("init", "-q")
        self.write("native/drlink-egress/target/debug/a.rlib", "address = %s\n" % FOREIGN)
        self.assertEqual(self.run_scan("check-public-metadata.sh")[0], 0)
        self.git("add", "-f", "native/drlink-egress/target/debug/a.rlib")
        self.assertNotEqual(self.run_scan("check-public-metadata.sh")[0], 0)
        self.git("rm", "-qf", "native/drlink-egress/target/debug/a.rlib")
        self.write(rust + "new.rs", "address = %s\n" % FOREIGN)
        self.assertNotEqual(self.run_scan("check-public-metadata.sh")[0], 0)
        (self.root / rust / "new.rs").unlink()
        shutil.rmtree(self.root / "server")
        self.assertRegex(self.run_scan("check-public-metadata.sh")[1], "no file matches server/")

    def test_what_is_attested_is_what_is_verified(self):
        text = (ROOT / ".github/workflows/release-attest.yml").read_text()
        self.assertEqual(re.findall(r"^ *subject-path: (.*)$", text, re.M), ["release-subjects/*"])
        self.assertIn("find release-subjects -type f | sort | tee subject-list.txt", text)


if __name__ == "__main__":
    unittest.main()
