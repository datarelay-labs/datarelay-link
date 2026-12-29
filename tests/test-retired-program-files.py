#!/usr/bin/env python3
"""An update removes the program files the new release no longer has, and a rollback brings them back."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_install_txn as txn  # noqa: E402

LIB = "usr/local/lib/drlink/"
CURRENT = LIB + "frp_install_txn.py"
RETIRED = LIB + "old_editor.py"
OPERATOR = LIB + "operator-note.txt"
OUTSIDE = "etc/drlink/old.conf"


class RetiredProgramFiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root, self.saved = Path(temp.name) / "root", Path(temp.name) / "snapshot"
        for rel in (CURRENT, RETIRED, OPERATOR, OUTSIDE):
            self.write(rel, "2.3 " + rel)
        (self.root / RETIRED).chmod(0o640)
        self.manifest("project %s 0644 lib/x.py python" % CURRENT, "project %s 0640 lib/old_editor.py python" % RETIRED,
                      "project %s 0644 lib/old.conf none" % OUTSIDE, "project %s../../../../etc/passwd 0644 lib/x none" % LIB)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def manifest(self, *lines):
        self.write(LIB + txn.MANIFEST_NAME, "\n".join(lines) + "\n")

    def run_txn(self, action):
        self.assertEqual(txn.main([action, "--root", str(self.root), "--dest", str(self.saved)]), 0)

    def test_update_and_rollback(self):
        self.run_txn("snapshot")
        self.manifest("project %s 0644 lib/x.py python" % CURRENT)
        self.write(CURRENT, "2.4")

        self.run_txn("remove-retired")
        self.assertFalse((self.root / RETIRED).exists())
        self.assertEqual((self.root / CURRENT).read_text(), "2.4")
        for rel in (OPERATOR, OUTSIDE):  # not a program file of the old release
            self.assertEqual((self.root / rel).read_text(), "2.3 " + rel)
        self.run_txn("remove-retired")  # an interrupted update repeats the step

        self.run_txn("restore")
        for rel in (CURRENT, RETIRED):
            self.assertEqual((self.root / rel).read_text(), "2.3 " + rel)
        self.assertEqual((self.root / RETIRED).stat().st_mode & 0o777, 0o640)

    def test_nothing_is_removed_without_a_readable_old_manifest(self):
        self.write(LIB + txn.MANIFEST_NAME, "not a manifest\n")
        self.run_txn("snapshot")
        self.run_txn("remove-retired")
        self.assertTrue((self.root / RETIRED).exists())


if __name__ == "__main__":
    unittest.main()
