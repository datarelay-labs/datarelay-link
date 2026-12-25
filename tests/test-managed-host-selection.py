#!/usr/bin/env python3
"""A command names a Managed Host by its name first; the beginning of an ID never takes a name's place."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402


class Selection(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="drlink-select-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.plane = ControlPlane(self.dir)
        self.addCleanup(self.plane.close)
        self.other = "dc1" + "0" * 29
        self.named = "a" * 32
        self.plane.upsert_client(self.other, label="files", hostname="files.example.test")
        self.plane.upsert_client(self.named, label="dc1", hostname="dc1.example.test")

    def chosen(self, text):
        row = self.plane.get_client(text)
        return row and row["id"]

    def test_the_name_wins(self):
        self.assertEqual([self.chosen(text) for text in ("dc1", "DC1", "dc1.example.test", self.named)], [self.named] * 4)

    def test_a_short_or_unsafe_beginning_of_an_id_selects_nothing(self):
        self.assertEqual([self.chosen(text) for text in ("dc", "dc10000", "%", "_" * 8, "dc1_____")], [None] * 5)

    def test_a_long_beginning_of_an_id_selects_its_host(self):
        self.assertEqual(self.chosen("dc100000"), self.other)
        self.plane.upsert_client("dc1" + "0" * 28 + "1", label="third", hostname="third")
        with self.assertRaises(ControlPlaneError):
            self.plane.get_client("dc100000")


if __name__ == "__main__":
    unittest.main()
