#!/usr/bin/env python3
"""A selector stands for one Managed Host or is refused with every Host that it could mean.

The policy, the managed-host commands and the registry tools use the same rule (frp_hostname.match_hosts).
"""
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
import frp_client_registry as registry  # noqa: E402
from drlink_control_plane import AmbiguousHostError, ControlPlane, ControlPlaneError  # noqa: E402

A, B, C = "a" * 32, "b" * 32, "c" * 32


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


class Ambiguity(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="drlink-select-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.plane = ControlPlane(self.dir)
        self.addCleanup(self.plane.close)

    def refused(self, text, *hosts):
        with self.assertRaises(AmbiguousHostError) as caught:
            self.plane.get_client(text)
        self.assertEqual({match["id"] for match in caught.exception.matches}, set(hosts))
        for host in hosts:
            self.assertIn(host, str(caught.exception), "the complete Host ID is what the operator types next")
        with self.assertRaises(ControlPlaneError):
            self.plane.unset_managed_host(text, confirm=True)
        for host in hosts:
            self.assertIsNotNone(self.plane.get_client(host))
            self.assertEqual(self.plane.get_client(self.plane.host_selector(host))["id"], host)
        rows = self.plane.conn.execute("SELECT id, label, hostname FROM clients").fetchall()
        with self.assertRaises(registry.ClientLookupError) as caught:
            registry.resolve_client({"clients": {row["id"]: dict(row) for row in rows}}, text)
        for host in hosts:
            self.assertIn(host, registry.format_candidate_table(caught.exception.matches))

    def test_a_name_that_a_host_had_before_and_another_one_has_now(self):
        self.plane.upsert_client(A, label="web", hostname="web")
        self.plane.upsert_client(A, label="db", hostname="db")
        self.plane.upsert_client(C, label="web", hostname="web")
        self.assertEqual(self.plane.get_object("web")["type"], "managed_endpoint")
        with self.assertRaises(AmbiguousHostError) as caught:  # the policy knows A as web, the inventory C
            self.plane.get_client("web")
        self.assertEqual({match["id"] for match in caught.exception.matches}, {A, C})
        with self.assertRaises(ControlPlaneError):
            self.plane.unset_managed_host("web", confirm=True)
        self.assertEqual([self.plane.get_client(self.plane.host_selector(host))["id"] for host in (A, C)], [A, C])

    def test_the_label_of_one_is_the_hostname_of_another(self):
        self.plane.upsert_client(A, label="prod", hostname="one")
        self.plane.upsert_client(B, label="two", hostname="prod")
        self.refused("prod", A, B)

    def test_two_hosts_with_one_label(self):
        self.plane.upsert_client(A, label="prod", hostname="one")
        self.plane.upsert_client(B, label="prod", hostname="two")
        self.refused("prod", A, B)
        self.assertEqual(self.plane.host_selector(A), "one")

    def test_a_label_that_is_the_beginning_of_another_id(self):
        self.plane.upsert_client(A, label="one", hostname="one")
        self.plane.upsert_client(B, label=A[:8], hostname="two")
        self.refused(A[:8], A, B)


if __name__ == "__main__":
    unittest.main()
