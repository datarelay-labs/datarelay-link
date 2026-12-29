#!/usr/bin/env python3
"""Refreshing a port reservation keeps its creation time; a new owner gets a new one."""
from pathlib import Path
import re
import sqlite3
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_control_db as cdb


class PortReservationIdentityTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        ddl = re.search(r"CREATE TABLE port_reservations \(.*?\);", Path(cdb.__file__).read_text(encoding="utf-8"), re.S)
        self.conn.execute(ddl.group(0))

    def reserve(self, *owner, now):
        cdb.reserve_public_port(self.conn, 6002, *owner, now=now)
        return self.conn.execute("SELECT client_id,service_id,service_name,released,created_at FROM port_reservations").fetchall()

    def test_same_publication_keeps_its_creation_time(self):
        self.reserve("agent", "svc", "ssh", now="T1")
        self.assertEqual(self.reserve("agent", "svc", "ssh", now="T2"), [("agent", "svc", "ssh", 0, "T1")])
        self.assertEqual(self.reserve("agent", "svc", "ssh-renamed", now="T3"), [("agent", "svc", "ssh-renamed", 0, "T1")])

    def test_pending_allocation_keeps_its_creation_time_when_it_is_bound(self):
        self.reserve("agent", "", "ssh", now="T1")
        self.assertEqual(self.reserve("agent", "svc", "ssh", now="T2"), [("agent", "svc", "ssh", 0, "T1")])

    def test_new_owner_or_reuse_after_release_is_a_new_reservation(self):
        self.reserve("agent", "svc", "ssh", now="T1")
        self.assertEqual(self.reserve("other", "svc", "ssh", now="T2")[0][-1], "T2")
        self.assertEqual(self.reserve("other", "svc2", "ssh", now="T3")[0][-1], "T3")
        self.conn.execute("UPDATE port_reservations SET released=1")
        self.assertEqual(self.reserve("other", "svc2", "ssh", now="T4"), [("other", "svc2", "ssh", 0, "T4")])

    def test_every_writer_uses_the_shared_rule(self):
        writers = [p.name for p in sorted((ROOT / "lib").glob("*.py"))
                   if re.search(r"(INSERT|REPLACE)[^\"']*INTO port_reservations", p.read_text(encoding="utf-8"))]
        self.assertEqual(writers, ["drlink_control_db.py"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
