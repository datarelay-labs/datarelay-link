#!/usr/bin/env python3
"""The source list given to the web relay decides exactly as evaluate_remote_access does."""
import ipaddress
import json
import random
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from drlink_control_plane import ControlPlane  # noqa: E402

ADDRESSES = ["10.0.0.5", "10.0.1.9", "10.1.2.3", "192.168.7.7", "203.0.113.9", "2001:db8::5", "2001:db8:1::9", "172.16.0.4"]


# The relay itself answers this table in native/drlink-egress/src/router_tests.rs.
CASES = json.loads((Path(__file__).resolve().parents[1] / "native/drlink-egress/src/router_source_cases.json").read_text())["cases"]


def relay_allows(compiled, address):
    """The relay's decision, for the random policies below."""
    now, ip = time.time(), ipaddress.ip_address(address)
    listed = any(ip in ipaddress.ip_network(s["net"]) and now < s.get("until", now + 1) for s in compiled["sources"])
    return {"open": True, "whitelist": listed, "blacklist": not listed}[compiled["policy"]]


class SourceCompilation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.plane = ControlPlane(Path(self.tmp.name))
        self.addCleanup(self.plane.close)
        self.conn = self.plane.conn
        self.conn.execute("PRAGMA foreign_keys=OFF")

    def insert(self, table, **values):
        if table == "object_values":
            values.setdefault("normalized", values["value"])
        info = {r["name"]: r for r in self.conn.execute("PRAGMA table_info(%s)" % table)}
        row = {}
        for name, column in info.items():
            if name in values:
                row[name] = values[name]
            elif column["notnull"] and column["dflt_value"] is None and not column["pk"]:
                row[name] = 0 if "INT" in column["type"].upper() else "x"
        for name in info:
            if name in values:
                row[name] = values[name]
        self.conn.execute("INSERT OR REPLACE INTO %s (%s) VALUES (%s)" % (
            table, ",".join(row), ",".join("?" * len(row))), tuple(row.values()))

    def build(self, rng):
        for table in ("access_policies", "policy_rules", "rule_sources", "rule_destinations", "rule_services",
                      "rule_service_refs", "objects", "object_values", "object_groups", "object_group_members",
                      "managed_endpoints", "endpoint_addresses"):
            self.conn.execute("DELETE FROM " + table)
        mode = rng.choice([None, "whitelist", "whitelist", "whitelist", "blacklist"])
        if mode:
            self.insert("access_policies", plane="remote", mode=mode,
                        enforcement=rng.choice(["enabled"] * 5 + ["disabled"]))
        objects = []
        for i in range(8):
            kind = ["host", "network", "network", "host", "managed_endpoint", "managed_endpoint", "fqdn", "network"][i]
            oid = "o%d" % i
            self.insert("objects", id=oid, name=oid, type=kind)
            objects.append(oid)
            if kind == "host":
                self.insert("object_values", object_id=oid, value=rng.choice(ADDRESSES))
            elif kind == "network":
                self.insert("object_values", object_id=oid, value=rng.choice(
                    ["10.0.0.0/24", "10.0.0.0/8", "192.168.0.0/16", "2001:db8::/48", "0.0.0.0/0", "::/0"]))
            elif kind == "fqdn":
                self.insert("object_values", object_id=oid, value="a.example")
            else:
                for n, address in enumerate(rng.sample(ADDRESSES, 2)):
                    self.insert("endpoint_addresses", id="%s-%d" % (oid, n), endpoint_object_id=oid, address=address,
                                scope=rng.choice(["private", "public", "loopback"]), active=rng.randint(0, 1))
        for i in range(2):
            self.insert("object_groups", id="g%d" % i, name="g%d" % i)
            for oid in rng.sample(objects, 3):
                self.insert("object_group_members", group_id="g%d" % i, member_kind="object", member_id=oid)
        now = datetime.now(timezone.utc)
        for i in range(rng.randint(0, 5)):
            rid = "r%d" % i
            expiry = rng.choice([None, None, (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), "nonsense"])
            self.insert("policy_rules", id=rid, name=rid, plane="remote", enabled=rng.choice([1, 1, 1, 0]),
                        action="allow", expires_at=expiry)
            for table in ("rule_sources", "rule_destinations"):
                for _ in range(rng.randint(1, 2)):
                    kind = rng.choice(["object", "object", "group"])
                    ref = rng.choice(objects) if kind == "object" else rng.choice(["g0", "g1"])
                    if not self.conn.execute("SELECT 1 FROM %s WHERE rule_id=? AND ref_id=?" % table, (rid, ref)).fetchone():
                        self.insert(table, rule_id=rid, ref_kind=kind, ref_id=ref)
            self.insert("rule_services", rule_id=rid, protocol="tcp", port=rng.choice([443, 443, 8080]))
        self.conn.commit()

    def test_the_policy_gives_the_answers_of_the_shared_table(self):
        self.assertGreaterEqual(len(CASES), 10)
        for mode in ("whitelist", "blacklist"):
            for case in CASES:
                for table in ("access_policies", "policy_rules", "rule_sources", "rule_destinations", "rule_services",
                              "objects", "object_values"):
                    self.conn.execute("DELETE FROM " + table)
                self.insert("access_policies", plane="remote", mode=mode, enforcement="enabled")
                self.insert("objects", id="s", name="s", type="network")
                # As an older release stored it: the value as it was typed.
                self.insert("object_values", object_id="s", value=case["net"], normalized=case["net"])
                self.insert("objects", id="d", name="d", type="host")
                self.insert("object_values", object_id="d", value="10.0.0.5")
                self.insert("policy_rules", id="r", name="r", plane="remote", enabled=1, action="allow", expires_at=None)
                self.insert("rule_sources", rule_id="r", ref_kind="object", ref_id="s")
                self.insert("rule_destinations", rule_id="r", ref_kind="object", ref_id="d")
                self.insert("rule_services", rule_id="r", protocol="tcp", port=443)
                compiled = self.plane.compile_remote_access("d", "tcp", 443)
                for key, listed in (("in", True), ("out", False)):
                    for address in case[key]:
                        wanted = "ALLOW" if listed == (mode == "whitelist") else "DENY"
                        with self.subTest(mode=mode, net=case["net"], address=address):
                            self.assertEqual(self.plane.evaluate_remote_access(address, "d", "tcp", 443)["action"], wanted)
                            visitor = ipaddress.ip_address(address)
                            self.assertEqual(relay_allows(compiled, str(getattr(visitor, "ipv4_mapped", None) or visitor)),
                                             wanted == "ALLOW")

    def test_same_decision_for_every_source(self):
        decisions = {True: 0, False: 0}
        for seed in range(100):
            rng = random.Random(seed)
            self.build(rng)
            for destination in ("o4", "o5", "10.0.0.5", "o0", "nowhere"):
                compiled = self.plane.compile_remote_access(destination, "http", 443)
                for address in ADDRESSES:
                    expected = self.plane.evaluate_remote_access(address, destination, "http", 443)["action"] == "ALLOW"
                    self.assertEqual(relay_allows(compiled, address), expected, (seed, destination, address, compiled))
                    decisions[expected] += 1
        self.assertGreater(min(decisions.values()), 500, decisions)

    def test_expired_rule_is_listed_disabled_rule_is_not(self):
        self.insert("access_policies", plane="remote", mode="whitelist", enforcement="enabled")
        self.insert("objects", id="o", name="o", type="host")
        self.insert("object_values", object_id="o", value="10.0.0.5")
        self.insert("policy_rules", id="r", name="r", plane="remote", enabled=1, action="allow",
                    expires_at="2020-01-01T00:00:00Z")
        for table in ("rule_sources", "rule_destinations"):
            self.insert(table, rule_id="r", ref_kind="object", ref_id="o")
        self.insert("rule_services", rule_id="r", protocol="tcp", port=443)
        compiled = self.plane.compile_remote_access("o", "tcp", 443)
        self.assertEqual([s["net"] for s in compiled["sources"]], ["10.0.0.5/32"])
        self.assertFalse(relay_allows(compiled, "10.0.0.5"))
        self.conn.execute("UPDATE policy_rules SET enabled=0")
        self.assertEqual(self.plane.compile_remote_access("o", "tcp", 443)["sources"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
