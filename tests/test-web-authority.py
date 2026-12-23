#!/usr/bin/env python3
"""The web authority process: what it verifies, and what it does when it cannot."""
import json
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import drlink_web_authority as authority_module  # noqa: E402
import drlink_web_publication as publication  # noqa: E402
from drlink_control_db import db_path  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

NOW = "2026-01-01T00:00:00Z"


class FakeRelay:
    """Protocol peer that applies views the way drlink-relay does."""

    def __init__(self, path):
        self.path, self.views, self.epoch, self.synced = path, {}, None, False
        self.answers, self.cond, self.number, self.log = {}, threading.Condition(), 0, []
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(path))
        self.listener.listen(4)
        self.conn = None
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            with self.cond:
                self.conn, self.synced = conn, False
            try:
                for line in conn.makefile("rb"):
                    self.one(conn, json.loads(line))
            except (OSError, ValueError):
                pass
            with self.cond:
                self.conn, self.synced = None, False
                self.cond.notify_all()

    def one(self, conn, message):
        op, reply = message["op"], {"ok": True, "ended": 0}
        with self.cond:
            self.log.append(op)
            if op == "verified":
                self.answers[message["id"]] = message["ok"]
                self.cond.notify_all()
                return
            if op == "begin" and message["epoch"] != self.epoch:
                self.views, self.epoch = {}, message["epoch"]
            elif op == "publish":
                hosts = {r["host"] for r in message["view"]["routes"]}
                if any(hosts & {r["host"] for r in v["routes"]} for l, v in self.views.items() if l != message["lane"]):
                    reply = {"ok": False, "error": "name already belongs to another"}
                else:
                    self.views[message["lane"]] = message["view"]
            elif op == "withdraw":
                self.views.pop(message["lane"], None)
            elif op == "sync":
                self.views = {k: v for k, v in self.views.items() if k in message["lanes"]}
                self.synced = True
                self.cond.notify_all()
            conn.sendall(json.dumps(reply).encode() + b"\n")

    def verify(self, timeout=5):
        """What an arriving connection asks; False when nobody answers."""
        with self.cond:
            if self.conn is None or not self.synced:
                return False
            self.number += 1
            number = self.number
            self.conn.sendall(json.dumps({"verify": number}).encode() + b"\n")
            self.cond.wait_for(lambda: number in self.answers or self.conn is None, timeout)
            return self.answers.get(number, False)

    def hosts(self):
        with self.cond:
            return {r["host"]: [s["net"] for s in r["sources"]] for v in self.views.values() for r in v["routes"]}

    def wait(self, check, timeout=10):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            if check():
                return
            time.sleep(0.01)
        raise AssertionError("not reached: %s" % self.hosts())


class WebAuthority(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.plane = ControlPlane(self.root)
        self.addCleanup(lambda: self.plane.close())
        self.conn = self.plane.conn
        self.views = publication.views_dir(self.root)
        self.views.mkdir(parents=True)
        self.config = self.root / "etc/drlink/config.json"
        self.config.parent.mkdir(parents=True, exist_ok=True)
        self.config.write_text(json.dumps({"control_plane_root": str(self.root)}))
        with self.change():
            self.insert("access_policies", plane="remote", mode="whitelist", enforcement="enabled")
            self.insert("service_objects", id="web", name="web", type="tcp", port=8080)
            self.insert("objects", id="src", name="src", type="network")
            self.insert("object_values", object_id="src", value="10.0.0.0/24", normalized="10.0.0.0/24")
            for n in (1, 2):
                self.agent("agent%d" % n, n)
            self.publish("s1", "agent1", "one.example.com")
            self.publish("s2", "agent2", "two.example.com")
            self.rule("allow", ["host-agent1", "host-agent2"], ["src"])
        self.stop = []
        self.relay = FakeRelay(self.root / "relay.sock")
        self.start()

    # -- fixture -----------------------------------------------------------
    def change(self):
        plane = self

        class Change:
            def __enter__(self):
                plane.conn.execute("PRAGMA foreign_keys=OFF")
                plane.conn.execute("BEGIN IMMEDIATE")

            def __exit__(self, kind, *_):
                plane.conn.execute("ROLLBACK" if kind else "COMMIT")
        return Change()

    def insert(self, table, **values):
        for c in self.conn.execute("PRAGMA table_info(%s)" % table).fetchall():
            if c["name"] not in values and c["notnull"] and c["dflt_value"] is None:
                values[c["name"]] = 1 if "INT" in c["type"].upper() else NOW
        self.conn.execute("INSERT OR REPLACE INTO %s (%s) VALUES (%s)" % (
            table, ",".join(values), ",".join("?" * len(values))), tuple(values.values()))

    def agent(self, name, n):
        self.insert("clients", id=name, hostname=name, label=name, status="active", trust_status="trusted")
        self.insert("objects", id="host-" + name, name=name, type="managed_endpoint")
        self.insert("managed_endpoints", id="me-" + name, object_id="host-" + name, client_id=name)
        lane = publication.lane_id(name)
        self.lane(name, {"address": "127.80.0.%d" % (n + 1), "control_name": lane + ".agent.invalid",
                         "gate": lane * 3, "ports": {"s%d" % i: 65000 + i for i in range(1, 9)}})

    def lane(self, owner, extra):
        lane = publication.lane_id(owner)
        path = self.views / (lane + ".json")
        path.with_suffix(".new").write_text(json.dumps({
            "schema": 1, "lane": lane, "owner": owner, "server_epoch": publication.server_epoch(self.plane),
            "control_port": 64999, "identity": "one", **extra}))
        os.replace(path.with_suffix(".new"), path)

    def publish(self, sid, owner, hostname):
        self.insert("published_services", id=sid, client_id=owner, name=sid, service_type="tcp", target_mode="self",
                    target_host="127.0.0.1", target_port=8080, public_port=None, enabled=0, released=0,
                    publication_mode="fqdn", public_hostname=hostname, publication_intent_json=json.dumps({
                        "application": "http", "public_scheme": "https", "tls_mode": "server",
                        "hostname_intent": "explicit", "desired_enabled": True}))
        self.insert("remote_service_meta", service_id=sid, service_object_id="web", destination_name=owner,
                    destination_client_id=owner, pending_allocation=1, delete_pending=0, runtime_verified=0)

    def rule(self, rid, destinations, sources):
        self.insert("policy_rules", id=rid, name=rid, plane="remote", enabled=1, action="allow")
        for table, refs in (("rule_destinations", destinations), ("rule_sources", sources)):
            for ref in refs:
                self.insert(table, rule_id=rid, ref_kind="object", ref_id=ref)
        self.insert("rule_service_refs", rule_id=rid, ref_kind="service_object", ref_id="web")

    def start(self):
        self.stop = []
        self.authority = authority_module.Authority(self.config, self.root / "relay.sock", self.root)
        listener = socket.socket(socket.AF_UNIX)
        path = self.root / "apply.sock"
        path.unlink(missing_ok=True)
        listener.bind(str(path))
        listener.listen(4)
        stop = self.stop
        self.thread = threading.Thread(target=authority_module.serve, daemon=True,
                                       args=(self.authority, listener, {os.getuid()}, lambda: stop, 0.02))
        self.thread.start()

        def halt():
            stop.append(1)
            self.thread.join(10)
            if self.authority.relay is not None:
                self.authority.relay.close()
            self.authority.cache._close_cached_plane()
            listener.close()
        self.halt = halt
        self.addCleanup(halt)
        self.relay.wait(lambda: self.relay.synced)

    def apply(self):
        return authority_module.request("apply", self.root / "apply.sock")

    def damage(self, name):
        """Overwrite the first page of a table or index in the file itself."""
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        page = self.conn.execute("SELECT rootpage FROM sqlite_master WHERE name=?", (name,)).fetchone()[0]
        size = self.conn.execute("PRAGMA page_size").fetchone()[0]
        with open(db_path(self.root), "r+b") as f:
            f.seek((page - 1) * size)
            f.write(b"\xff" * size)

    # -- behaviour ---------------------------------------------------------
    def test_publishes_every_agent_and_confirms(self):
        self.assertEqual(self.relay.hosts(), {"one.example.com": ["10.0.0.0/24"], "two.example.com": ["10.0.0.0/24"]})
        self.assertTrue(self.relay.verify())
        self.assertTrue(self.apply()["ok"])
        self.assertTrue(authority_module.request("status", self.root / "apply.sock")["serving"])

    def test_change_without_management_command_is_seen(self):
        with self.change():
            self.conn.execute("UPDATE policy_rules SET enabled=0")
        self.assertTrue(self.relay.verify())
        self.assertEqual(self.relay.hosts(), {"one.example.com": [], "two.example.com": []})

    def test_reference_relations(self):
        with self.change():  # a child row without its parent
            self.insert("rule_sources", rule_id="gone", ref_kind="object", ref_id="src")
        self.assertFalse(self.relay.verify())
        self.assertFalse(self.apply()["ok"])
        self.assertEqual(len(self.relay.hosts()), 2, "existing authority is not withdrawn by damage")
        with self.change():
            self.conn.execute("DELETE FROM rule_sources WHERE rule_id='gone'")
        self.assertTrue(self.relay.verify())
        with self.change():  # a named source that no longer exists: narrows a whitelist
            self.insert("rule_sources", rule_id="allow", ref_kind="object", ref_id="nobody")
        self.assertTrue(self.relay.verify())
        self.assertEqual(self.relay.hosts()["one.example.com"], ["10.0.0.0/24"])
        with self.change():  # the same gap in a blacklist would let the source in
            self.conn.execute("UPDATE access_policies SET mode='blacklist' WHERE plane='remote'")
        self.assertFalse(self.relay.verify())
        with self.change():
            self.conn.execute("DELETE FROM rule_sources WHERE ref_id='nobody'")
        self.assertTrue(self.relay.verify())

    def test_damaged_decision_table(self):
        self.damage("rule_destinations")
        self.assertFalse(self.apply()["ok"])
        self.assertFalse(self.relay.verify())
        self.assertEqual(len(self.relay.hosts()), 2)

    def test_damaged_index_of_a_decision_table(self):
        index = self.conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='policy_rules'").fetchone()[0]
        self.damage(index)
        self.assertFalse(self.apply()["ok"])
        self.assertFalse(self.relay.verify())

    def test_index_that_disagrees_with_its_table(self):
        """Both are readable, but a lookup and a scan give different answers."""
        with self.change():
            self.insert("clients", id="agent3", hostname="agent3", label="agent3", status="active", trust_status="trusted")
        self.conn.execute("PRAGMA writable_schema=ON")
        index = self.conn.execute("SELECT name, rootpage FROM sqlite_master WHERE type='index' AND tbl_name='policy_rules'").fetchone()
        other = self.conn.execute("SELECT rootpage FROM sqlite_master WHERE type='index' AND tbl_name='objects'").fetchone()[0]
        self.conn.execute("UPDATE sqlite_master SET rootpage=? WHERE name=?", (other, index["name"]))
        self.conn.execute("PRAGMA schema_version=%d" % (self.conn.execute("PRAGMA schema_version").fetchone()[0] + 1))
        self.conn.execute("PRAGMA writable_schema=OFF")
        self.assertFalse(self.relay.verify())
        self.assertFalse(self.apply()["ok"])

    def test_damaged_history_does_not_matter(self):
        self.damage("ai_activity")
        self.assertTrue(self.apply()["ok"])
        self.assertTrue(self.relay.verify())

    def test_policy_revision(self):
        revision = self.plane.current_revision()
        with self.change():
            self.insert("runtime_generations", plane="remote", generation=revision, status="mismatch")
        self.assertFalse(self.relay.verify())
        with self.change():
            self.insert("runtime_generations", plane="remote", generation=revision, status="active")
            self.insert("runtime_generations", plane="ai", generation=revision, status="mismatch")
        self.assertTrue(self.relay.verify(), "another plane's state does not decide web access")
        with self.change():
            self.insert("runtime_generations", plane="remote", generation=revision + 1, status="active")
        self.assertFalse(self.relay.verify())

    def test_revocation_race(self):
        """After a commit no connection may be admitted by what was true before it."""
        committed, wrong, asked, stop = [0], [], [0], []

        def write():
            other = sqlite3.connect(db_path(self.root), isolation_level=None, timeout=10)
            for n in range(1, 400):
                other.execute("UPDATE object_values SET value=? WHERE object_id='src'", ("10.%d.%d.0/24" % (n >> 8, n & 255),))
                committed[0] = n
                time.sleep(0.002)
            other.close()
            stop.append(1)

        def arrive():
            while not stop:
                least = committed[0]
                if self.relay.verify():
                    net = self.relay.hosts()["one.example.com"][0].split(".")
                    if int(net[1]) * 256 + int(net[2]) < least:
                        wrong.append((net, least))
                    asked[0] += 1

        threads = [threading.Thread(target=write), threading.Thread(target=arrive)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertEqual(wrong, [])
        self.assertGreater(asked[0], 30)

    def test_restore(self):
        path, saved = db_path(self.root), self.root / "saved.db"
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        shutil.copy(path, saved)
        with self.change():
            self.publish("s3", "agent1", "three.example.com")
        self.assertTrue(self.relay.verify())
        self.assertIn("three.example.com", self.relay.hosts())
        self.plane.close()

        def put(file):
            for suffix in ("-wal", "-shm"):
                Path(str(path) + suffix).unlink(missing_ok=True)
            shutil.copy(file, str(path) + ".new")
            os.replace(str(path) + ".new", path)

        put(saved)
        self.assertTrue(self.relay.verify())
        self.assertNotIn("three.example.com", self.relay.hosts(), "the restored state is the authority")
        replaced = sqlite3.connect(saved)
        replaced.execute("UPDATE server_epoch SET epoch='another-server'")
        replaced.commit()
        replaced.close()
        put(saved)
        self.assertTrue(self.relay.verify())
        self.assertEqual((self.relay.epoch, self.relay.hosts()), ("another-server", {}),
                         "connections made for other Server state give nobody access")
        path.rename(self.root / "away")
        self.assertFalse(self.relay.verify(), "no database, no admission")
        (self.root / "away").rename(path)
        self.assertTrue(self.relay.verify())

    def test_name_moves_between_agents(self):
        with self.change():
            self.conn.execute("UPDATE published_services SET public_hostname='x.example.com' WHERE id='s1'")
            self.conn.execute("UPDATE published_services SET public_hostname='one.example.com' WHERE id='s2'")
            self.conn.execute("UPDATE published_services SET public_hostname='two.example.com' WHERE id='s1'")
        self.assertTrue(self.relay.verify())
        owner = {r["host"]: v["owner"] for v in self.relay.views.values() for r in v["routes"]}
        self.assertEqual(owner, {"two.example.com": "agent1", "one.example.com": "agent2"})

    def test_unreadable_lane_state_ends_nothing(self):
        path = self.views / (publication.lane_id("agent1") + ".json")
        good = path.read_text()
        path.write_text("{")
        self.assertFalse(self.relay.verify())
        self.assertEqual(len(self.relay.hosts()), 2)
        path.write_text(good)
        self.assertTrue(self.relay.verify())
        path.unlink()
        self.assertTrue(self.relay.verify())
        self.assertEqual(list(self.relay.hosts()), ["two.example.com"])
        self.assertIn("s1", self.apply()["problems"])

    def test_agent_removed_or_untrusted(self):
        with self.change():
            self.conn.execute("UPDATE clients SET trust_status='revoked' WHERE id='agent1'")
        self.assertTrue(self.relay.verify())
        self.assertEqual(list(self.relay.hosts()), ["two.example.com"])

    def test_restart_needs_no_management(self):
        self.halt()
        self.relay.wait(lambda: self.relay.conn is None)
        self.assertFalse(self.relay.verify())
        self.assertEqual(len(self.relay.hosts()), 2, "views stay for the connections they carry")
        self.start()
        self.assertTrue(self.relay.verify())


if __name__ == "__main__":
    unittest.main(verbosity=2)
