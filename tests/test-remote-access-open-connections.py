#!/usr/bin/env python3
"""A change that withdraws Remote Access ends the open connections of public ports that lost it, and no other.

frps asks once, when a connection arrives. The access service compares the kernel's table of the sockets of frps
with the policy after each change and resets what is no longer allowed.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["DRLINK_SKIP_ACTIVATION"] = "1"

import drlink_mgmt_sync as mgmt  # noqa: E402
import frp_doctor as doctor  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

spec = importlib.util.spec_from_file_location("drlink_access_plugin_open", str(ROOT / "server/frp-access-plugin.py"))
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)

A, B = "a" * 32, "b" * 32
IN, OUT, SITE = "198.51.100.9", "198.51.100.77", "203.0.113.5"


class Sockets:
    """The open connections of frps as the kernel would list them."""

    def __init__(self):
        self.now, self.ended = [], []

    def problem(self):
        return ""

    def open(self):
        return [(port, peer, (port, peer)) for port, peer in self.now]

    def end(self, handle):
        self.now.remove(handle)
        self.ended.append(handle)
        return True


class Withdrawal(unittest.TestCase):
    def test_release_checklist_matches_open_connection_contract(self):
        text = (ROOT / "docs/RELEASE_CHECKLIST.md").read_text(encoding="utf-8")
        self.assertIn("Policy changes apply immediately to new connections.", text)
        self.assertIn("An open connection that a policy change no longer allows ends", text)
        self.assertIn("Connections that are still allowed stay.", text)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drlink-open-")
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        v24.set_network_object(self.plane, "office", type="ip", value=IN, oneshot=True)
        self.ports = {}
        for client, name in ((A, "agent-a"), (B, "agent-b")):
            self.plane.upsert_client(client, label=name, hostname=name)
            mgmt.server_upsert_remote_service(self.plane, mgmt.MgmtAuthContext(client, {}, "n", 1), {
                "name": "ssh", "destination": "this-host", "service": "ssh", "enabled": True})
            self.ports[name] = int(self.plane.conn.execute(
                "SELECT public_port FROM published_services WHERE client_id=?", (client,)).fetchone()[0])
        self.log = Path(self.root, "access.jsonl")
        config = Path(self.root, "config.json")
        config.write_text(json.dumps({"control_plane_root": self.root, "access_conn_log_file": str(self.log)}))
        self.sockets = Sockets()
        self.watch = plugin.OpenConnections(plugin.PolicyCache(config), self.sockets)
        v24.set_policy_enforcement(self.plane, "remote", "bypassed", confirm=True)  # rule() enforces
        self.active()

    def active(self):
        self.plane.conn.execute("UPDATE runtime_generations SET generation=?, status='active'",
                                (self.plane.current_revision(),))
        self.plane.conn.execute(
            "INSERT OR IGNORE INTO runtime_generations(plane, generation, status, db_revision) VALUES ('remote', ?, 'active', ?)",
            (self.plane.current_revision(),) * 2)
        self.plane.conn.commit()

    def rule(self, name="r", destination="agent-a", source="office", **kw):
        v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)
        v24.set_access_rule(self.plane, "remote", name, mode="whitelist", source=source, destination=destination,
                            service="ssh", enabled=True, oneshot=True, confirm=True, **kw)
        self.active()

    def after_change(self, *connections):
        self.sockets.now, self.sockets.ended = list(connections), []
        self.assertEqual(self.watch.look(), len(self.sockets.ended))
        return set(self.sockets.ended)

    def test_only_what_lost_its_access_ends(self):
        a, b = self.ports["agent-a"], self.ports["agent-b"]
        everything = ((a, IN), (a, OUT), (b, IN), (b, OUT))
        self.assertEqual(self.after_change(*everything), set())
        v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)
        self.active()
        self.assertEqual(self.after_change(*everything), set(everything), "no policy allows nobody")
        self.rule()
        self.assertEqual(self.after_change(*everything), {(a, OUT), (b, IN), (b, OUT)})
        self.assertEqual(self.sockets.now, [(a, IN)])
        self.assertEqual(self.watch.look(), 0, "nothing changed")

        v24.set_policy_enforcement(self.plane, "remote", "bypassed", confirm=True)
        self.active()
        self.assertEqual(self.after_change(*everything), set())
        v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)
        self.active()
        self.assertEqual(self.after_change(*everything), {(a, OUT), (b, IN), (b, OUT)})
        v24.set_policy_enforcement(self.plane, "remote", False, confirm=True)
        self.active()
        self.assertEqual(self.after_change(*everything), set(everything), "a stopped plane keeps nobody")
        v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)
        self.active()
        v24.set_network_object(self.plane, "office", value=OUT, oneshot=True, confirm=True)
        self.active()
        self.assertEqual(self.after_change((a, IN), (a, OUT)), {(a, IN)})
        rows = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual({row["reason"] for row in rows}, {"POLICY_REVOKED"})
        self.assertIn((a, IN, A), {(row["public_port"], row["source_ip"], row["client_id"]) for row in rows})

    def test_a_disabled_service_and_a_removed_host_end_theirs(self):
        a, b = self.ports["agent-a"], self.ports["agent-b"]
        self.plane.conn.execute("UPDATE published_services SET enabled=0 WHERE client_id=?", (A,))
        self.plane.conn.commit()
        self.assertEqual(self.after_change((a, IN), (b, IN)), {(a, IN)})
        self.plane.unset_managed_host(self.plane.host_selector(B), confirm=True)
        self.active()
        self.assertEqual(self.after_change((b, IN)), {(b, IN)})

    def test_a_rule_whose_time_is_over_admits_nothing_and_ends_nothing(self):
        a = self.ports["agent-a"]
        self.rule(expires="1h")
        self.plane.conn.execute("UPDATE policy_rules SET expires_at='2020-01-01T00:00:00Z'")
        self.plane.conn.commit()
        self.assertEqual(self.plane.evaluate_remote_access(IN, "agent-a", "tcp", 22)["action"], "DENY")
        self.assertEqual(self.after_change((a, IN), (a, OUT)), {(a, OUT)})

    def test_a_managed_host_that_is_not_alone_any_more(self):
        a = self.ports["agent-a"]
        address = [{"address": SITE, "interface_name": "", "source": "observed", "active": True}]
        self.plane.upsert_client(B, label="agent-b", hostname="agent-b", addresses=address)
        self.rule(source="agent-b")
        self.assertEqual(self.after_change((a, SITE)), set())
        self.plane.upsert_client("c" * 32, label="agent-c", hostname="agent-c", addresses=address)
        self.active()
        self.assertEqual(self.after_change((a, SITE)), {(a, SITE)})

    def test_what_is_no_remote_service_is_left_alone(self):
        self.rule()
        self.assertEqual(self.after_change((7000, OUT), (443, OUT)), set())

    def test_a_policy_that_cannot_be_read_ends_nothing_and_is_read_again(self):
        a = self.ports["agent-a"]
        self.rule()
        self.plane.conn.execute("UPDATE runtime_generations SET status='mismatch' WHERE plane='remote'")
        self.plane.conn.commit()
        self.sockets.now = [(a, OUT)]
        with self.assertRaisesRegex(RuntimeError, "cannot be read"):
            self.watch.look()
        self.assertEqual(self.sockets.ended, [])
        self.plane.conn.execute("UPDATE runtime_generations SET status='active' WHERE plane='remote'")
        self.plane.conn.commit()
        self.assertEqual(self.watch.look(), 1)

    def test_health_says_whether_withdrawn_access_really_ended(self):
        a = self.ports["agent-a"]
        self.rule()
        self.assertEqual(self.watch.status()["checked_at"], None)
        before = time.time()
        self.assertEqual(self.after_change((a, OUT)), {(a, OUT)})
        state = self.watch.status()
        self.assertEqual((state["state"], state["reason"]), ("ok", ""))
        self.assertGreaterEqual(state["checked_at"], before)

        # The kernel says yes and the connection is still there.
        v24.set_policy_enforcement(self.plane, "remote", False, confirm=True)
        self.active()
        self.sockets.now, self.sockets.end = [(a, IN)], lambda handle: True
        with self.assertRaisesRegex(RuntimeError, "could not be ended"):
            self.watch.look()
        failed = self.watch.status()
        self.assertEqual((failed["state"], failed["checked_at"]), ("degraded", state["checked_at"]))
        self.assertIn("1 open connection", failed["reason"])
        del self.sockets.end
        self.assertEqual(self.watch.look(), 1, "it is tried again")
        self.assertEqual(self.watch.status()["state"], "ok")

        self.watch.LATE_SECONDS = -1
        self.assertEqual(self.watch.status()["state"], "degraded")
        self.watch.problem = "no capability"
        self.assertEqual(self.watch.status()["state"], "unavailable")
        self.assertEqual(doctor.access_revocation_check(json.dumps({"revocation": self.watch.status()}).encode())[0], "WARN")
        self.assertEqual(doctor.access_revocation_check(b'{"ok": true}')[0], "WARN", "an older service is no proof")
        self.assertEqual(doctor.access_revocation_check(json.dumps({"revocation": state}).encode())[0], "PASS")

    def test_an_unchanged_database_is_compared_again_after_a_while(self):
        a = self.ports["agent-a"]
        self.rule()
        self.assertEqual(self.after_change((a, IN)), set())
        self.sockets.now.append((a, OUT))  # admitted by a decision on the policy of before
        self.assertEqual(self.watch.look(), 0)
        self.watch._looked_at -= self.watch.FULL_SECONDS
        self.assertEqual(self.watch.look(), 1)
        self.assertEqual(self.sockets.now, [(a, IN)])
        self.sockets.now = []  # nobody is connected for a while
        self.watch._looked_at -= self.watch.FULL_SECONDS
        self.watch.look()
        self.sockets.now = [(a, OUT)]
        self.watch._looked_at -= self.watch.FULL_SECONDS
        self.assertEqual(self.watch.look(), 1)

    def test_an_unchanged_revision_is_compared_again_after_a_while(self):
        a = self.ports["agent-a"]
        self.after_change((a, IN))
        self.plane.conn.execute("UPDATE published_services SET enabled=0")  # reported, not configured
        self.plane.conn.commit()
        self.assertEqual(self.watch.look(), 0)
        self.watch.FULL_SECONDS = 0
        self.assertEqual(self.watch.look(), 1)


@unittest.skipUnless(sys.platform.startswith("linux"), "socket diagnosis is a Linux interface")
class Kernel(unittest.TestCase):
    """The real table and the real request. Only root may end a connection; asking for one still proves the request."""

    def connection(self, family, address):
        listener = socket.socket(family)
        self.addCleanup(listener.close)
        listener.bind((address, 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname()[:2], 5)
        self.addCleanup(client.close)
        server, _peer = listener.accept()
        self.addCleanup(server.close)
        return listener.getsockname()[1], client, server

    def test_accepted_connections_are_listed_and_addressed_exactly(self):
        sockets = plugin.TcpSockets(os.getuid())
        cases = [(socket.AF_INET, "127.0.0.1")] + ([(socket.AF_INET6, "::1")] if socket.has_ipv6 else [])
        for family, address in cases:
            with self.subTest(address=address):
                try:
                    port, client, server = self.connection(family, address)
                except OSError as exc:
                    self.skipTest("no %s here: %s" % (address, exc))
                found = [handle for local, peer, handle in sockets.open() if (local, peer) == (port, address)]
                self.assertEqual(len(found), 1)
                try:
                    self.assertTrue(sockets.end(found[0]))
                except PermissionError:
                    self.assertNotEqual(os.geteuid(), 0)  # the kernel found it and asked for CAP_NET_ADMIN
                    client.sendall(b"x")
                    self.assertEqual(server.recv(1), b"x")
                else:
                    server.settimeout(5)
                    with self.assertRaises(OSError):
                        server.recv(1)
                family_of, sockid = found[0]
                other = (family_of, sockid[:40] + bytes(8))  # the same addresses, another socket
                self.assertFalse(sockets.end(other))

    def test_another_account_is_not_listed(self):
        port, _client, _server = self.connection(socket.AF_INET, "127.0.0.1")
        self.assertNotIn(port, [local for local, _peer, _handle in plugin.TcpSockets(4294967294).open()])

    def test_the_service_says_whether_it_can(self):
        status = Path("/proc/self/status").read_text()
        able = int(re.search(r"(?m)^CapEff:\s*(\w+)$", status).group(1), 16) >> 12 & 1
        problem = plugin.TcpSockets(os.getuid()).problem()
        self.assertEqual(problem == "", bool(able) and "kernel" not in problem, problem)


class Unit(unittest.TestCase):
    def test_the_service_may_end_connections_and_nothing_more(self):
        unit = (ROOT / "server/drlink-access.service").read_text()
        for key in ("AmbientCapabilities", "CapabilityBoundingSet"):
            self.assertEqual(re.findall(r"(?m)^%s=(.*)$" % key, unit), ["CAP_NET_ADMIN"])
        self.assertIn("AF_NETLINK", re.search(r"(?m)^RestrictAddressFamilies=(.*)$", unit).group(1))
        self.assertIn("User=drlink-access", unit)


if __name__ == "__main__":
    unittest.main()
