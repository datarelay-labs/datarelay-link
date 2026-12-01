#!/usr/bin/env python3
"""SSH Config Export (CEX-01..05) unit/regression tests.

Uses a real ControlPlane database in a temporary root; no network, no
secrets, no production state. Client-specific import/connection evidence is
collected separately by tests/test-ssh-config-export-openssh-live.py and tests/test-ssh-config-export-putty-windows.py.
"""
from __future__ import annotations

import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_plane as cp  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_ssh_config_export as cex  # noqa: E402

NOW = "2026-12-01T00:00:00Z"
HOST = "link.example.net"
GROUP_ID = "grp_0a1b2c3d"


class Fixture:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cex-test-")
        self.plane = cp.ControlPlane(root=self.tmp.name)
        self.conn = self.plane.conn
        self._n = 0

    def close(self):
        self.tmp.cleanup()

    def obj_id(self, name):
        row = self.conn.execute("SELECT id FROM service_objects WHERE name=? COLLATE NOCASE", (name,)).fetchone()
        return row["id"]

    def add_client(self, cid, label, *, trust="trusted", status="connected", connected=1):
        self.conn.execute(
            "INSERT INTO clients(id,label,hostname,status,trust_status,connected,created_at,updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (cid, label, label.lower() + ".internal", status, trust, connected, NOW, NOW),
        )

    def add_service(self, cid, name, public_port, *, obj="ssh", enabled=1, released=0,
                    pending=0, delete_pending=0, status="HEALTHY", verified=1, target_port=22):
        self._n += 1
        sid = "svc%04d" % self._n
        self.conn.execute(
            "INSERT INTO published_services(id,client_id,name,service_type,target_mode,target_host,target_port,"
            "public_port,enabled,released,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, cid, name, "tcp", "local", "127.0.0.1", target_port, public_port, enabled, released, NOW, NOW),
        )
        self.conn.execute(
            "INSERT INTO remote_service_meta(service_id,status,service_object_id,pending_allocation,"
            "delete_pending,runtime_verified) VALUES (?,?,?,?,?,?)",
            (sid, status, self.obj_id(obj), pending, delete_pending, verified),
        )
        self.conn.commit()
        return sid

    def dump(self):
        out = {}
        for table in ("clients", "published_services", "remote_service_meta", "service_objects"):
            out[table] = [tuple(r) for r in self.conn.execute("SELECT * FROM %s ORDER BY 1" % table)]
        return out


def inventory_for(*client_ids):
    return {
        "groups": {GROUP_ID: {"name": "Prod"}},
        "clients": {cid: {"group_ids": [GROUP_ID]} for cid in client_ids},
    }


class CollectTests(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()
        self.addCleanup(self.fx.close)
        self.fx.add_client("c1", "web01")
        self.fx.add_client("c2", "db01")

    def collect(self, **kw):
        return cex.collect_endpoints(self.fx.plane, kw.pop("host", HOST), **kw)

    def test_exports_enabled_allocated_ssh_services_with_actual_endpoint(self):
        self.fx.add_service("c1", "ssh", 22001)
        snap = self.collect()
        self.assertEqual(len(snap.endpoints), 1)
        ep = snap.endpoints[0]
        self.assertEqual((ep["address"], ep["port"], ep["service"], ep["host_label"]),
                         (HOST, 22001, "ssh", "web01"))
        self.assertEqual(ep["status"], "HEALTHY")

    def test_omits_released_disabled_pending_unallocated_and_delete_pending(self):
        self.fx.add_service("c1", "released", 22002, released=1)
        self.fx.add_service("c1", "disabled", 22003, enabled=0)
        self.fx.add_service("c1", "pending", 22004, pending=1)
        self.fx.add_service("c1", "noport", None)
        self.fx.add_service("c1", "deleting", 22005, delete_pending=1)
        self.fx.add_service("c1", "ok", 22006)
        snap = self.collect()
        self.assertEqual([e["service"] for e in snap.endpoints], ["ok"])
        reasons = {s["service"]: s["reason"] for s in snap.skipped}
        self.assertNotIn("released", reasons)  # released records are not inventory
        for name in ("disabled", "pending", "noport", "deleting"):
            self.assertIn(name, reasons)

    def test_ssh_eligibility_comes_from_service_object_not_port_number(self):
        self.fx.add_service("c1", "web22", 22010, obj="http", target_port=22)
        self.fx.add_service("c1", "raw22", 22011, obj="postgres", target_port=22)
        self.fx.add_service("c1", "sshalt", 22012, obj="ssh", target_port=2222)
        snap = self.collect()
        self.assertEqual([e["service"] for e in snap.endpoints], ["sshalt"])
        self.assertEqual({s["reason"] for s in snap.skipped}, {"not-ssh"})

    def test_degraded_is_included_and_reported_not_hidden(self):
        self.fx.add_service("c1", "ssh", 22020, status="DEGRADED", verified=0)
        snap = self.collect()
        self.assertEqual(snap.endpoints[0]["status"], "DEGRADED")
        self.assertTrue(snap.has_degraded)

    def test_untrusted_or_retired_hosts_are_not_exported(self):
        self.fx.add_client("c3", "gone", trust="revoked")
        self.fx.add_client("c4", "old", status="retired")
        self.fx.add_service("c3", "ssh", 22030)
        self.fx.add_service("c4", "ssh", 22031)
        self.fx.add_service("c1", "ssh", 22032)
        snap = self.collect()
        self.assertEqual([e["host_label"] for e in snap.endpoints], ["web01"])

    def test_group_filter_uses_existing_managed_host_group(self):
        self.fx.add_service("c1", "ssh", 22040)
        self.fx.add_service("c2", "ssh", 22041)
        with mock.patch.object(v24, "_managed_host_group_inventory", return_value=inventory_for("c1")):
            snap = self.collect(group="Prod")
            self.assertEqual([e["host_label"] for e in snap.endpoints], ["web01"])
            by_id = self.collect(group=GROUP_ID)
            self.assertEqual([e["host_label"] for e in by_id.endpoints], ["web01"])

    def test_unknown_group_is_rejected_without_exporting_everything(self):
        self.fx.add_service("c1", "ssh", 22050)
        with mock.patch.object(v24, "_managed_host_group_inventory", return_value=inventory_for("c1")):
            with self.assertRaises(cex.ExportError):
                self.collect(group="Nope")

    def test_unresolved_public_host_is_rejected(self):
        self.fx.add_service("c1", "ssh", 22060)
        for bad in ("", "pending", "unconfigured", "bad host", "a\nb", "-oProxyCommand=x", "h;rm"):
            with self.assertRaises(cex.ExportError, msg=repr(bad)):
                self.collect(host=bad)

    def test_profile_names_are_deterministic_unique_and_sanitized(self):
        self.fx.add_client("c5", "web01")      # same label as c1
        self.fx.add_client("c6", "Web 01;x")   # unsafe characters
        self.fx.add_service("c1", "ssh", 22071)
        self.fx.add_service("c5", "ssh", 22072)
        self.fx.add_service("c6", "ssh", 22073)
        a = self.collect()
        b = self.collect()
        names = [e["profile"] for e in a.endpoints]
        self.assertEqual(names, [e["profile"] for e in b.endpoints])
        self.assertEqual(len(names), len({n.lower() for n in names}))
        for n in names:
            self.assertRegex(n, r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

    def test_collect_is_read_only(self):
        self.fx.add_service("c1", "ssh", 22080)
        before = self.fx.dump()
        self.collect()
        cex.render("openssh", self.collect())
        self.assertEqual(before, self.fx.dump())


def snapshot(*eps):
    return cex.Snapshot(endpoints=list(eps), skipped=[])


def ep(profile="web01-ssh", label="web01", service="ssh", address=HOST, port=22001, status="HEALTHY"):
    return {"profile": profile, "host_label": label, "service": service,
            "address": address, "port": port, "status": status}


class RenderTests(unittest.TestCase):
    def test_openssh_block_has_only_connection_fields(self):
        text = cex.render("openssh", snapshot(ep()), user="alice")
        self.assertIn("Host web01-ssh\n    HostName %s\n    Port 22001\n    User alice\n" % HOST, text)
        lowered = text.lower()
        for forbidden in ("stricthostkeychecking", "userknownhostsfile", "proxycommand",
                          "identityfile", "password", "localcommand", "permitlocalcommand"):
            self.assertNotIn(forbidden, lowered)

    def test_openssh_user_is_optional(self):
        text = cex.render("openssh", snapshot(ep()))
        self.assertNotIn("User ", text)

    def test_openssh_marks_degraded_in_comment_only(self):
        text = cex.render("openssh", snapshot(ep(status="DEGRADED")))
        self.assertRegex(text, r"(?m)^# .*web01-ssh.*DEGRADED")

    def test_openssh_every_non_comment_line_is_known_safe_directive(self):
        text = cex.render("openssh", snapshot(ep(), ep(profile="db01-ssh", port=22002)), user="bob")
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            self.assertRegex(s, r"^(Host|HostName|Port|User) \S+$")

    def test_termius_uses_documented_ssh_config_import_not_csv(self):
        snap = snapshot(ep(), ep(profile="db01-ssh", label="db01", port=22002))
        text = cex.render("termius", snap, user="alice")
        # Termius documents importing an ssh_config file (Hosts > New Host > Import).
        self.assertIn("Hosts > New Host > Import", text)
        self.assertNotIn("Hostname/IP", text)
        self.assertFalse(hasattr(cex, "TERMIUS_HEADER"))
        for stanza in ("Host web01-ssh\n    HostName %s\n    Port 22001\n    User alice\n" % HOST,
                       "Host db01-ssh\n    HostName %s\n    Port 22002\n    User alice\n" % HOST):
            self.assertIn(stanza, text)

    def test_termius_stanzas_match_openssh_and_carry_only_safe_directives(self):
        snap = snapshot(ep(), ep(profile="db01-ssh", port=22002, status="DEGRADED"))
        def body(t):
            return [l for l in t.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        self.assertEqual(body(cex.render("termius", snap, user="bob")),
                         body(cex.render("openssh", snap, user="bob")))
        text = cex.render("termius", snap, user="bob")
        for line in body(text):
            self.assertRegex(line.strip(), r"^(Host|HostName|Port|User) \S+$")
        lowered = text.lower()
        for forbidden in ("stricthostkeychecking", "userknownhostsfile", "proxycommand",
                          "identityfile", "password", "localcommand"):
            self.assertNotIn(forbidden, lowered)
        self.assertRegex(text, r"(?m)^# .*db01-ssh.*DEGRADED")

    def test_putty_reg_is_importable_session_only(self):
        text = cex.render("putty", snapshot(ep(), ep(profile="db01-ssh", port=22002)), user="alice")
        self.assertTrue(text.startswith("Windows Registry Editor Version 5.00\r\n\r\n"))
        base = r"HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions"
        self.assertIn("[%s\\web01-ssh]\r\n" % base, text)
        self.assertIn('"HostName"="%s"\r\n' % HOST, text)
        self.assertIn('"Protocol"="ssh"\r\n', text)
        self.assertIn('"PortNumber"=dword:%08x\r\n' % 22001, text)
        self.assertIn('"UserName"="alice"\r\n', text)
        sections = re.findall(r"(?m)^\[(.+)\]\r$", text)
        self.assertEqual(len(sections), 2)
        for section in sections:
            self.assertTrue(section.startswith(base + "\\"))
        for line in text.split("\r\n"):
            if line and not line.startswith(("[", "Windows Registry")):
                self.assertRegex(line, r'^"(HostName|Protocol|PortNumber|UserName)"=')
        self.assertNotIn("DeleteKey", text)
        self.assertNotIn("-HKEY", text)

    def test_putty_without_user_omits_username(self):
        self.assertNotIn("UserName", cex.render("putty", snapshot(ep())))

    def test_ipv6_address_is_accepted_for_all_clients(self):
        for client in cex.SUPPORTED_CLIENTS:
            text = cex.render(client, snapshot(ep(address="2001:db8::5")))
            self.assertIn("2001:db8::5", text)

    def test_user_is_validated_for_every_client(self):
        for client in cex.SUPPORTED_CLIENTS:
            for bad in ("al ice", "a\nProxyCommand evil", "-oProxyCommand=x", "a;b", "a\"b", "a,b", "x" * 64, "a=b"):
                with self.assertRaises(cex.ExportError, msg="%s %r" % (client, bad)):
                    cex.render(client, snapshot(ep()), user=bad)

    def test_unknown_client_is_rejected(self):
        with self.assertRaises(cex.ExportError):
            cex.render("securecrt", snapshot(ep()))

    def test_malicious_record_fields_cannot_inject_directives(self):
        evil = ep(profile="x\nProxyCommand evil", label="a\r\n[HKEY_CURRENT_USER\\x]", service="s\n=cmd",
                  address="h\nProxyCommand evil")
        for client in cex.SUPPORTED_CLIENTS:
            with self.assertRaises(cex.ExportError, msg=client):
                cex.render(client, snapshot(evil))

    def test_empty_snapshot_is_rejected_for_every_client(self):
        for client in cex.SUPPORTED_CLIENTS:
            with self.assertRaises(cex.ExportError):
                cex.render(client, snapshot())

    def test_output_is_deterministic(self):
        snap = snapshot(ep(), ep(profile="db01-ssh", port=22002))
        for client in cex.SUPPORTED_CLIENTS:
            self.assertEqual(cex.render(client, snap, user="u"), cex.render(client, snap, user="u"))


class RunShowTests(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()
        self.addCleanup(self.fx.close)
        self.fx.add_client("c1", "web01")
        self.fx.add_client("c2", "db01")
        self.fx.add_service("c1", "ssh", 22001)
        self.fx.add_service("c2", "ssh", 22002)
        self.fx.add_service("c2", "web", 22003, obj="http")

    def run_show(self, args, host=HOST):
        out, err = io.StringIO(), io.StringIO()
        try:
            rc = cex.run_show(self.fx.plane, args, host, out=out, err=err)
        except cex.ExportError:
            self.assertEqual(out.getvalue(), "", "nothing may be written when the export is refused")
            raise
        return rc, out.getvalue(), err.getvalue()

    def test_all_services_to_stdout_notes_to_stderr(self):
        rc, out, err = self.run_show(["openssh"])
        self.assertEqual(rc, 0)
        self.assertIn("Host db01-ssh\n", out)
        self.assertIn("Host web01-ssh\n", out)
        self.assertNotIn("omitted", out)
        self.assertIn("omitted db01/web: not-ssh", err)

    def test_group_and_user_options_in_either_order(self):
        inv = inventory_for("c1")
        with mock.patch.object(v24, "_managed_host_group_inventory", return_value=inv):
            for args in (["putty", "group", "Prod", "user", "alice"], ["putty", "user", "alice", "group", "Prod"]):
                rc, out, _ = self.run_show(args)
                self.assertEqual(rc, 0)
                self.assertIn("web01-ssh", out)
                self.assertNotIn("db01-ssh", out)
                self.assertIn('"UserName"="alice"', out)

    def test_client_is_case_insensitive(self):
        rc, out, _ = self.run_show(["OpenSSH"])
        self.assertEqual(rc, 0)
        self.assertIn("HostName", out)

    def test_usage_errors_write_nothing(self):
        for args in ([], ["securecrt"], ["openssh", "extra"], ["openssh", "group"], ["openssh", "user"],
                     ["openssh", "group", "A", "group", "B"], ["openssh", "user", "a", "user", "b"],
                     ["openssh", "--out", "x"], ["openssh", "user", "bad user"]):
            with self.assertRaises(cex.ExportError, msg=repr(args)):
                self.run_show(args)

    def test_unresolved_host_and_no_services_write_nothing(self):
        with self.assertRaises(cex.ExportError):
            self.run_show(["openssh"], host="unconfigured")
        self.fx.conn.execute("UPDATE published_services SET enabled=0")
        self.fx.conn.commit()
        with self.assertRaises(cex.ExportError):
            self.run_show(["openssh"])

    def test_run_show_does_not_modify_inventory(self):
        before = self.fx.dump()
        for client in cex.SUPPORTED_CLIENTS:
            self.run_show([client, "user", "alice"])
        self.assertEqual(before, self.fx.dump())


if __name__ == "__main__":
    unittest.main(verbosity=2)
