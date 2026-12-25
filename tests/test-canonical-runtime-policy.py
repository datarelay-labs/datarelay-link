#!/usr/bin/env python3
"""Focused unit tests for canonical runtime policy adapters."""
from __future__ import annotations

import os
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane
import product_fixtures  # noqa: E402,F401
import drlink_runtime_policy as RP
import drlink_v24 as v24


class RuntimePolicyTests(unittest.TestCase):
    def test_cache_reopens_replaced_database_after_restore(self):
        cfg = Path(self.tmp, 'etc/drlink/config.json')
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(json.dumps({'control_plane_root': self.tmp}))
        self.plane.compile_runtime()
        cache = RP.ControlPlaneCache(cfg)
        old_revision = cache.plane.current_revision()
        with tempfile.TemporaryDirectory(prefix='drlink-rp-restored-') as other:
            # Model restore's valid database + derived runtime replacement.
            replacement = ControlPlane(other)
            replacement.set_object_type('restored', 'host')
            replacement.set_object_value('restored', '192.0.2.91')
            replacement.compile_runtime()
            new_revision = replacement.current_revision()
            replacement.close()
            self.plane.close()
            staging = Path(self.tmp, 'restored.db')
            shutil.copy2(RP.db_path(other), staging)
            # Canonical restore purges transient WAL/shared-memory files too.
            for suffix in ('-wal', '-shm'):
                auxiliary = Path(str(RP.db_path(self.tmp)) + suffix)
                if auxiliary.exists():
                    auxiliary.unlink()
            os.replace(staging, RP.db_path(self.tmp))
            shutil.copytree(RP.runtime_dir(other), RP.runtime_dir(self.tmp), dirs_exist_ok=True)
            try:
                cache.reload()
                self.assertIsNone(cache.load_error)
                self.assertEqual(cache.plane.current_revision(), new_revision)
                self.assertNotEqual(old_revision, new_revision)
                self.assertIsNotNone(cache.plane.get_object('restored'))
                isolated, error, _ = cache.open_isolated()
                self.assertIsNone(error)
                try:
                    self.assertEqual(isolated.current_revision(), new_revision)
                finally:
                    isolated.close()
            finally:
                if cache.plane:
                    cache.plane.close()
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-rp-test-")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        self.plane = ControlPlane(self.tmp)
        self.mid = "abcd1234ffffeeeeabcd1234ffffeeee"
        self.plane.set_object_type("office", "network")
        self.plane.set_object_value("office", "198.51.100.0/24")
        self.plane.upsert_client(
            self.mid,
            label="lab",
            hostname="labhost",
            addresses=[{"address": "10.0.0.5", "active": True}],
        )
        self.plane.set_published_service(
            self.mid,
            "ssh",
            service_type="ssh",
            target_mode="self",
            target_host="127.0.0.1",
            target_port=22,
            enabled=True,
            public_port=6001,
        )
        v24.ensure_policy_mode(self.plane, "remote", "whitelist", oneshot=True)
        self.plane.set_rule("remote", "allow-office")
        self.plane.set_rule_source("remote", "allow-office", "office")
        self.plane.set_rule_destination("remote", "allow-office", "lab")
        self.plane.set_rule_service("remote", "allow-office", "tcp", 22)
        self.plane.set_rule_action("remote", "allow-office", "allow")
        self.plane.set_rule_enabled("remote", "allow-office", True)

    def tearDown(self):
        self.plane.close()

    def test_remote_allow_deny(self):
        proxy = RP.expected_proxy_name("labhost", self.mid, "ssh")
        allow = RP.authorize_remote(self.plane, proxy_name=proxy, source_ip="198.51.100.9:1")
        deny = RP.authorize_remote(self.plane, proxy_name=proxy, source_ip="203.0.113.9:1")
        self.assertEqual(allow["decision"], RP.DECISION_ALLOW)
        self.assertEqual(deny["decision"], RP.DECISION_DENY)

    def test_remote_authorization_is_independent_of_service_health_record(self):
        # S-023 (p52): traffic may reach the destination a few seconds before the
        # Server DB records HEALTHY. That is not an authorization bypass: the
        # NewUserConn decision comes only from the canonical Remote Access policy,
        # never from remote_service_meta.status / runtime_verified. A source the
        # whitelist does not allow stays DENY/IMPLICIT_DENY while the record is
        # still DEGRADED, and an allowed source gets the same verdict either way.
        pub = self.plane.conn.execute(
            "SELECT id FROM published_services WHERE client_id = ? AND name = ?",
            (self.mid, "ssh"),
        ).fetchone()
        sobj = self.plane.conn.execute(
            "SELECT id FROM service_objects WHERE port = 22 AND lower(type) = 'tcp' "
            "ORDER BY name LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(sobj, "fixture needs the TCP/22 Service Object")
        proxy = RP.expected_proxy_name("labhost", self.mid, "ssh")
        verdicts = {}
        for label, status, verified, reason in (
            ("pending", "DEGRADED", 0, "Runtime activation pending."),
            ("verified", "HEALTHY", 1, ""),
        ):
            self.plane.conn.execute("DELETE FROM remote_service_meta WHERE service_id = ?", (pub["id"],))
            self.plane.conn.execute(
                "INSERT INTO remote_service_meta(service_id, status, pool_class, service_object_id, "
                "destination_name, destination_client_id, pending_allocation, delete_pending, reason, "
                "runtime_verified) VALUES (?, ?, 'normal', ?, 'lab', NULL, 0, 0, ?, ?)",
                (pub["id"], status, sobj["id"] if sobj else None, reason, verified),
            )
            self.plane.conn.commit()
            # The meta row must be a consistent authoritative projection so the
            # comparison exercises the real has_remote_meta authorization path.
            from drlink_upgrade_reconcile import server_target_projection_reason

            self.assertIsNone(server_target_projection_reason(
                self.plane,
                self.plane.conn.execute("SELECT * FROM published_services WHERE id = ?", (pub["id"],)).fetchone(),
                self.plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id = ?", (pub["id"],)).fetchone(),
            ))
            denied = RP.authorize_remote(self.plane, proxy_name=proxy, source_ip="203.0.113.9:1")
            allowed = RP.authorize_remote(self.plane, proxy_name=proxy, source_ip="198.51.100.9:1")
            verdicts[label] = (
                (denied["decision"], denied["reason"]),
                (allowed["decision"], allowed["reason"]),
            )
        self.assertEqual(verdicts["pending"], verdicts["verified"],
                         "authorization must not depend on the DB HEALTHY record")
        self.assertEqual(verdicts["pending"][0], (RP.DECISION_DENY, RP.REASON_IMPLICIT_DENY))

    def test_routed_relay_uses_actual_target_not_relay_host_policy_oracle(self):
        # U-004 historical helper ALLOW / live IMPLICIT_DENY: the helper
        # evaluated the Relay Managed Host, whereas a routed service must
        # evaluate its actual LAN Target against the same ingress source.
        self.plane.set_object_type("lan-target", "network")
        self.plane.set_object_value("lan-target", "192.0.2.77")
        self.plane.set_published_service(
            self.mid, "u004-lan", service_type="tcp",
            target_mode="routed", target_host="lan-target", target_port=22,
            enabled=True, public_port=6002,
        )
        source = "198.51.100.9"
        proxy = RP.expected_proxy_name("labhost", self.mid, "u004-lan")
        self.assertEqual(
            self.plane.evaluate_remote_access(source, "lab", "tcp", 22)["action"],
            "ALLOW",  # wrong destination; not proof for the routed service
        )
        self.assertEqual(
            self.plane.evaluate_remote_access(source, "lan-target", "tcp", 22)["action"],
            "DENY",
        )
        routed = RP.authorize_remote(
            self.plane, proxy_name=proxy, source_ip=source + ":41213"
        )
        self.assertEqual(routed["destination"], "lan-target")
        self.assertEqual(routed["decision"], RP.DECISION_DENY)
        self.assertEqual(routed["reason"], RP.REASON_IMPLICIT_DENY)
        self.plane.set_rule("remote", "allow-lan-target")
        self.plane.set_rule_source("remote", "allow-lan-target", "office")
        self.plane.set_rule_destination("remote", "allow-lan-target", "lan-target")
        self.plane.set_rule_service("remote", "allow-lan-target", "tcp", 22)
        self.plane.set_rule_action("remote", "allow-lan-target", "allow")
        self.plane.set_rule_enabled("remote", "allow-lan-target", True)
        self.assertEqual(
            self.plane.evaluate_remote_access(source, "lan-target", "tcp", 22)["action"],
            "ALLOW",
        )
        routed = RP.authorize_remote(
            self.plane, proxy_name=proxy, source_ip=source + ":41213"
        )
        self.assertEqual(routed["decision"], RP.DECISION_ALLOW)
        self.assertEqual(
            RP.authorize_remote(
                self.plane, proxy_name=proxy, source_ip="203.0.113.9:41213"
            )["decision"],
            RP.DECISION_DENY,
        )

    def test_routed_lan_public_cli_oracle_matches_runtime_destination(self):
        # Public user syntax must test the service's actual LAN target, not
        # the Relay Agent. The historical U-004 test used the latter.
        from contextlib import redirect_stdout
        import io
        import drlink_control_cli as cli

        config = Path(self.tmp) / "etc/drlink"
        config.mkdir(parents=True, exist_ok=True)
        (config / "config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane.set_object_type("lan-target", "network")
        self.plane.set_object_value("lan-target", "192.0.2.77")
        v24.set_service_object(
            self.plane, "lan-ssh", type="tcp", port=22, oneshot=True
        )
        self.plane.set_published_service(
            self.mid, "routed-ssh", service_type="ssh",
            target_mode="routed", target_host="lan-target", target_port=22,
            enabled=True, public_port=6011,
        )
        proxy = RP.expected_proxy_name("labhost", self.mid, "routed-ssh")

        def explain(destination):
            output = io.StringIO()
            with redirect_stdout(output):
                status = cli.dispatch(
                    ["test", "remote-access", "source", "office",
                     "destination", destination, "service", "lan-ssh"],
                    root=self.tmp, plane=self.plane,
                )
            self.assertEqual(status, 0)
            return output.getvalue()

        self.assertIn("Effective Result:\n  ALLOW", explain("lab"))
        self.assertIn("Effective Result:\n  DENY", explain("lan-target"))
        verdict = RP.authorize_remote(
            self.plane, proxy_name=proxy, source_ip="198.51.100.9:55550"
        )
        self.assertEqual(verdict["destination"], "lan-target")
        self.assertEqual(verdict["reason"], RP.REASON_IMPLICIT_DENY)

        self.plane.set_rule("remote", "routed-lan-allow")
        self.plane.set_rule_source("remote", "routed-lan-allow", "office")
        self.plane.set_rule_destination(
            "remote", "routed-lan-allow", "lan-target"
        )
        self.plane.set_rule_service("remote", "routed-lan-allow", "tcp", 22)
        self.plane.set_rule_action("remote", "routed-lan-allow", "allow")
        self.plane.set_rule_enabled("remote", "routed-lan-allow", True)

        self.assertIn("Effective Result:\n  ALLOW", explain("lan-target"))
        self.assertEqual(
            RP.authorize_remote(
                self.plane, proxy_name=proxy, source_ip="198.51.100.9:55550"
            )["decision"], RP.DECISION_ALLOW,
        )
        self.assertEqual(
            RP.authorize_remote(
                self.plane, proxy_name=proxy, source_ip="203.0.113.9:55550"
            )["decision"], RP.DECISION_DENY,
        )

    def test_implicit_allow_reason_matches_accepted_decision(self):
        self.plane.conn.execute("UPDATE access_policies SET mode='blacklist', enforcement='enabled' WHERE plane='remote'")
        self.plane.conn.commit()
        proxy = RP.expected_proxy_name("labhost", self.mid, "ssh")
        verdict = RP.authorize_remote(self.plane, proxy_name=proxy, source_ip="203.0.113.9:1")
        self.assertEqual(verdict['decision'], RP.DECISION_ALLOW)
        self.assertNotEqual(verdict['reason'], RP.REASON_IMPLICIT_DENY)


    def test_unmapped_proxy_denies(self):
        verdict = RP.authorize_remote(
            self.plane, proxy_name="unknown-proxy", source_ip="198.51.100.9"
        )
        self.assertEqual(verdict["decision"], RP.DECISION_DENY)
        self.assertEqual(verdict["reason"], RP.REASON_UNMAPPED_PROXY)

    def test_enrollment_sync_writes_sqlite(self):
        other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        RP.sync_enrolled_client(
            self.plane,
            client_id=other,
            hostname="edge",
            label="edge1",
            services={
                "web": {
                    "local_ip": "127.0.0.1",
                    "local_port": 80,
                    "remote_port": 6002,
                    "preset": "http",
                    "enabled": True,
                }
            },
        )
        row = self.plane.conn.execute(
            "SELECT * FROM published_services WHERE client_id = ? AND name = 'web'",
            (other,),
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(int(row["public_port"]), 6002)
        ep = self.plane.conn.execute(
            "SELECT o.name FROM objects o JOIN managed_endpoints e ON e.object_id = o.id "
            "WHERE e.client_id = ?",
            (other,),
        ).fetchone()
        self.assertIsNotNone(ep)

    def test_internet_and_fixed_tcp(self):
        self.plane.set_object_type("api", "fqdn")
        self.plane.set_object_value("api", "example.com")
        v24.ensure_policy_mode(self.plane, "internet", "whitelist", oneshot=True)
        self.plane.set_rule("internet", "allow-api")
        self.plane.set_rule_source("internet", "allow-api", "office")
        self.plane.set_rule_destination("internet", "allow-api", "api")
        self.plane.set_rule_service("internet", "allow-api", "tcp", 443)
        self.plane.set_rule_action("internet", "allow-api", "allow")
        self.plane.set_rule_enabled("internet", "allow-api", True)
        self.plane.set_fixed_tcp(
            "pin", dest_host="example.com", dest_port=443, listen_port=6201, enabled=True
        )
        allow = RP.authorize_internet(
            self.plane, source_ip="198.51.100.9", hostname="example.com", port=443, protocol="https"
        )
        deny = RP.authorize_internet(
            self.plane, source_ip="203.0.113.9", hostname="example.com", port=443, protocol="https"
        )
        fixed = RP.authorize_fixed_tcp(self.plane, relay_id="pin", source_ip="198.51.100.9")
        self.assertEqual(allow["decision"], RP.DECISION_ALLOW)
        self.assertEqual(deny["decision"], RP.DECISION_DENY)
        self.assertEqual(fixed["decision"], RP.DECISION_ALLOW)


if __name__ == "__main__":
    unittest.main()
