#!/usr/bin/env python3
"""v2.3 restrictive Remote/Internet policy must survive upgrade reconcile."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError
from drlink_control_plane import ControlPlane
import drlink_upgrade_reconcile as UR
import drlink_v24 as v24

CLIENT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"
LABEL = "legacy-host"


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _registry() -> dict:
    return {
        "schema_version": 2,
        "reserved": [6000],
        "clients": {
            CLIENT: {
                "hostname": LABEL,
                "label": LABEL,
                "services": {
                    "ssh": {
                        "id": "ssh",
                        "preset": "ssh",
                        "local_ip": "127.0.0.1",
                        "local_port": 22,
                        "remote_port": 6000,
                        "enabled": True,
                    }
                },
            }
        },
    }


def _access(*, allow: bool) -> dict:
    if not allow:
        return {"schema_version": 1, "access_lists": {}, "service_access": {}}
    return {
        "schema_version": 1,
        "access_lists": {
            "acl_001122334455": {
                "id": "acl_001122334455",
                "name": "office",
                "description": "",
                "entries": [
                    {
                        "id": "ace_001122334455",
                        "name": "office-host",
                        "cidr": "198.51.100.10/32",
                    }
                ],
            }
        },
        "service_access": {
            CLIENT: {
                "ssh": {
                    "access_mode": "ALLOWLIST",
                    "access_list_id": "acl_001122334455",
                }
            }
        },
    }


def _egress(*, enabled: bool, host: str = "example.com", match: str = "exact") -> dict:
    return {
        "schema_version": 3,
        "tcp_relays": {},
        "egress_profiles": {
            "egp_aabbccddeeff": {
                "id": "egp_aabbccddeeff",
                "name": "lab-egress",
                "description": "restrictive upgrade seed",
                "enabled": enabled,
                "sources": [
                    {
                        "id": "egs_aabbccddeeff",
                        "cidr": "10.20.30.0/24",
                        "description": "lab",
                    }
                ],
                "destinations": [
                    {
                        "id": "egd_aabbccddeeff",
                        "host": host,
                        "port": 443,
                        "protocol": "https",
                        "match": match,
                    }
                ],
                "created_at": "2026-09-21T00:00:00Z",
                "updated_at": "2026-09-21T00:00:00Z",
            }
        },
    }


class UpgradePolicyPreservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-upol-")
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        self.registry = _registry()
        UR._MIGRATION_CHECKPOINT = None

    def tearDown(self):
        UR._MIGRATION_CHECKPOINT = None
        try:
            self.plane.close()
        except Exception:
            pass

    def _seed(self, access: dict | None, egress: dict | None) -> None:
        base = Path(self.tmp) / "var/lib/drlink"
        if access is not None:
            _write(base / "access-control.json", access)
        if egress is not None:
            _write(base / "egress-control.json", egress)

    def _apply(self):
        return UR.apply_upgrade_reconciliation(self.plane, self.registry, connected=False)

    def _counts(self) -> tuple[int, int, int]:
        rules = self.plane.conn.execute("SELECT COUNT(*) FROM policy_rules").fetchone()[0]
        nets = self.plane.conn.execute(
            "SELECT COUNT(*) FROM objects WHERE origin != 'managed' AND type != 'managed_endpoint'"
        ).fetchone()[0]
        svcs = self.plane.conn.execute("SELECT COUNT(*) FROM service_objects").fetchone()[0]
        return int(rules), int(nets), int(svcs)

    def test_remote_allowlist_preserved(self):
        self._seed(_access(allow=True), None)
        result = self._apply()
        self.assertTrue(result["applied"])
        allowed = self.plane.evaluate_remote_access("198.51.100.10", LABEL, "tcp", 22)
        denied = self.plane.evaluate_remote_access("203.0.113.99", LABEL, "tcp", 22)
        self.assertEqual(allowed["action"], "ALLOW")
        self.assertEqual(denied["action"], "DENY")
        self.assertNotEqual(denied["reason"], "No Policy (ALLOW)")
        self.assertGreater(
            self.plane.conn.execute(
                "SELECT COUNT(*) FROM policy_rules WHERE plane = 'remote'"
            ).fetchone()[0],
            0,
        )
        row = self.plane.conn.execute(
            "SELECT public_port FROM published_services WHERE client_id = ? AND name = 'ssh'",
            (CLIENT,),
        ).fetchone()
        self.assertEqual(int(row["public_port"]), 6000)
        reserved = self.plane.conn.execute(
            "SELECT 1 FROM port_reservations WHERE public_port = 6000 AND released = 0"
        ).fetchone()
        self.assertIsNotNone(reserved)

    def test_lan_allowlist_targets_actual_service_destination(self):
        self.registry['clients'][CLIENT]['services']['web'] = {
            'id': 'web', 'preset': 'http', 'local_ip': '192.0.2.25',
            'local_port': 18080, 'remote_port': 6001, 'enabled': True,
        }
        access = _access(allow=True)
        access['service_access'][CLIENT]['web'] = dict(access['service_access'][CLIENT]['ssh'])
        self._seed(access, None)
        self._apply()
        self.assertEqual('ALLOW', self.plane.evaluate_remote_access('198.51.100.10', '192.0.2.25', 'tcp', 18080)['action'])
        self.assertEqual('DENY', self.plane.evaluate_remote_access('203.0.113.99', '192.0.2.25', 'tcp', 18080)['action'])
        self.assertEqual('ALLOW', self.plane.evaluate_remote_access('198.51.100.10', LABEL, 'tcp', 22)['action'])
        self.assertEqual('DENY', self.plane.evaluate_remote_access('198.51.100.10', LABEL, 'tcp', 18080)['action'])
        row = self.plane.conn.execute("SELECT public_port FROM published_services WHERE name='web'").fetchone()
        self.assertEqual(6001, row['public_port'])
        before = list(self.plane.conn.iterdump())
        UR._plan_legacy_policy(self.plane, self.registry)
        self.assertEqual(before, list(self.plane.conn.iterdump()), 'policy preview must remain read-only')
        self.assertFalse(self._apply()['applied'], 'second reconciliation is idempotent')

    def test_lan_projection_preserves_operator_modified_migration_rule(self):
        self.registry['clients'][CLIENT]['services']['web'] = {
            'id': 'web', 'preset': 'http', 'local_ip': '192.0.2.25',
            'local_port': 18080, 'remote_port': 6001, 'enabled': True,
        }
        access = _access(allow=True)
        access['service_access'][CLIENT]['web'] = dict(access['service_access'][CLIENT]['ssh'])
        self._seed(access, None)
        self._apply()
        v24.set_network_object(self.plane, 'operator-source', type='cidr', value='203.0.113.0/24', oneshot=True)
        v24.set_access_rule(
            self.plane, 'remote', UR._remote_rule_name(CLIENT, 'web', public=False),
            source='operator-source', destination=LABEL,
            service=UR._service_object_name(18080), enabled=True, oneshot=True,
        )
        before = list(self.plane.conn.iterdump())
        for marked in (True, False):  # also after a migration by a version that kept no record of it
            with self.subTest(marked=marked):
                if not marked:
                    self._forget_migration()
                self._apply()
                self.assertEqual(self._rules(), self._rules(before_dump=before))

    # --- the migration happens once; afterwards the operator's policy counts ------------------------
    def _forget_migration(self):
        self.plane.conn.execute("DELETE FROM system_meta WHERE key LIKE ?", (UR.LEGACY_POLICY_MARKER + '%',))
        self.plane.conn.commit()

    def _rules(self, before_dump=None):
        dump = before_dump if before_dump is not None else list(self.plane.conn.iterdump())
        return [line for line in dump if any(
            'INSERT INTO "%s"' % table in line for table in (
                'policy_rules', 'rule_sources', 'rule_destinations', 'rule_service_refs', 'access_policies'))]

    def _after_operator(self, change, *, access=None, egress=None):
        """The state after ``change`` stays through a restart, an update and a version without the record."""
        for marked in (True, False):
            with self.subTest(marked=marked):
                self.tearDown()
                self.setUp()
                self._seed(access or _access(allow=True), egress)
                self._apply()
                change()
                if not marked:
                    self._forget_migration()
                rules = self._rules()
                self._apply()
                self.assertEqual(self._rules(), rules)
                self.assertTrue(self._apply()['skipped'], 'nothing is left to do')
                yield

    def _migrated_rule(self, family='remote'):
        return self.plane.conn.execute("SELECT name FROM policy_rules WHERE plane=?", (family,)).fetchone()[0]

    def test_a_disabled_or_deleted_migrated_rule_stays_away(self):
        def disable():
            v24.set_access_rule(self.plane, 'remote', self._migrated_rule(), enabled=False, oneshot=True, confirm=True)

        def delete():
            v24.unset_access_rule(self.plane, 'remote', self._migrated_rule())
        for change in (disable, delete):
            for _ in self._after_operator(change):
                self.assertEqual(self.plane.evaluate_remote_access('198.51.100.10', LABEL, 'tcp', 22)['action'], 'DENY')

    def test_a_disabled_internet_rule_stays_disabled(self):
        def disable():
            v24.set_access_rule(self.plane, 'internet', self._migrated_rule('internet'), enabled=False,
                                oneshot=True, confirm=True)
        for _ in self._after_operator(disable, egress=_egress(enabled=True)):
            self.assertEqual(self.plane.evaluate_internet_access('10.20.30.5', 'example.com', 443, 'https')['action'], 'DENY')

    def test_a_new_service_without_a_rule_stays_closed(self):
        def add():
            self.registry['clients'][CLIENT]['services']['rs-web'] = {
                'id': 'web', 'name': 'web', 'preset': 'custom', 'protocol': 'tcp', 'pool_class': 'normal',
                'v24_remote_service': True, 'local_ip': '127.0.0.1', 'local_port': 18080, 'remote_port': 6001,
                'enabled': True}
        for _ in self._after_operator(add):
            self.assertEqual(self.plane.evaluate_remote_access('203.0.113.99', LABEL, 'tcp', 18080)['action'], 'DENY')
            self.assertEqual(self.plane.evaluate_remote_access('198.51.100.10', LABEL, 'tcp', 22)['action'], 'ALLOW')

    def test_a_rule_of_the_operator_does_not_stop_later_updates(self):
        def add():
            v24.set_network_object(self.plane, 'operator', type='ip', value='192.0.2.5', oneshot=True)
            v24.set_service_object(self.plane, 'operator-service', type='tcp', port=8443, oneshot=True)
            v24.set_access_rule(self.plane, 'remote', 'operator-rule', source='operator', destination=LABEL,
                                service='operator-service', enabled=True, oneshot=True, confirm=True)
        for _ in self._after_operator(add):
            self.assertEqual(self.plane.evaluate_remote_access('192.0.2.5', LABEL, 'tcp', 8443)['action'], 'ALLOW')

    def test_a_policy_the_operator_switched_off_stays_off(self):
        def off():
            v24.set_policy_enforcement(self.plane, 'remote', False, confirm=True)
        for _ in self._after_operator(off):
            self.assertEqual(self.plane.evaluate_remote_access('203.0.113.99', LABEL, 'tcp', 22)['action'], 'DENY')
            self.assertEqual(v24.get_access_policy(self.plane, 'remote')['enforcement'], 'disabled')

    def test_shared_lan_destination_with_different_acl_fails_closed(self):
        for name, port in (('restricted', 6001), ('public', 6002)):
            self.registry['clients'][CLIENT]['services'][name] = {
                'id': name, 'preset': 'http', 'local_ip': '192.0.2.25',
                'local_port': 18080, 'remote_port': port, 'enabled': True,
            }
        access = _access(allow=True)
        access['service_access'][CLIENT]['restricted'] = dict(access['service_access'][CLIENT]['ssh'])
        self._seed(access, None)
        before = list(self.plane.conn.iterdump())
        with self.assertRaisesRegex(ControlPlaneError, 'LAN services sharing destination/port'):
            self._apply()
        self.assertEqual(before, list(self.plane.conn.iterdump()))

    def test_internet_enabled_profile_preserved(self):
        self._seed(_access(allow=False), _egress(enabled=True))
        self._apply()
        match = self.plane.evaluate_internet_access("10.20.30.5", "example.com", 443, "https")
        wrong_src = self.plane.evaluate_internet_access("203.0.113.9", "example.com", 443, "https")
        wrong_dst = self.plane.evaluate_internet_access("10.20.30.5", "other.example", 443, "https")
        self.assertEqual(match["action"], "ALLOW")
        self.assertEqual(wrong_src["action"], "DENY")
        self.assertEqual(wrong_dst["action"], "DENY")
        self.assertNotIn("No Policy (ALLOW)", wrong_src["reason"])
        self.assertGreater(
            self.plane.conn.execute(
                "SELECT COUNT(*) FROM policy_rules WHERE plane = 'internet'"
            ).fetchone()[0],
            0,
        )

    def test_empty_and_disabled_legacy_does_not_invent_policy(self):
        self._seed(_access(allow=False), _egress(enabled=False))
        self._apply()
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM policy_rules").fetchone()[0],
            0,
        )
        remote = v24.get_access_policy(self.plane, "remote")
        internet = v24.get_access_policy(self.plane, "internet")
        self.assertIsNone(remote["mode"])
        self.assertIsNone(internet["mode"])
        denied_before = self.plane.evaluate_remote_access("203.0.113.99", LABEL, "tcp", 22)
        self.assertEqual(denied_before["action"], "ALLOW")
        self.assertIn("No Policy", denied_before["reason"])
        other = self.plane.evaluate_internet_access("203.0.113.9", "example.com", 443, "https")
        self.assertEqual(other["action"], "DENY")
        self.assertIn("No Policy (DENY)", other["reason"])

    def test_reconcile_is_idempotent(self):
        self._seed(_access(allow=True), _egress(enabled=True))
        first = self._apply()
        self.assertTrue(first["applied"])
        counts = self._counts()
        rev = self.plane.current_revision()
        second = self._apply()
        self.assertTrue(second["skipped"])
        self.assertEqual(self._counts(), counts)
        self.assertEqual(self.plane.current_revision(), rev)
        self.assertEqual(
            self.plane.evaluate_remote_access("203.0.113.99", LABEL, "tcp", 22)["action"],
            "DENY",
        )
        self.assertEqual(
            self.plane.evaluate_internet_access("10.20.30.5", "example.com", 443, "https")["action"],
            "ALLOW",
        )

    def test_failure_during_migration_does_not_broaden(self):
        self._seed(_access(allow=True), _egress(enabled=True))
        before_clients = self.plane.conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]

        def boom(stage):
            if stage == "legacy-policy-rule":
                raise ControlPlaneError("injected legacy policy migration failure")

        UR._MIGRATION_CHECKPOINT = boom
        with self.assertRaises(ControlPlaneError):
            self._apply()
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM policy_rules").fetchone()[0],
            0,
        )
        self.assertIsNone(v24.get_access_policy(self.plane, "remote")["mode"])
        self.assertIsNone(v24.get_access_policy(self.plane, "internet")["mode"])
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0],
            before_clients,
        )
        denied = self.plane.evaluate_remote_access("198.51.100.10", LABEL, "tcp", 22)
        other = self.plane.evaluate_remote_access("203.0.113.99", LABEL, "tcp", 22)
        self.assertEqual(denied["action"], "DENY")
        self.assertEqual(other["action"], "DENY")
        self.assertIn("not migrated", denied["reason"])
        self.assertNotIn("No Policy (ALLOW)", denied["reason"])

    def test_wildcard_egress_fails_closed(self):
        self._seed(_access(allow=False), _egress(enabled=True, host="*.example.com", match="wildcard"))
        before = self.plane.conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0]
        with self.assertRaises(ControlPlaneError) as ctx:
            self._apply()
        self.assertIn("wildcard", str(ctx.exception).lower())
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM policy_rules").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0],
            before,
        )
        verdict = self.plane.evaluate_internet_access("10.20.30.5", "a.example.com", 443, "https")
        self.assertEqual(verdict["action"], "DENY")
        self.assertNotIn("No Policy (ALLOW)", verdict["reason"])


if __name__ == "__main__":
    unittest.main()
