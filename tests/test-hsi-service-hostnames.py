#!/usr/bin/env python3
"""HSI-1/2: per-service FQDN identity is validated and lifecycle-safe."""
from __future__ import annotations

import os
import contextlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError
from drlink_v24_bundle import (
    BundleError, _validate_remote_service_item, apply_v24_plan,
    build_v24_rollback_bundle, export_configuration_v24, parse_v24_bundle,
    prepare_v24_plan,
)
import drlink_v24_cli as cli
import drlink_v24 as v24
import frp_frontend
import drlink_mcp_tls
from unittest import mock

OWNER_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
OWNER_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


# A retired worker that no live process can match: on a freshly booted host a
# kernel thread can have the low PID and start tick that were used here before.
RETIRED_WORKER = (124, "4300000000000")


class HsiServiceHostnames(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-hsi-hostname-")
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        self.plane.upsert_client(OWNER_A, label="one", hostname="one")
        self.plane.upsert_client(OWNER_B, label="two", hostname="two")

    def tearDown(self):
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(key, None)

    def _service(self, owner, name, **kwargs):
        options = {"service_type": "https", "target_mode": "self", "target_port": 8443}
        options.update(kwargs)
        return self.plane.set_published_service(owner, name, **options)

    def test_pending_fqdn_reserves_no_raw_port_and_reuses_identity(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com"}))
        def reserve(owner,name,**kwargs):
            return self.plane.reserve_pending_web_publication(owner,name,
                destination="this-host",service="http",enabled=True,**kwargs)
        a=reserve(OWNER_A,"portal")
        b=reserve(OWNER_B,"portal")
        self.assertEqual(a["public_hostname"],"one-portal.web.example.com")
        self.assertNotEqual(a["public_hostname"],b["public_hostname"])
        self.assertTrue(b["public_hostname"].endswith(".web.example.com"))
        self.assertEqual(a["application"],"http")
        self.assertEqual(a["public_scheme"],"http")
        self.assertEqual(a["state"],"PENDING_INGRESS")
        self.assertIsNone(a["public_port"])
        rev=self.plane.current_revision()
        cfg.write_text(json.dumps({"role":"server","publication_domain":"new.example.com"}))
        self.assertEqual(reserve(OWNER_A,"portal"),a)
        self.assertEqual(self.plane.current_revision(),rev)
        row=self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(a["id"],)).fetchone()
        self.assertEqual((row["enabled"],row["public_port"],row["publication_mode"]),(0,None,"fqdn"))
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)
        self.assertIn("PENDING_INGRESS", self.plane.format_published_service(OWNER_A,"portal"))
        with self.assertRaisesRegex(ControlPlaneError, "binding already uses"):
            reserve(OWNER_A,"duplicate")
        self.assertEqual(frp_frontend.service_sni_routes_from_db(self.tmp),{})
        with self.assertRaises(ControlPlaneError):
            self.plane.set_published_service(OWNER_A,"portal",enabled=True)
        with self.assertRaises(sqlite3.IntegrityError):
            self.plane.conn.execute("UPDATE published_services SET enabled=1,public_port=6000 WHERE id=?",(a["id"],))
        self.assertEqual(self.plane.current_revision(),rev)

    def test_automatic_fqdn_restore_preserves_assigned_name_and_rejects_conflicts(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","publication_domain":"old.example.com"}))
        epoch=v24.current_server_epoch(self.plane)
        absent={"id":None,"generation":None}
        def reserve(owner,name,**kwargs):
            return self.plane.reserve_pending_web_publication(owner,name,
                destination="this-host",service="http",enabled=True,
                expected_epoch=epoch,expected_version=absent,**kwargs)
        first=reserve(OWNER_A,"portal")
        self.plane.cancel_pending_web_publication(OWNER_A,"portal",expected_epoch=epoch,
            expected_version={"id":first["id"],"generation":first["generation"]})
        cfg.write_text(json.dumps({"role":"server","publication_domain":"new.example.com"}))
        restored=reserve(OWNER_A,"portal",hostname="auto",assigned_hostname=first["public_hostname"])
        self.assertEqual(restored["public_hostname"],first["public_hostname"])
        self.assertEqual(restored["hostname_intent"],"auto")
        self.assertNotEqual(restored["id"],first["id"])
        revision=self.plane.current_revision()
        for kwargs in ({"hostname":"auto","assigned_hostname":restored["public_hostname"]},
                       {"hostname":"auto","assigned_hostname":"INVALID.Example.com"},
                       {"hostname":"explicit.example.com","assigned_hostname":"exact.example.com"}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ControlPlaneError):
                reserve(OWNER_B,"other",**kwargs)
        self.assertEqual(self.plane.current_revision(),revision)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)

    def test_pending_fqdn_explicit_collision_legacy_migration_and_tls_validation(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com","public_hostname":"control.example.com"}))
        self._service(OWNER_A,"legacy",public_hostname="legacy.example.com")
        before=self.plane.current_revision()
        def reserve(name,**kwargs):
            return self.plane.reserve_pending_web_publication(OWNER_B,name,
                destination="this-host",service="http",enabled=True,**kwargs)
        for kwargs in ({"hostname":"control.example.com"},{"hostname":"legacy.example.com"},
                       {"hostname":"none"},{"public_scheme":"https","tls_mode":"passthrough"},
                       {"public_scheme":"http","tls_mode":"server"},{"application":"tcp"}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ControlPlaneError):
                reserve("bad",**kwargs)
        with self.assertRaises(ControlPlaneError):
            self.plane.reserve_pending_web_publication(OWNER_A,"legacy",
                destination="this-host",service="http",enabled=True)
        self.assertEqual(self.plane.current_revision(),before)
        result=reserve("portal",hostname="BÜCHER.Example.COM.",public_scheme="https")
        self.assertEqual(result["public_hostname"],"xn--bcher-kva.example.com")
        self.assertEqual(result["tls_mode"],"server")
        self.assertEqual(result["state"],"PENDING_INGRESS")
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],1)

    def test_legacy_port_hostname_shares_external_and_control_authorities(self):
        root=Path(self.tmp)
        (root/"etc/drlink/config.json").write_text(json.dumps({"role":"server",
            "public_url_host":"entry.example.com"}))
        external=root/"etc/drlink/frontend-external-vhosts.json"
        external.write_text(json.dumps({"schema_version":1,"vhosts":[{
            "hostname":"external.example.com","certificate":"/fixture/cert.pem",
            "private_key":"/fixture/key.pem","backend_port":18555}]}))
        external.chmod(0o600)
        self._service(OWNER_A,"portal",public_hostname="original.example.com")
        before=self.plane.current_revision()
        for hostname in ("entry.example.com","external.example.com"):
            with self.subTest(hostname=hostname),self.assertRaisesRegex(ControlPlaneError,"reserved"):
                self._service(OWNER_A,"portal",public_hostname=hostname)
        self.assertEqual(self.plane.current_revision(),before)
        row=self.plane.conn.execute("SELECT public_hostname FROM published_services WHERE name='portal'").fetchone()
        self.assertEqual(row[0],"original.example.com")

    def test_autonomous_sni_refresh_failure_keeps_retry_for_set_and_unset(self):
        config=Path(self.tmp,"etc/drlink/config.json")
        config.write_text(json.dumps({"role":"server","deployment_mode":"single443",
            "remote_service_sni_enabled":True}))
        Path(self.tmp,"etc/drlink/frontend.conf").write_text("project-owned frontend")
        with mock.patch.object(drlink_mcp_tls,"refresh_frontend_config",side_effect=ValueError("fixture")):
            with self.assertRaisesRegex(ControlPlaneError,"state was saved"):
                self._service(OWNER_A,"portal",public_hostname="portal.example.com")
        self.assertTrue(self.plane._sni_refresh_retry.is_set())
        with mock.patch.object(drlink_mcp_tls,"refresh_frontend_config",return_value=None) as refresh:
            self.plane.commit_if_autonomous()
            refresh.assert_called_once_with(self.tmp)
        self.assertFalse(self.plane._sni_refresh_retry.is_set())
        with mock.patch.object(drlink_mcp_tls,"refresh_frontend_config",side_effect=ValueError("fixture")):
            with self.assertRaisesRegex(ControlPlaneError,"state was saved"):
                self.plane.unset_published_service(OWNER_A,"portal")
        self.assertTrue(self.plane._sni_refresh_retry.is_set())
        with mock.patch.object(drlink_mcp_tls,"refresh_frontend_config",return_value=None) as refresh:
            self.plane.commit_if_autonomous()
            refresh.assert_called_once_with(self.tmp)
        self.assertFalse(self.plane._sni_refresh_retry.is_set())

    def test_exact_filesystem_observation_does_not_hide_io_failure(self):
        from frp_control_locks import lstat_if_present,readlink_if_present
        from unittest.mock import patch
        import errno,stat
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"missing"
            self.assertIsNone(lstat_if_present(path))
            self.assertIsNone(readlink_if_present(path))
            link=Path(directory)/"dangling"
            link.symlink_to(path)
            self.assertTrue(stat.S_ISLNK(lstat_if_present(link).st_mode))
            self.assertEqual(readlink_if_present(link),str(path))
            with patch.object(Path,"lstat",side_effect=PermissionError(errno.EACCES,"denied")):
                with self.assertRaises(PermissionError):lstat_if_present(path)
            with patch("os.readlink",side_effect=OSError(errno.EIO,"I/O fault")):
                with self.assertRaises(OSError):readlink_if_present(link)

    def test_old_agent_cannot_convert_or_release_pending_fqdn(self):
        import drlink_mgmt_sync as mgmt
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com"}))
        result=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="https",enabled=True)
        self.assertEqual(result["tls_mode"],"server")
        alloc=mock.Mock()
        alloc.remote_service_transaction.return_value=contextlib.nullcontext()
        auth=mgmt.MgmtAuthContext(OWNER_A,{},"fixture",1,allocator=alloc)
        body={"name":"PORTAL","destination":"this-host","service":"https","enabled":True}
        before=self.plane.current_revision()
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"FQDN"):
            mgmt.server_upsert_remote_service(self.plane,auth,body)
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"FQDN"):
            mgmt.server_delete_remote_service(self.plane,auth,"portal")
        with self.assertRaisesRegex(ControlPlaneError,"FQDN"):
            v24.queue_managed_remote_service(self.plane,OWNER_A,"portal",delete=True)
        with self.assertRaisesRegex(ControlPlaneError,"FQDN"):
            self.plane.set_published_service(OWNER_A,"PORTAL",enabled=True)
        alloc.reserve_remote_service_endpoint.assert_not_called()
        alloc.release_remote_service_endpoint.assert_not_called()
        self.assertEqual(self.plane.current_revision(),before)
        self.assertEqual(mgmt.build_catalog_payload(self.plane,machine_id=OWNER_A)["ownedRemoteServices"],[])
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"not supported"):
            mgmt.server_upsert_remote_service(self.plane,auth,dict(body,name="new",publication="fqdn"))
        row=self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(result["id"],)).fetchone()
        self.assertEqual(row["publication_mode"],"fqdn")
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)

    def test_a_restored_server_with_a_hostname_can_be_updated(self):
        import drlink_upgrade_reconcile as ur
        cfg = Path(self.tmp, "etc/drlink/config.json")
        cfg.write_text(json.dumps({"role": "server", "publication_domain": "web.example.com"}))
        self.plane.reserve_pending_web_publication(
            OWNER_A, "portal", destination="this-host", service="https", enabled=True)
        restored = ur.build_client_inventory_from_control_plane(self.plane)
        self.assertEqual(restored["clients"][OWNER_A]["services"], {})
        self.assertEqual(ur.preview_upgrade_reconciliation(self.plane, restored)["pending_web_conflicts"], [])

    def test_pending_fqdn_rejects_old_registry_association_and_health_claim(self):
        import drlink_upgrade_reconcile as ur
        import drlink_mgmt_sync as mgmt
        cfg = Path(self.tmp, "etc/drlink/config.json")
        cfg.write_text(json.dumps({"role": "server", "publication_domain": "web.example.com"}))
        result = self.plane.reserve_pending_web_publication(
            OWNER_A, "portal", destination="this-host", service="https", enabled=True)
        rev = self.plane.current_revision()
        for sid, extra in (("portal", {}), ("rs-portal", {"name":"portal","v24_remote_service":True})):
            registry = {"clients": {OWNER_A: {"services": {sid: {
                "remote_port": 6000, "enabled": True, **extra}}}}}
            plan = ur.preview_upgrade_reconciliation(self.plane, registry)
            self.assertEqual(len(plan["pending_web_conflicts"]), 1)
            self.assertTrue(plan["has_work"])
            with self.assertRaisesRegex(ControlPlaneError, "Pending FQDN"):
                ur.apply_upgrade_reconciliation(self.plane, registry)
        auth = mgmt.MgmtAuthContext(OWNER_A, {}, "fixture", 1)
        response = mgmt.server_report_remote_service_status(
            self.plane, auth, {"services": [{"name":"portal", "status":"HEALTHY", "runtime_verified":True}]})
        self.assertEqual(response["services"][0]["status"], "DEGRADED")
        self.assertFalse(response["services"][0]["runtime_verified"])
        self.assertIsNone(response["services"][0]["endpoint_port"])
        self.assertEqual(self.plane.current_revision(), rev)
        row = self.plane.conn.execute("SELECT * FROM published_services WHERE id=?", (result["id"],)).fetchone()
        self.assertEqual((row["enabled"], row["public_port"]), (0,None))
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0], 0)

    def test_pending_web_same_scheme_preserves_passthrough_and_registry_conflict(self):
        import drlink_mgmt_sync as mgmt
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com"}))
        result=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="https",enabled=True,tls_mode="passthrough")
        rev=self.plane.current_revision()
        unchanged=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="https",enabled=True,public_scheme="https")
        self.assertEqual(unchanged,result)
        self.assertEqual(self.plane.current_revision(),rev)
        alloc=mock.Mock()
        alloc.remote_service_transaction.return_value=contextlib.nullcontext()
        alloc.load_registry.return_value={"clients":{OWNER_A:{"services":{
            "rs-portal":{"name":"portal","remote_port":6000,"enabled":True}}}}}
        auth=mgmt.MgmtAuthContext(OWNER_A,{},"fixture",1,allocator=alloc)
        body={"protocol_version":1,"expected_server_epoch":v24.current_server_epoch(self.plane),
              "expected_publication_version":{"id":result["id"],"generation":result["generation"]}}
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"registry"):
            mgmt.server_reserve_pending_web(self.plane,auth,dict(body,name="portal",destination="this-host",service="https",enabled=True))
        with self.assertRaisesRegex(mgmt.MgmtSyncError,"registry"):
            mgmt.server_cancel_pending_web(self.plane,auth,"portal",body)
        alloc.reserve_remote_service_endpoint.assert_not_called()
        alloc.release_remote_service_endpoint.assert_not_called()
        self.assertEqual(self.plane.current_revision(),rev)

    def test_hostname_is_idna_normalized_and_keeps_port_mode(self):
        self._service(OWNER_A, "portal", public_hostname="BÜCHER.Example.")
        row = self.plane.conn.execute(
            "SELECT public_hostname, public_port, row_version FROM published_services WHERE name='portal'"
        ).fetchone()
        self.assertEqual(row["public_hostname"], "xn--bcher-kva.example")
        self.assertEqual(row["public_port"], 6000)
        self.assertEqual(
            frp_frontend.service_sni_routes_from_db(self.tmp),
            {"xn--bcher-kva.example": 6000},
        )
        shown = self.plane.format_published_service(OWNER_A, "portal")
        self.assertIn("Public Hostname  : xn--bcher-kva.example", shown)
        self.assertIn("Public Port      : 6000", shown)

    def test_hostname_is_globally_unique_and_collision_is_atomic(self):
        self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        before = self.plane.conn.execute(
            "SELECT id, row_version FROM published_services WHERE name='portal'"
        ).fetchone()
        with self.assertRaisesRegex(ControlPlaneError, "already assigned"):
            self._service(OWNER_B, "portal", public_hostname="PORTAL.EXAMPLE.COM.")
        after = self.plane.conn.execute(
            "SELECT id, row_version FROM published_services WHERE name='portal'"
        ).fetchall()
        self.assertEqual(len(after), 1)
        self.assertEqual((after[0]["id"], after[0]["row_version"]), (before["id"], before["row_version"]))

    def test_control_and_reserved_hostnames_are_rejected_before_database_write(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.write_text(json.dumps({"role": "server", "public_host": "BÜCHER.Example."}))
        before = self.plane.conn.execute("SELECT COUNT(*) FROM published_services").fetchone()[0]
        for index, value in enumerate(("XN--BCHER-KVA.EXAMPLE.", "localhost", "api.localhost",
                                       "api.local", "api.test", "api.invalid", "api.onion")):
            with self.subTest(value=value):
                with self.assertRaises(ControlPlaneError):
                    self._service(OWNER_A, "blocked-" + str(index), public_hostname=value)
                after = self.plane.conn.execute("SELECT COUNT(*) FROM published_services").fetchone()[0]
                self.assertEqual(after, before)
        drlink_mcp_tls.configure_intent(self.plane, hostname="mcp.example.com")
        with self.assertRaisesRegex(ControlPlaneError, "server control endpoint"):
            self._service(OWNER_A, "blocked-mcp", public_hostname="MCP.EXAMPLE.COM.")
        self.assertEqual(
            self.plane.conn.execute("SELECT COUNT(*) FROM published_services").fetchone()[0], before
        )

    def test_internal_hostname_supported_and_existing_local_rows_remain_usable(self):
        self._service(OWNER_A, "private", public_hostname="console.internal")
        row = self.plane.conn.execute(
            "SELECT id, row_version FROM published_services WHERE name='private'"
        ).fetchone()
        self.assertIsNotNone(row)
        self._service(OWNER_A, "legacy")
        self.plane.conn.execute(
            "UPDATE published_services SET public_hostname='legacy.local' WHERE name='legacy'"
        )
        before = self.plane.conn.execute(
            "SELECT id, row_version, public_hostname FROM published_services WHERE name='legacy'"
        ).fetchone()
        self._service(OWNER_A, "legacy")
        after = self.plane.conn.execute(
            "SELECT id, row_version, public_hostname FROM published_services WHERE name='legacy'"
        ).fetchone()
        self.assertEqual(tuple(after), tuple(before))
        self.assertEqual(self.plane.conn.execute(
            "SELECT COUNT(*) FROM published_services WHERE public_hostname='legacy.local'"
        ).fetchone()[0], 1)

    def test_legacy_invalid_hostname_is_preserved_until_replaced(self):
        for index, legacy in enumerate(("localhost", "localhost.", "foo")):
            name = "legacy-invalid-" + str(index)
            self._service(OWNER_A, name)
            self.plane.conn.execute(
                "UPDATE published_services SET public_hostname=? WHERE name=?",
                (legacy, name),
            )
            before = self.plane.conn.execute(
                "SELECT row_version, public_hostname, target_port FROM published_services WHERE name=?",
                (name,),
            ).fetchone()

            with self.subTest(legacy=legacy, operation="unchanged"):
                self._service(OWNER_A, name)
                current = self.plane.conn.execute(
                    "SELECT row_version, public_hostname, target_port FROM published_services WHERE name=?",
                    (name,),
                ).fetchone()
                self.assertEqual(tuple(current), tuple(before))
            with self.subTest(legacy=legacy, operation="same-value"):
                self._service(OWNER_A, name, public_hostname=legacy)
            with self.subTest(legacy=legacy, operation="non-host-field"):
                self._service(OWNER_A, name, target_port=9443)
                current = self.plane.conn.execute(
                    "SELECT row_version, public_hostname, target_port FROM published_services WHERE name=?",
                    (name,),
                ).fetchone()
                self.assertEqual(current[1], legacy)
                self.assertEqual(current[2], 9443)
            with self.subTest(legacy=legacy, operation="valid-replacement"):
                replacement = "replacement-%s.example.com" % index
                self._service(OWNER_A, name, public_hostname=replacement)
                current = self.plane.conn.execute(
                    "SELECT public_hostname FROM published_services WHERE name=?", (name,)
                ).fetchone()
                self.assertEqual(current[0], replacement)

    def test_agent_bundle_can_replay_legacy_local_row_but_new_local_is_denied(self):
        v24.set_service_object(self.plane, "ssh", type="tcp", port=22, oneshot=True)
        for index, legacy in enumerate(("legacy.local", "localhost", "localhost.", "foo")):
            name = "legacy-%d" % index
            self.plane.conn.execute(
                "INSERT INTO agent_remote_services(name,destination,service_object,enabled,public_hostname,updated_at) "
                "VALUES(?, 'this-host','ssh',1,?,'2026-01-01T00:00:00Z')",
                (name, legacy),
            )
            saved = """configurationBundle:
  context: agent
  remoteServices:
    - name: %s
      destination: this-host
      service: ssh
      enabled: true
      publicHostname: %s
""" % (name, legacy)
            plan = prepare_v24_plan(self.plane, saved, role="agent")
            self.assertTrue(plan.no_change)
        new = saved.replace("name: legacy-3", "name: fresh").replace("publicHostname: foo", "publicHostname: localhost")
        with self.assertRaisesRegex(BundleError, "fully qualified DNS name"):
            prepare_v24_plan(self.plane, new, role="agent")

    def test_upgrade_hostname_preflight_is_read_only_and_reports_legacy_rows(self):
        db = Path(self.tmp, "legacy.db")
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE published_services (public_hostname TEXT)")
        conn.execute("INSERT INTO published_services VALUES ('api.local')")
        conn.execute("INSERT INTO published_services VALUES ('localhost')")
        conn.execute("INSERT INTO published_services VALUES ('service.example')")
        conn.commit()
        conn.close()
        before = db.stat().st_mtime_ns
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools/frp_hostname_preflight.py"), "--db", str(db)],
            text=True, capture_output=True, check=True,
        )
        self.assertIn("WARNING legacy_local_rows=2", result.stdout)
        self.assertIn("rows preserved", result.stdout)
        self.assertEqual(db.stat().st_mtime_ns, before)

    def test_shared443_sni_renderer_keeps_tls_passthrough_and_closes_unknown_hosts(self):
        module = Path(self.tmp, "ngx_stream_module.so")
        module.write_bytes(b"test module path sentinel")
        args = {
            "public_host": "control.example.test",
            "frontend_port": 443,
            "allocator_listen_port": 6099,
            "control_listen_port": 7000,
            "ca_cert": "/etc/drlink/pki/ca.crt",
            "server_cert": "/etc/drlink/pki/server.crt",
            "server_key": "/etc/drlink/pki/server.key",
        }
        port_mode = frp_frontend.render_nginx_conf(**args)
        self.assertIn("listen 443 ssl;", port_mode)
        self.assertNotIn("ssl_preread on;", port_mode)
        self.assertNotIn("proxy_protocol", port_mode)
        shared = frp_frontend.render_nginx_conf(
            **args,
            service_sni_routes={"alpha.example.test": 6013, "beta.example.test": 6015},
            stream_module_path=str(module),
        )
        self.assertIn("load_module %s;" % module, shared)
        self.assertIn('listen 443;', shared)
        self.assertIn('default "";', shared)
        self.assertIn("alpha.example.test 127.0.0.1:6013;", shared)
        self.assertIn("beta.example.test 127.0.0.1:6015;", shared)
        self.assertIn("control.example.test 127.0.0.1:6443;", shared)
        self.assertIn("listen 127.0.0.1:6443 ssl;", shared)
        self.assertIn("ssl_preread on;", shared)
        self.assertIn("if ($host != $ssl_server_name)", shared)
        self.assertNotIn("proxy_protocol", shared)
        self.assertIn("proxy_timeout 3600s;", shared)
        configured = frp_frontend.render_nginx_conf(
            **args,
            service_sni_routes={"alpha.example.test": 6013},
            stream_module_path=str(module),
            service_idle_timeout_seconds=7200,
        )
        self.assertIn("proxy_timeout 7200s;", configured)

    def test_legacy_and_external_sni_use_one_frontend_listener(self):
        module=Path(self.tmp,"ngx_stream_module.so")
        module.touch()
        external=[{"hostname":"external.example.test","backend_port":19000,
                   "certificate":"/etc/ssl/external.crt","private_key":"/etc/ssl/external.key"}]
        args={"public_host":"control.example.test","frontend_port":443,
              "allocator_listen_port":6099,"control_listen_port":7000,
              "ca_cert":"/etc/drlink/pki/ca.crt","server_cert":"/etc/drlink/pki/server.crt",
              "server_key":"/etc/drlink/pki/server.key","external_root":Path(self.tmp),
              "stream_module_path":str(module),
              "service_sni_routes":{"old.example.test":6013}}
        with mock.patch.object(frp_frontend,"load_external_vhosts",return_value=external):
            rendered=frp_frontend.render_nginx_conf(**args)
            self.assertIn("external.example.test 127.0.0.1:6443;",rendered)
            self.assertIn("old.example.test 127.0.0.1:6013;",rendered)
            self.assertNotIn("listen 443 ssl;",rendered)
            self.assertIn("proxy_pass http://127.0.0.1:19000;",rendered)
            self.assertIn("if ($host != $ssl_server_name)",rendered)
            with self.assertRaises(ValueError):
                frp_frontend.render_nginx_conf(**dict(args,service_sni_routes={"external.example.test":6013}))

    def test_shared443_idle_timeout_has_a_bounded_optional_config(self):
        self.assertEqual(frp_frontend.remote_service_idle_timeout_seconds({}), 3600)
        self.assertEqual(
            frp_frontend.remote_service_idle_timeout_seconds(
                {"remote_service_idle_timeout_seconds": 60}
            ),
            60,
        )
        self.assertEqual(
            frp_frontend.remote_service_idle_timeout_seconds(
                {"remote_service_idle_timeout_seconds": 86400}
            ),
            86400,
        )
        for value in (True, "3600", 0, 59, 86401):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "must be an integer"):
                frp_frontend.remote_service_idle_timeout_seconds(
                    {"remote_service_idle_timeout_seconds": value}
                )

    def test_shared443_idle_timeout_is_shared_by_control_and_service_stream_routes(self):
        module = Path(self.tmp, "ngx_stream_module.so")
        module.write_bytes(b"test module path sentinel")
        rendered = frp_frontend.render_nginx_conf(
            public_host="control.example.test",
            frontend_port=443,
            allocator_listen_port=6099,
            control_listen_port=7000,
            ca_cert="/etc/drlink/pki/ca.crt",
            server_cert="/etc/drlink/pki/server.crt",
            server_key="/etc/drlink/pki/server.key",
            service_sni_routes={"alpha.example.test": 6013},
            stream_module_path=str(module),
            service_idle_timeout_seconds=60,
        )
        stream = rendered.split("stream {", 1)[1]
        self.assertIn("alpha.example.test 127.0.0.1:6013;", stream)
        self.assertIn("control.example.test 127.0.0.1:6443;", stream)
        # One proxy_timeout applies to every upstream in this shared TCP stream,
        # including the Control TLS frontend and passthrough service routes.
        self.assertEqual(stream.count("proxy_timeout 60s;"), 1)

    def test_frontend_refresh_uses_configured_service_idle_timeout(self):
        self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        config = Path(self.tmp, "etc/drlink/config.json")
        config.write_text(json.dumps({
            "role": "server", "public_host": "control.example.com",
            "deployment_mode": "single443", "remote_service_sni_enabled": True,
            "remote_service_idle_timeout_seconds": 7200,
        }))
        Path(self.tmp, "etc/drlink/frontend.conf").write_text("prior frontend")
        module = Path(self.tmp, "ngx_stream_module.so")
        module.write_bytes(b"test module path sentinel")
        with mock.patch.object(frp_frontend, "find_stream_module_path", return_value=str(module)), \
                mock.patch.object(drlink_mcp_tls.shutil, "which", return_value="/usr/sbin/nginx"), \
                mock.patch.object(drlink_mcp_tls.subprocess, "run", return_value=mock.Mock(returncode=0)):
            drlink_mcp_tls.refresh_frontend_config(self.tmp)
        generated = Path(self.tmp, "etc/drlink/frontend.conf").read_text()
        self.assertIn("proxy_timeout 7200s;", generated)

                # The probe only sent its ClientHello; no application origin
                # response or policy decision is fabricated.

    def test_shared443_sni_rejects_module_and_hostname_conflicts(self):
        args = {
            "public_host": "control.example.test",
            "frontend_port": 443,
            "allocator_listen_port": 6099,
            "control_listen_port": 7000,
            "ca_cert": "/etc/drlink/pki/ca.crt",
            "server_cert": "/etc/drlink/pki/server.crt",
            "server_key": "/etc/drlink/pki/server.key",
        }
        with self.assertRaisesRegex(ValueError, "stream module is unavailable"):
            frp_frontend.render_nginx_conf(
                **args,
                service_sni_routes={"alpha.example.test": 6013},
                stream_module_path=str(Path(self.tmp, "missing.so")),
            )
        module = Path(self.tmp, "ngx_stream_module.so")
        module.write_bytes(b"test module path sentinel")
        with self.assertRaisesRegex(ValueError, "conflicts with a control hostname"):
            frp_frontend.render_nginx_conf(
                **args,
                service_sni_routes={"CONTROL.example.test": 6013},
                stream_module_path=str(module),
            )
        with self.assertRaisesRegex(ValueError, "duplicated"):
            frp_frontend.render_nginx_conf(
                **args,
                service_sni_routes={"alpha.example.test": 6013, "ALPHA.example.test": 6014},
                stream_module_path=str(module),
            )
        # An address has no SNI: the control plane is reached without one,
        # and every name that is not reviewed is still refused.
        text = frp_frontend.render_nginx_conf(
            **{**args, "public_host": "192.0.2.10"},
            service_sni_routes={"alpha.example.test": 6013},
            stream_module_path=str(module),
        )
        self.assertIn("alpha.example.test 127.0.0.1:6013;", text)
        self.assertIn('set $drlink_tls_authority "192.0.2.10";', text)

    def test_shared443_sni_is_disabled_without_explicit_server_opt_in(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.write_text(json.dumps({"role": "server", "deployment_mode": "single443"}))
        Path(self.tmp, "etc/drlink/frontend.conf").write_text("project-owned frontend")
        with mock.patch.object(drlink_mcp_tls, "refresh_frontend_config",return_value=None) as refresh:
            self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        refresh.assert_not_called()

    def test_shared443_sni_route_refresh_runs_after_committed_hostname_edit(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.write_text(json.dumps({"role": "server", "deployment_mode": "single443", "remote_service_sni_enabled": True}))
        Path(self.tmp, "etc/drlink/frontend.conf").write_text("project-owned frontend")
        with mock.patch.object(drlink_mcp_tls, "refresh_frontend_config",return_value=None) as refresh:
            self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        refresh.assert_called_once_with(self.tmp)

    def test_shared443_sni_routes_refresh_once_after_outer_batch_commit(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.write_text(json.dumps({"role": "server", "deployment_mode": "single443", "remote_service_sni_enabled": True}))
        Path(self.tmp, "etc/drlink/frontend.conf").write_text("project-owned frontend")
        with mock.patch.object(drlink_mcp_tls, "refresh_frontend_config",return_value=None) as refresh:
            with self.plane.batch():
                self._service(OWNER_A, "portal", public_hostname="portal-a.example.com")
                self._service(OWNER_B, "portal", public_hostname="portal-b.example.com")
                refresh.assert_not_called()
            refresh.assert_called_once_with(self.tmp)
            self.assertFalse(self.plane.conn.in_transaction)

    def test_legacy_sni_service_type_change_refreshes_after_commit(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.write_text(json.dumps({"role":"server", "deployment_mode":"single443",
                                     "remote_service_sni_enabled":True}))
        Path(self.tmp, "etc/drlink/frontend.conf").write_text("project-owned frontend")
        with mock.patch.object(drlink_mcp_tls, "refresh_frontend_config", return_value=None) as refresh:
            self._service(OWNER_A,"portal",public_hostname="portal.example.com")
            refresh.reset_mock()
            self._service(OWNER_A,"portal",service_type="tcp")
            refresh.assert_called_once()
            self.assertEqual(frp_frontend.service_sni_routes_from_db(self.tmp),{})
            refresh.reset_mock()
            self._service(OWNER_A,"portal",service_type="https")
            refresh.assert_called_once()
            self.assertIn("portal.example.com",frp_frontend.service_sni_routes_from_db(self.tmp))

    def test_legacy_sni_commit_reloads_candidate(self):
        root=Path(self.tmp)
        (root/"etc/drlink/config.json").write_text(json.dumps({"role":"server", "deployment_mode":"single443",
            "remote_service_sni_enabled":True}))
        path=root/"etc/drlink/frontend.conf"
        path.write_bytes(b"prior")
        def refresh(*args,**kwargs):
            self.assertFalse(self.plane.conn.in_transaction)
            path.write_bytes(b"candidate")
            return {"path":path,"previous":b"prior","candidate":b"candidate","port":443}
        with mock.patch.object(drlink_mcp_tls,"refresh_frontend_config",side_effect=refresh), \
                mock.patch.object(drlink_mcp_tls,"reload_frontend") as reload:
            self._service(OWNER_A,"portal",public_hostname="portal.example.com")
            reload.assert_called_once()

    def test_invalid_hostnames_are_rejected_without_mutation(self):
        for value in ("*.example.com", "example.com:443", "127.0.0.1", "a..example.com", "-bad.example.com"):
            with self.subTest(value=value):
                with self.assertRaises(ControlPlaneError):
                    self._service(OWNER_A, "portal", public_hostname=value)
                self.assertIsNone(self.plane.conn.execute(
                    "SELECT 1 FROM published_services WHERE name='portal'"
                ).fetchone())

    def test_hostname_update_and_clear_are_audited_lifecycle_mutations(self):
        self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        first = self.plane.conn.execute(
            "SELECT id, row_version FROM published_services WHERE name='portal'"
        ).fetchone()
        self._service(OWNER_A, "portal", public_hostname="new.example.com")
        changed = self.plane.conn.execute(
            "SELECT id, row_version, public_hostname FROM published_services WHERE name='portal'"
        ).fetchone()
        self.assertEqual(changed["id"], first["id"])
        self.assertEqual(changed["row_version"], first["row_version"] + 1)
        self.assertEqual(changed["public_hostname"], "new.example.com")
        self._service(OWNER_A, "portal", public_hostname="")
        cleared = self.plane.conn.execute(
            "SELECT public_hostname, public_port FROM published_services WHERE name='portal'"
        ).fetchone()
        self.assertIsNone(cleared["public_hostname"])
        self.assertEqual(cleared["public_port"], 6000)

    def test_agent_bundle_hostname_validation_is_state_aware(self):
        document = """configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      destination: this-host
      service: https
      enabled: true
      publicHostname: PORTAL.Example.com.
"""
        parsed = parse_v24_bundle(document)
        remote_service = _validate_remote_service_item(parsed["body"]["remoteServices"][0])
        self.assertEqual(remote_service["publicHostname"], "PORTAL.Example.com.")
        from frp_hostname import normalize_public_hostname_change
        self.assertEqual(
            normalize_public_hostname_change(None, remote_service["publicHostname"]),
            "portal.example.com",
        )
        with self.assertRaisesRegex(ValueError, "public hostname"):
            normalize_public_hostname_change(None, "*.example.com")

    def test_agent_one_shot_command_forwards_hostname(self):
        view = {
            "name": "portal", "destination": "this-host", "service": "https",
            "public_hostname": "portal.example.com", "status": "DEGRADED",
            "endpoint": "Pending allocation", "reason": "", "connection": None,
        }
        with mock.patch.object(cli, "_require_agent"), \
             mock.patch.object(v24, "detect_server_reachable", return_value=False), \
             mock.patch.object(v24, "set_remote_service_agent", return_value={"view": view}) as setter:
            code = cli.handle_set(self.plane, [
                "remote-service", "portal", "destination", "this-host", "service", "https",
                "hostname", "portal.example.com", "enabled",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(setter.call_args.kwargs["public_hostname"], "portal.example.com")
        with mock.patch.object(cli, "_require_agent"), \
             mock.patch.object(v24, "detect_server_reachable", return_value=False), \
             mock.patch.object(v24, "set_remote_service_agent", return_value={"view": view}) as setter:
            cli.handle_set(self.plane, [
                "remote-service", "portal", "destination", "this-host", "service", "https",
                "hostname", "none", "enabled",
            ])
        self.assertEqual(setter.call_args.kwargs["public_hostname"], "")

    def test_short_legacy_managed_request_defaults_to_self(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,
                "remote-service","ssh-access","service","ssh","enabled"]),0)
        row=self.plane.conn.execute("SELECT desired_json FROM managed_remote_service_requests WHERE name='ssh-access'").fetchone()
        self.assertEqual(json.loads(row[0])["destination"],"this-host")
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM published_services").fetchone()[0],0)

    def test_managed_web_wizard_defaults_edit_cancel_and_stale_review(self):
        from drlink_v24_wizard import ScriptedIO,set_wizard_io
        cfg=Path(self.tmp,"etc/drlink/config.json")
        registry=Path(self.tmp,"var/lib/drlink/runtime/client-inventory.json")
        registry.parent.mkdir(parents=True,exist_ok=True)
        registry.write_text(json.dumps({"schema_version":2,"clients":{OWNER_A:{"services":{}}}}))
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com",
                                   "registry_file":str(registry)}))
        def run(answers):
            out=[]
            set_wizard_io(ScriptedIO(answers,out=out))
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,"remote-service","portal"]),0)
            finally:
                set_wizard_io(None)
            return "".join(out)
        before=self.plane.current_revision()
        text=run(["","https","","1","3"])
        self.assertIn("Publication : FQDN",text)
        self.assertEqual(self.plane.current_revision(),before)
        text=run(["","https","","1","1"])
        self.assertIn("TLS Mode    : server",text)
        row=v24.pending_web_managed_record(self.plane,OWNER_A,"portal")
        self.assertEqual(row["destination"],"this-host")
        self.assertEqual(row["public_hostname"],"one-portal.web.example.com")
        text=run(["2","1","n","1"])
        self.assertEqual(text.count("Change field"),1)
        self.assertFalse(v24.pending_web_managed_record(self.plane,OWNER_A,"portal")["desired_enabled"])
        rev=self.plane.current_revision()
        run(["1"])
        self.assertEqual(self.plane.current_revision(),rev)
        from unittest.mock import patch
        from drlink_v24_wizard import _review_menu
        def race(*args,**kwargs):
            v24.change_pending_web_managed(self.plane,OWNER_A,"portal",{"enabled":"yes"})
            return "apply"
        with patch("drlink_v24_wizard._review_menu",side_effect=race):
            with self.assertRaisesRegex(ControlPlaneError,"changed after review"):
                run([])
        self.assertTrue(v24.pending_web_managed_record(self.plane,OWNER_A,"portal")["desired_enabled"])
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM managed_remote_service_requests").fetchone()[0],0)

    def test_explicit_legacy_tcp_web_wizard_and_port_bundle_mode(self):
        from drlink_v24_wizard import ScriptedIO,set_wizard_io
        import drlink_mgmt_sync as mgmt
        cfg=Path(self.tmp,"etc/drlink/config.json")
        registry=Path(self.tmp,"var/lib/drlink/runtime/client-inventory.json")
        registry.parent.mkdir(parents=True,exist_ok=True)
        registry.write_text(json.dumps({"schema_version":2,"clients":{OWNER_A:{"services":{}}}}))
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com",
                                   "registry_file":str(registry)}))
        v24.set_service_object(self.plane,"custom-web",type="tcp",port=8181,oneshot=True)
        def run(answers):
            out=[]
            set_wizard_io(ScriptedIO(answers,out=out))
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,"remote-service","custom"]),0)
            finally:
                set_wizard_io(None)
            return "".join(out)
        before=self.plane.current_revision()
        obj=v24.get_service_object(self.plane,"custom-web")
        text=run(["","custom-web","","none","4","0"])
        self.assertIn("Origin application (explicit Web intent)",text)
        self.assertEqual(self.plane.current_revision(),before)
        text=run(["","custom-web","","none","4","https","3"])
        self.assertIn("Publication : FQDN",text)
        self.assertEqual(self.plane.current_revision(),before)
        text=run(["","custom-web","","none","4","https","1"])
        row=v24.pending_web_managed_record(self.plane,OWNER_A,"custom")
        self.assertEqual((row["application"],row["public_scheme"],row["tls_mode"]),("https","https","server"))
        self.assertEqual(v24.get_service_object(self.plane,"custom-web"),obj)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)
        # Explicit Port export/plan survives even for an application-classified
        # TCP object; snapshots cannot silently acquire future Web defaults.
        self.plane.conn.execute("INSERT INTO agent_remote_services(name,destination,service_object,enabled,updated_at)"
            " VALUES('port-copy','this-host','https',0,'now')")
        self.plane.commit_if_autonomous()
        with mock.patch.object(v24,"detect_cli_role",return_value="agent"), \
             mock.patch.object(mgmt,"use_live_mgmt_path",return_value=False):
            snapshot=export_configuration_v24(self.plane)
            parsed=parse_v24_bundle(snapshot)["body"]["remoteServices"]
            self.assertEqual(parsed[0]["publication"],"port")
            plan=prepare_v24_plan(self.plane,snapshot,role="agent")
            self.assertTrue(plan.no_change)
            self.assertEqual(plan.raw["remoteServices"][0]["publication"],"port")
        with self.assertRaisesRegex(BundleError,"unsupported port publication"):
            _validate_remote_service_item({"name":"x","destination":"this-host","service":"https","publication":"invalid"})

    def _fqdn_first_environment(self, *, domain=True):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        registry=Path(self.tmp,"var/lib/drlink/runtime/client-inventory.json")
        registry.parent.mkdir(parents=True,exist_ok=True)
        registry.write_text(json.dumps({"schema_version":2,"clients":{OWNER_A:{"services":{}}}}))
        body={"role":"server","registry_file":str(registry)}
        if domain:
            body["publication_domain"]="web.example.com"
        cfg.write_text(json.dumps(body))

    def test_fqdn_first_default_applies_only_to_new_classified_web_services(self):
        self._fqdn_first_environment()
        row=self.plane.conn.execute("SELECT name,type,application FROM service_objects WHERE name='https'").fetchone()
        self.assertEqual((row["type"],row["application"]),("tcp","https"))
        # Unclassified/ordinary objects keep the legacy Port request path.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,
                "remote-service","ssh-access","service","ssh","enabled"]),0)
        self.assertIsNone(v24.pending_web_managed_record(self.plane,OWNER_A,"ssh-access"))
        self.assertIsNotNone(self.plane.conn.execute(
            "SELECT 1 FROM managed_remote_service_requests WHERE name='ssh-access'").fetchone())
        # Explicit Port always means the legacy request, even for a Web-classified object.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,
                "remote-service","legacy-web","service","http","enabled","publication","port"]),0)
        self.assertIsNone(v24.pending_web_managed_record(self.plane,OWNER_A,"legacy-web"))
        self.assertIsNotNone(self.plane.conn.execute(
            "SELECT 1 FROM managed_remote_service_requests WHERE name='legacy-web'").fetchone())
        # A new classified Web service takes FQDN without any publication token.
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,
                "remote-service","portal","service","https","enabled"]),0)
        record=v24.pending_web_managed_record(self.plane,OWNER_A,"portal")
        self.assertEqual(record["public_hostname"],"one-portal.web.example.com")
        self.assertIn("default for a new Web service",out.getvalue())
        self.assertIsNone(self.plane.conn.execute(
            "SELECT 1 FROM managed_remote_service_requests WHERE name='portal'").fetchone())
        self.assertIsNone(self.plane.conn.execute(
            "SELECT public_port FROM published_services WHERE name='portal'").fetchone()[0])
        # Without a Server publication domain support is not confirmed: legacy Port path.
        self._fqdn_first_environment(domain=False)
        self.assertFalse(v24.managed_new_web_fqdn_first(self.plane,OWNER_A,"nodomain","https"))
        self._fqdn_first_environment()
        self.assertTrue(v24.managed_new_web_fqdn_first(self.plane,OWNER_A,"nodomain","http"))
        # An existing pending FQDN record or queued Port request is never re-defaulted.
        self.assertFalse(v24.managed_new_web_fqdn_first(self.plane,OWNER_A,"portal","https"))
        self.assertFalse(v24.managed_new_web_fqdn_first(self.plane,OWNER_A,"legacy-web","http"))
        self.assertFalse(v24.managed_new_web_fqdn_first(self.plane,OWNER_A,"ssh-access","ssh"))

    def test_fqdn_first_catalog_and_agent_decision_fail_closed(self):
        import drlink_mgmt_sync as mgmt
        self._fqdn_first_environment()
        catalog=mgmt.build_catalog_payload(self.plane,machine_id=OWNER_A)
        self.assertEqual(catalog["pendingWebFqdnFirst"],1)
        self.assertTrue(v24.catalog_new_web_fqdn_first(catalog,"https"))
        self.assertTrue(v24.catalog_new_web_fqdn_first(catalog,"HTTPS"))
        self.assertFalse(v24.catalog_new_web_fqdn_first(catalog,"ssh"))
        self.assertFalse(v24.catalog_new_web_fqdn_first(catalog,"missing"))
        self.assertFalse(v24.catalog_new_web_fqdn_first({**catalog,"pendingWebFqdnFirst":0},"https"))
        self.assertFalse(v24.catalog_new_web_fqdn_first({k:v for k,v in catalog.items() if k!="pendingWebFqdnFirst"},"https"))
        self.assertFalse(v24.catalog_new_web_fqdn_first({**catalog,"pendingWebPublicationCAS":2},"https"))
        self.assertFalse(v24.catalog_new_web_fqdn_first(None,"https"))
        self._fqdn_first_environment(domain=False)
        self.assertNotIn("pendingWebFqdnFirst",mgmt.build_catalog_payload(self.plane,machine_id=OWNER_A))
        # A hostname or Web field does not turn a Web service into a Port service.
        eligible=v24.fqdn_first_fields_eligible
        self.assertTrue(eligible({"service":"https","enabled":"yes"}))
        self.assertTrue(eligible({"service":"https","enabled":"yes","destination":"this-host"}))
        self.assertFalse(eligible({"service":"https"}))
        self.assertFalse(eligible({"service":"https","enabled":"yes","publication":"port"}))
        self.assertTrue(eligible({"service":"https","enabled":"yes","hostname":"a.example.com"}))
        self.assertTrue(eligible({"service":"https","enabled":"yes","hostname":"auto"}))
        self.assertFalse(eligible({"service":"https","enabled":"yes","hostname":"none"}))
        self.assertTrue(eligible({"service":"https","enabled":"yes","tls":"server"}))
        self.assertFalse(eligible({"service":"https","enabled":"yes","hostname":"a.example.com","publication":"port"}))
        # Agent: an existing Port definition or a Server-owned name never takes the default.
        self.assertTrue(v24.agent_new_web_fqdn_first(self.plane,"fresh","https",catalog=catalog_domain(self,mgmt)))
        self.plane.conn.execute("INSERT INTO agent_remote_services(name,destination,service_object,enabled,updated_at)"
            " VALUES('old-port','this-host','https',0,'now')")
        self.assertFalse(v24.agent_new_web_fqdn_first(self.plane,"OLD-PORT","https",catalog=catalog_domain(self,mgmt)))
        owned={**catalog_domain(self,mgmt),"ownedRemoteServices":[{"name":"served"}]}
        self.assertFalse(v24.agent_new_web_fqdn_first(self.plane,"Served","https",catalog=owned))
        with mock.patch.object(mgmt,"fetch_server_catalog",side_effect=mgmt.MgmtUnavailableError("offline")):
            self.assertFalse(v24.agent_new_web_fqdn_first(self.plane,"fresh","https"))
            # Known as a Web service: refused rather than given a Port nobody asked for.
            self.plane.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES("
                "'service-object','https','{\"type\":\"tcp\",\"application\":\"https\"}','now')")
            with self.assertRaisesRegex(ControlPlaneError,"publication port"):
                v24.agent_new_web_fqdn_first(self.plane,"fresh","https")

    def test_agent_pending_web_wizard_cancel_is_read_only(self):
        from drlink_v24_wizard import ScriptedIO,_reviewed_web_wizard
        import drlink_mgmt_sync as mgmt
        cfg=Path(self.tmp,"etc/drlink/config.json")
        registry=Path(self.tmp,"var/lib/drlink/runtime/client-inventory.json")
        registry.parent.mkdir(parents=True,exist_ok=True)
        registry.write_text(json.dumps({"schema_version":2,"clients":{OWNER_A:{"services":{}}}}))
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com",
                                   "registry_file":str(registry)}))
        v24.change_pending_web_managed(self.plane,OWNER_A,"portal",{"service":"https","enabled":"yes"})
        catalog=mgmt.build_catalog_payload(self.plane,machine_id=OWNER_A)
        before=self.plane.current_revision()
        with mock.patch.object(mgmt,"fetch_server_catalog",return_value=catalog), \
             mock.patch.object(mgmt,"refresh_pending_web_projection") as refresh, \
             mock.patch.object(v24,"change_pending_web_agent") as change, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(_reviewed_web_wizard(self.plane,ScriptedIO(["3"],out=[]),"portal"),0)
            refresh.assert_not_called()
            change.assert_not_called()
        self.assertEqual(self.plane.current_revision(),before)

    def test_managed_server_pending_fqdn_cli_and_reviewed_cancel(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        registry=Path(self.tmp,"var/lib/drlink/runtime/client-inventory.json")
        registry.parent.mkdir(parents=True,exist_ok=True)
        registry.write_text(json.dumps({"schema_version":2,"clients":{
            OWNER_A:{"services":{}},OWNER_B:{"services":{}}}}))
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com",
                                   "registry_file":str(registry)}))
        original=registry.read_bytes()
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,"remote-service","portal",
                "service","https","publication","fqdn","tls","passthrough","enabled"]),0)
            self.assertEqual(cli.handle_show(self.plane,["managed-host",OWNER_A,"remote-services"]),0)
        self.assertIn("PENDING_INGRESS",output.getvalue())
        self.assertIn("portal.web.example.com",output.getvalue())
        self.assertNotIn("HEALTHY",output.getvalue())
        row=self.plane.conn.execute("SELECT * FROM published_services WHERE client_id=? AND name='portal'",(OWNER_A,)).fetchone()
        self.assertEqual((row["publication_mode"],row["enabled"],row["public_port"]),("fqdn",0,None))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_set(self.plane,["managed-host",OWNER_A,"remote-service","portal","disabled"]),0)
        rev=self.plane.current_revision()
        with mock.patch("drlink_control_cli._confirm_from_stdin",return_value=False),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_unset(self.plane,["managed-host",OWNER_A,"remote-service","portal"]),1)
        self.assertEqual(self.plane.current_revision(),rev)
        def concurrent_edit(_message):
            v24.change_pending_web_managed(self.plane,OWNER_A,"portal",{"enabled":"yes"})
            return True
        with mock.patch("drlink_control_cli._confirm_from_stdin",side_effect=concurrent_edit):
            with self.assertRaisesRegex(ControlPlaneError,"PUBLICATION_CONFLICT"):
                cli.handle_unset(self.plane,["managed-host",OWNER_A,"remote-service","portal"])
        with mock.patch("drlink_control_cli._confirm_from_stdin",return_value=True),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.handle_unset(self.plane,["managed-host",OWNER_A,"remote-service","portal"]),0)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM published_services").fetchone()[0],0)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM managed_remote_service_requests").fetchone()[0],0)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)
        self.assertEqual(registry.read_bytes(),original)

    def test_managed_pending_fqdn_registry_and_queue_conflicts(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        registry=Path(self.tmp,"var/lib/drlink/runtime/client-inventory.json")
        registry.parent.mkdir(parents=True,exist_ok=True)
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com","registry_file":str(registry)}))
        fields={"destination":"this-host","service":"https","publication":"fqdn","enabled":"yes"}
        rev=self.plane.current_revision()
        with self.assertRaisesRegex(ControlPlaneError,"registry"):
            v24.change_pending_web_managed(self.plane,OWNER_A,"portal",fields)
        registry.write_text(json.dumps({"schema_version":2,"clients":{OWNER_A:{"services":{
            "rs-portal":{"name":"portal","remote_port":6000}}}}}))
        with self.assertRaisesRegex(ControlPlaneError,"registry"):
            v24.change_pending_web_managed(self.plane,OWNER_A,"portal",fields)
        self.assertEqual(self.plane.current_revision(),rev)
        registry.write_text(json.dumps({"schema_version":2,"clients":{OWNER_A:{"services":{}}}}))
        v24.queue_managed_remote_service(self.plane,OWNER_A,"portal",destination="this-host",service="https",enabled=True)
        rev=self.plane.current_revision()
        with self.assertRaisesRegex(ControlPlaneError,"managed request"):
            v24.change_pending_web_managed(self.plane,OWNER_A,"portal",fields)
        self.assertEqual(self.plane.current_revision(),rev)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM published_services").fetchone()[0],0)

    def test_managed_host_one_shot_command_queues_hostname_and_clear(self):
        with mock.patch.object(cli, "_require_server"), \
             mock.patch.object(v24, "queue_managed_remote_service", return_value={"id": "rsreq_test"}) as queue:
            self.assertEqual(cli.handle_set(self.plane, [
                "managed-host", OWNER_A, "remote-service", "portal", "destination", "this-host",
                "service", "https", "enabled", "hostname", "portal.example.com",
            ]), 0)
        self.assertEqual(queue.call_args.kwargs["public_hostname"], "portal.example.com")
        with mock.patch.object(cli, "_require_server"), \
             mock.patch.object(v24, "queue_managed_remote_service", return_value={"id": "rsreq_test"}) as queue:
            self.assertEqual(cli.handle_set(self.plane, [
                "managed-host", OWNER_A, "remote-service", "portal", "hostname", "none",
            ]), 0)
        self.assertEqual(queue.call_args.kwargs["public_hostname"], "")

    def test_agent_show_surfaces_hostname_in_list_and_detail(self):
        self.plane.conn.execute(
            "INSERT INTO agent_remote_services"
            "(name,destination,service_object,enabled,status,endpoint_host,endpoint_port,"
            "public_hostname,pending_allocation,delete_pending,pool_class,reason,updated_at) "
            "VALUES('portal','this-host','https',1,'DEGRADED','portal.example.com',NULL,"
            "'portal.example.com',1,0,'normal','','now')"
        )
        self.plane.commit_if_autonomous()
        output = io.StringIO()
        with mock.patch.object(cli, "_require_agent"), contextlib.redirect_stdout(output):
            self.assertEqual(cli.handle_show(self.plane, ["remote-services"]), 0)
        self.assertIn("portal.example.com", output.getvalue())
        output = io.StringIO()
        with mock.patch.object(cli, "_require_agent"), contextlib.redirect_stdout(output):
            self.assertEqual(cli.handle_show(self.plane, ["remote-service", "portal"]), 0)
        self.assertIn("Hostname: portal.example.com", output.getvalue())

    def test_server_managed_host_inventory_surfaces_public_hostname(self):
        self._service(OWNER_A, "portal", public_hostname="portal.example.com")
        output = io.StringIO()
        with mock.patch.object(cli, "_require_server"), \
             mock.patch.object(cli, "_public_endpoint_host", return_value="public.example.com"), \
             contextlib.redirect_stdout(output):
            self.assertEqual(cli.handle_show(self.plane, ["managed-host", OWNER_A, "remote-services"]), 0)
        self.assertIn("HOSTNAME", output.getvalue())
        self.assertIn("portal.example.com", output.getvalue())

    def test_pending_fqdn_reuses_agent_synchronization_guard(self):
        import drlink_mgmt_sync as mgmt
        # The Bundle holds the synchronization guard before BEGIN IMMEDIATE.
        # Nested FQDN operations must not acquire the same file lock again.
        with mock.patch("frp_control_locks.ExclusiveFileLock") as lock, \
             mock.patch.object(mgmt, "fetch_server_catalog", side_effect=ControlPlaneError("fixture stop")) as fetch:
            with self.assertRaisesRegex(ControlPlaneError, "fixture stop"):
                v24.change_pending_web_agent(self.plane, "portal", {})
            self.assertEqual(lock.call_count, 1)
            self.assertEqual(fetch.call_count, 1)
            self.assertFalse(v24._agent_synchronize_lock_held())
            depth = v24._agent_synchronize_lock_enter()
            try:
                with self.assertRaisesRegex(ControlPlaneError, "fixture stop"):
                    v24.change_pending_web_agent(self.plane, "portal", {})
                self.assertEqual(lock.call_count, 1)
                self.assertEqual(fetch.call_count, 2)
                self.assertTrue(v24._agent_synchronize_lock_held())
            finally:
                v24._agent_synchronize_lock_restore(depth)
            self.plane.conn.execute("BEGIN IMMEDIATE")
            try:
                with self.assertRaisesRegex(ControlPlaneError, "guard before a database transaction"):
                    v24.change_pending_web_agent(self.plane, "portal", {})
                self.assertEqual(lock.call_count, 1)
                self.assertEqual(fetch.call_count, 2)
            finally:
                self.plane.conn.rollback()

    def test_legacy_agent_bundle_refuses_to_ignore_pending_fqdn(self):
        self.plane.conn.execute(
            "INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES(?,?,?,?)",
            ("pending-web-publication", "portal", '{"name":"portal"}', "now"),
        )
        self.plane.commit_if_autonomous()
        revision = self.plane.current_revision()
        for fields in ("      state: absent\n",
                       "      destination: this-host\n      service: https\n      enabled: true\n"):
            bundle = ("configurationBundle:\n  context: agent\n  remoteServices:\n"
                      "    - name: PORTAL\n" + fields)
            with self.assertRaisesRegex(BundleError, "pending FQDN"):
                prepare_v24_plan(self.plane, bundle, role="agent")
        with mock.patch.object(v24, "detect_cli_role", return_value="agent"):
            with self.assertRaisesRegex(BundleError, "pending FQDN"):
                export_configuration_v24(self.plane)
        self.assertEqual(self.plane.current_revision(), revision)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM agent_remote_services").fetchone()[0], 0)

    def test_bundle_diff_does_not_ignore_hostname_change(self):
        self.plane.conn.execute(
            "INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES(?,?,?,?)",
            ("service-object", "https", '{"name":"https","type":"tcp","port":443}', "now"),
        )
        self.plane.conn.execute(
            "INSERT INTO agent_remote_services"
            "(name,destination,service_object,enabled,status,endpoint_host,endpoint_port,"
            "public_hostname,pending_allocation,delete_pending,pool_class,reason,updated_at) "
            "VALUES('portal','this-host','https',1,'DEGRADED','old.example.com',6000,"
            "'old.example.com',0,0,'normal','','now')"
        )
        self.plane.commit_if_autonomous()
        bundle = """configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      destination: this-host
      service: https
      enabled: true
      publicHostname: new.example.com
"""
        plan = prepare_v24_plan(self.plane, bundle, role="agent")
        self.assertEqual([change["op"] for change in plan.changes], ["SET"])
        self.assertFalse(plan.no_change)
        omitted = bundle.replace("      publicHostname: new.example.com\n", "")
        preserved = prepare_v24_plan(self.plane, omitted, role="agent")
        self.assertEqual([change["op"] for change in preserved.changes], ["NO_CHANGE"])

        # Explicit clear is distinct from an omitted field; the documented
        # YAML null and legacy empty string must produce the same Change Plan.
        clear = bundle.replace("publicHostname: new.example.com", "publicHostname: null")
        empty = bundle.replace("publicHostname: new.example.com", 'publicHostname: ""')
        revision = self.plane.current_revision()
        for document in (clear, empty):
            with self.subTest(document=document):
                planned = prepare_v24_plan(self.plane, document, role="agent")
                self.assertEqual([change["op"] for change in planned.changes], ["SET"])
                self.assertIn("publicHostname", planned.changes[0]["item"])
                self.assertFalse(planned.changes[0]["item"]["publicHostname"])
                self.assertEqual(self.plane.current_revision(), revision)
        for value in ("true", "123", "[]", "{}"):
            with self.subTest(invalid=value):
                malformed = bundle.replace("publicHostname: new.example.com", "publicHostname: " + value)
                with self.assertRaisesRegex(BundleError, "public hostname"):
                    prepare_v24_plan(self.plane, malformed, role="agent")
                self.assertEqual(self.plane.current_revision(), revision)

    def test_agent_rollback_restores_hostname_and_removes_later_service(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.unlink()
        Path(self.tmp, "etc/frp").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/frp/client-state.json").write_text("{}\n")
        v24.set_service_object(self.plane, "https", type="tcp", port=443)
        self.plane.conn.execute(
            "INSERT INTO agent_remote_services"
            "(name,destination,service_object,enabled,status,endpoint_host,endpoint_port,"
            "public_hostname,pending_allocation,delete_pending,pool_class,reason,updated_at) "
            "VALUES('portal','this-host','https',1,'DEGRADED','old.example.com',NULL,"
            "'localhost',1,0,'normal','','now')"
        )
        self.plane.commit_if_autonomous()
        target = export_configuration_v24(self.plane)

        changed = """configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      destination: this-host
      service: https
      enabled: true
      publicHostname: new.example.com
    - name: later
      destination: another-host
      service: https
      enabled: true
      publicHostname: later.example.com
"""
        apply_v24_plan(self.plane, prepare_v24_plan(self.plane, changed, role="agent"), confirm=True)
        rollback = build_v24_rollback_bundle(self.plane, target)
        plan = prepare_v24_plan(
            self.plane, rollback, role="agent", allow_legacy_hostname_restore=True
        )
        self.assertEqual(
            {(change["op"], change["name"]) for change in plan.changes},
            {("SET", "portal"), ("DELETE", "later")},
        )
        apply_v24_plan(self.plane, plan, confirm=True)
        rows = self.plane.conn.execute(
            "SELECT name, public_hostname FROM agent_remote_services "
            "WHERE delete_pending = 0 ORDER BY name"
        ).fetchall()
        self.assertEqual([(row["name"], row["public_hostname"]) for row in rows],
                         [("portal", "localhost")])

        # Real apply, not merely parser acceptance: null clears the alias,
        # and repeating that input is idempotent.
        clear = """configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      destination: this-host
      service: https
      enabled: true
      publicHostname: null
"""
        apply_v24_plan(self.plane, prepare_v24_plan(self.plane, clear, role="agent"), confirm=True)
        row = self.plane.conn.execute(
            "SELECT public_hostname FROM agent_remote_services WHERE name='portal'"
        ).fetchone()
        self.assertFalse(row["public_hostname"])
        self.assertTrue(prepare_v24_plan(self.plane, clear, role="agent").no_change)
        # Historical canonical export omitted an unset hostname. Rollback
        # must materialize that absence as a clear, not a merge omission.
        unset_snapshot = export_configuration_v24(self.plane)
        self.assertNotIn("publicHostname", unset_snapshot)
        named = clear.replace("publicHostname: null", "publicHostname: new.example.com")
        apply_v24_plan(self.plane, prepare_v24_plan(self.plane, named, role="agent"), confirm=True)
        restore = build_v24_rollback_bundle(self.plane, unset_snapshot)
        plan = prepare_v24_plan(self.plane, restore, role="agent", allow_legacy_hostname_restore=True)
        self.assertEqual([c["op"] for c in plan.changes], ["SET"])
        apply_v24_plan(self.plane, plan, confirm=True)
        row = self.plane.conn.execute(
            "SELECT public_hostname FROM agent_remote_services WHERE name='portal'"
        ).fetchone()
        self.assertFalse(row["public_hostname"])


def catalog_domain(test, mgmt):
    test._fqdn_first_environment()
    return mgmt.build_catalog_payload(test.plane,machine_id=OWNER_A)

if __name__ == "__main__":
    unittest.main()
