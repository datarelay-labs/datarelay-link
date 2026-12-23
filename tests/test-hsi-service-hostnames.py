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

    def test_public_web_ownership_preflight_matches_admission_conflict_inventory(self):
        from frp_server_config import load_config
        f=frp_frontend
        root=Path(self.tmp)
        cfg_path=root/"etc/drlink/config.json"
        registry=root/"var/lib/drlink/runtime/client-inventory.json"
        registry.parent.mkdir(parents=True,exist_ok=True)
        cfg_path.write_text(json.dumps({"role":"server","deployment_mode":"direct",
            "publication_domain":"web.example.com","frp_control_listen_port":443,
            "frp_control_public_port":443,"allocator_listen_port":6099,
            "registry_file":str(registry)}))
        state={"schema_version":2,"reserved":[80],"clients":{OWNER_A:{"services":{
            "private-name":{"remote_port":443}}}}}
        registry.write_text(json.dumps(state))
        cfg=load_config(cfg_path)
        revision=self.plane.current_revision()
        # An independent SQL reservation can exist even when Registry is stale.
        self.plane.conn.execute("INSERT INTO port_reservations(public_port,client_id,service_id,service_name,released,created_at)"
            " VALUES(443,?,?,?,0,'now')",(OWNER_A,"fixture","fixture"))
        self.plane.commit_if_autonomous()
        with mock.patch.object(f,"external_ingress_plan",return_value={"backend_ports":{80,18080}}), \
                mock.patch.object(f,"port_finalization_quarantined_ports",return_value={80}), \
                mock.patch.object(f,"port_rollback_quarantined_ports",return_value={443,19000}):
            expected=[{"port":80,"sources":["EXTERNAL_BACKEND","PORT_FINALIZATION_QUARANTINE","REGISTRY_RESERVATION"]},
                      {"port":443,"sources":["PORT_ROLLBACK_QUARANTINE","REGISTRY_SERVICE","SQL_PORT_RESERVATION"]}]
            self.assertEqual(f.public_web_port_conflicts(self.plane,state,cfg),expected)
            report=f.review_public_web_port_ownership(self.plane,cfg)
            self.assertEqual(report,{"state":"CONFLICT","conflicts":expected,"live_listener_proof":"NOT_TESTED"})
            # Both configured topology and canonical port owners are reported.
            view=drlink_mcp_tls.remote_service_certificate_preflight(plane=self.plane)
            self.assertEqual(view["deployment_mode"],"direct")
            topology=view["topology_readiness"]
            self.assertEqual(topology["state"],"DIRECT_SHARED_FRONTEND_UNAVAILABLE")
            self.assertEqual(topology["management_public_port"],6099)
            self.assertEqual(topology["port_ownership"],report)
            self.assertNotIn("private-name",json.dumps(topology))
            self.assertNotIn(OWNER_A,json.dumps(topology))
            self.assertEqual(view["ingress"],"NOT_QUALIFIED")
            # The unchanged installed guard consumes the same conflict check.
            with mock.patch.object(f,"installed_relay_selection",return_value=80), \
                 mock.patch.object(f,"relay_installed_http_port",return_value=80), \
                 mock.patch("frp_server_config.load_config",return_value=cfg), \
                 mock.patch.object(f,"public_web_port_conflicts",return_value=expected) as conflicts:
                original=self.plane.root
                try:
                    self.plane.root="/"
                    with self.assertRaisesRegex(ValueError,"overlaps existing publication authority"):
                        f.assert_public_web_ports_available(self.plane,state)
                    conflicts.assert_called_once_with(self.plane,state,cfg)
                finally:
                    self.plane.root=original
            bad={**state,"reserved":["invalid"]}
            with self.assertRaisesRegex(ValueError,"invalid registry public port inventory"):
                f.public_web_port_conflicts(self.plane,bad,cfg)
            with mock.patch.object(f,"_read_port_web_migration_registry",side_effect=[state,{**state,"reserved":[]}]):
                with self.assertRaisesRegex(ValueError,"review changed"):
                    f.review_public_web_port_ownership(self.plane,cfg)
            registry.write_text('{"invalid":true}')
            failed=drlink_mcp_tls.remote_service_certificate_preflight(plane=self.plane)
            self.assertEqual(failed["topology_readiness"]["port_ownership"]["state"],"REVIEW_UNAVAILABLE")
        self.assertEqual(self.plane.current_revision(),revision)
        self.assertFalse(self.plane.conn.in_transaction)

    def test_pending_fqdn_reserves_no_raw_port_and_reuses_identity(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com"}))
        def reserve(owner,name,**kwargs):
            return self.plane.reserve_pending_web_publication(owner,name,
                destination="this-host",service="http",enabled=True,**kwargs)
        a=reserve(OWNER_A,"portal")
        b=reserve(OWNER_B,"portal")
        self.assertEqual(a["public_hostname"],"portal.web.example.com")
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

    def test_pending_fqdn_inventory_displays_copyable_proposed_url_without_activation(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com"}))
        record=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="http",enabled=True,public_scheme="https")
        revision=self.plane.current_revision()
        for args in (["managed-services"], ["managed-host",OWNER_A,"remote-services"]):
            output=io.StringIO()
            with mock.patch.object(cli,"_public_endpoint_host",return_value="relay.example.com"), contextlib.redirect_stdout(output):
                self.assertEqual(cli.handle_show(self.plane,args),0)
            self.assertIn("https://"+record["public_hostname"],output.getvalue())
            self.assertIn("PENDING_INGRESS",output.getvalue())
            self.assertIn("PENDING_INGRESS not yet",output.getvalue())
            self.assertIn("FQDN publication:",output.getvalue())
            self.assertIn("Blocked:",output.getvalue())
            self.assertIn("covering staged certificate missing",output.getvalue())
            self.assertNotIn(":443",output.getvalue().split("https://"+record["public_hostname"],1)[0])
        self.assertEqual(self.plane.current_revision(),revision)
        row=self.plane.conn.execute("SELECT enabled,public_port FROM published_services WHERE id=?",(record["id"],)).fetchone()
        self.assertEqual(tuple(row),(0,None))
        for plan in ({"routes":[]},{"routes":[{"id":record["id"],"owner_id":OWNER_A,
                         "generation":record["generation"]+1,"hostname":record["public_hostname"]}]}):
            output=io.StringIO()
            with mock.patch.object(frp_frontend,"plan_pending_web_ingress",return_value=plan),contextlib.redirect_stdout(output):
                self.assertEqual(cli.handle_show(self.plane,["managed-host",OWNER_A,"remote-services"]),0)
            self.assertIn("Review unavailable or publication changed",output.getvalue())
            self.assertIn("PENDING_INGRESS",output.getvalue())
        self.assertEqual(self.plane.current_revision(),revision)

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

    def test_managed_migration_candidate_page_leads_to_existing_exact_prepare(self):
        import drlink_mgmt_sync as mgmt
        import frp_ctl_grammar as grammar
        from drlink_control_cli import dispatch
        f=frp_frontend
        root=Path(self.tmp)
        registry=root/"var/lib/drlink/runtime/client-inventory.json"
        registry.parent.mkdir(parents=True,exist_ok=True)
        (root/"etc/drlink/config.json").write_text(json.dumps({
            "role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
            "deployment_mode":"single443","frp_control_public_port":443,"web_relay_port_start":18000,
            "web_relay_port_end":18009,"web_relay_public_ingress":True,"registry_file":str(registry)}))
        for service,port,app in (("batch-web",8080,"http"),("batch-archive",8081,"http"),
                                  ("batch-legacy",2222,None)):
            v24.set_service_object(self.plane,service,type="tcp",port=port,application=app,oneshot=True)
        auth=mgmt.MgmtAuthContext(OWNER_A,{},"fixture",1)
        for name,service in (("portal","batch-web"),("legacy","batch-legacy")):
            mgmt.server_upsert_remote_service(self.plane,auth,{"name":name,"destination":"this-host",
                "service":service,"enabled":True,"runtime_verified":True})
        self.plane.reserve_pending_web_publication(OWNER_A,"archive",destination="this-host",
            service="batch-archive",enabled=True)
        self.plane.reserve_pending_web_publication(OWNER_B,"not-your-service",destination="this-host",
            service="batch-archive",enabled=True)
        portal=dict(self.plane.conn.execute("SELECT * FROM published_services WHERE name='portal'").fetchone())
        self.plane.conn.execute("UPDATE remote_service_meta SET status='HEALTHY',runtime_verified=1 WHERE service_id=?",
                                (portal["id"],))
        self.plane.commit_if_autonomous()
        registry.write_text(json.dumps({"schema_version":2,"clients":{OWNER_A:{"services":{"rs-portal":{
            "name":"portal","protocol":"tcp","local_ip":portal["target_host"],"local_port":8080,
            "remote_port":portal["public_port"],"enabled":True,"v24_remote_service":True,
            "pool_class":"normal"}}},OWNER_B:{"services":{}}}}))
        original=(self.plane.current_revision(),registry.read_bytes())
        command=["show","managed-host",OWNER_A,"remote-services","migration-candidates"]
        self.assertEqual(grammar.match(command,"server")["action"],"control_plane")
        self.assertNotEqual(grammar.match(command,"agent")["status"],"ok")
        def inspect(*suffix):
            reader=ControlPlane(self.tmp,read_only=True)
            try:
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(dispatch(command+list(suffix),plane=reader),0)
                self.assertFalse(reader.conn.in_transaction)
                return json.loads(output.getvalue())
            finally:
                reader.close()
        with mock.patch.object(f,"_PORT_MIGRATION_PAGE_SIZE",2):
            first=inspect()
            self.assertEqual(first["state"],"REVIEW_ONLY")
            self.assertEqual([(r["name"],r["state"]) for r in first["services"]],
                             [("archive","NOT_A_PORT_PUBLICATION"),("legacy","BLOCKED")])
            self.assertEqual(first["services"][1]["blockers"],["EXPLICIT_WEB_SERVICE_REQUIRED"])
            self.assertEqual(first["next_after"],"legacy")
            second=inspect("after",first["next_after"])
            self.assertIsNone(second["next_after"])
            self.assertEqual(second["source_revision"],first["source_revision"])
            [candidate]=second["services"]
            self.assertEqual(candidate["name"],"portal")
            self.assertEqual(candidate["state"],"PREPARATION_CANDIDATE")
            self.assertEqual(candidate["hostname"],"portal.web.example.com")
        self.assertEqual((self.plane.current_revision(),registry.read_bytes()),original)
        exact=f.review_port_web_migration(self.plane,OWNER_A,"portal")
        self.assertEqual(candidate["review_digest"],exact["digest"])
        with mock.patch("sys.stdin",io.StringIO("y\n")),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(dispatch(["set","managed-host",OWNER_A,"remote-service","portal","migration",
                "prepare","migration-review",candidate["review_digest"]],plane=self.plane),0)
        self.assertEqual(inspect("after","legacy")["services"][0]["state"],"PREPARATION_RETAINED")
        self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",
                                                    (portal["id"],)).fetchone()),portal)
        self.assertEqual(registry.read_bytes(),original[1])

    def test_port_fqdn_migration_review_preserves_exact_endpoint(self):
        import drlink_mgmt_sync as mgmt
        import drlink_runtime_policy as policy
        root=Path(self.tmp)
        registry=root/"var/lib/drlink/runtime/client-inventory.json"
        registry.parent.mkdir(parents=True,exist_ok=True)
        cfg=root/"etc/drlink/config.json"
        cfg.write_text(json.dumps({"role":"server","public_ip":"control.example.com",
            "publication_domain":"web.example.com","deployment_mode":"single443",
            "frp_control_public_port":443,"web_relay_port_start":18000,"web_relay_port_end":18009,
            "web_relay_public_ingress":True,"registry_file":str(registry)}))
        v24.set_service_object(self.plane,"web-origin",type="tcp",port=8080,application="http",oneshot=True)
        auth=mgmt.MgmtAuthContext(OWNER_A,{},"fixture",1)
        mgmt.server_upsert_remote_service(self.plane,auth,{"name":"portal",
            "destination":"this-host","service":"web-origin","enabled":True,
            "public_hostname":"old.web.example.com","runtime_verified":True})
        row=self.plane.conn.execute("SELECT * FROM published_services WHERE name='portal'").fetchone()
        state={"schema_version":2,"clients":{OWNER_A:{"services":{"rs-portal":{
            "name":"portal","protocol":"tcp","local_ip":row["target_host"],"local_port":8080,
            "remote_port":row["public_port"],"enabled":True,"v24_remote_service":True,
            "pool_class":"normal"}}},OWNER_B:{"services":{}}}}
        registry.write_text(json.dumps(state))
        before=registry.read_bytes()
        revision=self.plane.current_revision()
        mapping=policy.build_proxy_map(self.plane)
        review=frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")
        self.assertEqual(review["source"]["id"],row["id"])
        self.assertEqual(review["source"]["port"],row["public_port"])
        self.assertEqual(review["candidate"]["hostname"],"portal.web.example.com")
        self.assertEqual(review["candidate"]["public_scheme"],"http")
        self.assertIsNone(review["candidate"]["public_port"])
        self.assertEqual(review["blockers"],["REPLACEMENT_RUNTIME_AND_CUTOVER_NOT_QUALIFIED"])
        self.assertEqual(frp_frontend.assert_port_web_migration_review_current(self.plane,review),review)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.handle_show(self.plane,["managed-host",OWNER_A,"remote-services","migration","portal"]),0)
        self.assertEqual(json.loads(out.getvalue()),review)
        for hostname in ("old.web.example.com","control.example.com"):
            with self.assertRaisesRegex(ControlPlaneError,"reserved"):
                frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal",hostname=hostname)
        self.assertEqual(registry.read_bytes(),before)
        self.assertEqual(self.plane.current_revision(),revision)
        self.assertEqual(policy.build_proxy_map(self.plane),mapping)
        self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(row["id"],)).fetchone()),dict(row))
        # The existing public frontend is part of replacement authority, even
        # when a new external vhost does not collide with the candidate FQDN.
        external=root/"etc/drlink/frontend-external-vhosts.json"
        external.write_text(json.dumps({"schema_version":1,"vhosts":[{
            "hostname":"unrelated.example.com","certificate":"/fixture/cert.pem",
            "private_key":"/fixture/key.pem","backend_port":18555}]}))
        external.chmod(0o600)
        with self.assertRaisesRegex(ValueError,"stale"):
            frp_frontend.assert_port_web_migration_review_current(self.plane,review)
        updated=frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")
        self.assertEqual(updated["candidate"],review["candidate"])
        self.assertNotEqual(updated["digest"],review["digest"])
        # An external route that already depends on the old Port cannot be
        # silently removed by a later migration cutover.
        external_doc=json.loads(external.read_text())
        external_doc["vhosts"][0]["backend_port"]=row["public_port"]
        external.write_text(json.dumps(external_doc))
        with self.assertRaisesRegex(ControlPlaneError,"backend port conflicts"):
            frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")
        external.unlink()
        self.assertEqual(frp_frontend.assert_port_web_migration_review_current(self.plane,review),review)
        # Independent frontend intent can change even while the SQL snapshot
        # is stable. Reject rather than produce a mixed-generation review.
        observe=frp_frontend.existing_web_frontend_review
        observations=[]
        def changed_frontend(*args,**kwargs):
            result=observe(*args,**kwargs)
            observations.append(result)
            if len(observations)==1:
                external_doc["vhosts"][0]["backend_port"]=18555
                external.write_text(json.dumps(external_doc))
                external.chmod(0o600)
            return result
        with mock.patch.object(frp_frontend,"existing_web_frontend_review",side_effect=changed_frontend):
            with self.assertRaisesRegex(ControlPlaneError,"frontend authority changed"):
                frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")
        external.unlink()
        # A canonical port row is insufficient if the configured infrastructure
        # now owns that same port. Keep both DB and registry untouched.
        original_config=cfg.read_bytes()
        config=json.loads(original_config)
        config["egress_listen_port"]=row["public_port"]
        cfg.write_text(json.dumps(config))
        with self.assertRaisesRegex(ControlPlaneError,"infrastructure"):
            frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")
        cfg.write_bytes(original_config)
        self.assertEqual(registry.read_bytes(),before)
        self.assertEqual(self.plane.current_revision(),revision)
        self.assertEqual(policy.build_proxy_map(self.plane),mapping)
        # A different publication can take the proposed name: the review is
        # not a reservation. Cutover must re-review, never reuse stale intent.
        self.plane.reserve_pending_web_publication(OWNER_B,"other",destination="this-host",
            service="http",enabled=True,hostname=review["candidate"]["hostname"])
        with self.assertRaisesRegex(ValueError,"stale"):
            frp_frontend.assert_port_web_migration_review_current(self.plane,review)
        self.assertNotEqual(frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")["candidate"]["hostname"],
                            review["candidate"]["hostname"])
        # Registry drift is not silently accepted or repaired.
        state["clients"][OWNER_A]["services"]["rs-portal"]["local_port"]=8081
        registry.write_text(json.dumps(state))
        with self.assertRaisesRegex(ControlPlaneError,"registry endpoint differs"):
            frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")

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

    def test_pending_reservation_uses_same_authorities_as_ingress_review(self):
        root=Path(self.tmp)
        cfg=root/"etc/drlink/config.json"
        cfg.write_text(json.dumps({"role":"server","publication_domain":"web.example.com",
            "public_ip":"control.example.com","public_url_host":"entry.example.com"}))
        # Protected external vhost fixture, never an installed vhost or TLS file.
        external=root/"etc/drlink/frontend-external-vhosts.json"
        external.write_text(json.dumps({"schema_version":1,"vhosts":[{"hostname":"portal.web.example.com",
            "certificate":"/fixture/cert.pem","private_key":"/fixture/key.pem","backend_port":18555}]}))
        external.chmod(0o600)
        before=self.plane.current_revision()
        for name in ("entry.example.com","portal.web.example.com"):
            with self.subTest(name=name),self.assertRaisesRegex(ControlPlaneError,"reserved"):
                self.plane.reserve_pending_web_publication(OWNER_A,"portal",
                    destination="this-host",service="http",enabled=True,hostname=name)
        self.assertEqual(self.plane.current_revision(),before)
        result=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="http",enabled=True)
        self.assertNotEqual(result["public_hostname"],"portal.web.example.com")
        self.assertEqual(frp_frontend.plan_pending_web_ingress(self.plane)["routes"][0]["state"],"REVIEWED_INTENT")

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

    def test_pending_ingress_plan_and_isolated_http_tls_passthrough_renderer(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","public_ip":"control.example.com",
            "publication_domain":"web.example.com","deployment_mode":"single443"}))
        http=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="http",enabled=True)
        https=self.plane.reserve_pending_web_publication(OWNER_A,"secure",
            destination="this-host",service="https",enabled=True,tls_mode="passthrough")
        disabled=self.plane.reserve_pending_web_publication(OWNER_B,"disabled",
            destination="this-host",service="http",enabled=False)
        rev=self.plane.current_revision()
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        self.assertEqual(plan,frp_frontend.plan_pending_web_ingress(self.plane))
        self.assertEqual(plan["activation"],"NOT_ACTIVE")
        self.assertEqual(plan["transport"],"LOOPBACK_QUALIFICATION_ONLY")
        by_id={r["id"]:r for r in plan["routes"]}
        self.assertEqual(by_id[http["id"]]["state"],"REVIEWED_INTENT")
        self.assertEqual(by_id[https["id"]]["state"],"REVIEWED_INTENT")
        self.assertEqual(by_id[disabled["id"]]["state"],"DESIRED_DISABLED")
        module=Path(self.tmp,"ngx_stream_module.so")
        module.write_bytes(b"module path sentinel")
        args=dict(http_port=18080,https_port=18443,tls_internal_port=16443,
                  stream_module_path=str(module),pid_path=self.tmp+"/candidate.pid",
                  temp_root=self.tmp+"/nginx")
        bindings={}
        for receipt,port in ((http,16001),(https,16002)):
            route=by_id[receipt["id"]]
            bindings[receipt["id"]]=dict(owner_id=route["owner_id"],
                generation=route["generation"],proxy_name=route["proxy_name"],
                selector_digest=route["selector_digest"],address="127.0.0.1",port=port)
        text=frp_frontend.render_web_ingress_candidate(plan,relay_bindings=bindings,**args)
        self.assertIn("listen 127.0.0.1:18080 default_server;",text)
        self.assertIn("listen 127.0.0.1:18443;",text)
        self.assertIn("portal.web.example.com",text)
        self.assertIn("secure.web.example.com 127.0.0.1:16002;",text)
        self.assertIn("proxy_pass http://127.0.0.1:16001;",text)
        self.assertIn("default \"\";",text)
        self.assertIn("ssl_reject_handshake on;",text)
        self.assertEqual(text.count("proxy_bind $remote_addr;"),2)
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr;",text)
        self.assertNotIn("disabled.web.example.com",text)
        self.assertNotIn("transparent",text)
        self.assertNotIn("proxy_protocol",text)
        self.assertNotIn("real_ip_header",text)
        self.assertNotIn("listen 80;",text)
        directory=Path(self.tmp,"web-source")
        native=frp_frontend.render_web_ingress_candidate(plan,relay_bindings=bindings,
            native_socket_dir=directory,**args)
        endpoint=frp_frontend.native_ingress_socket_path(directory,{"publication_id":https["id"]})
        http_endpoint=frp_frontend.native_ingress_socket_path(directory,{"publication_id":http["id"]})
        self.assertIn("secure.web.example.com unix:"+endpoint+";",native)
        self.assertIn("proxy_pass http://unix:"+http_endpoint+":;",native)
        self.assertIn("proxy_protocol on;",native)
        self.assertNotIn("proxy_bind $remote_addr;",native)
        self.assertNotIn("listen 127.0.0.1:18443 proxy_protocol;",native)
        self.assertIn("proxy_set_header X-Real-IP $remote_addr;",native)
        dual=frp_frontend.render_web_ingress_candidate(plan,relay_bindings=bindings,
            native_socket_dir=directory,native_ipv6=True,**args)
        self.assertIn("listen [::1]:18443 ipv6only=on;",dual)
        self.assertIn("listen [::1]:18080 default_server ipv6only=on;",dual)
        self.assertIn("listen [::1]:18080;",dual)
        self.assertNotIn("listen [::]:",dual)
        self.assertNotIn("listen [::1]:",native)
        with self.assertRaisesRegex(ValueError,"IPv6 candidate"):
            frp_frontend.render_web_ingress_candidate(plan,relay_bindings=bindings,
                native_ipv6=True,**args)
        for invalid in ({"owner_id":"other"},{"generation":0},{"address":"0.0.0.0"},
                        {"port":18080},{"port":16002},{"proxy_name":"other"},{"selector_digest":"stale"}):
            bad=dict(bindings)
            bad[http["id"]]=dict(bad[http["id"]],**invalid)
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                frp_frontend.render_web_ingress_candidate(plan,relay_bindings=bad,**args)
        self.assertEqual(self.plane.current_revision(),rev)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)
        self.assertEqual(self.plane.conn.execute("SELECT SUM(enabled) FROM published_services").fetchone()[0],0)
        self.assertEqual(frp_frontend.service_sni_routes_from_db(self.tmp),{})
        # Existing canonical policy mapping must remain disabled pending
        # verified activation; a candidate render cannot grant access.
        from drlink_runtime_policy import build_proxy_map
        self.assertFalse(build_proxy_map(self.plane)[by_id[http["id"]]["proxy_name"]]["enabled"])
        cfg.write_text(json.dumps({"role":"server","public_ip":"control.example.com",
            "publication_domain":"web.example.com","bootstrap_hostname":"portal.web.example.com"}))
        with self.assertRaisesRegex(ValueError,"stale"):
            frp_frontend.assert_pending_web_ingress_plan_current(self.plane,plan)
        conflicted=frp_frontend.plan_pending_web_ingress(self.plane)
        route=next(r for r in conflicted["routes"] if r["id"]==http["id"])
        self.assertEqual(route["state"],"PENDING_INGRESS")
        self.assertIn("reserved authority",route["blockers"][0])
        # A blocked route is left out; the others need no more than their own.
        with self.assertRaisesRegex(ValueError,"match reviewed publications exactly"):
            frp_frontend.render_web_ingress_candidate(conflicted,relay_bindings=bindings,**args)
        rest={k:v for k,v in bindings.items() if k!=http["id"]}
        text=frp_frontend.render_web_ingress_candidate(conflicted,relay_bindings=rest,**args)
        self.assertNotIn(route["hostname"]+";",str(text))

    @unittest.skipUnless(sys.platform=="linux","Linux INET_DIAG contract")
    def test_managed_attempt_fence_serializes_reserve_and_cancel(self):
        import frp_mgmt_auth as mgmt
        import drlink_mgmt_sync as sync
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        config={"role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
                "deployment_mode":"single443","web_relay_port_start":18000,"web_relay_port_end":18009}
        Path(self.tmp,"etc/drlink/config.json").write_text(json.dumps(config))
        v24.set_service_object(self.plane,"web-origin",type="tcp",port=19080,application="http",oneshot=True)
        self.plane.reserve_pending_web_publication(OWNER_A,"portal",destination="this-host",
            service="web-origin",enabled=True)
        pem=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        identity={"mgmt_status":"enrolled","mgmt_alg":mgmt.MGMT_ALG,"mgmt_pubkey":pem,
                  "mgmt_fingerprint":mgmt.pubkey_fingerprint(pem),"mgmt_mac_key":"a"*64,
                  "mgmt_enrolled_at":"fixture"}
        registry={"clients":{OWNER_A:dict(identity)}}
        allocator=mock.Mock()
        allocator.registry_lock.side_effect=contextlib.nullcontext
        allocator.load_registry.return_value=registry
        auth=sync.MgmtAuthContext(OWNER_A,dict(identity),"fixture",1,allocator=allocator)
        verifier=sync.AllocatorMgmtVerifier(allocator)
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        epoch=plan["server_epoch"]
        pool=range(18000,18010)
        def body(seq,aid,**overrides):
            return dict({"protocol_version":2,"server_epoch":epoch,"plan_digest":plan["digest"],
                         "managed_attempt":{"attempt_id":aid*32,"sequence":seq}},**overrides)
        def cancel(request):
            result=frp_frontend.authenticated_web_relay_lease_action(self.plane,verifier,{},
                json.dumps(request).encode(),action="revoke")
            mac=result.pop("response_hmac")
            self.assertEqual(mac,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(result)))
            return result
        def reserve(request):
            return frp_frontend.reserve_authenticated_web_relay_lease(self.plane,verifier,{},
                json.dumps(request).encode(),plan=plan,private_ports=pool,shared_control=True)
        def release(lease):
            current=frp_frontend._web_relay_leases_locked(self.plane)[0][lease["lease_id"]]
            frp_frontend.release_retired_web_relay_lease(self.plane,allocator,current,supervisor_absence=lambda _:True)
        revision=self.plane.current_revision()
        with mock.patch.object(frp_frontend,"_managed_relay_selected",return_value=True), \
                mock.patch.object(frp_frontend,"_web_relay_port_unoccupied",return_value=True), \
                mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                mock.patch.object(sync,"_commit_auth_nonce"):
            # A durable TLS issuance receipt blocks review/admission without
            # consuming the managed sequence or allocating any private ports.
            receipt=drlink_mcp_tls._issuance_receipt_path(self.tmp)
            receipt.parent.mkdir(parents=True,exist_ok=True)
            receipt.write_text("{}")
            reply=frp_frontend.review_authenticated_web_relay_plan(self.plane,verifier,{},
                json.dumps({"protocol_version":3}).encode(),private_ports=pool,available=True)
            self.assertEqual(reply["state"],"NOT_READY")
            with self.assertRaisesRegex(ValueError,"TLS issuance"):
                reserve(body(1,"a"))
            self.assertFalse(frp_frontend.web_relay_leased_ports(self.plane))
            receipt.unlink()
            # Cancel before delayed reservation. No port or lease was granted.
            first=body(1,"a")
            self.assertFalse(cancel(first)["lease_retained"])
            with self.assertRaisesRegex(ValueError,"consumed or stale"):
                reserve(first)
            self.assertFalse(frp_frontend.web_relay_leased_ports(self.plane))
            self.assertFalse(cancel(first)["lease_retained"])
            # Reserve before cancel. Exact lease enters quarantine, never disappears at revoke.
            second=body(2,"b")
            lease,reply=reserve(second)
            self.assertEqual(reply["managed_attempt"],second["managed_attempt"])
            self.assertTrue(cancel(second)["lease_retained"])
            self.assertEqual(frp_frontend._web_relay_leases_locked(self.plane)[0][lease["lease_id"]]["phase"],"RETIRING")
            for bad in (first,body(2,"c"),body(3,"d"),body(2,"b",plan_digest="0"*64),
                        body(2,"b",server_epoch="other")):
                with self.assertRaises(ValueError):
                    cancel(bad)
            self.assertTrue(frp_frontend.web_relay_leased_ports(self.plane))
            release(lease)
            self.assertFalse(cancel(second)["lease_retained"])
            with self.assertRaisesRegex(ValueError,"consumed or stale"):
                reserve(second)
            # Single high-water record, next sequence only; no revision mutation.
            third=body(3,"d")
            lease,_=reserve(third)
            with self.assertRaises(ValueError):
                cancel(second)
            self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM system_meta WHERE key LIKE ?",
                (frp_frontend._MANAGED_RELAY_ATTEMPT_PREFIX+"%",)).fetchone()[0],1)
            self.assertEqual(self.plane.current_revision(),revision)
            cancel(third)
            release(lease)

    def test_certificate_successor_binds_all_durable_serving_leases(self,commit_fault=False,journal_fault=False,supervisor_apply=False,finalize_fault=False,operator_approval=False,revoke_after=False):
        import runpy
        import frp_mgmt_auth as mgmt
        import drlink_mgmt_sync as sync
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        from copy import deepcopy
        f=frp_frontend
        tls=drlink_mcp_tls
        root=Path(self.tmp)
        (root/'etc/drlink/config.json').write_text(json.dumps({
            'role':'server','public_ip':'control.example.com','publication_domain':'web.example.com',
            'deployment_mode':'single443','frp_control_public_port':443,
            'web_relay_port_start':18000,'web_relay_port_end':18015,
            'isolated_source_socket_dir':str(root/'sockets'),
            'isolated_source_worker':__import__('pwd').getpwuid(os.geteuid()).pw_name}))
        self.plane.reserve_pending_web_publication(OWNER_A,'portal',destination='this-host',
            service='http',enabled=True,public_scheme='https',tls_mode='server')
        self.plane.reserve_pending_web_publication(OWNER_B,'other',destination='this-host',
            service='http',enabled=True)
        material_class=runpy.run_path(str(ROOT/'tests/test-hsi-certificate-scope.py'))['ScopeTests']
        material_class.setUpClass()
        material=material_class()
        prior_certificate=None
        if operator_approval=='rollback':
            prior_certificate=tls._stage_remote_service_material(root,*material.material(('portal.web.example.com',)))
        policy=None
        if operator_approval=='acme':
            with mock.patch.object(f,'relay_installed_http_port',return_value=80):
                initial_acme=tls.review_remote_service_acme(self.plane,'portal.web.example.com',auto_renew=True)
            policy=tls._remote_acme_policy(initial_acme)
        first=tls._stage_remote_service_material(root,*material.material(('portal.web.example.com',)),renewal_policy=policy)
        plan=f.plan_pending_web_ingress(self.plane)
        clients={}
        keys={}
        for owner in (OWNER_A,OWNER_B):
            keys[owner]=ec.generate_private_key(ec.SECP256R1())
            pem=keys[owner].public_key().public_bytes(
                serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            clients[owner]={'mgmt_status':'enrolled','mgmt_alg':mgmt.MGMT_ALG,'mgmt_pubkey':pem,
                'mgmt_fingerprint':mgmt.pubkey_fingerprint(pem),'mgmt_mac_key':owner[0]*64,
                'mgmt_enrolled_at':'fixture'}
        allocator=mock.Mock()
        allocator.registry_lock.side_effect=contextlib.nullcontext
        allocator.load_registry.return_value={'clients':clients}
        verifier=sync.AllocatorMgmtVerifier(allocator)
        leases=[]
        for owner in (OWNER_A,OWNER_B):
            auth=sync.MgmtAuthContext(owner,dict(clients[owner]),'fixture',1,allocator=allocator)
            with mock.patch.object(f,'_web_relay_port_unoccupied',return_value=True), \
                    mock.patch.object(f,'_managed_relay_selected',return_value=True):
                lease,control=f._allocate_web_relay_lease(self.plane,auth,plan,
                    private_ports=range(18000,18016),lease_seconds=900,shared_control=True,
                    managed_attempt={'attempt_id':owner,'sequence':1},renewable=True)
            _,csr=f.new_web_relay_agent_csr(owner,lease['lease_id'])
            body={'protocol_version':1,'lease_id':lease['lease_id'],'server_epoch':lease['scope']['server_epoch'],
                'scope_digest':lease['scope']['digest'],'csr_pem':csr,'control_review_digest':control['digest']}
            with mock.patch.object(sync,'_authenticate_mgmt_api',return_value=auth), \
                    mock.patch.object(sync,'_commit_auth_nonce'):
                issued=f.issue_authenticated_web_relay_material(self.plane,verifier,{},json.dumps(body).encode(),shared_control=True)
            leases.append(f.claim_web_relay_runtime(self.plane,allocator,issued['lease']))
        candidate=tls._stage_remote_service_material(root,*material.material(('portal.web.example.com',)))
        self.assertEqual(candidate['state'],'PENDING_REPLACEMENT')
        self.plane.conn.execute('BEGIN')
        try:
            review=tls.review_retained_web_certificate_successor(self.plane,scope=first['scope_id'],
                revision=first['revision'],candidate_revision=candidate['revision'])
        finally:
            self.plane._rollback_open_transaction()
        bindings={rid:b for lease in leases for rid,b in f._web_relay_publication_bindings(lease).items()}
        controls=[lease['material_receipt']['control_review'] for lease in leases]
        def observe(**overrides):
            return f.review_web_certificate_lease_set(self.plane,allocator,review,
                **{'leases':leases,'relay_bindings':bindings,'control_reviews':controls,**overrides})
        before=f._web_relay_leases_locked(self.plane)
        revision=self.plane.current_revision()
        receipt=observe()
        self.assertEqual(receipt['state'],'NOT_ACTIVE')
        self.assertEqual(len(receipt['lease_digests']),2)
        self.assertEqual(len(review['affected_publications']),1)
        self.assertEqual(receipt['prior_plan_digest'],plan['digest'])
        self.assertNotEqual(receipt['successor_plan_digest'],plan['digest'])
        self.assertNotIn('PRIVATE KEY',json.dumps(receipt))
        self.assertEqual(receipt,observe(leases=list(reversed(leases)),control_reviews=list(reversed(controls))))
        with self.assertRaisesRegex(ValueError,'complete durable lease cohort'):
            observe(leases=leases[:1])
        with self.assertRaisesRegex(ValueError,'complete durable lease cohort'):
            observe(leases=leases+[leases[0]])
        with self.assertRaisesRegex(ValueError,'serving bindings or control reviews'):
            observe(control_reviews=controls[:1])
        altered=deepcopy(bindings)
        next(iter(altered.values()))['port']+=1
        with self.assertRaisesRegex(ValueError,'serving bindings or control reviews'):
            observe(relay_bindings=altered)
        # Actual enrolled P-256 request signature verification, with isolated
        # registry and nonce storage. Neither cross-owner consent nor a
        # reused signed request can authorize the candidate.
        import base64
        import time
        from cryptography.hazmat.primitives import hashes
        nonces=set()
        def verify(client,owner,headers,body,**kwargs):
            return mgmt.verify_signed_mgmt_request(client['mgmt_pubkey'],owner,headers,body,**kwargs)
        def consume(owner,nonce,now):
            if (owner,nonce) in nonces:
                return 'replayed request'
            nonces.add((owner,nonce))
        allocator.verify_mgmt_against_client.side_effect=verify
        allocator.commit_nonce.side_effect=consume
        # Real owned material/listeners and durable resource records. The
        # nginx reload/worker/route observations are isolated fixtures.
        import hashlib
        import socket
        import signal
        from drlink_frpc_supervisor import process_start
        directory=root/'sockets';directory.mkdir(mode=0o700)
        workspace=root/'workspace';workspace.mkdir(mode=0o700)
        path=root/'etc/drlink/frontend.conf'
        prior_raw=tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest(controls).encode()+b'\nprior'
        path.write_bytes(prior_raw)
        generation=object.__new__(tls.NativeRelayFrontendGeneration)
        generation.base=root.resolve();generation.path=path
        generation._initialize_generation_state(mock.Mock(spec=tls.NativeRelayRouteProof),2)
        generation._master_current=lambda:True
        generation._source_boundary_current=mock.Mock(return_value=True)
        generation.pidfd=42
        old_worker=(os.getpid(),process_start(os.getpid()))
        next_worker=(os.getpid()+1000000,'20')
        workers={old_worker};titles={old_worker:b'nginx: worker process',next_worker:b'nginx: worker process'}
        starts={old_worker[0]:old_worker[1],next_worker[0]:next_worker[1]}
        generation._workers=lambda:set(workers)
        generation._worker_title=lambda worker:titles.get(worker)
        render=mock.patch.object(tls,'_render_current_frontend_config',return_value=('fixture',443))
        render.start();self.addCleanup(render.stop)
        active=f.NativeWebIngressResources(self.plane,plan,workspace=workspace,relay_bindings=bindings,
            directory=directory,worker_uid=os.geteuid(),http_port=18480,
            prior_sha256=hashlib.sha256(prior_raw).hexdigest())
        active.provision(self.plane)
        self.addCleanup(lambda:[listener.close() for listener in active.listeners.values()])
        active_web=active.review(self.plane)
        raw,_=tls.render_reviewed_relay_generation(root,controls,active_web)
        digest=hashlib.sha256(raw).hexdigest()
        peer=active.prepare_peer(generation,digest)
        active_review=tls._web_frontend_review(active_web,controls)
        path.write_bytes(raw)
        old_tls=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.addCleanup(old_tls.close)
        old_tls_path=f.native_web_tls_socket_path(directory,socket_generation=active.socket_generation)
        old_tls.bind(old_tls_path);old_tls.listen(1)
        info=Path(old_tls_path).lstat()
        snapshot=tls._read_web_resource_record(root,active.transaction_id)
        prior_journal={'schema_version':3,'previous':base64.b64encode(prior_raw).decode(),
            'candidate':base64.b64encode(raw).decode(),'previous_sha256':active.prior_sha256,
            'candidate_sha256':digest,'previous_reviews':controls,'current_reviews':controls,
            'previous_web_review':None,'current_web_review':active_review,'retired_web_reviews':[],
            'resource_record':snapshot,'resource_phase':'ACTIVE','termination_identity':[info.st_dev,info.st_ino]}
        tls._store_private_relay_frontend_journal(root,prior_journal)
        generation.verified_generation=(digest,frozenset(workers))
        generation.verified_web_review=active_review;generation.verified_web_peer=peer
        active.transfer(peer)
        if operator_approval:
            from drlink_control_cli import dispatch
            if operator_approval=='acme':
                tls.resolve_remote_service_certificate_candidate(root,scope=first['scope_id'],revision=first['revision'],
                    candidate_revision=candidate['revision'],operation='discard')
                host='portal.web.example.com'
                live={'hostname':host,'boot_id':tls._native_boot_id(),'resource_digest':snapshot['digest'],
                    'frontend_sha256':digest,'plan_digest':plan['digest']}
                cert,key,chain=material.material((host,))
                mcp_before=tls._issuance_active_digests(root)
                def ca_fixture(*args,**kw):
                    self.assertTrue(kw['native_http01'])
                    self.assertEqual(kw['hostname'],host)
                    self.assertTrue(tls._issuance_receipt_path(root).is_file())
                    self.assertEqual(path.read_bytes(),raw)
                    self.assertEqual(tls.select_remote_service_certificate(root,host)['revision'],first['revision'])
                    tls._write_http01_challenge(root,'fixture-token','fixture-response',native_hostname=host)
                    return {'fullchain_pem':cert+chain,'key_pem':key}
                with mock.patch.object(f,'relay_installed_http_port',return_value=80), \
                        mock.patch.object(tls,'_review_native_http01_frontend',return_value=live), \
                        mock.patch.object(tls,'RENEWAL_DAYS_BEFORE_EXPIRY',100), \
                        mock.patch.object(tls,'preflight_hostname',return_value={'ok':True}), \
                        mock.patch.object(tls,'_probe_native_http01') as probe_http, \
                        mock.patch.object(tls,'issue_acme_certificate',side_effect=ca_fixture) as issue, \
                        mock.patch.object(tls,'prepare_acme_http01_frontend') as prepare, \
                        mock.patch.object(tls,'restore_acme_http01_frontend') as restore:
                    result=tls.renew_remote_service_acme_if_due(self.plane,reload=False)
                    self.assertEqual(result,{'renewed':0,'pending':1,'failed':0,'deferred':0,'attempted':1})
                    probe_http.assert_called_once_with(root,host)
                    issue.assert_called_once()
                    self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane,reload=False)['attempted'],0)
                    issue.assert_called_once()
                    prepare.assert_not_called();restore.assert_not_called()
                self.assertEqual(path.read_bytes(),raw)
                self.assertEqual(tls._read_private_relay_frontend_journal(root)['candidate'],raw)
                self.assertEqual(tls._issuance_active_digests(root),mcp_before)
                self.assertFalse(tls._issuance_receipt_path(root).exists())
                self.assertEqual(list(tls._native_web_challenges(root,host).iterdir()),[])
                self.assertEqual(tls.remote_service_certificate_status(root)[0]['revision'],first['revision'])
            else:
                if operator_approval=='rollback':
                    tls.resolve_remote_service_certificate_candidate(root,scope=first['scope_id'],revision=first['revision'],
                        candidate_revision=candidate['revision'],operation='discard')
                    cmd=['system','certificate','remote-service','rollback',first['scope_id'],first['revision']]
                else:
                    cmd=['system','certificate','remote-service','promote',first['scope_id'],first['revision'],candidate['revision']]
                with mock.patch('sys.stdin',io.StringIO('n\n')),contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(dispatch(cmd,plane=self.plane),1)
                self.assertNotIn('live_selection',tls.remote_service_certificate_status(root)[0].get('pending_replacement',{}))
                with mock.patch('sys.stdin',io.StringIO('y\n')),contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(dispatch(cmd,plane=self.plane),0)
                self.assertIn('Live rollback requested; NOT ACTIVE' if operator_approval=='rollback'
                              else 'Live selection requested; NOT ACTIVE',output.getvalue())
                self.assertNotIn('PRIVATE KEY',output.getvalue())
            candidate=tls.remote_service_certificate_status(root)[0]['pending_replacement']
            if operator_approval!='acme':
                scope=first['scope_id']
                record_path=tls._remote_service_store(root)/(scope+'.json')
                retained=record_path.read_bytes()
                with mock.patch('sys.stdin',io.StringIO('y\n')),contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(dispatch(cmd,plane=self.plane),0)
                self.assertEqual(record_path.read_bytes(),retained)
                self.assertEqual(tls.remote_service_certificate_status(root)[0]['pending_replacement'],candidate)
                new_material=material.material(('portal.web.example.com',))
                with self.assertRaisesRegex(tls.McpTlsError,'discard the pending live certificate selection'):
                    tls._stage_remote_service_material(root,*new_material)
                transition=dict(scope_id=scope,base_revision=first['revision'],
                    candidate_revision=candidate['revision'])
                with mock.patch.object(tls,'_read_private_relay_frontend_journal',
                        return_value={'schema_version':3,'resource_phase':'APPLYING','certificate_transition':transition}):
                    with self.assertRaisesRegex(tls.McpTlsError,'owns this candidate'):
                        tls.resolve_remote_service_certificate_candidate(root,scope=scope,revision=first['revision'],
                            candidate_revision=candidate['revision'],operation='discard')
                    with self.assertRaisesRegex(tls.McpTlsError,'owns this candidate'):
                        tls._stage_remote_service_material(root,*new_material)
                self.assertEqual(record_path.read_bytes(),retained)
            if operator_approval=='rollback':
                self.assertEqual(candidate['fingerprint_sha256'],prior_certificate['fingerprint_sha256'])
                self.assertNotEqual(candidate['revision'],prior_certificate['revision'])
            self.assertEqual(candidate['live_selection']['prior_sha256'],digest)
            self.assertEqual(candidate['live_selection']['resource_digest'],snapshot['digest'])
            self.assertEqual(f.plan_pending_web_ingress(self.plane),plan)
            with mock.patch.object(tls,'_native_boot_id',return_value='12345678-1234-1234-1234-123456789abc'):
                with self.assertRaisesRegex(ValueError,'previous boot'):
                    tls._live_certificate_selection_current(root,first['scope_id'],candidate)
            with mock.patch.object(time,'monotonic_ns',return_value=candidate['live_selection']['deadline_ns']):
                with self.assertRaisesRegex(ValueError,'expired'):
                    tls._live_certificate_selection_current(root,first['scope_id'],candidate)
            self.plane.conn.execute('BEGIN')
            try:
                review=tls.review_retained_web_certificate_successor(self.plane,scope=first['scope_id'],
                    revision=first['revision'],candidate_revision=candidate['revision'])
            finally:
                self.plane._rollback_open_transaction()
            self.assertEqual(review['live_selection'],candidate['live_selection'])
            receipt=observe()
        resources=f.NativeWebIngressResources(self.plane,review['successor'],workspace=workspace,
            relay_bindings=bindings,directory=directory,worker_uid=os.geteuid(),http_port=18480,
            prior_sha256=digest,predecessor=active,certificate_successor=review,
            certificate_lease_set_digest=receipt['digest'])
        resources.provision(self.plane)
        self.addCleanup(lambda:[listener.close() for listener in resources.listeners.values()])
        candidate_raw,_=tls.render_reviewed_relay_generation(root,controls,resources.review(self.plane))
        candidate_sha=hashlib.sha256(candidate_raw).hexdigest()
        successor_peer=resources.prepare_peer(generation,candidate_sha)
        current={'lease_set':receipt,'candidate_sha256':candidate_sha}
        def current_review():
            return {'lease_set':observe(),'candidate_sha256':candidate_sha}
        def signed(lease,owner=None,status=False,**overrides):
            owner=owner or lease['scope']['owner_id']
            body={'protocol_version':5,'lease_id':lease['lease_id'],
                'server_epoch':lease['scope']['server_epoch'],'scope_digest':lease['scope']['digest'],
                'certificate_review_digest':receipt['certificate_review_digest'],
                'lease_set_digest':receipt['digest'],'successor_plan_digest':receipt['successor_plan_digest'],
                'candidate_sha256':current['candidate_sha256'],**overrides}
            if status:
                body={k:body[k] for k in ('protocol_version','lease_id','server_epoch','scope_digest')}
            raw=json.dumps(body).encode()
            ts=int(time.time());nonce=mgmt.new_nonce()
            message=mgmt.signed_message(owner,raw,ts,nonce,
                op=mgmt.MGMT_OP_WEB_RELAY_STATUS if status else mgmt.MGMT_OP_WEB_RELAY_PROMOTE,
                method='POST',path='/v1/web-relay/status' if status else '/v1/web-relay/promote')
            if isinstance(message,str): message=message.encode()
            signature=base64.b64encode(keys[owner].sign(message,ec.ECDSA(hashes.SHA256()))).decode()
            headers={'X-Machine-Id':owner,'X-Timestamp':str(ts),'X-Mgmt-Nonce':nonce,
                'X-Mgmt-Signature':signature,'X-Mgmt-Auth':'1'}
            return headers,raw
        def consent(headers,raw):
            return f.authorize_web_certificate_successor(self.plane,verifier,headers,raw,
                review_current=current_review,owned_lease=lambda lid:next(l for l in leases if l['lease_id']==lid))
        def status_reply(lease,stage,owner=None):
            headers,raw=signed(lease,owner,status=True)
            result=f.observe_authenticated_web_certificate_successor(self.plane,verifier,headers,raw,
                observe=lambda owner_id,request:(lease,stage))
            mac=result.pop('response_hmac')
            self.assertEqual(mac,mgmt.hmac_hex(clients[lease['scope']['owner_id']]['mgmt_mac_key'],mgmt.canonical_json(result)))
            return result
        initial=status_reply(leases[0],current)
        self.assertEqual(initial['original_plan_digest'],plan['digest'])
        self.assertEqual(initial['effective_plan_digest'],plan['digest'])
        self.assertEqual(initial['candidate']['candidate_sha256'],candidate_sha)
        self.assertIsNone(initial['committed'])
        self.assertNotIn(leases[1]['lease_id'],json.dumps(initial))
        with self.assertRaisesRegex(ValueError,'serving scope changed'):
            status_reply(leases[0],current,OWNER_B)
        with self.assertRaisesRegex(ValueError,'lease cohort changed'):
            consent(*signed(leases[0],OWNER_B))
        with self.assertRaisesRegex(ValueError,'candidate changed'):
            consent(*signed(leases[0],candidate_sha256='8'*64))
        headers,raw=signed(leases[0])
        first_consent,reply=consent(headers,raw)
        mac=reply.pop('response_hmac')
        self.assertEqual(mac,mgmt.hmac_hex(clients[OWNER_A]['mgmt_mac_key'],mgmt.canonical_json(reply)))
        self.assertEqual(first_consent['state'],'AUTHORIZED_NOT_ACTIVE')
        with self.assertRaisesRegex(sync.MgmtAuthError,'replayed'):
            consent(headers,raw)
        consents={leases[0]['lease_id']:first_consent}
        with self.assertRaisesRegex(ValueError,'every serving owner'):
            f.assert_web_certificate_successor_consents(current,consents)
        second_consent,_=consent(*signed(leases[1]))
        consents[leases[1]['lease_id']]=second_consent
        self.assertEqual(f.assert_web_certificate_successor_consents(current,consents)['state'],'AUTHORIZED_NOT_ACTIVE')
        forged=deepcopy(consents)
        forged[leases[1]['lease_id']]['scope_digest']='0'*64
        item=forged[leases[1]['lease_id']]
        item['digest']=f._web_ingress_digest({k:v for k,v in item.items() if k!='digest'})
        with self.assertRaisesRegex(ValueError,'current generation'):
            f.assert_web_certificate_successor_consents(current,forged)
        with self.assertRaisesRegex(ValueError,'current generation'):
            f.assert_web_certificate_successor_consents({**current,'candidate_sha256':'8'*64},consents)
        self.assertEqual(f._web_relay_leases_locked(self.plane),before)
        self.assertEqual(self.plane.current_revision(),revision)
        self.assertEqual(f.plan_pending_web_ingress(self.plane),plan)
        retired={**leases[1],'phase':'RETIRING'}
        self.plane.operate('fixture-retire','Retire unrelated test lease',lambda:f._web_relay_store_lease(self.plane,retired))
        with self.assertRaisesRegex(ValueError,'complete durable lease cohort'):
            observe()
        with self.assertRaisesRegex(ValueError,'settled claimed serving leases'):
            observe(leases=[leases[0],retired])
        self.assertEqual(f._web_relay_leases_locked(self.plane)[0][retired['lease_id']],retired)
        self.assertEqual(tls.select_remote_service_certificate(root,'portal.web.example.com')['revision'],first['revision'])
        # Restore the deliberately retired test row for the positive/failed
        # commit cases. No installed state or external service is touched.
        self.plane.operate('fixture-restore','Restore isolated test lease',lambda:f._web_relay_store_lease(self.plane,leases[1]))
        transaction=f.NativeWebCertificateTransition(self.plane,allocator,generation=generation,
            resources=resources,predecessor=active,review=review,cohort=receipt,consents=consents,
            leases=leases,control_reviews=controls)
        with self.assertRaisesRegex(ValueError,'commit ownership unavailable'):
            transaction.commit_generation()
        with self.assertRaisesRegex(ValueError,'before authority commit'):
            resources.transfer(successor_peer)
        probe=tls.NativeWebRouteProof(generation,successor_peer,source_address='10.0.0.1',port=443)
        new_tls=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.addCleanup(new_tls.close)
        def reload(fd,sig):
            self.assertEqual(tls._read_private_relay_frontend_journal(root)['resource_phase'],'APPLYING')
            self.assertEqual(tls.select_remote_service_certificate(root,'portal.web.example.com')['revision'],first['revision'])
            titles[old_worker]=b'nginx: worker process is shutting down';workers.add(next_worker)
            new_tls.bind(f.native_web_tls_socket_path(directory,socket_generation=resources.socket_generation))
            new_tls.listen(1)
        def prove(expected,deadline=None):
            if generation.web_probe is not None:
                generation.verified_web_peer=generation.web_probe.peer
                generation.web_probe.used=True
                generation.web_probe=None
            return True
        generation._verify_route_behavior=prove
        original_store=f._web_relay_store_lease
        stores=[]
        def fail_second_store(plane,value):
            stores.append(value['lease_id'])
            if len(stores)==2:
                raise OSError('fixture interrupted second owner ledger write')
            return original_store(plane,value)
        owner=None
        scheduler=None
        if supervisor_apply:
            import threading
            plugin=runpy.run_path(str(ROOT/'server/frp-access-plugin.py'))
            supervisor=object.__new__(plugin['PrivateWebRelaySupervisor'])
            supervisor._plane=self.plane
            supervisor._allocator=allocator
            supervisor._lock=threading.RLock()
            supervisor._ingress=None
            supervisor._draining_ingress=None
            supervisor._direct_ingress={}
            supervisor._web_resources=active
            supervisor._lanes={l['lease_id']:{'lease':l,
                'source_bindings':f.NativeWebIngressSourceBindings(l['scope'],
                    authority_current=lambda:True,peer_current=lambda:True)} for l in leases}
            # Only FRPS child/control transport observations are fixture
            # boundaries; every serving authority is checked in actual SQLite.
            supervisor._authority_current=lambda lane:f.web_relay_lease_current(self.plane,allocator,lane['lease'])
            supervisor.shared_control_reviews=lambda **kw:[l['lease']['material_receipt']['control_review']
                for l in supervisor._lanes.values()]
            owner=object.__new__(plugin['SharedRelayFrontendOwner'])
            owner.supervisor=supervisor;owner.generation=generation;owner.reviews=controls
            owner.sha256=digest;owner.blocked=False;owner._web_predecessor=None;owner._retained_web_stages=[]
            owner._web_stage={'resources':active,'peer':peer}
            owner._web_successor={'resources':resources,'peer':successor_peer,'probe':probe,
                'prior_sha256':digest,'candidate_sha256':candidate_sha,'certificate_successor':review,
                'certificate_lease_set':receipt,'certificate_consents':consents}
            routes={r['publication_id']:{'lease_id':l['lease_id'],'route':r,'mode':'HTTP'}
                for l in leases for r in l['scope']['routes'].values()}
            scheduler=plugin['SharedRelayIngressScheduler'](supervisor,peer,routes,capacity=4)
            supervisor._ingress=scheduler
            def cleanup(owner=owner):
                owner.retire_ingress()
                for item in (scheduler,supervisor._ingress,supervisor._draining_ingress):
                    if item is not None and item._thread.ident is not None:
                        item._thread.join(5)
            self.addCleanup(cleanup)
            scheduler.start()
            self.assertTrue(scheduler.current())
        def apply():
            if supervisor_apply:
                if operator_approval:
                    self.assertEqual(owner.reconcile_live_certificate_selection(),'SCHEDULED')
                    return {'state':'SCHEDULED','config_sha256':owner.sha256,'predecessor':'DRAINING'}
                return owner.apply_staged_web_certificate_successor()
            return tls.transition_private_relay_frontend(root,expected_sha256=digest,
                previous_reviews=controls,current_reviews=controls,review_current=lambda:controls,
                reload_exact=generation.reload_exact,verify_exact=generation.verify_exact,
                reviewed_web_ingress=resources.review(self.plane),web_review_current=lambda:resources.review(self.plane),
                web_resources=resources,predecessor_resources=active,successor_probe=probe,
                fence_predecessor=lambda receipt:True,certificate_owner=transaction)
        with mock.patch('drlink_frpc_supervisor.process_start',side_effect=lambda pid:starts.get(pid,'')), \
                mock.patch.object(signal,'pidfd_send_signal',side_effect=reload), \
                mock.patch.object(tls,'_validate_frontend_candidate'):
            if journal_fault or finalize_fault:
                store=tls._store_private_relay_frontend_journal
                observed=[]
                finalize_writes=[]
                def fail_journal(base,record):
                    if 'certificate_commit' in record:
                        observed.append(f._web_relay_leases_locked(self.plane)[0])
                        if journal_fault:
                            raise OSError('fixture post-DB journal write failure')
                    return store(base,record)
                def fail_finalize(plane,value):
                    if value.get('certificate_authority',{}).get('state')=='COMMITTED':
                        finalize_writes.append(value['lease_id'])
                        if finalize_fault and len(finalize_writes)==2:
                            raise OSError('fixture interrupted second finalized owner')
                    return original_store(plane,value)
                with mock.patch.object(tls,'_store_private_relay_frontend_journal',side_effect=fail_journal), \
                        mock.patch.object(f,'_web_relay_store_lease',side_effect=fail_finalize):
                    with self.assertRaisesRegex(tls.McpTlsError,'paired quarantine required'):
                        apply()
                self.assertEqual(len(observed),1)
                self.assertEqual(len(finalize_writes),2 if finalize_fault else 0)
                values=observed[0]
                self.assertEqual(f._web_relay_leases_locked(self.plane)[0],values)
                self.assertEqual(set(values),{l['lease_id'] for l in leases})
                self.assertTrue(all(l['certificate_authority']['state']=='PREPARED' for l in values.values()))
                self.assertEqual(f.web_relay_leased_ports(self.plane),before[1])
                for value in values.values():
                    with self.assertRaisesRegex(ValueError,'awaits durable journal commit'):
                        f.web_relay_effective_plan_digest(value)
                self.assertFalse(any(f.web_relay_lease_current(self.plane,allocator,l) for l in values.values()),
                                 'DB-only certificate authority must never be current')
                failed=tls._read_private_relay_frontend_journal(root)
                self.assertEqual(failed['resource_phase'],'ACTIVE')
                self.assertEqual('certificate_commit' in failed,finalize_fault)
                self.assertIsNone(generation.verified_generation)
                self.assertFalse(resources.transferred)
                if supervisor_apply:
                    self.assertTrue(owner.blocked)
                    self.assertIs(supervisor._ingress,scheduler)
                    self.assertIs(supervisor._draining_ingress,scheduler)
                    self.assertFalse(scheduler.current())
                    self.assertEqual({lid:lane['lease'] for lid,lane in supervisor._lanes.items()},before[0])
                with self.assertRaisesRegex(ValueError,'before authority commit'):
                    resources.transfer(successor_peer)
                recovery=tls._plan_installed_reboot_web_retirement(failed['candidate'],b'clean',failed,failed['resource_record'])
                tls._store_private_relay_frontend_journal(root,recovery)
                self.assertEqual(tls._read_private_relay_frontend_journal(root)['resource_phase'],'RETIRING')
                recovered=f.recover_web_relay_leases(self.plane,allocator)
                self.assertEqual({l['lease_id']:l for l in recovered},{lid:{**l,'phase':'RETIRING'} for lid,l in values.items()})
                self.assertEqual(f.web_relay_leased_ports(self.plane),before[1])
                return
            if commit_fault:
                with mock.patch.object(f,'_web_relay_store_lease',side_effect=fail_second_store):
                    with self.assertRaisesRegex(tls.McpTlsError,'paired quarantine required'):
                        apply()
                self.assertEqual(len(stores),2)
                self.assertEqual(f._web_relay_leases_locked(self.plane),before)
                self.assertEqual(self.plane.current_revision(),revision)
                self.assertEqual(tls.select_remote_service_certificate(root,'portal.web.example.com')['revision'],candidate['revision'])
                failed=tls._read_private_relay_frontend_journal(root)
                self.assertEqual(failed['resource_phase'],'ACTIVE')
                self.assertNotIn('certificate_commit',failed)
                self.assertIsNone(generation.verified_generation)
                self.assertIsNone(transaction.committed_leases)
                self.assertFalse(resources.transferred)
                self.assertFalse(any(f.web_relay_lease_current(self.plane,allocator,l) for l in leases))
                with self.assertRaisesRegex(ValueError,'before authority commit'):
                    resources.transfer(successor_peer)
                # Real canonical cold retirement planning retains exact
                # certificate intent and both resource generations.
                recovery=tls._plan_installed_reboot_web_retirement(failed['candidate'],b'clean',failed,failed['resource_record'])
                tls._store_private_relay_frontend_journal(root,recovery)
                self.assertEqual(tls._read_private_relay_frontend_journal(root)['resource_phase'],'RETIRING')
                return
            result=apply()
            self.assertEqual(result['config_sha256'],candidate_sha)
            committed=tls._read_private_relay_frontend_journal(root)
            if supervisor_apply:
                self.assertEqual(result['state'],'SCHEDULED')
                self.assertEqual(result['predecessor'],'DRAINING')
                self.assertIs(supervisor._draining_ingress,scheduler)
                self.assertTrue(scheduler.draining())
                self.assertIs(supervisor._ingress.peer,successor_peer)
                self.assertTrue(supervisor._ingress.current())
                self.assertIsNone(owner._web_successor)
                self.assertFalse(owner.blocked)
                self.assertEqual(committed['certificate_commit'],resources.certificate_commit)
            else:
                self.assertEqual(committed['certificate_commit'],transaction.commit_receipt)
            self.assertEqual(f.plan_pending_web_ingress(self.plane),review['successor'])
            self.assertEqual(tls.select_remote_service_certificate(root,'portal.web.example.com')['revision'],candidate['revision'])
            if operator_approval=='rollback':
                self.assertIsNone(tls.remote_service_certificate_status(root)[0]['rollback_candidate'])
            if operator_approval=='acme':
                self.assertEqual(tls.remote_service_certificate_status(root)[0]['renewal_mode'],'AUTO_ACME')
                record=tls._read_remote_service_record(tls._remote_service_store(root)/(first['scope_id']+'.json'))
                self.assertEqual(record['acme_renewal'],policy)
            if operator_approval:
                self.assertNotIn('pending_replacement',tls.remote_service_certificate_status(root)[0])
                self.assertIsNone(owner.reconcile_live_certificate_selection())
            updated=({lid:lane['lease'] for lid,lane in supervisor._lanes.items()} if supervisor_apply
                     else transaction.committed_leases)
            self.assertEqual(set(updated),{lease['lease_id'] for lease in leases})
            for lease in leases:
                value=updated[lease['lease_id']]
                self.assertEqual(value['certificate_authority']['state'],'COMMITTED')
                self.assertEqual(value['scope'],lease['scope'])
                self.assertEqual({k:v for k,v in value.items() if k!='certificate_authority'},lease)
                self.assertEqual(f.web_relay_effective_plan_digest(value),review['successor']['digest'])
                self.assertTrue(f.web_relay_lease_current(self.plane,allocator,value))
                self.assertFalse(f.web_relay_lease_current(self.plane,allocator,lease))
                tampered=deepcopy(value);tampered['runtime_claim']['claim_id']='0'*32
                with self.assertRaisesRegex(ValueError,'committed certificate lease authority'):
                    f.web_relay_effective_plan_digest(tampered)
            if not supervisor_apply:
                resources.transfer(successor_peer)
            self.assertTrue(resources.transferred)
            self.assertEqual(resources.review(self.plane)['plan'],review['successor'])
            selected=status_reply(updated[leases[0]['lease_id']],None)
            self.assertEqual(selected['original_plan_digest'],plan['digest'])
            self.assertEqual(selected['effective_plan_digest'],review['successor']['digest'])
            self.assertEqual(selected['committed'],initial['candidate'])
            self.assertIsNone(selected['candidate'])
            self.assertEqual(self.plane.current_revision(),revision)
            if revoke_after:
                # A journaled native generation with only a PREPARED DB
                # authority cannot authorize even a challenge-only renewal.
                live={'hostname':'portal.web.example.com','boot_id':tls._native_boot_id(),
                      'resource_digest':committed['resource_record']['digest'],
                      'frontend_sha256':candidate_sha,'plan_digest':review['successor']['digest']}
                tls._assert_native_http01_lease_cohort(self.plane,live)
                one=next(iter(updated.values()))
                prepared=deepcopy(one)
                auth_record=prepared['certificate_authority']
                auth_record['state']='PREPARED'
                auth_record['digest']=f._web_ingress_digest({k:v for k,v in auth_record.items() if k!='digest'})
                self.plane.operate('fixture-prepared','Fixture incomplete finalized cohort',lambda:f._web_relay_store_lease(self.plane,prepared))
                with self.assertRaisesRegex(ValueError,'awaits durable journal commit'):
                    tls._assert_native_http01_lease_cohort(self.plane,live)
                self.plane.operate('fixture-restore','Fixture exact committed row',lambda:f._web_relay_store_lease(self.plane,one))
                journal_before=tls._read_private_relay_frontend_journal(root)
                ports_before=f.web_relay_leased_ports(self.plane)
                revoked=tls.change_remote_service_certificate(root,scope=first['scope_id'],
                    revision=candidate['revision'],operation='revoke')
                self.assertEqual(revoked['state'],'REVOKED')
                stored=(tls._remote_service_store(root)/(first['scope_id']+'.json')).read_bytes()
                self.assertNotIn(b'PRIVATE KEY',stored)
                self.assertNotIn(b'pending_replacement',stored)
                self.assertFalse(any(f.web_relay_lease_current(self.plane,allocator,l) for l in updated.values()))
                active_scheduler=supervisor._ingress
                # Only the FRPS child stop boundary is simulated: it has
                # not yet established absence. Real owner must fence both
                # schedulers and preserve every native receipt and port.
                with mock.patch.object(supervisor,'stop',return_value={'state':'DRAINING'}):
                    self.assertEqual(owner.reconcile_lifecycle()['state'],'DRAINING')
                self.assertTrue(owner.blocked)
                self.assertFalse(active_scheduler.current())
                self.assertFalse(scheduler.current())
                self.assertEqual(tls._read_private_relay_frontend_journal(root),journal_before)
                self.assertEqual(f.web_relay_leased_ports(self.plane),ports_before)
                recovery=tls._plan_installed_reboot_web_retirement(journal_before['candidate'],b'clean',
                    journal_before,journal_before['resource_record'])
                tls._store_private_relay_frontend_journal(root,recovery)
                self.assertEqual(tls._read_private_relay_frontend_journal(root)['resource_phase'],'RETIRING')
                retained=f.recover_web_relay_leases(self.plane,allocator)
                self.assertEqual({l['lease_id'] for l in retained},set(updated))
                self.assertTrue(all(l['phase']=='RETIRING' for l in retained))
                self.assertEqual(f.web_relay_leased_ports(self.plane),ports_before)
                return
            # Renew the original signed scope after certificate selection.
            # The separate authority is not a new credential or lease cap.
            old=updated[leases[0]['lease_id']]
            owner=old['scope']['owner_id']
            auth=sync.MgmtAuthContext(owner,dict(clients[owner]),'fixture',1,allocator=allocator)
            request={'protocol_version':1,'lease_id':old['lease_id'],'server_epoch':old['scope']['server_epoch'],
                'scope_digest':old['scope']['digest'],'expected_until':old['renew_until']}
            with mock.patch.object(f,'_managed_relay_selected',return_value=True), \
                    mock.patch.object(sync,'_authenticate_mgmt_api',return_value=auth), \
                    mock.patch.object(sync,'_commit_auth_nonce'), \
                    mock.patch('time.time',return_value=old['created_at']+600):
                renewed,_=f.renew_authenticated_web_relay_lease(self.plane,verifier,{},json.dumps(request).encode(),owned_lease=lambda _:old)
                self.assertEqual(renewed['certificate_authority'],old['certificate_authority'])
                self.assertGreater(renewed['renew_until'],old['renew_until'])
                self.assertEqual(renewed['scope'],old['scope'])
                self.assertTrue(f.web_relay_lease_current(self.plane,allocator,renewed))
                with mock.patch.object(f,'_web_relay_port_unoccupied',return_value=True):
                    next_lease,_=f._allocate_web_relay_lease(self.plane,auth,review['successor'],
                        private_ports=range(18000,18016),lease_seconds=900,shared_control=True,
                        managed_attempt={'attempt_id':'f'*32,'sequence':2},renewable=True,predecessor_lease=renewed)
                self.assertTrue(f._web_relay_same_replacement_scope(renewed,next_lease))
                self.assertEqual(next_lease['scope']['plan_digest'],review['successor']['digest'])
                self.assertNotIn('certificate_authority',next_lease)

    def test_certificate_successor_commit_uncertainty_fences_all_leases(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(commit_fault=True)

    def test_operator_confirmed_live_certificate_selection_supervisor(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(supervisor_apply=True,operator_approval=True)

    def test_operator_confirmed_live_certificate_rollback_supervisor(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(supervisor_apply=True,operator_approval='rollback')

    def test_live_auto_acme_retains_serving_scope_until_supervised_selection(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(supervisor_apply=True,operator_approval='acme')

    def test_local_certificate_revoke_fences_pair_until_verified_retirement(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(supervisor_apply=True,operator_approval=True,revoke_after=True)

    def test_certificate_successor_supervisor_schedules_only_finalized_cohort(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(supervisor_apply=True)

    def test_certificate_successor_post_db_journal_failure_fences_new_authority(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(journal_fault=True,supervisor_apply=True)

    def test_certificate_successor_finalize_failure_quarantines_entire_cohort(self):
        self.test_certificate_successor_binds_all_durable_serving_leases(finalize_fault=True)

    def test_managed_replacement_retains_exact_predecessor_and_distinct_ports(self):
        import frp_mgmt_auth as mgmt
        import drlink_mgmt_sync as sync
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        from copy import deepcopy
        f=frp_frontend
        config={"role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
                "deployment_mode":"single443","web_relay_port_start":18000,"web_relay_port_end":18009}
        Path(self.tmp,"etc/drlink/config.json").write_text(json.dumps(config))
        v24.set_service_object(self.plane,"web-origin",type="tcp",port=19080,application="http",oneshot=True)
        self.plane.reserve_pending_web_publication(OWNER_A,"portal",destination="this-host",
            service="web-origin",enabled=True)
        pem=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        identity={"mgmt_status":"enrolled","mgmt_alg":mgmt.MGMT_ALG,"mgmt_pubkey":pem,
                  "mgmt_fingerprint":mgmt.pubkey_fingerprint(pem),"mgmt_mac_key":"a"*64,
                  "mgmt_enrolled_at":"fixture"}
        allocator=mock.Mock()
        allocator.registry_lock.side_effect=contextlib.nullcontext
        allocator.load_registry.return_value={"clients":{OWNER_A:dict(identity)}}
        auth=sync.MgmtAuthContext(OWNER_A,dict(identity),"fixture",1,allocator=allocator)
        verifier=sync.AllocatorMgmtVerifier(allocator)
        plan=f.plan_pending_web_ingress(self.plane)
        epoch=plan["server_epoch"]
        pool=range(18000,18010)
        revision=self.plane.current_revision()
        def attempt(seq):
            return {"attempt_id":format(seq,"032x"),"sequence":seq}
        def request(seq):
            return {"protocol_version":3,"server_epoch":epoch,"plan_digest":plan["digest"],
                    "managed_attempt":attempt(seq)}
        def reserve(seq,prior=None):
            return f._allocate_web_relay_lease(self.plane,auth,plan,private_ports=pool,
                lease_seconds=900,shared_control=True,managed_attempt=attempt(seq),
                renewable=True,predecessor_lease=prior)
        def link(seq,prior):
            return {"predecessor_lease_id":prior["lease_id"],
                    "predecessor_scope_digest":prior["scope"]["digest"],
                    "predecessor_attempt":attempt(1),"attempt":attempt(seq)}
        def signed_reserve(seq,prior,owned=None,**overrides):
            raw=json.dumps({**request(seq),"protocol_version":4,
                            "replacement":link(seq,prior),**overrides}).encode()
            return f.reserve_authenticated_web_relay_lease(self.plane,verifier,{},raw,
                plan=plan,private_ports=pool,shared_control=True,
                owned_predecessor=owned)
        def signed_cancel(seq,prior,**overrides):
            raw=json.dumps({**request(seq),"protocol_version":3,
                            "replacement":link(seq,prior),**overrides}).encode()
            return f.authenticated_web_relay_lease_action(self.plane,verifier,{},raw,action="revoke")
        def records():
            return f._web_relay_leases_locked(self.plane)[0]
        def cancel(seq):
            reply=f.authenticated_web_relay_lease_action(self.plane,verifier,{},
                json.dumps({**request(seq),"protocol_version":2}).encode(),action="revoke")
            mac=reply.pop("response_hmac")
            self.assertEqual(mac,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(reply)))
            return reply
        def release(lease):
            return f.release_retired_web_relay_lease(self.plane,allocator,records()[lease["lease_id"]],
                supervisor_absence=lambda _:True)
        def retire(lease):
            return f.retire_web_relay_lease(self.plane,allocator,lease["lease_id"],
                expected_scope_digest=lease["scope"]["digest"])
        def material(lease,control):
            _,csr=f.new_web_relay_agent_csr(OWNER_A,lease["lease_id"])
            body={"protocol_version":1,"lease_id":lease["lease_id"],"server_epoch":epoch,
                  "scope_digest":lease["scope"]["digest"],"csr_pem":csr,
                  "control_review_digest":control.get("digest",control.get("review_digest"))}
            return f.issue_authenticated_web_relay_material(self.plane,verifier,{},
                json.dumps(body).encode(),shared_control=True)
        with mock.patch.object(f,"_managed_relay_selected",return_value=True), \
                mock.patch.object(f,"_web_relay_port_unoccupied",return_value=True), \
                mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                mock.patch.object(sync,"_commit_auth_nonce"):
            first,control=reserve(1)
            with self.assertRaisesRegex(ValueError,"claimed Web-only predecessor"):
                reserve(2,first)
            self.assertEqual(f._managed_relay_next(f._managed_relay_head(self.plane,OWNER_A,epoch)),2)
            prior=f.claim_web_relay_runtime(self.plane,allocator,material(first,control)["lease"])
            prior_ports=set(f._web_relay_lease_ports(prior))
            with self.assertRaises(ValueError):
                reserve(2,{**prior,"runtime_claim":{**prior["runtime_claim"],"claim_id":"0"*32}})
            with self.assertRaisesRegex(ValueError,"consumed or stale"):
                reserve(3,prior)
            with self.assertRaisesRegex(ValueError,"already holds"):
                reserve(2)
            # Signed request cannot choose a predecessor without native owner proof.
            with self.assertRaisesRegex(ValueError,"native ownership"):
                signed_reserve(2,prior)
            with self.assertRaisesRegex(ValueError,"native predecessor"):
                signed_reserve(2,prior,owned=lambda owner,link:None)
            with self.assertRaises(ValueError):
                signed_reserve(2,prior,owned=lambda owner,link:prior,
                    replacement={**link(2,prior),"predecessor_attempt":attempt(0)})
            # Cancellation before delayed delivery consumes only the successor.
            cancelled=signed_cancel(2,prior)
            self.assertFalse(cancelled["lease_retained"])
            self.assertIsNone(cancelled["lease_id"])
            self.assertEqual(records(),{prior["lease_id"]:prior})
            with self.assertRaisesRegex(ValueError,"consumed or stale"):
                signed_reserve(2,prior,owned=lambda owner,link:prior)
            owner_observed=[]
            def owned(owner,receipt):
                owner_observed.append((owner,receipt))
                return prior
            candidate,reply=signed_reserve(3,prior,owned=owned)
            endpoint=reply["control_endpoint"]
            self.assertEqual(owner_observed,[(OWNER_A,link(3,prior))])
            self.assertEqual(reply["replacement"],link(3,prior))
            mac=reply.pop("response_hmac")
            self.assertEqual(mac,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(reply)))
            self.assertEqual(records()[prior["lease_id"]],prior)
            candidate_ports=set(f._web_relay_lease_ports(candidate))
            self.assertFalse(prior_ports&candidate_ports)
            self.assertEqual(f.web_relay_leased_ports(self.plane),prior_ports|candidate_ports)
            self.assertNotEqual(endpoint["control_tls_name"],control["control_tls_name"])
            self.assertEqual(candidate["replacement"]["predecessor_lease_id"],prior["lease_id"])
            self.assertEqual(candidate["replacement"]["predecessor_attempt"],attempt(1))
            self.assertTrue(f.web_relay_lease_current(self.plane,allocator,prior))
            self.assertFalse(f.web_relay_lease_current(self.plane,allocator,candidate))
            with self.assertRaisesRegex(ValueError,"not current"):
                material(candidate,endpoint)
            with self.assertRaises(ValueError):
                f.claim_web_relay_runtime(self.plane,allocator,candidate)
            with self.assertRaises(ValueError):
                reserve(3,prior)
            with self.assertRaises(ValueError):
                cancel(1)
            review=f.review_authenticated_web_relay_plan(self.plane,verifier,{},
                b'{"protocol_version":3}',private_ports=pool,available=True)
            self.assertEqual(review["retained_lease"]["lease_id"],prior["lease_id"])
            self.assertEqual(review["managed_next_sequence"],4)
            # Renewal must not be lost merely because the candidate owns
            # the high-water attempt. It must still target the exact lane.
            renew_request={"protocol_version":1,"lease_id":prior["lease_id"],"server_epoch":epoch,
                "scope_digest":prior["scope"]["digest"],"expected_until":prior["renew_until"]}
            with mock.patch("time.time",return_value=prior["created_at"]+600):
                updated,_=f.renew_authenticated_web_relay_lease(self.plane,verifier,{},
                    json.dumps(renew_request).encode(),owned_lease=lambda _:prior)
            prior=updated
            self.assertGreater(prior["renew_until"],renew_request["expected_until"])
            with self.assertRaises(ValueError):
                signed_cancel(3,prior,replacement={**link(3,prior),"predecessor_scope_digest":"0"*64})
            self.assertEqual(signed_cancel(3,prior)["lease_id"],candidate["lease_id"])
            self.assertEqual(records()[prior["lease_id"]],prior)
            self.assertEqual(records()[candidate["lease_id"]]["phase"],"RETIRING")
            # Corrupted durable links, changed port-independent scope and
            # missing predecessor are rejected by the common ledger reader.
            current=records()[candidate["lease_id"]]
            for altered in ({**current,"replacement":{**current["replacement"],
                    "predecessor_scope_digest":"0"*64}},
                    {**current,"replacement":{**current["replacement"],
                    "attempt":attempt(9)}},
                    {**current,"scope":{**current["scope"],"plan_digest":"0"*64}}):
                self.plane.operate("fixture","Alter staged receipt",
                    lambda:f._web_relay_store_lease(self.plane,altered))
                with self.assertRaises(ValueError):
                    records()
                self.plane.operate("fixture","Restore staged receipt",
                    lambda:f._web_relay_store_lease(self.plane,current))
            release(candidate)
            self.assertEqual(f.web_relay_leased_ports(self.plane),prior_ports)
            self.assertFalse(signed_cancel(3,prior)["lease_retained"])
            with self.assertRaisesRegex(ValueError,"consumed or stale"):
                reserve(3,prior)
            third,_=reserve(4,prior)
            self.assertEqual(third["replacement"]["predecessor_attempt"],attempt(1))
            retire(prior)
            with self.assertRaisesRegex(ValueError,"replacement must retire"):
                release(prior)
            # Cold recovery denies both lanes, retaining every private port
            # until independently proven teardown. Candidate releases first.
            self.assertEqual(len(f.recover_web_relay_leases(self.plane,allocator)),2)
            self.assertTrue(all(r["phase"]=="RETIRING" for r in records().values()))
            self.assertTrue(f.web_relay_leased_ports(self.plane))
            release(third)
            self.assertEqual(f._managed_relay_head(self.plane,OWNER_A,epoch)["state"],"CANCELLED")
            release(prior)
            self.assertFalse(f.web_relay_leased_ports(self.plane))
            # Cancellation can fence a lost next request after the old
            # runtime has already been removed, but only at the exact head.
            with self.assertRaises(ValueError):
                signed_cancel(5,prior,replacement={**link(5,prior),
                    "predecessor_lease_id":"0"*32})
            self.assertFalse(signed_cancel(5,prior)["lease_retained"])
            fourth,_=reserve(6)
            self.assertNotIn("replacement",fourth)
            cancel(6)
            release(fourth)
            self.assertEqual(self.plane.current_revision(),revision)

    @unittest.skipUnless(sys.platform=="linux" and Path("/usr/local/bin/frps").is_file(),
                         "native stock FRPS fixture unavailable")
    def test_native_replacement_prepares_independent_children_without_public_grant(self):
        self._exercise_native_replacement(commit=False)

    @unittest.skipUnless(sys.platform=="linux" and Path("/usr/local/bin/frps").is_file(),
                         "native stock FRPS fixture unavailable")
    def test_native_replacement_ledger_commits_only_after_exact_active_proof(self):
        self._exercise_native_replacement(commit=True)

    @unittest.skipUnless(sys.platform=="linux" and Path("/usr/local/bin/frps").is_file(),
                         "native stock FRPS fixture unavailable")
    def test_native_promoted_anchor_releases_old_ports_and_allows_next_attempt(self):
        self._exercise_native_replacement(commit=True,anchor=True)

    def _exercise_native_replacement(self,*,commit,anchor=False):
        import importlib.util
        import secrets
        import time
        import frp_mgmt_auth as mgmt
        import drlink_mgmt_sync as sync
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        f=frp_frontend
        root=Path(self.tmp)
        for _ in range(64):
            start=25000+secrets.randbelow(10000)
            pool=range(start,start+10)
            if all(f._web_relay_port_unoccupied(port) for port in pool):
                break
        else:
            self.skipTest("isolated private port pool unavailable")
        config={"role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
                "deployment_mode":"single443","web_relay_port_start":start,"web_relay_port_end":start+9}
        path=root/"etc/drlink/config.json"
        path.write_text(json.dumps(config))
        self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="http",enabled=True)
        pem=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        identity={"mgmt_status":"enrolled","mgmt_alg":mgmt.MGMT_ALG,"mgmt_pubkey":pem,
                  "mgmt_fingerprint":mgmt.pubkey_fingerprint(pem),"mgmt_mac_key":"a"*64,
                  "mgmt_enrolled_at":"fixture"}
        allocator=mock.Mock()
        allocator.registry_lock.side_effect=contextlib.nullcontext
        allocator.load_registry.return_value={"clients":{OWNER_A:identity}}
        auth=sync.MgmtAuthContext(OWNER_A,identity,"fixture",1,allocator=allocator)
        verifier=sync.AllocatorMgmtVerifier(allocator)
        spec=importlib.util.spec_from_file_location("native_replacement_access",ROOT/"server/frp-access-plugin.py")
        plugin=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(plugin)
        workspace=root/"runtime"
        workspace.mkdir(mode=0o700)
        cache=plugin.PolicyCache(path)
        supervisor=plugin.PrivateWebRelaySupervisor(self.plane,allocator,cache,
            workspace=workspace,frps_binary="/usr/local/bin/frps")
        plan=f.plan_pending_web_ingress(self.plane)
        def reserve(seq,prior=None):
            return f._allocate_web_relay_lease(self.plane,auth,plan,private_ports=pool,
                lease_seconds=900,shared_control=True,managed_attempt={"attempt_id":format(seq,"032x"),"sequence":seq},
                renewable=True,predecessor_lease=prior)
        def issue(lease,review,prior=None):
            _,csr=f.new_web_relay_agent_csr(OWNER_A,lease["lease_id"])
            body={"protocol_version":1,"lease_id":lease["lease_id"],"server_epoch":plan["server_epoch"],
                  "scope_digest":lease["scope"]["digest"],"csr_pem":csr,"control_review_digest":review["digest"]}
            options={}
            if prior is not None:
                body.update(protocol_version=2,replacement=lease["replacement"])
                options["owned_predecessor"]=lambda owner,link:prior
            return f.issue_authenticated_web_relay_material(self.plane,verifier,{},
                json.dumps(body).encode(),shared_control=True,**options)
        try:
            with mock.patch.object(f,"_managed_relay_selected",return_value=True), \
                    mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                    mock.patch.object(sync,"_commit_auth_nonce"):
                first,review=reserve(1)
                original=issue(first,review)
                self.assertEqual(supervisor.start(original)["state"],"PRIVATE_READY")
                old=supervisor._lanes[first["lease_id"]]
                prior=old["lease"]
                candidate,control=reserve(2,prior)
                issued=issue(candidate,control,prior)
                signed=dict(issued["agent_response"])
                signature=signed.pop("response_hmac")
                self.assertEqual(signature,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(signed)))
                self.assertEqual(signed["protocol_version"],2)
                self.assertEqual(signed["replacement"],candidate["replacement"])
                self.assertEqual(signed["lease_id"],candidate["lease_id"])
                self.assertNotIn("private_key",signed)
                with self.assertRaisesRegex(ValueError,"preparation identity"):
                    supervisor.start(issued)
                with self.assertRaises(ValueError):
                    supervisor.start(issued,preparation_predecessor={**prior,"lease_id":"0"*32})
                self.assertEqual(supervisor.start(issued,preparation_predecessor=prior)["state"],"PRIVATE_READY")
                new=supervisor._lanes[candidate["lease_id"]]
                self.assertNotEqual(old["process"].pid,new["process"].pid)
                self.assertNotEqual(old["directory"].name,new["directory"].name)
                self.assertTrue(supervisor._authority_current(old))
                self.assertTrue(supervisor._control_authority_current(new))
                self.assertFalse(supervisor._authority_current(new))
                self.assertFalse(f.web_relay_lease_current(self.plane,allocator,new["lease"]))
                self.assertTrue(f.web_relay_preparation_current(self.plane,allocator,new["lease"]))
                self.assertEqual(supervisor.shared_control_reviews(),[review])
                self.assertEqual(supervisor.shared_control_reviews(preparation_lease_id=candidate["lease_id"]),
                                 [review,control])
                for lane in (old,new):
                    scope=lane["lease"]["scope"]
                    self.assertEqual(supervisor._inventory(lane),[])
                    self.assertTrue(supervisor._control_listener_current(lane))
                # A signed preparation status is distinct from public ingress.
                body={"protocol_version":3,"lease_id":candidate["lease_id"],
                      "server_epoch":candidate["scope"]["server_epoch"],
                      "scope_digest":candidate["scope"]["digest"],"replacement":candidate["replacement"]}
                def status(observe,request=body):
                    reply=f.authenticated_web_relay_lease_action(self.plane,verifier,{},
                        json.dumps(request).encode(),action="status",observe_preparation=observe)
                    sig=reply.pop("response_hmac")
                    self.assertEqual(sig,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(reply)))
                    self.assertFalse(reply["authority_current"])
                    self.assertEqual(reply["activation"],"NOT_ACTIVE")
                    self.assertEqual(reply["replacement"],candidate["replacement"])
                    return reply
                self.assertFalse(status(None)["preparation_current"])
                self.assertFalse(status(lambda *_:{"lease":prior,"ready":True})["preparation_current"])
                self.assertFalse(status(lambda *_:{"lease":new["lease"],"ready":"true"})["preparation_current"])
                waiting=status(lambda owner,request:{"lease":new["lease"],"ready":False})
                self.assertTrue(waiting["preparation_current"])
                self.assertEqual(waiting["preparation_state"],"UNVERIFIED")
                self.assertEqual(waiting["ready_routes"],[])
                ready=status(lambda *_:{"lease":new["lease"],"ready":True})
                self.assertEqual(ready["preparation_state"],"PREPARED")
                self.assertEqual(len(ready["ready_routes"]),1)
                with self.assertRaisesRegex(ValueError,"pair changed"):
                    status(None,{**body,"replacement":{**body["replacement"],"predecessor_scope_digest":"0"*64}})
                # Reserve a durable serving-promotion intent only after exact
                # candidate observation. The frontend/Scheduler commit is a
                # separate stage: an intent alone must not grant admission.
                from copy import deepcopy
                old_lease=old["lease"]
                new_lease=new["lease"]
                bindings={r["publication_id"]:{k:r[k] for k in (
                    "owner_id","generation","proxy_name","selector_digest")}
                    | {"address":"127.0.0.1","port":r["relay_port"]}
                    for r in old_lease["scope"]["routes"].values()}
                web={"plan":plan,"relay_bindings":bindings,"certificate_files":{},
                     "origin_trust_files":{},"http_port":18480,"ipv6":False,
                     "socket_generation":"1"*32}
                if plan["topology"].get("public_http") is True:
                    web.update(http_port=80,public_http=True)
                before=drlink_mcp_tls._web_frontend_review(web,[review,control])
                projected=f.project_web_relay_promotion_bindings(bindings,old_lease,new_lease)
                candidate_web={**web,"socket_generation":"5"*32,"relay_bindings":projected}
                after=drlink_mcp_tls._web_frontend_review(candidate_web,[review,control],
                    promotion_pair=(old_lease,new_lease))
                self.assertEqual({r["lease_id"] for r in after["routes"]},{new_lease["lease_id"]})
                self.assertEqual({r["lease_id"] for r in
                    drlink_mcp_tls._web_frontend_review(candidate_web,[review,control])["routes"]},
                    {old_lease["lease_id"]})
                self.assertEqual(web["relay_bindings"],bindings)
                for invalid in (bindings,{}):
                    with self.assertRaises(ValueError):
                        drlink_mcp_tls._web_frontend_review(
                            {**candidate_web,"relay_bindings":invalid},[review,control],
                            promotion_pair=(old_lease,new_lease))
                with self.assertRaises(ValueError):
                    drlink_mcp_tls._web_frontend_review(candidate_web,[review],
                        promotion_pair=(old_lease,new_lease))
                damaged_bindings=deepcopy(bindings)
                damaged_bindings[next(iter(damaged_bindings))]["port"]=22000
                with self.assertRaises(ValueError):
                    f.project_web_relay_promotion_bindings(damaged_bindings,old_lease,new_lease)
                # Candidate marker changes only the explicit serving review,
                # retaining the same signed paired Control review digest.
                with mock.patch.object(drlink_mcp_tls,"_render_current_frontend_config",
                        return_value=("fixture",443)):
                    raw,_=drlink_mcp_tls.render_reviewed_relay_generation(root,[review,control],
                        candidate_web,promotion_pair=(old_lease,new_lease))
                    self.assertEqual(drlink_mcp_tls._web_frontend_marker(raw),
                        drlink_mcp_tls._web_frontend_review_digest(after))
                    self.assertEqual(drlink_mcp_tls._relay_frontend_marker(raw),
                        drlink_mcp_tls._relay_frontend_review_digest([review,control]))
                options=dict(previous_web_review=before,current_web_review=after,
                    prior_sha256="3"*64,candidate_sha256="4"*64,
                    transaction_id="5"*32,observe_ready=lambda:deepcopy(new_lease))
                def prepare(**changes):
                    return f.record_web_relay_promotion_intent(self.plane,allocator,
                        old_lease,new_lease,**(options|changes))
                def ledger():
                    return f._web_relay_leases_locked(self.plane)[0]
                snapshot=ledger()
                revision=self.plane.current_revision()
                for changes in ({"observe_ready":lambda:old_lease},
                                {"observe_ready":lambda:None},
                                {"candidate_sha256":"3"*64},
                                {"transaction_id":"bad"},
                                {"transaction_id":"6"*32},
                                {"current_web_review":before}):
                    with self.assertRaises(ValueError):
                        prepare(**changes)
                    self.assertEqual(ledger(),snapshot)
                for field,value in (("hostname","other.example.com"),
                                    ("lease_id",old_lease["lease_id"]),
                                    ("relay_port",old_lease["scope"]["routes"][
                                        after["routes"][0]["proxy_name"]]["relay_port"]),
                                    ("selector_digest","f"*64)):
                    altered=deepcopy(after)
                    altered["routes"][0][field]=value
                    with self.assertRaises(ValueError):
                        prepare(current_web_review=altered)
                    self.assertEqual(ledger(),snapshot)
                # Unrelated owner routes and topology cannot change even
                # when a valid replacement route exists in the same review.
                multi_before=deepcopy(before)
                multi_after=deepcopy(after)
                other={**before["routes"][0],"publication_id":"other",
                    "owner_id":OWNER_B,"lease_id":"7"*32,"relay_port":21000,
                    "hostname":"other.example.com","proxy_name":"other"}
                for web_review in (multi_before,multi_after):
                    web_review["routes"]=sorted(web_review["routes"]+[deepcopy(other)],
                                                key=lambda r:r["publication_id"])
                self.assertEqual(len(drlink_mcp_tls._web_promotion_review_digests(
                    multi_before,multi_after,old_lease,new_lease)),2)
                multi_after["routes"][next(i for i,r in enumerate(multi_after["routes"])
                    if r["publication_id"]=="other")]["relay_port"]=21001
                with self.assertRaisesRegex(ValueError,"unrelated route"):
                    drlink_mcp_tls._web_promotion_review_digests(
                        multi_before,multi_after,old_lease,new_lease)
                # A write followed by failure must not leave a partial
                # promotion intent or change the predecessor.
                real_store=f._web_relay_store_lease
                def failed_store(plane,lease):
                    real_store(plane,lease)
                    raise OSError("simulated intent write failure")
                with mock.patch.object(f,"_web_relay_store_lease",side_effect=failed_store):
                    with self.assertRaisesRegex(OSError,"simulated intent write failure"):
                        prepare()
                self.assertEqual(ledger(),snapshot)
                promotion_request={**body,"protocol_version":4}
                def promotion_status(observe,*,promote=None,request=promotion_request):
                    reply=f.authenticated_web_relay_promotion(self.plane,verifier,{},
                        json.dumps(request).encode(),promote=promote,observe=observe)
                    sig=reply.pop("response_hmac")
                    self.assertEqual(sig,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(reply)))
                    self.assertEqual(reply["replacement"],candidate["replacement"])
                    self.assertEqual(reply["activation"],"NOT_ACTIVE")
                    return reply
                self.assertEqual(promotion_status(lambda *_:new_lease)["promotion_state"],"UNVERIFIED")
                admitted=mock.Mock(side_effect=lambda lease:self.assertEqual(lease,new_lease))
                with self.assertRaisesRegex(ValueError,"scope conflict"):
                    promotion_status(lambda *_:None,promote=admitted,
                        request={**promotion_request,"scope_digest":"0"*64})
                admitted.assert_not_called()
                self.assertEqual(promotion_status(lambda *_:new_lease,promote=admitted)["promotion_state"],"UNVERIFIED")
                admitted.assert_called_once_with(new_lease)
                updated=prepare()
                new["lease"]=updated
                with self.assertRaisesRegex(ValueError,"already consumed"):
                    promotion_status(lambda *_:None,promote=admitted)
                admitted.assert_called_once()
                receipt=updated["promotion_intent"]
                self.assertEqual(receipt["transaction_id"],"5"*32)
                self.assertEqual(receipt["candidate_sha256"],"4"*64)
                self.assertEqual(receipt["previous_web_digest"],
                    drlink_mcp_tls._web_frontend_review_digest(before))
                self.assertEqual(receipt["current_web_digest"],
                    drlink_mcp_tls._web_frontend_review_digest(after))
                with contextlib.closing(ControlPlane(self.tmp)) as reopened:
                    self.assertEqual(f._web_relay_leases_locked(reopened)[0][candidate["lease_id"]],updated)
                self.assertEqual(ledger()[prior["lease_id"]],old_lease)
                self.assertEqual(self.plane.current_revision(),revision)
                self.assertTrue(f.web_relay_lease_current(self.plane,allocator,old_lease))
                self.assertTrue(f.web_relay_preparation_current(self.plane,allocator,updated))
                self.assertFalse(f.web_relay_lease_current(self.plane,allocator,updated))
                with self.assertRaises(ValueError):
                    f.record_web_relay_promotion_intent(self.plane,allocator,
                        old_lease,updated,**(options|{"observe_ready":lambda:updated}))
                # Corrupt intent must fail closed, not change serving selection.
                for field,value in (("candidate_claim_id","0"*32),
                                    ("predecessor_claim_id","0"*32),
                                    ("candidate_sha256","3"*64)):
                    damaged=deepcopy(updated)
                    damaged["promotion_intent"][field]=value
                    self.plane.operate("fixture","Alter promotion intent",
                        lambda:f._web_relay_store_lease(self.plane,damaged))
                    with self.assertRaises(ValueError):
                        ledger()
                    self.plane.operate("fixture","Restore promotion intent",
                        lambda:f._web_relay_store_lease(self.plane,updated))
                # Candidate has no public policy grant even when claimed.
                self.plane.conn.execute("BEGIN")
                try:
                    with self.assertRaisesRegex(ValueError,"not current"):
                        f.assert_current_public_web_admission(self.plane,
                            next(iter(new["lease"]["scope"]["routes"].values())),new["lease"])
                finally:
                    self.plane.conn.execute("ROLLBACK")
                with self.assertRaisesRegex(ValueError,"already issued"):
                    issue(candidate,control,prior)
                if commit:
                    from types import SimpleNamespace
                    tls=drlink_mcp_tls
                    generation=object.__new__(tls.NativeRelayFrontendGeneration)
                    generation.base=root
                    generation.path=root/"etc/drlink/frontend.conf"
                    generation.path.write_bytes(b"fixture proved candidate bytes")
                    generation.reload_pending=False
                    generation._master_current=lambda:True
                    generation._admission_workers=lambda:{(222,"20")}
                    generation.verified_generation=("4"*64,frozenset({(222,"20")}))
                    generation.verified_web_review=after
                    peer=SimpleNamespace(generation=generation,digest="4"*64,current=lambda:True)
                    generation.verified_web_peer=peer
                    journal={"schema_version":3,"resource_phase":"APPLYING",
                        "promotion_intent":receipt,"promotion_controls":[review,control],
                        "previous_reviews":[review,control],"current_reviews":[review,control],
                        "previous_web_review":before,"current_web_review":after,
                        "previous_sha256":"3"*64,"candidate_sha256":"4"*64,
                        "candidate":generation.path.read_bytes(),
                        "web_predecessor":{"review":before},
                        "resource_record":{"transaction_id":"5"*32,
                            "prior_sha256":"3"*64,"candidate_sha256":"4"*64},
                        "worker_predecessor":{"workers":[[111,"10"]]}}
                    def promote():
                        return f.commit_web_relay_promotion(self.plane,allocator,
                            old_lease,updated,generation=generation,peer=peer)
                    snapshot=ledger()
                    with mock.patch.object(tls,"_read_private_relay_frontend_journal",
                                           side_effect=lambda *_:deepcopy(journal)):
                        with self.assertRaisesRegex(ValueError,"proof unavailable"):
                            promote()
                        journal["resource_phase"]="ACTIVE"
                        generation.verified_generation=None
                        with self.assertRaisesRegex(ValueError,"proof unavailable"):
                            promote()
                        generation.verified_generation=("4"*64,frozenset({(222,"20")}))
                        journal["worker_predecessor"]["workers"]=[[222,"20"]]
                        with self.assertRaisesRegex(ValueError,"cohort changed"):
                            promote()
                        journal["worker_predecessor"]["workers"]=[[111,"10"]]
                        with mock.patch.object(f,"_web_relay_store_lease",side_effect=failed_store):
                            with self.assertRaisesRegex(OSError,"simulated intent write failure"):
                                promote()
                        self.assertEqual(ledger(),snapshot)
                        committed=promote()
                        with self.assertRaisesRegex(ValueError,"pair changed"):
                            promote()
                    self.assertEqual(committed["promotion_intent"],receipt)
                    self.assertEqual(committed["promotion_commit"]["workers"],[[222,"20"]])
                    self.assertEqual(committed["promotion_commit"]["intent_digest"],
                        f._web_ingress_digest(receipt))
                    self.assertEqual(ledger()[old_lease["lease_id"]],old_lease)
                    self.assertEqual(f._web_relay_role(ledger(),old_lease),"DRAINING")
                    self.assertEqual(f._web_relay_role(ledger(),committed),"SERVING")
                    self.assertEqual(promotion_status(lambda *_:None)["promotion_state"],"UNVERIFIED")
                    self.assertEqual(promotion_status(lambda *_:old_lease)["promotion_state"],"UNVERIFIED")
                    signed_selection=promotion_status(lambda *_:committed)
                    self.assertEqual(signed_selection["promotion_state"],"SERVING")
                    self.assertEqual(signed_selection["selection_digest"],
                        f._web_ingress_digest(f.web_relay_committed_control_projection(ledger(),committed)))
                    with self.assertRaisesRegex(ValueError,"already consumed"):
                        promotion_status(lambda *_:committed,promote=admitted)
                    admitted.assert_called_once()
                    self.assertFalse(f.web_relay_lease_current(self.plane,allocator,old_lease))
                    self.assertTrue(f.web_relay_draining_current(self.plane,allocator,old_lease))
                    self.assertFalse(f.web_relay_preparation_current(self.plane,allocator,committed))
                    self.assertTrue(f.web_relay_lease_current(self.plane,allocator,committed))
                    self.assertFalse(f.web_relay_draining_current(self.plane,allocator,committed))
                    self.assertEqual(f._web_relay_retained_owner(ledger(),OWNER_A),committed)
                    self.assertEqual(self.plane.current_revision(),revision)
                    self.plane.conn.execute("BEGIN")
                    try:
                        with self.assertRaisesRegex(ValueError,"not current"):
                            f.assert_current_public_web_admission(self.plane,
                                next(iter(old_lease["scope"]["routes"].values())),old_lease)
                        # Actual installed public policy is not available in
                        # this fixture; use existing plan condition explicitly.
                        if plan["topology"].get("public_http") is True:
                            self.assertTrue(f.assert_current_public_web_admission(self.plane,
                                next(iter(committed["scope"]["routes"].values())),committed))
                    finally:
                        self.plane.conn.execute("ROLLBACK")
                    with contextlib.closing(ControlPlane(self.tmp)) as reopened:
                        self.assertEqual(f._web_relay_leases_locked(reopened)[0][committed["lease_id"]],committed)
                    corrupted=deepcopy(committed)
                    corrupted["promotion_commit"]["intent_digest"]="0"*64
                    self.plane.operate("fixture","Corrupt promotion commit",
                        lambda:f._web_relay_store_lease(self.plane,corrupted))
                    with self.assertRaisesRegex(ValueError,"promotion commit"):
                        ledger()
                    self.plane.operate("fixture","Restore promotion commit",
                        lambda:f._web_relay_store_lease(self.plane,committed))
                    if anchor:
                        # Committed selection must exist before old SNI/child
                        # retirement and remain identical after settlement.
                        selected=f.web_relay_committed_control_projection(ledger(),committed)
                        self.assertNotIn("promotion_anchor",selected)
                        self.assertEqual(f.web_relay_serving_control_reviews([control],
                            serving_anchors=[selected]),{OWNER_A:control})
                        self.assertTrue(f.web_relay_committed_removal_reviews([review,control],[control],
                            current_anchors=[selected],selection=selected))
                        for wrong in ([review],[review,control],[]):
                            self.assertFalse(f.web_relay_committed_removal_reviews([review,control],wrong,
                                current_anchors=[selected],selection=selected))
                        for key in ("promotion_commit","predecessor_material","material_receipt"):
                            damaged=deepcopy(selected)
                            damaged.pop(key)
                            self.assertFalse(f.web_relay_committed_removal_reviews([review,control],[control],
                                current_anchors=[damaged],selection=damaged))
                        damaged=deepcopy(selected)
                        damaged["predecessor_material"]["csr_sha256"]="f"*64
                        self.assertFalse(f.web_relay_committed_removal_reviews([review,control],[control],
                            current_anchors=[damaged],selection=damaged))
                        with self.assertRaises(ValueError):
                            f.web_relay_committed_control_projection(ledger(),old_lease)
                        with self.assertRaises(ValueError):
                            f.web_relay_committed_control_projection(ledger(),updated)
                        old["draining_only"]=True
                        new["lease"]=committed
                        new["preparation_only"]=False
                        deadline=time.monotonic()+5
                        while supervisor.stop(old_lease["lease_id"])["state"]=="DRAINING" and time.monotonic()<deadline:
                            time.sleep(.01)
                        self.assertIsNotNone(old["process"].poll())
                        self.assertIsNone(new["process"].poll())
                        retired=supervisor.persist_local_retirement(old["lease"])
                        self.assertTrue(supervisor._local_retirement_complete(retired))
                        snapshot=ledger()
                        def release(proof):
                            return f.release_promoted_web_relay_predecessor(self.plane,allocator,
                                retired,committed,supervisor_absence=proof)
                        def absent(prior,current):
                            return (prior==retired and current==committed
                                    and supervisor._local_retirement_complete(prior))
                        # Native frontend negative proof is simulated in this
                        # ledger fixture; actual child and free-port proof is not.
                        with self.assertRaisesRegex(ValueError,"replacement must retire"):
                            f.release_retired_web_relay_lease(self.plane,allocator,retired,
                                supervisor_absence=lambda _:True)
                        with self.assertRaisesRegex(ValueError,"teardown is not confirmed"):
                            release(lambda *_:False)
                        with mock.patch.object(f,"_web_relay_port_unoccupied",return_value=False):
                            with self.assertRaisesRegex(ValueError,"ports remain occupied"):
                                release(absent)
                        with mock.patch.object(f,"_web_relay_store_lease",side_effect=failed_store):
                            with self.assertRaisesRegex(OSError,"simulated intent write failure"):
                                release(absent)
                        self.assertEqual(ledger(),snapshot)
                        retained=release(absent)
                        self.assertEqual(f.web_relay_committed_control_projection(ledger(),retained),selected)
                        settled=promotion_status(lambda *_:retained)
                        self.assertEqual(settled["promotion_state"],"SETTLED")
                        self.assertEqual(settled["selection_digest"],signed_selection["selection_digest"])
                        self.assertEqual(settled["ready_routes"],signed_selection["ready_routes"])
                        # A read-only serving check racing the anchor commit
                        # cannot drop the still-identical admitted connection.
                        # Exact mutation CAS intentionally remains strict.
                        self.assertFalse(f._web_relay_runtime_same(retained,committed))
                        self.assertTrue(f.web_relay_lease_current(self.plane,allocator,committed))
                        self.assertFalse(f.web_relay_lease_current(self.plane,allocator,old_lease))
                        self.assertFalse(f.web_relay_lease_current(self.plane,allocator,
                            {**committed,"promotion_commit":{**committed["promotion_commit"],"workers":[[333,"30"]]}}))
                        self.assertFalse(f.web_relay_preparation_current(self.plane,allocator,committed))
                        self.assertEqual(retained["replacement"],committed["replacement"])
                        self.assertEqual(retained["material_receipt"],committed["material_receipt"])
                        self.assertEqual(retained["promotion_intent"],receipt)
                        self.assertEqual(retained["promotion_commit"],committed["promotion_commit"])
                        self.assertEqual(retained["promotion_anchor"]["predecessor_material"],
                                         old_lease["material_receipt"])
                        self.assertEqual(ledger(),{retained["lease_id"]:retained})
                        self.assertEqual(f.web_relay_leased_ports(self.plane),
                                         set(f._web_relay_lease_ports(retained)))
                        del supervisor._lanes[retired["lease_id"]]
                        new["lease"]=retained
                        self.assertTrue(supervisor._authority_current(new))
                        self.assertIsNone(new["process"].poll())
                        with contextlib.closing(ControlPlane(self.tmp)) as reopened:
                            self.assertEqual(f._web_relay_leases_locked(reopened)[0],ledger())
                        # Anchor cannot be removed or altered even if the
                        # outer digest is recalculated.
                        for corrupted in ({k:v for k,v in retained.items() if k!="promotion_anchor"},
                                          deepcopy(retained)):
                            if "promotion_anchor" in corrupted:
                                evidence=corrupted["promotion_anchor"]
                                evidence["predecessor_material"]["csr_sha256"]="0"*64
                                evidence["digest"]=f._web_ingress_digest({k:v for k,v in evidence.items() if k!="digest"})
                            self.plane.operate("fixture","Alter anchor",
                                lambda:f._web_relay_store_lease(self.plane,corrupted))
                            with self.assertRaises(ValueError):
                                ledger()
                            self.plane.operate("fixture","Restore anchor",
                                lambda:f._web_relay_store_lease(self.plane,retained))
                        # The immutable signed control review still carries
                        # its historical replacement link. Only the exact
                        # settled proof may make that singleton selectable.
                        projection=f.web_relay_serving_anchor_projection(retained)
                        anchors=[projection]
                        with self.assertRaises(ValueError):
                            f.web_relay_serving_control_reviews([control])
                        self.assertEqual(f.web_relay_serving_control_reviews([control],
                            serving_anchors=anchors),{OWNER_A:control})
                        self.assertEqual(f.validate_web_relay_control_routes([control],
                            public_host=control["control_host"],frontend_port=control["control_port"],
                            serving_anchors=anchors),{control["control_tls_name"]:control["private_port"]})
                        with self.assertRaises(ValueError):
                            f.web_relay_serving_control_reviews([review,control],serving_anchors=anchors)
                        for key in ("promotion_intent","promotion_commit","promotion_anchor","material_receipt"):
                            damaged=deepcopy(projection)
                            damaged.pop(key)
                            with self.assertRaises(ValueError):
                                f.web_relay_serving_control_reviews([control],serving_anchors=[damaged])
                        damaged=deepcopy(projection)
                        damaged["promotion_anchor"]["predecessor_material"]["csr_sha256"]="0"*64
                        damaged["promotion_anchor"]["digest"]=f._web_ingress_digest({
                            k:v for k,v in damaged["promotion_anchor"].items() if k!="digest"})
                        with self.assertRaises(ValueError):
                            f.web_relay_serving_control_reviews([control],serving_anchors=[damaged])
                        reviewed=tls._web_frontend_review(candidate_web,[control],serving_anchors=anchors)
                        self.assertEqual(reviewed,after)
                        with mock.patch.object(tls,"_render_current_frontend_config",
                                return_value=("settled fixture",443)) as render:
                            raw,_=tls.render_reviewed_relay_generation(root,[control],candidate_web,
                                serving_anchors=anchors)
                            self.assertEqual(tls._web_frontend_marker(raw),
                                tls._web_frontend_review_digest(after))
                            self.assertEqual(render.call_args.kwargs["relay_serving_anchors"],anchors)
                        third,third_control=reserve(3,retained)
                        self.assertEqual(f.web_relay_committed_control_projection(ledger(),retained),selected)
                        self.assertEqual(f.web_relay_serving_control_reviews([control,third_control],
                            serving_anchors=[selected]),{OWNER_A:control})
                        self.assertEqual(f.web_relay_serving_control_reviews([control,third_control],
                            serving_anchors=anchors),{OWNER_A:control})
                        self.assertTrue(f.web_relay_control_successor_reviews([control],[control,third_control],
                            serving_anchors=anchors))
                        self.assertTrue(f.web_relay_control_successor_reviews([control,third_control],[control],
                            serving_anchors=anchors))
                        self.assertFalse(f.web_relay_control_successor_reviews([control,third_control],[third_control],
                            serving_anchors=anchors))
                        with self.assertRaises(ValueError):
                            f.web_relay_serving_control_reviews([control,third_control])
                        changed=deepcopy(third_control)
                        changed["replacement"]["predecessor_attempt"]=projection["replacement"]["predecessor_attempt"]
                        with self.assertRaises(ValueError):
                            f.web_relay_serving_control_reviews([control,changed],serving_anchors=anchors)
                        self.assertEqual(third["replacement"]["predecessor_attempt"],
                                         retained["replacement"]["attempt"])
                        self.assertEqual(ledger()[retained["lease_id"]],retained)
                        self.assertTrue(f.web_relay_lease_current(self.plane,allocator,retained))
                        self.assertTrue(f.web_relay_preparation_current(self.plane,allocator,third))
                        third_issued=issue(third,third_control,retained)
                        self.assertEqual(supervisor.start(third_issued,preparation_predecessor=retained)["state"],
                                         "PRIVATE_READY")
                        third_lane=supervisor._lanes[third["lease_id"]]
                        self.assertIsNone(third_lane["process"].poll())
                        self.assertFalse(supervisor._authority_current(third_lane))
                        while supervisor.stop(third["lease_id"])["state"]=="DRAINING" and time.monotonic()<deadline:
                            time.sleep(.01)
                        third_retired=supervisor.persist_local_retirement(third_lane["lease"])
                        f.release_retired_web_relay_lease(self.plane,allocator,third_retired,
                            supervisor_absence=supervisor._local_retirement_complete)
                        del supervisor._lanes[third["lease_id"]]
                        self.assertEqual(ledger(),{retained["lease_id"]:retained})
                        fourth,_=reserve(4,retained)
                        self.assertEqual(fourth["replacement"]["predecessor_attempt"],
                                         retained["replacement"]["attempt"])
                        self.assertEqual(f._managed_relay_head(self.plane,OWNER_A,plan["server_epoch"])["attempt"]["sequence"],4)
                        recovered=f.recover_web_relay_leases(self.plane,allocator)
                        self.assertEqual(len(recovered),2)
                        self.assertFalse(f.web_relay_lease_current(self.plane,allocator,retained))
                        self.assertTrue(all(r["phase"]=="RETIRING" for r in recovered))
                        f.release_retired_web_relay_lease(self.plane,allocator,ledger()[fourth["lease_id"]],
                            supervisor_absence=lambda _:True)
                        self.assertEqual(ledger()[retained["lease_id"]]["phase"],"RETIRING")
                        self.assertEqual(self.plane.current_revision(),revision)
                        return
                    # Cold recovery must quarantine BOTH leases, not replay
                    # the durable commit or restore old admission.
                    retired=f.recover_web_relay_leases(self.plane,allocator)
                    self.assertEqual({r["lease_id"] for r in retired},
                        {old_lease["lease_id"],committed["lease_id"]})
                    self.assertTrue(all(r["phase"]=="RETIRING" for r in retired))
                    self.assertFalse(f.web_relay_lease_current(self.plane,allocator,committed))
                    self.assertFalse(f.web_relay_draining_current(self.plane,allocator,old_lease))
                    self.assertEqual(f.web_relay_leased_ports(self.plane),
                        set(f._web_relay_lease_ports(old_lease)+f._web_relay_lease_ports(committed)))
                    return
                # Revoke only candidate; existing FRPS child remains live.
                f.retire_web_relay_lease(self.plane,allocator,candidate["lease_id"],
                    expected_scope_digest=candidate["scope"]["digest"])
                self.assertFalse(supervisor._control_authority_current(new))
                self.assertTrue(supervisor._authority_current(old))
                deadline=time.monotonic()+5
                while supervisor.stop(candidate["lease_id"])["state"]=="DRAINING" and time.monotonic()<deadline:
                    time.sleep(.01)
                self.assertIsNotNone(new["process"].poll())
                self.assertIsNone(old["process"].poll())
                self.assertTrue(supervisor._authority_current(old))
                self.assertEqual(supervisor.shared_control_reviews(),[review])
                self.assertTrue(set(f._web_relay_lease_ports(candidate))<=f.web_relay_leased_ports(self.plane))
                # Actual stopped runtime/port proof; simulate only the
                # still-current frontend/SNI absence receipt. A candidate
                # referenced by the current or prior config must be retained.
                owner=object.__new__(plugin.SharedRelayFrontendOwner)
                owner.supervisor=supervisor
                owner.blocked=False
                owner._web_stage={"owned":True}
                owner.reviews=[review]
                config_path=root/"etc/drlink/frontend.conf"
                config_path.write_bytes(b"fixture current generation")
                owner.generation=mock.Mock(base=root,path=config_path,
                    verified_generation=("a"*64,frozenset({(123,"1")})))
                supervisor._ingress=mock.Mock()
                supervisor._ingress.current.return_value=True
                supervisor._ingress.owns_lease.side_effect=lambda lid:lid==prior["lease_id"]
                record={"resource_phase":"ACTIVE","candidate":config_path.read_bytes(),
                    "candidate_sha256":"a"*64,"current_reviews":[review],
                    "previous_reviews":[review,control]}
                with mock.patch.object(drlink_mcp_tls,"_read_private_relay_frontend_journal",
                                       return_value=record):
                    self.assertEqual(owner._release_unpublished_web_replacements(),0)
                    self.assertIn(candidate["lease_id"],supervisor._lanes)
                    record["previous_reviews"]=[review]
                    with mock.patch.dict(new,{"preparation_only":False}), \
                         mock.patch.object(f,"retire_web_relay_lease",wraps=f.retire_web_relay_lease) as retire:
                        self.assertEqual(owner._release_unpublished_web_replacements(),0)
                        retire.assert_not_called()
                    fresh=ledger()[candidate["lease_id"]]
                    wrong={**fresh,"phase":"RESERVED"}
                    with self.assertRaisesRegex(ValueError,"retirement authority changed"):
                        f.retire_web_relay_lease(self.plane,allocator,candidate["lease_id"],
                            expected_scope_digest=candidate["scope"]["digest"],expected_lease=wrong,
                            retirement_guard=lambda _:True)
                    with self.assertRaisesRegex(ValueError,"retirement authority changed"):
                        f.retire_web_relay_lease(self.plane,allocator,candidate["lease_id"],
                            expected_scope_digest=candidate["scope"]["digest"],expected_lease=fresh,
                            retirement_guard=lambda _:False)
                    self.assertEqual(ledger()[candidate["lease_id"]],fresh)
                    # If the local evidence is unavailable, release is not allowed.
                    with mock.patch.object(supervisor,"_local_retirement_complete",return_value=False):
                        self.assertEqual(owner._release_unpublished_web_replacements(),0)
                    self.assertEqual(owner._release_unpublished_web_replacements(),1)
                self.assertNotIn(candidate["lease_id"],supervisor._lanes)
                self.assertEqual(f.web_relay_leased_ports(self.plane),set(f._web_relay_lease_ports(prior)))
                self.assertIsNone(old["process"].poll())
                self.assertTrue(supervisor._authority_current(old))
        finally:
            for lid in list(supervisor._lanes):
                supervisor.stop(lid)

    def test_rollback_native_listener_ownership(self):
        import socket
        from types import SimpleNamespace
        import frp_frontend as f
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen(1)
            port=listener.getsockname()[1]
            identity=SimpleNamespace(pid=os.getpid(),current=lambda:True)
            proof=f._main_frps_candidate_listener(identity,port,expected_uid=os.getuid(),expected_bind="127.0.0.1")
            self.assertEqual(proof["family"],"tcp")
            self.assertGreater(proof["inode"],0)
            foreign=SimpleNamespace(pid=os.getppid(),current=lambda:True)
            with self.assertRaises((ValueError,OSError)):
                f._main_frps_candidate_listener(foreign,port,expected_uid=os.getuid(),expected_bind="127.0.0.1")
        with self.assertRaisesRegex(ValueError,"not uniquely observed"):
            f._main_frps_candidate_listener(identity,port,expected_uid=os.getuid(),expected_bind="127.0.0.1")

    def test_rollback_native_listener_requires_selected_bind_address(self):
        import socket
        from types import SimpleNamespace
        f=frp_frontend
        identity=SimpleNamespace(pid=os.getpid(),current=lambda:True)
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1",0));listener.listen(1)
            port=listener.getsockname()[1]
            proof=f._main_frps_candidate_listener(identity,port,expected_uid=os.getuid(),
                expected_bind="127.0.0.1")
            self.assertEqual(proof["family"],"tcp")
            with self.assertRaisesRegex(ValueError,"bind address"):
                f._main_frps_candidate_listener(identity,port,expected_uid=os.getuid(),
                    expected_bind="*")
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
            listener.bind(("0.0.0.0",0));listener.listen(1)
            port=listener.getsockname()[1]
            self.assertEqual(f._main_frps_candidate_listener(identity,port,expected_uid=os.getuid(),
                expected_bind="*")["address"],"00000000")
            with self.assertRaisesRegex(ValueError,"bind address"):
                f._main_frps_candidate_listener(identity,port,expected_uid=os.getuid(),
                    expected_bind="127.0.0.1")

    @unittest.skipUnless(sys.platform=="linux","native Linux listener proof")
    def test_rollback_native_ipv6_listener_requires_selected_bind_address(self):
        import socket
        from types import SimpleNamespace
        identity=SimpleNamespace(pid=os.getpid(),current=lambda:True)
        try:
            listener=socket.socket(socket.AF_INET6,socket.SOCK_STREAM)
        except OSError as exc:
            self.skipTest("IPv6 socket unavailable: "+str(exc))
        with listener:
            listener.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            try:
                listener.bind(("::1",0))
            except OSError as exc:
                self.skipTest("IPv6 loopback unavailable: "+str(exc))
            listener.listen(1)
            port=listener.getsockname()[1]
            proof=frp_frontend._main_frps_candidate_listener(identity,port,
                expected_bind="::1",expected_uid=os.getuid())
            self.assertEqual(proof["family"],"tcp6")
            with self.assertRaisesRegex(ValueError,"bind address"):
                frp_frontend._main_frps_candidate_listener(identity,port,
                    expected_bind="*",expected_uid=os.getuid())
        with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            listener.bind(("::",0));listener.listen(1)
            port=listener.getsockname()[1]
            proof=frp_frontend._main_frps_candidate_listener(identity,port,
                expected_bind="*",expected_uid=os.getuid())
            self.assertEqual(proof["family"],"tcp6")
            self.assertEqual(proof["address"],"0"*32)
            with self.assertRaisesRegex(ValueError,"bind address"):
                frp_frontend._main_frps_candidate_listener(identity,port,
                    expected_bind="0.0.0.0",expected_uid=os.getuid())

    def test_rollback_frontend_cohort_preserves_unrelated_routes_and_wire_ports(self):
        import time
        import copy
        import frp_frontend as f
        now=int(time.time())
        def route(sid,owner,port):
            return {"id":sid,"owner_id":owner,"generation":1,"proxy_name":"proxy-"+sid,
                "selector_digest":"a"*64,"state":"REVIEWED_INTENT","blockers":[],"fixture_port":port}
        target=route("target","owner-a",18100)
        sibling=route("sibling","owner-a",18101)
        unrelated=route("unrelated","owner-b",18102)
        def plan(routes,revision):
            result={"schema_version":1,"activation":"NOT_ACTIVE","transport":"LOOPBACK_QUALIFICATION_ONLY",
                "server_epoch":"epoch","revision":revision,"topology":{},"routes":routes}
            result["digest"]=f._web_ingress_digest(result)
            return result
        prior=plan([target,sibling,unrelated],1)
        after=plan([sibling,unrelated],2)
        def lease(lid,owner,routes,base):
            scope={"schema_version":1,"state":"NOT_ACTIVE","plan_digest":prior["digest"],"server_epoch":"epoch",
                "owner_id":owner,"control_port":base,"callback_port":base+1,"inventory_port":base+2,"routes":{}}
            for r in routes:
                scope["routes"][r["proxy_name"]]={"publication_id":r["id"],"owner_id":owner,"generation":r["generation"],
                    "proxy_name":r["proxy_name"],"selector_digest":r["selector_digest"],"relay_port":r["fixture_port"]}
            scope["digest"]=f._web_ingress_digest(scope)
            return {"lease_id":lid,"scope":scope,"phase":"RESERVED","created_at":now-1,
                "expires_at":now+60,"runtime_claim":{"claim_id":"a"*32}}
        records={"a":lease("a","owner-a",[target,sibling],18200),
                 "b":lease("b","owner-b",[unrelated],18300)}
        original=copy.deepcopy(records)
        reviewed=f._project_rollback_frontend_cohort("target",prior,after,records)
        self.assertEqual(reviewed["mode"],"LIVE")
        self.assertEqual(set(reviewed["successor_bindings"]),{"sibling","unrelated"})
        self.assertEqual(reviewed["lanes"]["a"]["action"],"RETAIN")
        self.assertEqual(reviewed["lanes"]["a"]["removed_publications"],["target"])
        self.assertIn(18100,reviewed["lanes"]["a"]["quarantined_wire_ports"])
        self.assertEqual(reviewed["lanes"]["a"]["successor_scope"]["routes"],{
            sibling["proxy_name"]:records["a"]["scope"]["routes"][sibling["proxy_name"]]})
        self.assertEqual(reviewed["lanes"]["b"]["successor_scope"]["routes"],records["b"]["scope"]["routes"])
        self.assertEqual(records,original)
        def consent_review(projection,source,successor):
            review={"version":1,"state":"REVIEW_ONLY","activation":"NOT_ACTIVE",
                "publication_id":"target","prior_plan":source,"successor_plan":successor,**projection}
            review["digest"]=f._web_ingress_digest(review)
            return review
        review=consent_review(reviewed,prior,after)
        candidate=f.rollback_publication_candidate(review)
        self.assertFalse(f.valid_port_finalization_candidate(candidate))
        def receipt(lid):
            value={"protocol_version":7,"lease_id":lid,"server_epoch":"epoch",
                **review["cohort"][lid],**candidate,"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"}
            value["digest"]=f._web_ingress_digest(value)
            return value
        consents={lid:receipt(lid) for lid in records}
        self.assertEqual(f.assert_rollback_publication_consents(review,consents)["state"],"AUTHORIZED_NOT_ACTIVE")
        with self.assertRaisesRegex(ValueError,"every serving owner"):
            f.assert_rollback_publication_consents(review,{"a":consents["a"]})
        for field,value in (("protocol_version",6),("owner_id","owner-a"),("lease_digest","0"*64),
                ("claim_id","0"*32),("lane_digest","0"*64),("server_epoch","foreign")):
            altered={**consents["b"],field:value}
            altered["digest"]=f._web_ingress_digest({k:v for k,v in altered.items() if k!="digest"})
            with self.assertRaisesRegex(ValueError,"exact cohort"):
                f.assert_rollback_publication_consents(review,{**consents,"b":altered})
        changed=copy.deepcopy(review)
        changed["lanes"]["a"]["quarantined_wire_ports"].append(18400)
        changed["digest"]=f._web_ingress_digest({k:v for k,v in changed.items() if k!="digest"})
        with self.assertRaisesRegex(ValueError,"exact cohort"):
            f.assert_rollback_publication_consents(changed,consents)
        cold=consent_review(f._project_rollback_frontend_cohort("target",prior,after,{}),prior,after)
        self.assertEqual(f.assert_rollback_publication_consents(cold,{})["state"],"COLD_NO_SERVING_COHORT")
        with self.assertRaisesRegex(ValueError,"every serving owner"):
            f.assert_rollback_publication_consents(cold,consents)
        with self.assertRaisesRegex(ValueError,"unrelated route"):
            f._project_rollback_frontend_cohort("target",prior,plan([{**sibling,"generation":2},unrelated],2),records)
        with self.assertRaisesRegex(ValueError,"settled serving cohort"):
            f._project_rollback_frontend_cohort("target",prior,after,{**records,"b":{**records["b"],"phase":"RETIRING"}})
        solo_prior=plan([target,unrelated],1)
        solo_after=plan([unrelated],2)
        prior=solo_prior
        records={"a":lease("a","owner-a",[target],18200),
                 "b":lease("b","owner-b",[unrelated],18300)}
        reviewed=f._project_rollback_frontend_cohort("target",solo_prior,solo_after,records)
        self.assertEqual(reviewed["lanes"]["a"]["action"],"RETIRE")
        self.assertIsNone(reviewed["lanes"]["a"]["successor_scope"])
        self.assertEqual(reviewed["lanes"]["b"]["action"],"RETAIN")
        self.assertEqual(reviewed["lanes"]["b"]["successor_scope"]["plan_digest"],solo_after["digest"])

    def test_rollback_live_native_intent_and_lease_authorities(self):
        """Exact journal/cohort transformation; no installed reload or admission."""
        import time
        from copy import deepcopy
        import frp_frontend as f
        def seal(value):
            value["digest"]=f._web_ingress_digest({k:v for k,v in value.items() if k!="digest"})
            return value
        now=int(time.time())
        boot="11111111-1111-4111-8111-111111111111"
        for shared in (True,False):
            with self.subTest(shared=shared):
                def route(sid,owner):
                    return {"id":sid,"owner_id":owner,"generation":1,"proxy_name":"proxy-"+sid,
                        "selector_digest":"a"*64,"state":"REVIEWED_INTENT","blockers":[],
                        "hostname":sid+".example.com","public_scheme":"http","application":"http",
                        "tls_mode":None,"certificate":None,"origin_tls_name":None,"origin_trust_sha256":None}
                routes=[route("target",OWNER_A),route("unrelated",OWNER_B)]
                if shared:
                    routes.append(route("sibling",OWNER_A))
                routes=sorted(routes,key=lambda r:r["id"])
                def plan(items,revision):
                    return seal({"schema_version":1,"activation":"NOT_ACTIVE","transport":"LOOPBACK_QUALIFICATION_ONLY",
                        "server_epoch":"epoch","revision":revision,"topology":{"public_http":True},"routes":items})
                prior=plan(routes,1)
                after=plan([r for r in routes if r["id"]!="target"],2)
                def lease(lid,owner,base):
                    scope=seal({"schema_version":1,"state":"NOT_ACTIVE","plan_digest":prior["digest"],
                        "server_epoch":"epoch","owner_id":owner,"enrollment_binding":"c"*64,
                        "control_port":base,"callback_port":base+1,"inventory_port":base+2,
                        "routes":{r["proxy_name"]:{"publication_id":r["id"],"owner_id":owner,
                            "generation":r["generation"],"server_epoch":"epoch","proxy_name":r["proxy_name"],
                            "selector_digest":r["selector_digest"],"relay_port":base+3+i,
                            "target_mode":"self","target_host":"127.0.0.1","target_port":19080}
                            for i,r in enumerate(r for r in routes if r["owner_id"]==owner)}})
                    control=seal({"schema_version":1,"activation":"NOT_ACTIVE","deployment_mode":"single443",
                        "lease_id":lid,"owner_id":owner,"server_epoch":"epoch","scope_digest":scope["digest"],
                        "control_host":"control.example.com","control_port":443,
                        "control_tls_name":"drlink-relay-"+lid+".control.example.com","private_port":base})
                    return {"schema_version":1,"lease_id":lid,"phase":"RESERVED","scope":scope,
                        "created_at":now-10,"expires_at":now+900,
                        "material_receipt":{"csr_sha256":"b"*64,"agent_certificate_sha256":"c"*64,
                            "server_certificate_sha256":"d"*64,"issued_at":now-9,"control_review":control},
                        "runtime_claim":{"claim_id":lid,"claimed_at":now-8}}
                a,b="1"*32,"2"*32
                records={a:lease(a,OWNER_A,18000),b:lease(b,OWNER_B,18100)}
                proof=seal({"state":"ADOPTED_CHILD_CORRELATED","run_id":"run","request_id":"request",
                    "proxy_name":"candidate","port":25001,"listener":{"inode":1},"boot_id":boot,
                    "invocation":"3"*32,"pid":100,"process_start":"10","observed_at":now})
                projection=f._project_rollback_frontend_cohort("target",prior,after,records)
                review=seal({"version":1,"state":"REVIEW_ONLY","activation":"NOT_ACTIVE",
                    "publication_id":"target","prior_plan":prior,"successor_plan":after,
                    "native_identity":f._rollback_adoption_native_identity(proof),**projection})
                candidate=f.rollback_publication_candidate(review)
                consents={lid:seal({"protocol_version":7,"lease_id":lid,"server_epoch":"epoch",
                    **review["cohort"][lid],**candidate,"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"})
                    for lid in records}
                controls=[l["material_receipt"]["control_review"] for l in records.values()]
                current_controls,current_anchors=f.rollback_publication_control_projection(review,controls,None)
                self.assertEqual(current_controls,controls if shared else controls[1:])
                self.assertIsNone(current_anchors)
                with self.assertRaisesRegex(ValueError,"control cohort"):
                    f.rollback_publication_control_projection(review,controls[:1],None)
                def web(p,bindings,socket_generation):
                    return {"schema_version":1,"plan_digest":p["digest"],"server_epoch":"epoch",
                        "http_port":80,"ipv6":False,"public_http":True,"socket_generation":socket_generation,
                        "routes":[{"publication_id":r["id"],"lease_id":a if r["owner_id"]==OWNER_A else b,
                            "relay_port":bindings[r["id"]]["port"],
                            **{k:r[k] for k in ("hostname","owner_id","proxy_name","generation","selector_digest",
                                "public_scheme","application","tls_mode","certificate","origin_tls_name","origin_trust_sha256")}}
                            for r in p["routes"]]}
                before=web(prior,review["prior_bindings"],"4"*32)
                successor=web(after,review["successor_bindings"],"5"*32)
                def snapshot(w,sha,**kwargs):
                    directory=str(Path(self.tmp,"sockets"))
                    return seal({"transaction_id":w["socket_generation"],"socket_generation":w["socket_generation"],
                        "plan_digest":w["plan_digest"],"candidate_sha256":sha,"phase":"STAGED","pending":None,
                        "directory":directory,"boot_id":boot,
                        "sockets":{f.native_ingress_socket_path(directory,r,socket_generation=w["socket_generation"]):[1,2]
                            for r in w["routes"]},**kwargs})
                old=snapshot(before,"6"*64)
                new=snapshot(successor,"7"*64,prior_sha256="6"*64,rollback_publication_successor=candidate)
                def intent(**kwargs):
                    return f.build_rollback_publication_native_intent(review,consents,**{
                        "before":before,"after":successor,"predecessor":old,"snapshot":new,
                        "native_proof":proof,"control_reviews":controls,"remove_empty_control":not shared,**kwargs})
                native=intent()
                self.assertEqual(native["version"],1 if shared else 2)
                self.assertEqual(f.rollback_publication_native_controls(native),(current_controls,None))
                if not shared:
                    historical=intent(remove_empty_control=False)
                    self.assertEqual(f.rollback_publication_native_controls(historical),(controls,None))
                # Serialize a real two-generation resource inventory and
                # frontend journal in an isolated root, with no reload.
                # Both retained-sibling and empty-owner lanes are covered.
                import base64,hashlib,tempfile
                tls=drlink_mcp_tls
                with tempfile.TemporaryDirectory(dir=self.tmp,prefix="rbj-") as tmp:
                    base=Path(tmp).resolve()
                    path=base/"etc/drlink/frontend.conf"
                    path.parent.mkdir(parents=True)
                    def isolated(w):
                        return {**{k:v for k,v in w.items() if k!="public_http"},"http_port":18480}
                    first,second=isolated(before),isolated(successor)
                    def raw(w,mappings):
                        return (tls._PRIVATE_WEB_FRONTEND_MARKER+tls._web_frontend_review_digest(w).encode()+b"\n"
                            +tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest(mappings).encode()+b"\n")
                    first_raw,second_raw=raw(first,controls),raw(second,current_controls)
                    clean=b"clean frontend"
                    sha=lambda data:hashlib.sha256(data).hexdigest()
                    enc=lambda data:base64.b64encode(data).decode()
                    def owned(w,prior_raw,next_raw,**extra):
                        directory=str(base/"sockets")
                        gen=w["socket_generation"]
                        return {"schema_version":1,"transaction_id":gen,"socket_generation":gen,
                            "plan_digest":w["plan_digest"],"prior_sha256":sha(prior_raw),
                            "candidate_sha256":sha(next_raw),"phase":"STAGED","pending":None,
                            "directory":directory,"directory_identity":[1,2],"worker_uid":1000,
                            "material_dir":str(base/("shared-"+gen)),"material_identity":[1,3],
                            "files":{},"sockets":{f.native_ingress_socket_path(directory,r,
                                socket_generation=gen):[1,4+i] for i,r in enumerate(w["routes"])},**extra}
                    path.write_bytes(first_raw)
                    first_digest=tls._store_web_resource_record(base,owned(first,clean,first_raw),previous_digest=None)
                    first_record=tls._read_web_resource_record(base,first["socket_generation"])
                    first_journal={"schema_version":3,"previous":enc(clean),"candidate":enc(first_raw),
                        "previous_sha256":sha(clean),"candidate_sha256":sha(first_raw),
                        "previous_reviews":[],"current_reviews":controls,"previous_web_review":None,
                        "current_web_review":first,"retired_web_reviews":[],"resource_record":first_record,
                        "resource_phase":"ACTIVE","termination_identity":None}
                    tls._store_private_relay_frontend_journal(base,first_journal)
                    second_record=owned(second,first_raw,second_raw,rollback_publication_successor=candidate)
                    with self.assertRaisesRegex(ValueError,"predecessor authority changed"):
                        tls._store_web_resource_record(base,{**second_record,
                            "rollback_publication_successor":{**candidate,"prior_plan_digest":"0"*64}},
                            previous_digest=None,predecessor_digest=first_digest)
                    digest=tls._store_web_resource_record(base,second_record,previous_digest=None,
                        predecessor_digest=first_digest)
                    second_record=tls._read_web_resource_record(base,second["socket_generation"])
                    self.assertEqual(second_record["digest"],digest)
                    with self.assertRaisesRegex(ValueError,"cannot change ownership"):
                        tls._store_web_resource_record(base,{**second_record,
                            "rollback_publication_successor":{**candidate,"lane_digest":"0"*64}},
                            previous_digest=digest)
                    self.assertEqual(tls._recovery_web_resource_pair(base,
                        tls._read_private_relay_frontend_journal(base),tls._read_web_resource_inventory(base),first_raw),
                        (first_record,second_record))
                    ni=intent(before=first,after=second,predecessor=first_record,snapshot=second_record)
                    nc={"schema_version":1,"intent_digest":ni["digest"],"boot_id":boot,"workers":[[200,"20"]]}
                    j={"schema_version":3,"previous":enc(first_raw),"candidate":enc(second_raw),
                        "previous_sha256":sha(first_raw),"candidate_sha256":sha(second_raw),
                        "previous_reviews":controls,"current_reviews":current_controls,"previous_web_review":first,
                        "current_web_review":second,"retired_web_reviews":[],"resource_record":second_record,
                        "resource_phase":"APPLYING","termination_identity":None,
                        "web_predecessor":{"resource_record":first_record,"review":first,
                            "termination_identity":None,"reaped":False},
                        "worker_predecessor":{"boot_id":boot,"prior_sha256":sha(first_raw),
                            "candidate_sha256":sha(second_raw),"workers":[[199,"19"]],
                            "started_ns":10**9,"deadline_ns":301*10**9},
                        "rollback_publication_transition":ni}
                    tls._store_private_relay_frontend_journal(base,j)
                    self.assertEqual(tls._read_private_relay_frontend_journal(base)["resource_phase"],"APPLYING")
                    if not shared:
                        for invalid in (controls,controls[:1]):
                            tls._store_private_relay_frontend_journal(base,{**j,"current_reviews":invalid})
                            with self.assertRaises(ValueError):
                                tls._read_private_relay_frontend_journal(base)
                        tls._store_private_relay_frontend_journal(base,j)
                    with self.assertRaisesRegex(ValueError,"commit before ACTIVE"):
                        tls._store_private_relay_frontend_journal(base,{**j,"rollback_publication_commit":nc})
                        tls._read_private_relay_frontend_journal(base)
                    j["resource_phase"]="ACTIVE"
                    tls._store_private_relay_frontend_journal(base,j)
                    with self.assertRaisesRegex(ValueError,"requires committed"):
                        tls._web_active_resource_inventory(tls._read_private_relay_frontend_journal(base))
                    j["rollback_publication_commit"]=nc
                    j["web_predecessor"]["scheduler_drained"]=True
                    tls._store_private_relay_frontend_journal(base,j)
                    observed=tls._read_private_relay_frontend_journal(base)
                    self.assertEqual(observed["rollback_publication_commit"],nc)
                    self.assertEqual(tls._web_active_resource_inventory(observed),tls._read_web_resource_inventory(base))
                    for bad in ({**j,"rollback_publication_commit":{**nc,"workers":[[199,"19"]]}},
                                {**j,"rollback_publication_commit":{**nc,"intent_digest":"0"*64}},
                                {k:v for k,v in j.items() if k!="rollback_publication_transition"}):
                        tls._store_private_relay_frontend_journal(base,bad)
                        with self.assertRaises(ValueError):
                            tls._read_private_relay_frontend_journal(base)
                    tls._store_private_relay_frontend_journal(base,j)
                    observed=tls._read_private_relay_frontend_journal(base)
                    retirement=tls._plan_installed_reboot_web_retirement(second_raw,clean,observed,second_record)
                    tls._store_private_relay_frontend_journal(base,retirement)
                    observed=tls._read_private_relay_frontend_journal(base)
                    self.assertEqual(observed["resource_phase"],"RETIRING")
                    self.assertEqual(observed["rollback_publication_transition"],ni)
                    self.assertEqual(observed["rollback_publication_commit"],nc)
                with mock.patch("time.time",return_value=now+5):
                    with self.assertRaisesRegex(ValueError,"fresh rollback adopted child"):
                        intent()
                with self.assertRaisesRegex(ValueError,"successor route changed"):
                    changed=deepcopy(successor)
                    changed["routes"][0]["relay_port"]+=1
                    intent(after=changed)
                with self.assertRaisesRegex(ValueError,"native child identity"):
                    intent(native_proof=seal({**proof,"run_id":"foreign"}))
                with self.assertRaisesRegex(ValueError,"control cohort"):
                    intent(control_reviews=controls[:1])
                with self.assertRaisesRegex(ValueError,"resource sockets changed"):
                    intent(snapshot=seal({**new,"sockets":{}}))
                commit={"schema_version":1,"intent_digest":native["digest"],"boot_id":boot,"workers":[[200,"20"]]}
                prepared=f.prepare_rollback_publication_lease_authorities(review,consents,records,
                    native_intent=native,native_commit=commit)
                self.assertEqual(set(prepared),set(records))
                for lid,item in prepared.items():
                    self.assertEqual(item["scope"],records[lid]["scope"])
                    self.assertEqual(f._web_relay_lease_ports(item),f._web_relay_lease_ports(records[lid]))
                    with self.assertRaisesRegex(ValueError,"awaits durable journal"):
                        f.web_relay_effective_plan_digest(item)
                with self.assertRaisesRegex(ValueError,"cohort changed"):
                    f.prepare_rollback_publication_lease_authorities(review,consents,{a:records[a]},
                        native_intent=native,native_commit=commit)
                journal={"resource_phase":"ACTIVE","resource_record":new,"web_predecessor":{"resource_record":old},
                    "current_web_review":successor,"previous_web_review":before,
                    "candidate_sha256":new["candidate_sha256"],"previous_sha256":old["candidate_sha256"],
                    "previous_reviews":controls,"current_reviews":current_controls,
                    "worker_predecessor":{"boot_id":boot,"workers":[[199,"19"]]},
                    "rollback_publication_transition":native,"rollback_publication_commit":commit}
                def confirm(**kwargs):
                    return f.confirm_rollback_publication_lease_authorities(review,consents,prepared,
                        native_intent=native,native_commit=commit,journal={**journal,**kwargs})
                for changes in ({"resource_phase":"APPLYING"},{"rollback_publication_commit":None},
                        {"worker_predecessor":{"boot_id":boot,"workers":commit["workers"]}},
                        {"current_reviews":[]},{"current_web_review":before}):
                    with self.assertRaisesRegex(ValueError,"durable native journal"):
                        confirm(**changes)
                committed=confirm()
                self.assertEqual(committed[a]["phase"],"RESERVED" if shared else "RETIRING")
                self.assertEqual(committed[b]["phase"],"RESERVED")
                for lid,item in committed.items():
                    self.assertEqual(item["scope"],records[lid]["scope"])
                    self.assertEqual(f._web_relay_lease_ports(item),f._web_relay_lease_ports(records[lid]))
                    if item["phase"]=="RESERVED":
                        self.assertEqual(f.web_relay_effective_plan_digest(item),after["digest"])
                        self.assertEqual(f._web_relay_effective_scope(item),review["lanes"][lid]["successor_scope"])
                    else:
                        with self.assertRaisesRegex(ValueError,"retired lane"):
                            f.web_relay_effective_plan_digest(item)
                with self.assertRaisesRegex(ValueError,"retired"):
                    f.web_relay_policy_route(committed[a],records[a]["scope"]["routes"]["proxy-target"])
                if shared:
                    wire=records[a]["scope"]["routes"]["proxy-sibling"]
                    self.assertEqual(f.web_relay_policy_route(committed[a],wire),wire)
                # Actual SQLite publication/claim/lease transaction. The
                # prior native identity and adoption verifier are fixtures;
                # the canonical row, archive, CAS and shared receipt are not.
                plane=self.plane
                plane.conn.execute("BEGIN IMMEDIATE")
                try:
                    for lid,item in prepared.items():
                        f._web_relay_store_lease(plane,item)
                    with self.assertRaisesRegex(ValueError,"lacks exact shared durable receipt"):
                        f._web_relay_leases_locked(plane)
                    for item in records.values():
                        f._web_relay_store_lease(plane,item)
                    plane.conn.execute("INSERT INTO published_services(id,client_id,name,service_type,target_mode,target_host,"
                        "target_port,enabled,released,row_version,created_at,updated_at,publication_mode,public_hostname,publication_intent_json)"
                        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        ("target",OWNER_A,"target","http","self","127.0.0.1",19080,0,0,1,"now","now",
                         "fqdn","target.example.com",json.dumps({"public_scheme":"http","application":"http","tls_mode":None,"desired_enabled":True})))
                    plane.conn.execute("INSERT INTO remote_service_meta(service_id,status,pending_allocation) VALUES(?,?,?)",
                        ("target","DEGRADED",0))
                    plane.conn.execute("INSERT INTO port_reservations(public_port,client_id,service_id,service_name,created_at)"
                        " VALUES(?,?,?,?,?)",(25001,OWNER_A,"target","target","now"))
                    pub=dict(plane.conn.execute("SELECT * FROM published_services WHERE id='target'").fetchone())
                    meta=dict(plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id='target'").fetchone())
                    claim=dict(plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=25001").fetchone())
                    phase="LEGACY_FENCED" if shared else "RELEASED"
                    old_hold={"state":"RELEASED","digest":"d"*64}
                    archive={prefix:{"digest":"a"*64,"fixture":prefix} for prefix in
                        (f._PORT_WEB_MIGRATION_PREFIX,f._PORT_WEB_CUTOVER_PREFIX,
                         f._PORT_WEB_RETIRE_PREFIX,f._PORT_WEB_EXECUTION_PREFIX)} if shared else {}
                    for prefix,value in archive.items():
                        plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
                            (prefix+"target",json.dumps(value)))
                    history={prefix:f._web_ingress_digest(v) for prefix,v in archive.items()} if shared else {
                        f._PORT_FINALIZATION_HOLD_PREFIX:old_hold["digest"]}
                    prior_history={"preparation_digest":"a"*64,"cutover_digest":"a"*64,
                        "execution_digest":f._web_ingress_digest(archive[f._PORT_WEB_EXECUTION_PREFIX])} if shared else {}
                    hold={"state":"RESERVED","digest":"b"*64,"claim":claim,"request":{"intent":{
                        "publication_id":"target","owner_id":OWNER_A,"phase":phase,"release_digest":old_hold["digest"]},
                        "review":{"history":prior_history}}}
                    next_pub={**pub,"public_port":25001,"public_hostname":None,"publication_intent_json":None,
                        "publication_mode":"port","row_version":2}
                    next_meta={**meta,"reason":"Compensating Port generation not qualified."}
                    review2=seal({**review,"hold_digest":hold["digest"],"effect_digest":"c"*64,"stage_digest":"e"*64,
                        "child_identity":{"fixture":"child"},"prior_publication_digest":f._web_ingress_digest(pub),
                        "prior_metadata_digest":f._web_ingress_digest(meta),"successor_publication":next_pub,
                        "successor_metadata":next_meta,"historical_records":history})
                    candidate2=f.rollback_publication_candidate(review2)
                    consent2={lid:seal({"protocol_version":7,"lease_id":lid,"server_epoch":"epoch",
                        **review2["cohort"][lid],**candidate2,"state":"AUTHORIZED_NOT_ACTIVE","activation":"NOT_ACTIVE"})
                        for lid in records}
                    new2=seal({**new,"rollback_publication_successor":candidate2})
                    native2=f.build_rollback_publication_native_intent(review2,consent2,before=before,after=successor,
                        predecessor=old,snapshot=new2,native_proof=proof,control_reviews=controls,
                        remove_empty_control=not shared)
                    commit2={**commit,"intent_digest":native2["digest"]}
                    journal2={**journal,"resource_record":new2,"rollback_publication_transition":native2,
                        "rollback_publication_commit":commit2}
                    journal2["schema_version"]=3
                    uncommitted={k:v for k,v in journal2.items() if k!="rollback_publication_commit"}
                    stage={"stage":{"digest":"e"*64,"candidate":{"publication":next_pub}}}
                    effect={"digest":"c"*64}
                    adoption={"lease":{"child_identity":review2["child_identity"],"native_identity":review2["native_identity"]},
                        "receipt":{"fixture":True}}
                    final_revision=False
                    def actual_plan(_):
                        row=plane.conn.execute("SELECT publication_mode FROM published_services WHERE id='target'").fetchone()
                        return deepcopy(prior if row[0]=="fqdn" else plan(after["routes"],2 if final_revision else 1))
                    with contextlib.ExitStack() as mocks:
                        for name,value in (("_port_rollback_holds",{"target":hold}),("_port_rollback_generation",stage),
                                ("_rollback_effect",effect),("_rollback_adoption",adoption),
                                ("_review_rollback_publication_locked",review2),("_port_finalization_records",{"target":old_hold})):
                            mocks.enter_context(mock.patch.object(f,name,return_value=value))
                        mocks.enter_context(mock.patch.object(f,"_validate_rollback_adopted_native_proof"))
                        mocks.enter_context(mock.patch.object(f,"plan_pending_web_ingress",side_effect=actual_plan))
                        args=(plane,hold,{},{"clients":{OWNER_A:{"mgmt_pubkey":"fixture"}}},review2,consent2)
                        opts={"native_intent":native2,"native_commit":commit2,"native_proof":proof,"native_journal":uncommitted}
                        # Force an error after publication and archive writes; the
                        # enclosing transaction savepoint restores all authorities.
                        plane.conn.execute("SAVEPOINT fail_reverse")
                        with mock.patch.object(f,"_web_relay_store_lease",side_effect=ValueError("injected lease write failure")):
                            with self.assertRaisesRegex(ValueError,"injected lease write failure"):
                                f._write_live_rollback_publication(*args,**opts)
                        plane.conn.execute("ROLLBACK TO fail_reverse")
                        plane.conn.execute("RELEASE fail_reverse")
                        self.assertEqual(dict(plane.conn.execute("SELECT * FROM published_services WHERE id='target'").fetchone()),pub)
                        self.assertEqual(f._web_relay_leases_locked(plane)[0],records)
                        for prefix,value in archive.items():
                            self.assertEqual(f._read_port_web_operation(plane,prefix,"target"),value)
                        def exercise_recovery(j,expected_preparation):
                            # Simulate each crash boundary inside a real SQLite
                            # savepoint, including prestart and live retries.
                            clean_sha="9"*64
                            retiring={**j,"resource_phase":"RETIRING","candidate_sha256":clean_sha,
                                "current_reviews":[],"current_web_review":None}
                            retiring.pop("worker_predecessor",None)
                            plane.conn.execute("SAVEPOINT reverse_recovery")
                            try:
                                if expected_preparation is None:
                                    with self.assertRaisesRegex(ValueError,"same-boot uncertain"):
                                        f._write_rollback_frontend_quarantine(plane,j,boot_id=boot,prestart=True)
                                    plane.conn.execute("SAVEPOINT prior_boot")
                                    rebooted=f._write_rollback_frontend_quarantine(plane,j,
                                        boot_id="22222222-2222-4222-8222-222222222222",prestart=True)
                                    self.assertEqual(rebooted["workers"],{boot:[[199,"19"]]})
                                    plane.conn.execute("ROLLBACK TO prior_boot")
                                    plane.conn.execute("RELEASE prior_boot")
                                before_records=f._web_relay_leases_locked(plane)[0]
                                with mock.patch.object(f,"_web_relay_store_lease",side_effect=ValueError("recovery write failure")):
                                    with self.assertRaisesRegex(ValueError,"recovery write failure"):
                                        f._write_rollback_frontend_quarantine(plane,j,boot_id=boot,running_workers=[(200,"20")])
                                self.assertIsNone(f._rollback_publication_recovery(plane,"target",hold))
                                self.assertEqual(f._web_relay_leases_locked(plane)[0],before_records)
                                recovery=f._write_rollback_frontend_quarantine(plane,j,boot_id=boot,running_workers=[(200,"20")])
                                self.assertEqual(recovery["state"],"QUARANTINED")
                                self.assertEqual(recovery["sql_preparation_digest"],expected_preparation)
                                self.assertEqual(recovery["workers"][boot],[[199,"19"],[200,"20"]])
                                self.assertEqual(recovery["resource_digests"],sorted([old["digest"],new2["digest"]]))
                                self.assertTrue(all(l["phase"]=="RETIRING" for l in f._web_relay_leases_locked(plane)[0].values()))
                                with self.assertRaisesRegex(ValueError,"retired pre-SQL"):
                                    f._begin_interrupted_rollback_withdrawal(plane,hold,recovery,"epoch",{}, {})
                                self.assertEqual(f._write_rollback_frontend_quarantine(plane,retiring,boot_id=boot,
                                    running_workers=[(300,"30")]),recovery)
                                with self.assertRaisesRegex(ValueError,"retained journal changed"):
                                    f._write_rollback_frontend_quarantine(plane,{**retiring,"rollback_publication_commit":{"foreign":True}},
                                        boot_id=boot,running_workers=[(300,"30")])
                                plane.conn.execute("SAVEPOINT missing_lane")
                                plane.conn.execute("DELETE FROM system_meta WHERE key=?",(f._WEB_RELAY_LEASE_PREFIX+a,))
                                with self.assertRaisesRegex(ValueError,"cohort incomplete|cohort not quarantined"):
                                    f._web_relay_leases_locked(plane)
                                plane.conn.execute("ROLLBACK TO missing_lane")
                                plane.conn.execute("RELEASE missing_lane")
                                identity={"frontend_sha256":clean_sha,"boot_id":boot,"invocation":"8"*32,
                                    "master_pid":300,"master_start":"30","workers":[[301,"31"]]}
                                plane.conn.execute("SAVEPOINT bad_retirement")
                                with self.assertRaisesRegex(ValueError,"reused a retired worker"):
                                    f._write_rollback_frontend_retired(plane,hold,recovery,retiring,{**identity,"workers":[[200,"20"]]})
                                plane.conn.execute("ROLLBACK TO bad_retirement")
                                plane.conn.execute("RELEASE bad_retirement")
                                with self.assertRaisesRegex(ValueError,"cold frontend digest changed"):
                                    f._write_rollback_frontend_retired(plane,hold,recovery,retiring,{**identity,"frontend_sha256":"0"*64})
                                done=f._write_rollback_frontend_retired(plane,hold,recovery,retiring,identity)
                                self.assertEqual(done["state"],"COLD_RETIRED")
                                self.assertEqual(f._rollback_publication_recovery(plane,"target",hold),done)
                                self.assertEqual(f._write_rollback_frontend_retired(plane,hold,done,retiring,identity),done)
                                # The independent local teardown gate still owns
                                # actual release; the reader now permits a reaped
                                # PREPARED lane to be removed without deadlocking
                                # the rest of the historical cohort.
                                plane.conn.execute("DELETE FROM system_meta WHERE key=?",(f._WEB_RELAY_LEASE_PREFIX+a,))
                                self.assertEqual(set(f._web_relay_leases_locked(plane)[0]),{b})
                                if expected_preparation is not None:
                                    prep=f._rollback_publication_preparation(plane,"target",hold)
                                    epoch=plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()[0]
                                    with self.assertRaisesRegex(ValueError,"successor or epoch changed"):
                                        f._assert_committed_cold_publication_sqlite(plane,hold,prep,epoch)
                                    plane.conn.execute("DELETE FROM system_meta WHERE key=?",(f._WEB_RELAY_LEASE_PREFIX+b,))
                                    self.assertTrue(f._assert_committed_cold_publication_sqlite(plane,hold,prep,epoch))
                                self.assertEqual(dict(plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=25001").fetchone()),claim)
                            finally:
                                plane.conn.execute("ROLLBACK TO reverse_recovery")
                                plane.conn.execute("RELEASE reverse_recovery")
                        exercise_recovery({**uncommitted,"resource_phase":"APPLYING"},None)
                        result=f._write_live_rollback_publication(*args,**opts)
                        value=result["preparation"];saved=result["prepared_leases"]
                        exercise_recovery(uncommitted,value["digest"])
                        self.assertEqual(value["state"],"SQL_PREPARED_LIVE")
                        self.assertEqual(value["history_archive"],archive)
                        self.assertEqual(f._web_relay_leases_locked(plane)[0],saved)
                        self.assertEqual(f._rollback_publication_preparation(plane,"target",hold),value)
                        self.assertTrue(f.port_web_legacy_fenced(plane,"target"))
                        final_revision=True
                        with self.assertRaisesRegex(ValueError,"durable native journal"):
                            f._write_live_rollback_journal_confirmation(plane,hold,value,saved,journal=uncommitted)
                        confirmed=f._write_live_rollback_journal_confirmation(plane,hold,value,saved,journal=journal2)
                        self.assertEqual(confirmed["preparation"]["state"],"JOURNAL_CONFIRMED_LIVE")
                        items=confirmed["committed_leases"]
                        exercise_recovery(journal2,confirmed["preparation"]["digest"])
                        if not shared:
                            plane.conn.execute("SAVEPOINT empty_lane")
                            try:
                                publication=confirmed["preparation"]
                                retired=items[a]
                                # Missing lane without a receipt is corruption,
                                # not a license to silently discard authority.
                                plane.conn.execute("SAVEPOINT missing_empty")
                                plane.conn.execute("DELETE FROM system_meta WHERE key=?",(f._WEB_RELAY_LEASE_PREFIX+a,))
                                with self.assertRaisesRegex(ValueError,"cohort incomplete"):
                                    f._web_relay_leases_locked(plane)
                                plane.conn.execute("ROLLBACK TO missing_empty")
                                plane.conn.execute("RELEASE missing_empty")
                                with self.assertRaisesRegex(ValueError,"released lane identity"):
                                    f._archive_rollback_empty_lane(plane,hold,publication,retired)
                                retired={**retired,"retirement_receipt":{
                                    "claim_id":retired["runtime_claim"]["claim_id"],
                                    "scope_digest":retired["scope"]["digest"],
                                    "material_digest":f._web_ingress_digest(retired["material_receipt"]),
                                    "direct_digest":f._web_ingress_digest({}),"retired_at":now}}
                                f._web_relay_store_lease(plane,retired)
                                archived=f._archive_rollback_empty_lane(plane,hold,publication,retired)
                                plane.conn.execute("DELETE FROM system_meta WHERE key=?",(f._WEB_RELAY_LEASE_PREFIX+a,))
                                remaining,remaining_ports=f._web_relay_leases_locked(plane)
                                self.assertEqual(remaining,{b:items[b]})
                                self.assertEqual(remaining_ports,set(f._web_relay_lease_ports(items[b])))
                                self.assertEqual(archived["released_lanes"],{a:retired})
                                self.assertEqual(f._rollback_publication_preparation(plane,"target",hold),archived)
                                self.assertEqual(f.web_relay_effective_plan_digest(remaining[b]),after["digest"])
                                # Partial reclaim cannot invalidate a later
                                # crash recovery of the retained cohort.
                                recovered=f._write_rollback_frontend_quarantine(plane,journal2,boot_id=boot,
                                    running_workers=[(200,"20")])
                                self.assertEqual(recovered["sql_preparation_digest"],archived["digest"])
                                self.assertEqual(set(f._web_relay_leases_locked(plane)[0]),{b})
                                self.assertEqual(f._web_relay_leases_locked(plane)[0][b]["phase"],"RETIRING")
                                self.assertEqual(dict(plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=25001").fetchone()),claim)
                            finally:
                                plane.conn.execute("ROLLBACK TO empty_lane")
                                plane.conn.execute("RELEASE empty_lane")
                        actual,ports=f._web_relay_leases_locked(plane)
                        self.assertEqual(actual,items)
                        self.assertEqual(ports,{p for item in records.values() for p in f._web_relay_lease_ports(item)})
                        self.assertEqual(dict(plane.conn.execute("SELECT * FROM published_services WHERE id='target'").fetchone()),next_pub)
                        self.assertEqual(dict(plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=25001").fetchone()),claim)
                        broken=deepcopy(items[b])
                        authority=broken["rollback_publication_authority"]
                        authority["lane"]["quarantined_wire_ports"].pop()
                        seal(authority)
                        f._web_relay_store_lease(plane,broken)
                        with self.assertRaisesRegex(ValueError,"effective lane changed"):
                            f._web_relay_leases_locked(plane)
                finally:
                    plane._rollback_open_transaction()

    def test_explicit_rollback_dispatch_selects_only_exact_retained_owner(self):
        """Exercise the existing installed dispatch seam; no host mutation."""
        import importlib.util
        import threading
        from types import SimpleNamespace
        f=frp_frontend
        spec=importlib.util.spec_from_file_location("reverse_dispatch_access",ROOT/"server/frp-access-plugin.py")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        native=object.__new__(module.SharedRelayFrontendOwner)
        native.supervisor=SimpleNamespace(_lock=threading.RLock(),_plane=self.plane,
            _qualification_http_port=80,_installed_qualification_owner=mock.Mock())
        native.generation=SimpleNamespace(base=Path("/"))
        native._web_stage={"fixture":True};native._web_successor=None
        stage,grant,review_digest="a"*64,"b"*64,"c"*64
        hold={"request":{"intent":{"digest":stage}}}
        review={"mode":"LIVE","digest":review_digest}
        selection={"stage_digest":stage,"grant_digest":grant,"review_digest":review_digest}
        native._rollback_publication_consents={"selection":selection,"consents":{"fixture":True}}
        native._current_rollback_publication_consent_review=mock.Mock(return_value=review)
        native.stage_rollback_publication_successor=mock.Mock()
        native.apply_staged_rollback_publication_successor=mock.Mock(return_value={"routes":1})
        native.apply_selected_last_route_rollback=mock.Mock(return_value={"state":"LAST_ROUTE_DRAINING"})
        def dispatch(**kwargs):
            return native.reconcile_port_rollback_readiness(**{
                "stage_digest":stage,"publication_grant":grant,"publication_commit":review_digest,**kwargs})
        with mock.patch.object(f,"_port_rollback_holds",return_value={"target":hold}), \
             mock.patch.object(f,"_port_rollback_generation",return_value={"grant":{"digest":grant}}), \
             mock.patch.object(f,"_rollback_publication_recovery",return_value=None), \
             mock.patch.object(f,"_rollback_publication_preparation",return_value=None) as prepared, \
             mock.patch.object(f,"assert_rollback_publication_consents",return_value={}):
            self.assertEqual(dispatch(publication_grant="0"*64)["state"],"ROLLBACK_DEFERRED")
            self.assertEqual(dispatch(publication_commit="0"*64)["state"],"ROLLBACK_DEFERRED")
            native.stage_rollback_publication_successor.assert_not_called()
            self.assertEqual(dispatch()["state"],"JOURNAL_CONFIRMED_LIVE")
            native.stage_rollback_publication_successor.assert_called_once()
            native.apply_staged_rollback_publication_successor.assert_called_once()
            prepared.return_value={"state":"JOURNAL_CONFIRMED_LIVE","review":review,"digest":"d"*64}
            self.assertEqual(dispatch()["preparation_digest"],"d"*64)
            native.apply_staged_rollback_publication_successor.assert_called_once()
            prepared.return_value=None
            native._current_rollback_publication_consent_review.return_value={**review,"mode":"LIVE_LAST_ROUTE"}
            self.assertEqual(dispatch()["state"],"LAST_ROUTE_DRAINING")
            native.apply_selected_last_route_rollback.assert_called_once_with(review_digest)
            prepared.return_value={"state":"LAST_ROUTE_DRAINING","review":review,"digest":"e"*64}
            self.assertEqual(native.reconcile_port_rollback_readiness()["state"],"ROLLBACK_PUBLICATION_LAST_ROUTE_DRAINING")
            native.apply_selected_last_route_rollback.assert_called_once()
            self.assertEqual(dispatch()["state"],"LAST_ROUTE_DRAINING")
            self.assertEqual(native.apply_selected_last_route_rollback.call_count,2)
            history={"hold":{"request":{"intent":{"publication_id":"target","digest":stage}}},
                "final_epoch":"new","digest":"f"*64}
            with mock.patch.object(f,"interrupted_rollback_withdrawal_history",return_value=history):
                self.assertEqual(native.reconcile_port_rollback_readiness(recover_digest=stage,recover_epoch="wrong")["state"],"ROLLBACK_DEFERRED")
                result=native.reconcile_port_rollback_readiness(recover_digest=stage,recover_epoch="new")
                self.assertEqual(result["state"],"INTERRUPTED_WITHDRAWN")
                self.assertEqual(result["history_digest"],history["digest"])
                native.apply_staged_rollback_publication_successor.assert_called_once()

    def test_automatic_restart_continuation_dispatch_only_selected_current_child(self):
        import importlib.util
        import time
        import threading
        from types import SimpleNamespace
        f=frp_frontend
        spec=importlib.util.spec_from_file_location("restart_auto_access",ROOT/"server/frp-access-plugin.py")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        native=object.__new__(module.SharedRelayFrontendOwner)
        native.supervisor=SimpleNamespace(_lock=threading.RLock(),_plane=self.plane,_qualification_http_port=80)
        native.generation=SimpleNamespace(base=Path("/"))
        native._web_stage=None
        epoch=self.plane.conn.execute("SELECT epoch FROM server_epoch WHERE id=1").fetchone()[0]
        now=int(time.time())
        grant="a"*64;lease_digest="b"*64;stage="c"*64;prep="d"*64
        hold={"request":{"intent":{"digest":stage}}}
        prepared={"state":"SQL_COMMITTED_COLD","digest":prep}
        value={"request":{"server_epoch":epoch},"registration":{"grant":{"digest":grant},
            "continuation":{"lease":{"digest":lease_digest,"issued_at":now-60,"expires_at":now+30},
                "receipt":{"observation":{"observed_at":now}}}}}
        invoke=module.SharedRelayFrontendOwner.reconcile_port_rollback_readiness
        native.reconcile_port_rollback_readiness=mock.Mock(return_value={"lease":{"digest":"e"*64}})
        with mock.patch.object(f,"_port_rollback_holds",return_value={"target":hold}), \
             mock.patch.object(f,"_rollback_publication_preparation",return_value=prepared), \
             mock.patch.object(f,"_rollback_publication_recovery",return_value=None), \
             mock.patch.object(f,"_interrupted_rollback_withdrawal",return_value=None), \
             mock.patch.object(f,"_rollback_restart_record",return_value=value) as retained, \
             mock.patch("time.time",return_value=now):
            self.assertEqual(invoke(native)["state"],"ROLLBACK_RESTART_CONTINUATION_RENEWED")
            native.reconcile_port_rollback_readiness.assert_called_once_with(stage_digest=stage,
                publication_recover=prep,publication_epoch=epoch,continue_restart=grant,previous_restart_lease=lease_digest)
            native.reconcile_port_rollback_readiness.reset_mock()
            for altered in (None,{**value,"request":{"server_epoch":"old"}},
                    {**value,"registration":{"grant":{"digest":grant}}},
                    {**value,"registration":{"grant":{"digest":grant},"continuation":{
                        **value["registration"]["continuation"],"receipt":None}}},
                    {**value,"registration":{"grant":{"digest":grant},"continuation":{
                        **value["registration"]["continuation"],"revocation":{}}}}):
                retained.return_value=altered
                self.assertEqual(invoke(native)["state"],"ROLLBACK_PUBLICATION_SQL_COMMITTED_COLD")
            native.reconcile_port_rollback_readiness.assert_not_called()
            selected={**value,"registration":{**value["registration"],"serving":{"digest":"f"*64}}}
            for stale in ({**selected,"request":{"server_epoch":"old"}},
                    {**selected,"registration":{**selected["registration"],"continuation":{
                        **value["registration"]["continuation"],"lease":{
                            **value["registration"]["continuation"]["lease"],"expires_at":now}}}}):
                retained.return_value=stale
                native.reconcile_port_rollback_readiness.return_value={"state":"RESTART_SERVING_WITHDRAWN","activation":"NOT_ACTIVE"}
                self.assertEqual(invoke(native)["state"],"RESTART_SERVING_WITHDRAWN")
                native.reconcile_port_rollback_readiness.assert_called_once_with(stage_digest=stage,
                    publication_recover=prep,publication_epoch=epoch,withdraw_restart_serving="f"*64,automatic_withdrawal=True)
                native.reconcile_port_rollback_readiness.reset_mock()

            suspended={"request":{"server_epoch":"old","digest":"1"*64,"expires_at":now},
                "registration":{"serving":{"withdrawal":{"version":2,"cause":"safety_suspend","digest":"2"*64}},
                    "continuation":{"lease":{"expires_at":now},"revocation":{}}}}
            retained.return_value=suspended
            native.reconcile_port_rollback_readiness.return_value={"state":"RESTART_REVIEW_SELECTED",
                "activation":"NOT_ACTIVE","request":{"digest":"3"*64}}
            self.assertEqual(invoke(native),{"state":"ROLLBACK_RESTART_FRESH_REVIEW_SELECTED",
                "activation":"NOT_ACTIVE","publication_id":"target","preparation_digest":prep,
                "request_digest":"3"*64})
            native.reconcile_port_rollback_readiness.assert_called_once_with(stage_digest=stage,
                publication_recover=prep,publication_epoch=epoch,select_restart=True,
                retire_restart="1"*64,recovery_withdrawal="2"*64)
            native.reconcile_port_rollback_readiness.reset_mock()
            suspended["registration"]["serving"]["operator_stop"]={}
            self.assertEqual(invoke(native)["state"],"ROLLBACK_PUBLICATION_SQL_COMMITTED_COLD")
            native.reconcile_port_rollback_readiness.assert_not_called()

    def test_rollback_empty_lane_reaper_keeps_unrelated_scheduler(self):
        """Execute actual supervisor selection/teardown seam with native observations mocked."""
        import importlib.util
        from types import SimpleNamespace
        import drlink_frpc_supervisor as proc
        f=frp_frontend;tls=drlink_mcp_tls
        spec=importlib.util.spec_from_file_location("reverse_lane_access",ROOT/"server/frp-access-plugin.py")
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        owner=object.__new__(module.SharedRelayFrontendOwner)
        lid,other="1"*32,"2"*32
        retired={"lease_id":lid,"phase":"RETIRING",
            "rollback_publication_authority":{"lane":{"action":"RETIRE"}}}
        remaining={"lease_id":other,"phase":"RESERVED"}
        lane={"lease":retired}
        survivor={"lease":remaining}
        record={"resource_phase":"ACTIVE","rollback_publication_transition":{"version":2},
            "rollback_publication_commit":{"proof":"fixture"},"candidate":b"current",
            "current_reviews":[{"lease_id":other}],"current_web_review":{"routes":[{"lease_id":other}]},
            "resource_record":{"digest":"current"}}
        old={"reaped":True,"resource_record":{"digest":"prior"}}
        boot="11111111-1111-4111-8111-111111111111"
        workers=[{"boot_id":boot,"workers":[[199,"19"]]}]
        resources=SimpleNamespace(transaction_id="current",rollback_publication_commit=record["rollback_publication_commit"])
        scheduler=mock.Mock()
        scheduler.current.return_value=True;scheduler.owns_lease.side_effect=lambda x:x==other
        owner._web_stage={"rollback_retiring_lanes":[lid],"resources":resources,"peer":scheduler.peer}
        owner._retained_web_stages=[];owner.reviews=record["current_reviews"];owner.blocked=False
        generation=mock.Mock()
        generation.base=Path(self.tmp);generation.path.read_bytes.return_value=record["candidate"]
        generation.verify_exact.return_value=True;generation.reload_pending=False
        generation.verified_generation=("current",frozenset({(200,"20")}))
        generation._admission_workers.return_value={(200,"20")}
        generation._source_boundary_current.return_value=True
        owner.generation=generation
        supervisor=mock.Mock()
        supervisor._lanes={lid:lane,other:survivor};supervisor._ingress=scheduler
        supervisor._draining_ingress=None
        supervisor.stop.return_value={"state":"RETIRING"}
        supervisor._local_retirement_complete.return_value=True
        def persist(lease):
            lane["lease"]={**lease,"retirement_receipt":{"fixture":True}}
            return lane["lease"]
        supervisor.persist_local_retirement.side_effect=persist
        owner.supervisor=supervisor
        def release(plane,allocator,lease,*,supervisor_absence):
            self.assertEqual(lease,lane["lease"])
            self.assertTrue(supervisor_absence(lease))
            return {"state":"RELEASED"}
        with contextlib.ExitStack() as stack:
            for name,value in (("_read_private_relay_frontend_journal",record),
                    ("_retained_web_snapshots",[old]),("_web_worker_receipts",workers),
                    ("_native_boot_id",boot),("_read_web_resource_inventory",{"current":record["resource_record"]}),
                    ("_expected_relay_generation",{"fixture":True})):
                stack.enter_context(mock.patch.object(tls,name,return_value=value))
            paths=stack.enter_context(mock.patch.object(tls,"_web_resource_paths_absent",return_value=True))
            starts=stack.enter_context(mock.patch.object(proc,"process_start",return_value="19"))
            stack.enter_context(mock.patch.object(f,"_web_relay_lease_ports",return_value=[18000]))
            available=stack.enter_context(mock.patch.object(f,"_web_relay_port_unoccupied",return_value=False))
            reclaim=stack.enter_context(mock.patch.object(f,"release_retired_web_relay_lease",side_effect=release))
            self.assertEqual(owner._reap_rollback_empty_lanes(),"DRAINING")
            supervisor.stop.assert_not_called();reclaim.assert_not_called()
            starts.return_value=None
            paths.return_value=False
            self.assertEqual(owner._reap_rollback_empty_lanes(),"DRAINING")
            supervisor.stop.assert_not_called()
            paths.return_value=True
            generation.verify_exact.return_value=False
            with self.assertRaisesRegex(ValueError,"negative SNI"):
                owner._reap_rollback_empty_lanes()
            supervisor.stop.assert_not_called()
            generation.verify_exact.return_value=True
            self.assertEqual(owner._reap_rollback_empty_lanes(),"DRAINING")
            supervisor.stop.assert_called_once_with(lid)
            reclaim.assert_not_called()
            available.return_value=True
            self.assertEqual(owner._reap_rollback_empty_lanes(),"RETIRED")
            reclaim.assert_called_once()
            supervisor.stop.assert_called_once_with(lid)
            self.assertEqual(supervisor._lanes,{other:survivor})
            self.assertEqual(owner._web_stage["rollback_retiring_lanes"],[])
            self.assertIs(supervisor._ingress,scheduler)
            scheduler.retire.assert_not_called()
            self.assertEqual(owner._reap_rollback_empty_lanes(),"RETIRED")
            reclaim.assert_called_once()

    def _exercise_port_rollback_reservation(self,rb,proof,real,mod,registry,ap,agent_root,owner_key,*,recover_epoch=False,commit_cold=False,interrupt_pre_sql=False):
        """Actual SQLite and allocator mirror/live CAS, synthetic native proof."""
        import time
        import frp_frontend as f
        from types import SimpleNamespace
        from drlink_upgrade_reconcile import apply_upgrade_reconciliation
        ri=rb["intent"];sid=ri["publication_id"];port=ri["candidate_port"]
        before=real.load_registry()
        before_plan=f.plan_pending_web_ingress(self.plane)
        before_row=dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone())
        owner=object.__new__(f.NativePortRollbackReservation)
        owner.plane=self.plane;owner.allocator=real
        owner.generation=SimpleNamespace(base=Path(self.tmp))
        owner.current=mock.Mock(return_value=True)
        def fresh(*_):
            receipt={**proof,"observed_at":int(time.time())}
            receipt["digest"]=f._web_ingress_digest({k:v for k,v in receipt.items() if k!="digest"})
            return receipt
        with mock.patch.object(f,"observe_port_rollback_candidate_absence",side_effect=fresh):
            with self.assertRaisesRegex(ValueError,"request changed"):
                owner.run(sid,"0"*64)
            self.assertEqual(f._port_rollback_holds(self.plane),{})
            if ri["phase"]=="RELEASED":
                # Failure after mirror write, before live write: durable
                # SQLite hold must prevent any competing allocation.
                mirror=registry.parent.parent/"registry.json"
                actual=mod.atomic_write_json
                def fail_live(path,value):
                    if Path(path)==registry:
                        raise OSError("injected live registry fault")
                    return actual(path,value)
                with mock.patch.object(mod,"atomic_write_json",side_effect=fail_live):
                    with self.assertRaisesRegex(OSError,"injected live registry fault"):
                        owner.run(sid,ri["digest"])
                self.assertEqual(real.load_registry(),before)
                self.assertIn(port,json.loads(mirror.read_text())["reserved"])
            else:
                with mock.patch.object(f,"_commit_port_rollback_reservation",side_effect=ValueError("injected commit fault")):
                    with self.assertRaisesRegex(ValueError,"injected commit fault"):
                        owner.run(sid,ri["digest"])
            held=f._port_rollback_holds(self.plane)[sid]
            self.assertEqual(held["state"],"PREPARED")
            from drlink_control_cli import dispatch
            revision=self.plane.current_revision()
            registry_snapshot=registry.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()) as status_output:
                self.assertEqual(dispatch(["show","managed-host",OWNER_A,"remote-services","migration",
                                          "portal","rollback-status"],plane=self.plane),0)
            status=json.loads(status_output.getvalue())
            self.assertEqual(status["state"],"PREPARED")
            self.assertEqual(status["candidate_port"],port)
            self.assertFalse(status["serving_verified"])
            with mock.patch("time.time",return_value=ri["expires_at"]):
                overdue=f.port_web_rollback_operator_status(self.plane,OWNER_A,ri["name"])
                self.assertEqual(overdue["intent_status"],"REQUEST_EXPIRED")
                self.assertEqual(overdue["state"],"PREPARED")
            self.assertEqual((self.plane.current_revision(),registry.read_bytes()),(revision,registry_snapshot))
            self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
            self.assertEqual(f.read_port_rollback_holds(self.tmp),{sid:held})
            self.assertIn(port,real.protected_ports())
            self.assertIn(port,f.web_relay_protected_ports(self.plane))
            with self.assertRaisesRegex(mod.RegistrySchemaError,"Exact endpoint restoration unavailable"):
                real.reserve_remote_service_endpoint(OWNER_B,"rollback-conflict","normal",
                    preserve_port=port,require_exact_port=True)
            with self.assertRaisesRegex(ControlPlaneError,"private web relay lease"):
                self.plane.set_published_service(OWNER_B,"rollback-conflict",public_port=port)
            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",(port,)).fetchone()),held["claim"])
            self.assertFalse(f.main_frps_registration_allowed(self.plane,
                {"proxy_name":"foreign","proxy_type":"tcp","remote_port":port}))
            self.assertFalse(f.main_frps_registration_allowed(self.plane,
                {"proxy_name":ri["candidate_proxy_name"],"proxy_type":"tcp","remote_port":port+2}))
            with self.assertRaisesRegex(ValueError,"reservation retained"):
                f.cancel_port_web_rollback(self.plane,sid,ri["digest"])
            with self.assertRaisesRegex(ControlPlaneError,"rollback quarantine"):
                apply_upgrade_reconciliation(self.plane,before)
            with self.assertRaisesRegex(ValueError,"rollback quarantine"):
                f.assert_web_relay_quiescent(self.tmp)
            # Generic registry writes may preserve an observed half, not
            # manufacture the successor or remove its retained claim.
            with real.remote_service_transaction():
                if ri["phase"]=="RELEASED":
                    with self.assertRaisesRegex(mod.RegistrySchemaError,"must be preserved"):
                        real.save_registry(f._port_rollback_registry_successor(held,before))
                else:
                    changed=real.load_registry()
                    changed["clients"][OWNER_A]["services"]["rs-portal"]["local_port"]+=1
                    with self.assertRaisesRegex(mod.RegistrySchemaError,"must be preserved"):
                        real.save_registry(changed)
            # Losing final SQLite commit after both projections are durable.
            with mock.patch.object(f,"_commit_port_rollback_reservation",side_effect=ValueError("injected final commit fault")):
                with self.assertRaisesRegex(ValueError,"injected final commit fault"):
                    owner.run(sid,ri["digest"])
            self.assertEqual(f._port_rollback_holds(self.plane),{sid:held})
            durable=real.load_registry()
            if ri["phase"]=="RELEASED":
                self.assertIn(port,durable["reserved"])
                self.assertNotIn(ri["candidate_proxy_id"],durable["clients"][OWNER_A]["services"])
                self.assertEqual(durable["clients"][OWNER_B],before["clients"][OWNER_B])
                with real.remote_service_transaction():
                    with self.assertRaisesRegex(mod.RegistrySchemaError,"must be preserved"):
                        real.save_registry(before)
            else:
                self.assertEqual(durable,before)
            # Recovery is permitted after the request expires, but can never
            # reuse a historical socket observation or admit a candidate.
            with mock.patch("time.time",return_value=ri["expires_at"]+1):
                reserved=owner.run(sid,ri["digest"])
                self.assertEqual(reserved["state"],"RESERVED")
                self.assertEqual(owner.run(sid,ri["digest"]),reserved)
            self.assertEqual(f.read_port_rollback_holds(self.tmp),{sid:reserved})
            self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
            self.assertEqual(real.load_registry(),durable)
            if ri["phase"]=="RELEASED":
                self.plane.conn.execute("BEGIN IMMEDIATE")
                try:
                    self.plane.conn.execute("INSERT INTO port_reservations(public_port,client_id,service_id,service_name,released,created_at) "
                        "VALUES(?,?,?,?,0,'fixture')",(port+10,OWNER_A,sid,ri["name"]))
                    self.assertNotEqual(f.plan_pending_web_ingress(self.plane),before_plan)
                finally:
                    self.plane._rollback_open_transaction()
            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),before_row)
            self.assertFalse(f.main_frps_registration_allowed(self.plane,
                {"proxy_name":ri["candidate_proxy_name"],"proxy_type":"tcp","remote_port":port}))
            self.assertEqual(f.port_rollback_delivery(self.plane,
                __import__("drlink_mgmt_sync").MgmtAuthContext(OWNER_A,durable["clients"][OWNER_A],"fixture",1,allocator=real),
                ri["server_epoch"]),{})
            # Stage an exact successor while the reviewed request is current.
            # Recovered numeric claims alone cannot stage after expiry.
            with mock.patch("time.time",return_value=ri["expires_at"]+1):
                with self.assertRaisesRegex(ValueError,"unexpired review"):
                    owner.stage_generation(sid,ri["digest"])
            staged=owner.stage_generation(sid,ri["digest"])
            stage=staged["stage"]
            self.assertEqual(owner.stage_generation(sid,ri["digest"]),staged)
            self.assertEqual(stage["candidate"]["publication"]["row_version"],ri["next_generation"])
            self.assertEqual(stage["candidate"]["registry_service"]["remote_port"],port)
            self.assertIs(stage["candidate"]["registry_service"]["enabled"],False)
            self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
            self.assertEqual(real.load_registry(),durable)
            import drlink_mgmt_sync as sync
            import drlink_v24_runtime as runtime
            import drlink_frpc_supervisor as supervisor
            from cryptography.hazmat.primitives import serialization
            key=agent_root/"etc/frp/client-identity.key"
            key.write_bytes(owner_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            key.chmod(0o600)
            auth=sync.MgmtAuthContext(OWNER_A,durable["clients"][OWNER_A],"fixture",1,allocator=real)
            caps={"state":"connected","port_web_rollback_observation_v1":True,
                "port_web_rollback_generation_v1":True,
                "remote_service_capabilities":list(v24.MANAGED_REQUEST_CAPABILITIES)}
            self.assertNotIn("port_web_rollback_generation",sync.server_report_agent_lifecycle(
                self.plane,auth,{**caps,"port_web_rollback_generation_v1":False}))
            response=sync.server_report_agent_lifecycle(self.plane,auth,caps)
            self.assertEqual(response["port_web_rollback_generation"],stage)
            self.assertEqual(f.port_rollback_generation_delivery(self.plane,auth,"foreign"),{})
            config=runtime._frpc_toml_path(str(agent_root))
            state_path=runtime._client_state_path(str(agent_root))
            original_config=config.read_text()
            original_state=state_path.read_text()
            local_guard=f.agent_port_web_executions(ap.conn)
            with self.assertRaisesRegex(ValueError,"identity or epoch"):
                f.store_agent_port_rollback_generation(ap,stage,root=str(agent_root),observed_epoch="foreign")
            if ri["phase"]=="RELEASED":
                # Existing sibling owns the proposed number locally. Reject
                # until fixture projects an unrelated, non-conflicting Port.
                with self.assertRaisesRegex(ValueError,"conflicts with Agent runtime Port"):
                    f.store_agent_port_rollback_generation(ap,stage,root=str(agent_root),observed_epoch=ri["server_epoch"])
                state=json.loads(original_state)
                state["services"]["other"]["remote_port"]=port+3
                state_path.write_text(json.dumps(state))
                config.write_text(original_config.replace("remotePort = "+str(port),"remotePort = "+str(port+3)))
            # The registration wire proof may travel only over verified
            # native TLS. Use a disposable CA and the existing canonical
            # transport in this isolated fixture, not a real host change.
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            from cryptography.x509.oid import NameOID
            from datetime import datetime,timedelta,timezone
            ca=agent_root/"fixture-ca.pem"
            cn=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"fixture")])
            now_cert=datetime.now(timezone.utc)
            cert=x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(owner_key.public_key()).serial_number(
                x509.random_serial_number()).not_valid_before(now_cert-timedelta(days=1)).not_valid_after(
                now_cert+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(
                owner_key,hashes.SHA256())
            ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            config.write_text(config.read_text().replace("transport.tls.enable = true",
                "transport.tls.enable = true\ntransport.tls.trustedCaFile = "+json.dumps(str(ca)),1))
            untouched_config=config.read_bytes()
            untouched_state=state_path.read_bytes()
            receipt=f.store_agent_port_rollback_generation(ap,stage,root=str(agent_root),observed_epoch=ri["server_epoch"])
            self.assertEqual(f.store_agent_port_rollback_generation(ap,stage,root=str(agent_root),observed_epoch=ri["server_epoch"]),receipt)
            draft=runtime.render_port_rollback_candidate(config.read_text(),json.loads(state_path.read_text()),stage)
            self.assertEqual(set(supervisor.split_config(draft)),{ri["candidate_proxy_name"]})
            self.assertEqual(receipt["configuration_digest"],supervisor.digest(draft))
            with self.assertRaisesRegex(ValueError,"dedicated execution owner"):
                supervisor.reject_detached_rollback_candidate(draft)
            # Validate the actual detached TOML against the pinned native
            # FRP binary (verify only, no client/server network process).
            import platform,tarfile,hashlib,subprocess
            arch={"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
            binary=None
            if platform.system()=="Linux" and arch:
                package=ROOT/"third_party/frp/v0.71.0"
                archive=package/("binaries/frp_0.71.0_linux_"+arch+".tar.gz")
                qualification=json.loads((package/"QUALIFICATION.json").read_text())
                approved=next(v["sha256"] for v in qualification["supported_platforms"] if v["filename"]==archive.name)
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(),approved)
                binary=agent_root/"fixture-frpc"
                with tarfile.open(archive) as tar:
                    member=next(m for m in tar.getmembers() if m.name.endswith("/frpc") and m.isfile())
                    binary.write_bytes(tar.extractfile(member).read())
                binary.chmod(0o700)
                detached=agent_root/"fixture-detached.toml"
                detached.write_text(draft);detached.chmod(0o600)
                checked=subprocess.run([str(binary),"verify","-c",str(detached)],stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,timeout=10)
                self.assertEqual(checked.returncode,0,"pinned native FRPC rejected detached candidate")
                detached.unlink()
            self.assertEqual(config.read_bytes(),untouched_config)
            self.assertEqual(state_path.read_bytes(),untouched_state)
            self.assertEqual(f.agent_port_web_executions(ap.conn),local_guard)
            self.assertEqual(f._port_rollback_generation(self.plane,sid)["ack"],None)
            tampered={**receipt,"configuration_digest":"0"*64}
            with self.assertRaisesRegex(ValueError,"signature rejected"):
                f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],tampered)
            reply=sync.server_report_agent_lifecycle(self.plane,auth,{**caps,"port_web_rollback_generation_ack":receipt})
            self.assertEqual(reply["port_web_rollback_generation_ack"],receipt)
            self.assertEqual(f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],receipt),{
                "port_web_rollback_generation":stage,"port_web_rollback_generation_ack":receipt})
            signed=sync._with_response_mac(reply,auth)
            with mock.patch.object(sync,"_load_response_mac",return_value=auth.client["mgmt_mac_key"]):
                self.assertEqual(sync._verify_response_mac(dict(signed),request_nonce=auth.nonce,require_key=True)
                    ["port_web_rollback_generation_ack"],receipt)
                with self.assertRaises(sync.MgmtSyncError):
                    sync._verify_response_mac({**signed,"port_web_rollback_generation_ack":tampered},
                        request_nonce=auth.nonce,require_key=True)
            reopened=ControlPlane(self.tmp,read_only=True)
            try:
                self.assertEqual(f._port_rollback_generation(reopened,sid),{"stage":stage,"ack":receipt})
            finally:
                reopened.close()
            self.assertFalse(f.main_frps_registration_allowed(self.plane,
                {"proxy_name":ri["candidate_proxy_name"],"proxy_type":"tcp","remote_port":port,
                 "user":{"run_id":"fixture","metas":{"drlinkRollbackStage":stage["digest"]}}}))
            self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
            self.assertEqual(real.load_registry(),durable)
            import drlink_runtime_policy as policy
            self.assertEqual(policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                source_ip="198.51.100.9")["decision"],"DENY")
            # Renew the non-executable challenge only after expiry and fresh
            # proof, never accept the old signed receipt for the new challenge.
            if stage["expires_at"]<ri["expires_at"]:
                with mock.patch("time.time",return_value=stage["expires_at"]):
                    renewed=owner.stage_generation(sid,ri["digest"])
                    self.assertNotEqual(renewed["stage"]["digest"],stage["digest"])
                    self.assertIsNone(renewed["ack"])
                    with self.assertRaisesRegex(ValueError,"invalid Port rollback generation observation"):
                        f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],receipt)
                    updated=f.store_agent_port_rollback_generation(ap,renewed["stage"],root=str(agent_root),
                        observed_epoch=ri["server_epoch"])
                    self.assertEqual(f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],updated)
                        ["port_web_rollback_generation_ack"],updated)
            # The next explicit native-owner operation authorizes only one
            # registration, not data access or an ordinary desired service.
            staged_record=f._port_rollback_generation(self.plane,sid)
            active_stage=staged_record["stage"]
            journal_path=agent_root/"fixture-main-frps-journal"
            with journal_path.open("w+b") as journal:
                journal.write(b"fixture header\n");journal.flush()
                offset=journal.tell()
                def native_proof(*_):
                    value={**fresh(),"journal_identity":f._main_frps_journal_identity(journal)}
                    value["digest"]=f._web_ingress_digest({k:v for k,v in value.items() if k!="digest"})
                    return value
                with mock.patch.object(f,"observe_port_rollback_candidate_absence",side_effect=native_proof), \
                     mock.patch("time.time",return_value=active_stage["issued_at"]+1):
                    with self.assertRaisesRegex(ValueError,"exact signed stage"):
                        owner.stage_generation(sid,ri["digest"],registration_stage="0"*64)
                    armed=owner.stage_generation(sid,ri["digest"],registration_stage=active_stage["digest"])
                    grant=armed["grant"]
                    self.assertEqual(owner.stage_generation(sid,ri["digest"],registration_stage=active_stage["digest"]),armed)
                    with self.assertRaisesRegex(ValueError,"grant retained"):
                        owner.stage_generation(sid,ri["digest"])
                    self.assertNotIn("port_web_rollback_registration_grant",sync.server_report_agent_lifecycle(self.plane,auth,caps))
                    delivered=sync.server_report_agent_lifecycle(self.plane,auth,{**caps,"port_web_rollback_registration_v1":True})
                    self.assertEqual(delivered["port_web_rollback_registration_grant"],grant)
                    with self.assertRaisesRegex(ValueError,"grant drain pending"):
                        owner.abort(sid,ri["digest"])
                    signed_proof=f.store_agent_port_rollback_registration(ap,active_stage,grant,root=str(agent_root),
                        observed_epoch=ri["server_epoch"])
                    self.assertEqual(f.store_agent_port_rollback_registration(ap,active_stage,grant,root=str(agent_root),
                        observed_epoch=ri["server_epoch"]),signed_proof)
                    wire=runtime.render_port_rollback_registration_candidate(config.read_text(),
                        json.loads(state_path.read_text()),armed,signed_proof,public_key=auth.client["mgmt_pubkey"])
                    self.assertEqual(set(supervisor.split_config(wire)),{ri["candidate_proxy_name"]})
                    launch=f.retain_agent_rollback_launch(ap,active_stage,grant,
                        invocation="a"*32,boot_id="12345678-1234-1234-1234-123456789abc")
                    self.assertEqual(launch["state"],"PENDING")
                    self.assertEqual(f.retain_agent_rollback_launch(ap,active_stage,grant,
                        invocation="a"*32,boot_id=launch["boot_id"]),launch)
                    with self.assertRaisesRegex(ValueError,"unavailable or consumed"):
                        f.consume_agent_rollback_launch(ap,launch,invocation="b"*32,
                            boot_id=launch["boot_id"],root=str(agent_root))
                    context=f.consume_agent_rollback_launch(ap,launch,invocation=launch["invocation"],
                        boot_id=launch["boot_id"],root=str(agent_root))
                    self.assertEqual(context["wire"],wire)
                    reopened_agent=ControlPlane(str(agent_root),read_only=True)
                    try:
                        self.assertEqual(f.agent_rollback_launches(reopened_agent.conn)[grant["digest"]]["state"],"CONSUMED")
                    finally:
                        reopened_agent.close()
                    with self.assertRaisesRegex(ValueError,"unavailable or consumed"):
                        f.consume_agent_rollback_launch(ap,launch,invocation=launch["invocation"],
                            boot_id=launch["boot_id"],root=str(agent_root))
                    f.withdraw_agent_rollback_launches(ap,keep=grant["digest"])
                    self.assertEqual(f.agent_rollback_launches(ap.conn)[grant["digest"]]["state"],"CONSUMED")
                    observation={"version":1,"state":"CANDIDATE_CHILD_OBSERVED","activation":"NOT_ACTIVE",
                        "grant_digest":grant["digest"],"stage_digest":active_stage["digest"],
                        "boot_id":launch["boot_id"],"invocation":launch["invocation"],"parent_pid":100,
                        "parent_start":"10","pid":101,"process_start":"11","proxy_name":ri["candidate_proxy_name"],
                        "configuration_digest":supervisor.digest(wire),"local_ready":True,"run_id":"run-one",
                        "expires_at":grant["expires_at"],"observed_at":int(time.time())}
                    child_receipt=f.sign_agent_rollback_child_observation(ap,active_stage,grant,observation,root=str(agent_root))
                    with self.assertRaisesRegex(ValueError,"signature rejected"):
                        f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],
                            registration_capable=True,child_receipt={**child_receipt,"observation":{**observation,"run_id":"foreign"}})
                    child_delivery=sync.server_report_agent_lifecycle(self.plane,auth,{**caps,
                        "port_web_rollback_registration_v1":True,"port_web_rollback_child_receipt":child_receipt})
                    self.assertEqual(child_delivery["port_web_rollback_child_receipt"],child_receipt)
                    self.assertEqual(f._port_rollback_generation(self.plane,sid)["child"],child_receipt)
                    with self.assertRaisesRegex(ValueError,"identity changed"):
                        f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],registration_capable=True,
                            child_receipt=f.sign_agent_rollback_child_observation(ap,active_stage,grant,
                                {**observation,"run_id":"foreign"},root=str(agent_root)))
                    with self.assertRaisesRegex(ValueError,"dedicated execution owner"):
                        supervisor.reject_detached_rollback_candidate(wire)
                    if binary is not None:
                        detached=agent_root/"fixture-signed.toml"
                        detached.write_text(wire);detached.chmod(0o600)
                        checked=subprocess.run([str(binary),"verify","-c",str(detached)],stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,timeout=10)
                        self.assertEqual(checked.returncode,0,"pinned native FRPC rejected signed candidate")
                        detached.unlink();binary.unlink()
                    content={"proxy_name":ri["candidate_proxy_name"],"proxy_type":"tcp","remote_port":port,
                        "user":{"user":"","run_id":"run-one","metas":{"drlinkRollbackStage":active_stage["digest"],
                            "drlinkRollbackExecution":json.dumps(signed_proof)}}}
                    native=grant["native"]
                    header={"tracking":True,"boot_id":native["boot_id"],"invocation":native["invocation"],
                        "config":{"sha256":native["config_sha256"]},"binary":{"sha256":native["binary_sha256"]}}
                    process=SimpleNamespace(pid=native["pid"],start=native["process_start"],current=lambda:True)
                    def gate(body,request="request-one",h=header,proc=process):
                        journal.seek(offset)
                        event=f._main_frps_registration_event("NewProxy",body,request)
                        return f._main_frps_rollback_registration_allowed(self.plane,body,h,proc,journal,event)
                    self.assertFalse(gate({**content,"remote_port":port+1}))
                    self.assertFalse(gate({**content,"group":"foreign"}))
                    self.assertFalse(gate(content,h={**header,"invocation":"0"*32}))
                    self.assertFalse(gate(content,proc=SimpleNamespace(pid=process.pid+1,start=process.start,current=lambda:True)))
                    bad={**signed_proof,"signature":receipt["signature"]}
                    bad_content={**content,"user":{**content["user"],"metas":{**content["user"]["metas"],
                        "drlinkRollbackExecution":json.dumps(bad)}}}
                    with self.assertRaisesRegex(ValueError,"signature rejected"):
                        gate(bad_content)
                    self.assertTrue(gate(content))
                    # Simulate the existing native callback's durable append.
                    event=f._main_frps_registration_event("NewProxy",content,"request-one")
                    journal.seek(0,2);journal.write((json.dumps(event)+"\n").encode());journal.flush()
                    journal.seek(offset)
                    self.assertEqual(f._rollback_candidate_registration_event(journal,armed),event)
                    # Actual mirror/live disabled successor projection. Only
                    # native correlation is synthetic in this fixture.
                    current_record=f._port_rollback_generation(self.plane,sid)
                    correlated={"version":1,"state":"CANDIDATE_CORRELATED","activation":"NOT_ACTIVE",
                        "publication_id":sid,"grant_digest":grant["digest"],"stage_digest":active_stage["digest"],
                        "run_id":event["run_id"],"request_id":event["request_id"],"proxy_name":event["name"],
                        "port":port,"listener":{"family":"tcp","address":"0100007F","inode":12345},
                        **{k:native[k] for k in ("boot_id","invocation","pid","process_start")},
                        "journal_identity":f._main_frps_journal_identity(journal),"observed_at":int(time.time()),
                        "agent_child_digest":f._web_ingress_digest(current_record["child"])}
                    correlated["digest"]=f._web_ingress_digest(correlated)
                    mirror=registry.parent.parent/"registry.json"
                    actual=mod.atomic_write_json
                    def fail_live_effect(path,value):
                        if Path(path)==registry:
                            raise OSError("injected effect live write fault")
                        return actual(path,value)
                    bad_proof={**correlated,"run_id":"foreign"}
                    bad_proof["digest"]=f._web_ingress_digest({k:v for k,v in bad_proof.items() if k!="digest"})
                    with mock.patch.object(f,"observe_port_rollback_candidate_registration",return_value=bad_proof):
                        with self.assertRaisesRegex(ValueError,"invalid correlated"):
                            owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"])
                    self.assertIsNone(f._rollback_effect(self.plane,sid,f._port_rollback_holds(self.plane)[sid]))
                    with mock.patch.object(f,"observe_port_rollback_candidate_registration",return_value=correlated):
                        with mock.patch.object(mod,"atomic_write_json",side_effect=fail_live_effect):
                            with self.assertRaisesRegex(OSError,"injected effect live write fault"):
                                owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"])
                        hold=f._port_rollback_holds(self.plane)[sid]
                        effect=f._rollback_effect(self.plane,sid,hold)
                        self.assertEqual(effect["state"],"APPLYING")
                        self.assertEqual(real.load_registry(),durable)
                        old,successor,side=f._rollback_effect_registry_views(hold,effect,real.load_registry())
                        self.assertEqual(side,"PREDECESSOR")
                        if mirror.exists():
                            self.assertEqual(f._rollback_effect_registry_views(hold,effect,json.loads(mirror.read_text()))[2],"CANDIDATE")
                        with real.remote_service_transaction():
                            with self.assertRaisesRegex(mod.RegistrySchemaError,"must be preserved"):
                                real.save_registry(successor)
                        self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
                        store=f._store_rollback_effect
                        def fail_commit(plane,publication,value):
                            if value["state"]=="REGISTRY_COMMITTED":
                                raise ValueError("injected effect SQLite commit fault")
                            return store(plane,publication,value)
                        with mock.patch.object(f,"_store_rollback_effect",side_effect=fail_commit):
                            with self.assertRaisesRegex(ValueError,"injected effect SQLite commit fault"):
                                owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"])
                        self.assertEqual(real.load_registry(),successor)
                        reopened=ControlPlane(self.tmp,read_only=True)
                        try:
                            retained=f._rollback_effect(reopened,sid,f._port_rollback_holds(reopened)[sid])
                            self.assertEqual(retained["state"],"APPLYING")
                        finally:
                            reopened.close()
                        committed=owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"])
                        self.assertEqual(committed["state"],"REGISTRY_COMMITTED")
                        self.assertEqual(real.load_registry(),successor)
                        candidate=successor["clients"][ri["owner_id"]]["services"][ri["candidate_proxy_id"]]
                        self.assertIs(candidate["enabled"],False)
                        self.assertEqual(candidate["name"],ri["candidate_proxy_id"])
                        self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
                        self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),before_row)
                        self.assertEqual(owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"]),committed)
                        with real.remote_service_transaction():
                            with self.assertRaisesRegex(mod.RegistrySchemaError,"must be preserved"):
                                real.save_registry(durable)
                        with self.assertRaisesRegex(ValueError,"grant drain pending"):
                            owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"],reverse=True)
                        self.assertFalse(gate(content))
                    # Adoption can only continue the consumed exact child and
                    # cannot revive its original registration permission.
                    adopt_caps={**caps,"port_web_rollback_registration_v1":True,
                        "port_web_rollback_adoption_v1":True}
                    issue_time=grant["expires_at"]-10
                    with mock.patch("time.time",return_value=issue_time):
                        observation={**observation,"observed_at":issue_time}
                        latest=f.sign_agent_rollback_child_observation(ap,active_stage,grant,observation,root=str(agent_root))
                        f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],
                            registration_capable=True,child_receipt=latest)
                        initial_proof={**correlated,"observed_at":issue_time,
                            "agent_child_digest":f._web_ingress_digest(latest)}
                        initial_proof["digest"]=f._web_ingress_digest({k:v for k,v in initial_proof.items() if k!="digest"})
                        with mock.patch.object(f,"observe_port_rollback_candidate_registration",return_value=initial_proof):
                            adopted=owner.adopt_existing_child(sid,ri["digest"],grant["digest"])
                            self.assertEqual(owner.adopt_existing_child(sid,ri["digest"],grant["digest"]),adopted)
                        lease=adopted["lease"]
                        self.assertGreater(lease["expires_at"],grant["expires_at"])
                        self.assertEqual(lease["sequence"],1)
                        self.assertNotIn("port_web_rollback_registration_grant",
                            f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],registration_capable=True))
                        delivery=sync.server_report_agent_lifecycle(self.plane,auth,adopt_caps)
                        self.assertEqual(delivery["port_web_rollback_adoption"],lease)
                        self.assertNotIn("port_web_rollback_registration_grant",delivery)
                        late=sync.server_report_agent_lifecycle(self.plane,auth,{**adopt_caps,
                            "port_web_rollback_child_receipt":latest})
                        self.assertEqual(late["port_web_rollback_child_receipt"],latest)
                        self.assertEqual(late["port_web_rollback_adoption"],lease)
                        self.assertNotIn("port_web_rollback_registration_grant",late)
                        self.assertEqual(f._port_rollback_generation(self.plane,sid)["child"],latest)
                        self.assertNotIn("port_web_rollback_adoption",
                            sync.server_report_agent_lifecycle(self.plane,auth,caps))
                        with self.assertRaisesRegex(ValueError,"live child changed"):
                            f.retain_agent_rollback_adoption(ap,lease,{**observation,"pid":102},
                                root=str(agent_root),observed_epoch=ri["server_epoch"])
                        local=f.retain_agent_rollback_adoption(ap,lease,observation,root=str(agent_root),observed_epoch=ri["server_epoch"])
                        self.assertEqual(f.retain_agent_rollback_adoption(ap,lease,observation,root=str(agent_root),
                            observed_epoch=ri["server_epoch"]),local)
                    renewal_time=grant["expires_at"]+2
                    with mock.patch("time.time",return_value=renewal_time):
                        consumed=f.agent_rollback_launches(ap.conn)[grant["digest"]]
                        self.assertEqual(f.agent_rollback_launch_context(ap,consumed,root=str(agent_root),adoption=lease)["wire"],wire)
                        with self.assertRaisesRegex(ValueError,"authority changed"):
                            f.agent_rollback_launch_context(ap,consumed,root=str(agent_root))
                        observation={**observation,"observed_at":renewal_time,"adoption_digest":lease["digest"],
                            "adoption_expires_at":lease["expires_at"]}
                        adopted_receipt=f.sign_agent_rollback_adoption_receipt(ap,lease,observation,root=str(agent_root))
                        with self.assertRaisesRegex(ValueError,"identity changed"):
                            f.port_rollback_adoption_delivery(self.plane,auth,ri["server_epoch"],
                                {**adopted_receipt,"observation":{**observation,"run_id":"foreign"}})
                        confirmed=sync.server_report_agent_lifecycle(self.plane,auth,{**adopt_caps,
                            "port_web_rollback_adoption_receipt":adopted_receipt})
                        self.assertEqual(confirmed["port_web_rollback_adoption_receipt"],adopted_receipt)
                        prior=f._rollback_adoption(self.plane,sid,hold)
                        native_proof={**correlated,"state":"ADOPTED_CHILD_CORRELATED","observed_at":renewal_time,
                            "adoption_digest":lease["digest"],"agent_child_digest":f._web_ingress_digest(adopted_receipt)}
                        native_proof["digest"]=f._web_ingress_digest({k:v for k,v in native_proof.items() if k!="digest"})
                        before_meta=dict(self.plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone())
                        before_history=dict(self.plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB 'port_web_*'").fetchall())
                        with mock.patch.object(f,"observe_port_rollback_candidate_registration",return_value=native_proof):
                            if ri["phase"]=="RELEASED":
                                # The release fixture has allocated the old
                                # numeric port to OWNER_B, which is no part of
                                # the Web plan, or retained a RETIRING cold
                                # lease, which is no serving authority. Then
                                # simulate exact reaping in this isolated
                                # fixture (no native processes).
                                stale_records=f._web_relay_leases_locked(self.plane)[0]
                                self.assertTrue(stale_records)
                                if any(r["phase"]=="RETIRING" for r in stale_records.values()):
                                    with self.assertRaisesRegex(ValueError,"settled serving cohort|awaits durable journal commit"):
                                        owner.review_publication_successor(sid,ri["digest"],grant["digest"])
                                else:
                                    self.assertEqual({f.web_relay_effective_plan_digest(r) for r in stale_records.values()},
                                        {f.plan_pending_web_ingress(self.plane)["digest"]})
                                self.assertEqual(f._web_relay_leases_locked(self.plane)[0],stale_records)
                                def fixture_reap():
                                    for lid in stale_records:
                                        self.assertEqual(self.plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                                            (f._WEB_RELAY_LEASE_PREFIX+lid,)).rowcount,1)
                                self.plane.operate("fixture-reap","Synthetic old native lane absence",fixture_reap)
                                self.assertFalse(f._web_relay_leases_locked(self.plane)[0])
                            review=owner.review_publication_successor(sid,ri["digest"],grant["digest"])
                            self.assertEqual(review,owner.review_publication_successor(sid,ri["digest"],grant["digest"]))
                            self.assertEqual(review["activation"],"NOT_ACTIVE")
                            self.assertEqual(review["prior_plan"],before_plan)
                            self.assertEqual(review["successor_plan"]["revision"],before_plan["revision"]+1)
                            self.assertEqual(review["successor_publication"]["id"],sid)
                            self.assertEqual(review["successor_publication"]["row_version"],ri["next_generation"])
                            self.assertEqual(review["successor_publication"]["public_port"],port)
                            self.assertEqual(review["successor_publication"]["publication_mode"],"port")
                            self.assertEqual(review["successor_publication"]["enabled"],0)
                            self.assertEqual(review["successor_metadata"]["runtime_verified"],0)
                            self.assertEqual(review["successor_plan"]["routes"],[r for r in before_plan["routes"] if r["id"]!=sid])
                            self.assertNotIn(sid,review["successor_bindings"])
                            self.assertEqual(review["mode"],"LIVE_LAST_ROUTE" if review["cohort"] else "COLD")
                            for lane in review["lanes"].values():
                                self.assertEqual(lane["action"],"RETIRE")
                                self.assertIsNone(lane["successor_scope"])
                                self.assertTrue(lane["quarantined_wire_ports"])
                            if review["cohort"]:
                                import base64
                                import frp_mgmt_auth as mgmt
                                from cryptography.hazmat.primitives import hashes
                                from cryptography.hazmat.primitives.asymmetric import ec
                                records=f._web_relay_leases_locked(self.plane)[0]
                                lid,serving=next(iter(records.items()))
                                # Allocator fixture bypasses its constructor; use
                                # its real nonce implementation in the test root.
                                real.nonce_file=Path(real.registry_file).resolve().parent/"mgmt-nonces.json"
                                verifier=sync.AllocatorMgmtVerifier(real)
                                target=f.rollback_publication_candidate(review)
                                import runpy,threading
                                from types import SimpleNamespace
                                plugin=runpy.run_path(str(ROOT/"server/frp-access-plugin.py"))
                                native=object.__new__(plugin["SharedRelayFrontendOwner"])
                                native.supervisor=SimpleNamespace(_lock=threading.RLock(),_allocator=real,
                                    _plane=self.plane,_observe_public_ingress=lambda *_:serving)
                                native.reconcile_port_rollback_readiness=mock.Mock(return_value=review)
                                self.assertIsNone(native._current_rollback_publication_consent_review())
                                self.assertEqual(native.select_rollback_publication_consents(stage_digest=ri["digest"],
                                    grant_digest=grant["digest"]),target)
                                with self.assertRaisesRegex(ValueError,"every serving owner"):
                                    native.review_rollback_publication_consents()
                                request={"protocol_version":7,"lease_id":lid,
                                    "server_epoch":serving["scope"]["server_epoch"],
                                    "scope_digest":serving["scope"]["digest"]}
                                def signed(body,authorize):
                                    path="/v1/web-relay/promote" if authorize else "/v1/web-relay/status"
                                    op=mgmt.MGMT_OP_WEB_RELAY_PROMOTE if authorize else mgmt.MGMT_OP_WEB_RELAY_STATUS
                                    raw=json.dumps(body).encode()
                                    timestamp=int(time.time());nonce=mgmt.new_nonce()
                                    message=mgmt.signed_message(OWNER_A,raw,timestamp,nonce,op=op,method="POST",path=path)
                                    if isinstance(message,str):message=message.encode()
                                    signature=base64.b64encode(owner_key.sign(message,ec.ECDSA(hashes.SHA256()))).decode()
                                    headers={"X-Machine-Id":OWNER_A,"X-Timestamp":str(timestamp),"X-Mgmt-Nonce":nonce,
                                        "X-Mgmt-Signature":signature,"X-Mgmt-Auth":"1"}
                                    return headers,raw
                                def verify7(body,authorize,observe=None):
                                    headers,raw=signed(body,authorize)
                                    return f.authenticated_rollback_publication(self.plane,verifier,headers,raw,
                                        authorize=authorize,observe=observe or (lambda *_:(serving,review)))
                                no_receipt,status=verify7(request,False)
                                self.assertIsNone(no_receipt)
                                self.assertEqual(status["candidate"],target)
                                with self.assertRaisesRegex(ValueError,"candidate changed"):
                                    verify7({**request,**target,"lane_digest":"0"*64},True)
                                headers,raw=signed({**request,**target},True)
                                receipt,reply=f.authenticated_rollback_publication(self.plane,verifier,headers,raw,
                                    authorize=True,observe=lambda *_:(serving,review))
                                self.assertEqual(f.assert_rollback_publication_consents(review,{lid:receipt})["state"],
                                    "AUTHORIZED_NOT_ACTIVE")
                                headers2,raw2=signed({**request,**target},True)
                                self.assertEqual(native.rollback_publication_request(verifier,headers2,raw2,
                                    authorize=True)["digest"],receipt["digest"])
                                self.assertEqual(native.review_rollback_publication_consents(),
                                    f.assert_rollback_publication_consents(review,{lid:receipt}))
                                native.reconcile_port_rollback_readiness.return_value={"state":"ROLLBACK_DEFERRED"}
                                with self.assertRaisesRegex(ValueError,"review unavailable"):
                                    native.review_rollback_publication_consents()
                                native.reconcile_port_rollback_readiness.return_value=review
                                self.assertEqual(native.select_rollback_publication_consents(stage_digest=ri["digest"],
                                    grant_digest=grant["digest"]),target)
                                self.assertEqual(native.review_rollback_publication_consents()["state"],
                                    "AUTHORIZED_NOT_ACTIVE")
                                mac=reply.pop("response_hmac")
                                self.assertEqual(mac,mgmt.hmac_hex(auth.client["mgmt_mac_key"],mgmt.canonical_json(reply)))
                                with self.assertRaisesRegex(sync.MgmtAuthError,"replayed"):
                                    f.authenticated_rollback_publication(self.plane,verifier,headers,raw,
                                        authorize=True,observe=lambda *_:(serving,review))
                                with self.assertRaisesRegex(ValueError,"native authority changed"):
                                    verify7({**request,**target},True,observe=mock.Mock(
                                        side_effect=[(serving,review),(serving,None)]))
                                with self.assertRaisesRegex(ValueError,"invalid Port finalization request"):
                                    f.authenticated_port_finalization(self.plane,verifier,headers,raw,
                                        authorize=True,observe=lambda *_:(serving,review))
                                def exercise_last_route():
                                    # Actual signed last-route selection and SQLite
                                    # transaction, with native frontend/worker proof
                                    # supplied by the existing isolated fixture.
                                    tls=drlink_mcp_tls
                                    controls=[serving["material_receipt"]["control_review"]]
                                    route=next(r for r in review["prior_plan"]["routes"] if r["id"]==sid)
                                    binding=review["prior_bindings"][sid]
                                    web={"schema_version":1,"plan_digest":review["prior_plan"]["digest"],
                                        "server_epoch":ri["server_epoch"],"http_port":80,"ipv6":False,"public_http":True,
                                        "socket_generation":"4"*32,
                                        "routes":[{"publication_id":sid,"lease_id":lid,"relay_port":binding["port"],
                                            **{k:route.get(k) for k in ("hostname","owner_id","proxy_name","generation",
                                                "selector_digest","public_scheme","application","tls_mode","certificate",
                                                "origin_tls_name","origin_trust_sha256")}}]}
                                    # Use real journal projection inputs but no live
                                    # reload or host process observation.
                                    resource={"digest":"6"*64,"boot_id":native_proof["boot_id"]}
                                    active={"schema_version":3,"resource_phase":"ACTIVE","candidate_sha256":"7"*64,
                                        "candidate":b"active","current_reviews":controls,"current_web_review":web,
                                        "resource_record":resource}
                                    clean={"schema_version":3,"resource_phase":"RETIRING","candidate_sha256":"8"*64,
                                        "previous_sha256":active["candidate_sha256"],"previous":b"active",
                                        "candidate":b"clean","previous_reviews":controls,"previous_web_review":web,
                                        "current_reviews":[],"current_web_review":None,"resource_record":resource}
                                    cold={"frontend_sha256":clean["candidate_sha256"],"boot_id":native_proof["boot_id"],
                                        "invocation":"f"*32,"master_pid":125,"master_start":"44","workers":[[126,"45"]]}
                                    self.plane.conn.execute("BEGIN IMMEDIATE")
                                    try:
                                        from frp_server_config import load_config
                                        cfg=load_config(Path(self.tmp)/"etc/drlink/config.json")
                                        state=real.load_registry()
                                        def choose():
                                            return f._write_last_route_selection(self.plane,hold,cfg,state,review,
                                                {lid:receipt},native_proof,active,[RETIRED_WORKER])
                                        with self.assertRaisesRegex(ValueError,"every serving owner"):
                                            f._write_last_route_selection(self.plane,hold,cfg,state,review,
                                                {},native_proof,active,[RETIRED_WORKER])
                                        selected=choose()
                                        self.assertEqual(selected["state"],"LAST_ROUTE_DRAINING")
                                        self.assertEqual(f.pending_last_route_publication(self.plane),(hold,selected))
                                        self.assertEqual(f._web_relay_leases_locked(self.plane)[0][lid]["phase"],"RETIRING")
                                        with self.assertRaisesRegex(ValueError,"dedicated serving recovery"):
                                            f._assert_port_rollback_hold_sqlite(self.plane,hold)
                                        with self.assertRaisesRegex(ValueError,"cold selection"):
                                            f._write_last_route_publication(self.plane,hold,selected,cfg,state)
                                        with self.assertRaisesRegex(ValueError,"journal changed"):
                                            f._write_last_route_cold_retirement(self.plane,hold,selected,
                                                {**clean,"previous_sha256":"0"*64},cold)
                                        # Preserve original predecessor when a retry
                                        # sees the already-clean configuration.
                                        retry=tls._last_route_retirement_journal(selected,clean,b"clean",b"clean",{})
                                        self.assertEqual(base64.b64decode(retry["previous"]),b"active")
                                        self.assertEqual(retry["previous_web_review"],web)
                                        retired=f._write_last_route_cold_retirement(self.plane,hold,selected,clean,cold)
                                        self.assertEqual(retired["state"],"LAST_ROUTE_COLD_RETIRED")
                                        self.assertEqual(f._write_last_route_cold_retirement(self.plane,hold,retired,clean,cold),retired)
                                        with self.assertRaisesRegex(ValueError,"local retirement receipt missing"):
                                            f._write_last_route_publication(self.plane,hold,retired,cfg,state)
                                        lane=f._web_relay_leases_locked(self.plane)[0][lid]
                                        lane={**lane,"retirement_receipt":{"claim_id":lane["runtime_claim"]["claim_id"],
                                            "scope_digest":lane["scope"]["digest"],
                                            "material_digest":f._web_ingress_digest(lane["material_receipt"]),
                                            "direct_digest":f._web_ingress_digest({}),"retired_at":int(time.time())}}
                                        f._web_relay_store_lease(self.plane,lane)
                                        self.plane.conn.execute("SAVEPOINT last_commit_fault")
                                        with mock.patch.object(f,"_store_live_rollback_publication",
                                                side_effect=ValueError("injected last commit fault")):
                                            with self.assertRaisesRegex(ValueError,"injected last commit fault"):
                                                f._write_last_route_publication(self.plane,hold,retired,cfg,state)
                                        self.plane.conn.execute("ROLLBACK TO last_commit_fault")
                                        self.plane.conn.execute("RELEASE last_commit_fault")
                                        self.assertEqual(f._rollback_publication_preparation(self.plane,sid,hold),retired)
                                        # Historical consent is not registration
                                        # authority; commit remains disabled even
                                        # after the bounded adoption lease expires.
                                        with mock.patch("time.time",return_value=lease["expires_at"]+1):
                                            result=f._write_last_route_publication(self.plane,hold,retired,cfg,state)
                                        committed=result["preparation"]
                                        self.assertEqual(committed["state"],"SQL_COMMITTED_LAST_ROUTE")
                                        self.assertEqual(committed["retired_leases"],{lid:lane})
                                        self.assertIsNone(f.pending_last_route_publication(self.plane))
                                        self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),
                                            review["successor_publication"])
                                        self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",(port,)).fetchone()),hold["claim"])
                                        self.assertTrue(f.port_rollback_candidate_fenced(self.plane,ri["candidate_proxy_name"]))
                                        self.assertTrue(f.port_web_legacy_fenced(self.plane,sid))
                                        self.plane.conn.execute("DELETE FROM system_meta WHERE key=?",(f._WEB_RELAY_LEASE_PREFIX+lid,))
                                        self.assertTrue(f._assert_committed_cold_publication_sqlite(self.plane,hold,committed,ri["server_epoch"]))
                                    finally:
                                        self.plane._rollback_open_transaction()
                                exercise_last_route()
                            else:
                                self.assertEqual(f.assert_rollback_publication_consents(review,{})["state"],
                                    "COLD_NO_SERVING_COHORT")
                            with mock.patch.object(f,"_project_rollback_frontend_cohort",side_effect=ValueError("injected successor review fault")):
                                with self.assertRaisesRegex(ValueError,"injected successor review fault"):
                                    owner.review_publication_successor(sid,ri["digest"],grant["digest"])
                            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),before_row)
                            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()),before_meta)
                            self.assertEqual(dict(self.plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB 'port_web_*'").fetchall()),before_history)
                            self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
                            if interrupt_pre_sql:
                                # Exercise the complete owner/registry/SQL withdrawal
                                # using real signed adoption and canonical rows. Only
                                # the mixed native journal shape is synthetic here;
                                # its full validator is covered by the LIVE fixture.
                                self.assertEqual(review["mode"],"COLD")
                                boot=native_proof["boot_id"]
                                cold={"frontend_sha256":"e"*64,"boot_id":boot,
                                    "invocation":"f"*32,"master_pid":125,"master_start":"44","workers":[[126,"45"]]}
                                native={"review":review,"consents":{},"native_proof":native_proof,
                                    "resource_digest":"1"*64,"predecessor_resource_digest":"2"*64}
                                recovery={"version":1,"state":"COLD_RETIRED","activation":"NOT_ACTIVE",
                                    "publication_id":sid,"hold_digest":hold["digest"],"native_intent":native,
                                    "sql_preparation_digest":None,"journal_commit":None,
                                    "resource_digests":["1"*64,"2"*64],"workers":{boot:[list(RETIRED_WORKER)]},
                                    "cold_frontend":cold}
                                recovery["digest"]=f._web_ingress_digest(recovery)
                                owner.generation.render_candidate=mock.Mock(return_value=(b"cold",{}))
                                self.plane.operate("fixture interrupted journal","Synthetic retired mixed journal",
                                    lambda:self.plane.conn.execute("INSERT INTO system_meta(key,value) VALUES(?,?)",
                                        (f._PORT_WEB_ROLLBACK_RECOVERY_PREFIX+sid,json.dumps(recovery))))
                                with mock.patch.object(f,"_validate_rollback_publication_native_intent"), \
                                     mock.patch.object(f,"_port_cold_frontend_identity",return_value=cold), \
                                     mock.patch.object(drlink_mcp_tls,"_read_private_relay_frontend_journal",return_value=None), \
                                     mock.patch.object(drlink_mcp_tls,"_read_web_resource_inventory",return_value={}):
                                    with self.assertRaisesRegex(ValueError,"grant drain"):
                                        owner.withdraw_interrupted_frontend(sid,ri["digest"],ri["server_epoch"])
                                    with mock.patch("time.time",return_value=lease["expires_at"]+1):
                                        with self.assertRaisesRegex(ValueError,"cold authority"):
                                            owner.withdraw_interrupted_frontend(sid,ri["digest"],"wrong-epoch")
                                        with mock.patch.object(mod,"atomic_write_json",side_effect=fail_live_effect):
                                            with self.assertRaisesRegex(OSError,"injected effect live write fault"):
                                                owner.withdraw_interrupted_frontend(sid,ri["digest"],ri["server_epoch"])
                                        retained=f._port_rollback_holds(self.plane)[sid]
                                        pending=f._interrupted_rollback_withdrawal(self.plane,sid,retained)
                                        self.assertEqual(pending["recovery"],recovery)
                                        self.assertEqual(pending["adoption"],prior)
                                        self.assertIsNone(f._rollback_publication_recovery(self.plane,sid,retained))
                                        self.assertEqual(f._rollback_effect(self.plane,sid,retained)["state"],"REVERSING")
                                        self.assertIn(port,real.protected_ports())
                                        with self.assertRaisesRegex(ValueError,"selected cold withdrawal"):
                                            owner.abort(sid,ri["digest"])
                                        with self.assertRaisesRegex(ValueError,"forward effects denied"):
                                            f._assert_port_rollback_hold_sqlite(self.plane,retained)
                                        new_epoch=v24.rotate_server_epoch(self.plane)
                                        with mock.patch.object(f,"_commit_port_rollback_abort",side_effect=ValueError("injected abort commit fault")):
                                            with self.assertRaisesRegex(ValueError,"injected abort commit fault"):
                                                owner.withdraw_interrupted_frontend(sid,ri["digest"],new_epoch)
                                        aborting=f._port_rollback_holds(self.plane)[sid]
                                        self.assertEqual(aborting["state"],"ABORTING")
                                        self.assertEqual(f._interrupted_rollback_withdrawal(self.plane,sid,aborting),pending)
                                        self.assertIn(port,real.protected_ports())
                                        result=owner.withdraw_interrupted_frontend(sid,ri["digest"],new_epoch)
                                    self.assertEqual(result["state"],"INTERRUPTED_WITHDRAWN")
                                    self.assertEqual(f._port_rollback_holds(self.plane),{})
                                    key=f._PORT_WEB_ROLLBACK_WITHDRAWN_PREFIX+ri["digest"]
                                    archive=f.port_transition_restore_inventory(self.plane.conn)[key]
                                    self.assertEqual(archive["digest"],result["history_digest"])
                                    self.assertEqual(archive["final_epoch"],new_epoch)
                                    self.assertEqual(archive["recovery"],recovery)
                                    self.assertEqual(archive["adoption"],prior)
                                    self.assertEqual(f.interrupted_rollback_withdrawal_history(self.plane,ri["digest"]),archive)
                                    self.assertIsNone(f.interrupted_rollback_withdrawal_history(self.plane,"0"*64))
                                    corrupted={**archive,"final_epoch":"tampered"}
                                    with self.assertRaisesRegex(ValueError,"invalid interrupted rollback"):
                                        f._validate_interrupted_rollback_withdrawal(corrupted,sid,terminal=True)
                                    self.plane.conn.execute("SAVEPOINT archive_loss")
                                    try:
                                        self.plane.conn.execute("DELETE FROM system_meta WHERE key=?",(key,))
                                        self.assertNotIn(key,f.port_transition_restore_inventory(self.plane.conn))
                                        # Ordinary restore cannot erase history.
                                        with mock.patch.object(f,"port_transition_restore_inventory",side_effect=[
                                                {key:archive},{}]):
                                            with self.assertRaisesRegex(ValueError,"history differs"):
                                                f.assert_port_transition_restore_floor(self.plane.conn,self.plane.conn)
                                    finally:
                                        self.plane.conn.execute("ROLLBACK TO archive_loss")
                                        self.plane.conn.execute("RELEASE archive_loss")
                                    self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),before_row)
                                    self.assertEqual(real.load_registry()["clients"],before["clients"])
                                    self.assertNotIn(port,real.protected_ports())
                                return reserved
                            if commit_cold:
                                self.assertEqual(review["mode"],"COLD")
                                revision=self.plane.current_revision()
                                cold={"frontend_sha256":"e"*64,"boot_id":native_proof["boot_id"],
                                    "invocation":"f"*32,"master_pid":125,"master_start":"44","workers":[[126,"45"]]}
                                owner.generation.render_candidate=mock.Mock(return_value=(b"cold",{}))
                                with mock.patch.object(f,"_port_cold_frontend_identity",return_value=cold):
                                    with self.assertRaisesRegex(ControlPlaneError,"selected review changed"):
                                        owner.commit_cold_publication(sid,ri["digest"],grant["digest"],"0"*64)
                                    with mock.patch.object(f,"_port_cold_frontend_identity",
                                            side_effect=[cold,{**cold,"workers":[[127,"46"]]}]):
                                        with self.assertRaisesRegex(ControlPlaneError,"native authority changed"):
                                            owner.commit_cold_publication(sid,ri["digest"],grant["digest"],review["digest"])
                                    with mock.patch.object(self.plane,"_commit_open_transaction",
                                            side_effect=OSError("injected cold SQL commit failure")):
                                        with self.assertRaisesRegex(ControlPlaneError,"injected cold SQL commit failure"):
                                            owner.commit_cold_publication(sid,ri["digest"],grant["digest"],review["digest"])
                                    self.assertEqual(self.plane.current_revision(),revision)
                                    self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
                                    self.assertEqual(dict(self.plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB 'port_web_*'")),before_history)
                                    self.assertEqual(real.load_registry(),successor)
                                    result=owner.commit_cold_publication(sid,ri["digest"],grant["digest"],review["digest"])
                                prepared=result["preparation"]
                                self.assertEqual(result["state"],"SQL_COMMITTED_COLD")
                                self.assertEqual(result["activation"],"NOT_ACTIVE")
                                self.assertEqual(self.plane.current_revision(),revision+1)
                                self.assertEqual(f.plan_pending_web_ingress(self.plane),review["successor_plan"])
                                self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),review["successor_publication"])
                                self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()),review["successor_metadata"])
                                self.assertEqual(real.load_registry(),successor)
                                self.assertEqual(f._port_rollback_holds(self.plane)[sid],hold)
                                self.assertIn(port,real.protected_ports())
                                self.assertTrue(f.port_rollback_candidate_fenced(self.plane,ri["candidate_proxy_name"]))
                                self.assertFalse(f.main_frps_registration_allowed(self.plane,
                                    {"proxy_name":ri["candidate_proxy_name"],"proxy_type":"tcp","remote_port":port}))
                                self.assertFalse(gate(content))
                                self.assertEqual(f.port_rollback_adoption_delivery(self.plane,auth,ri["server_epoch"]),{})
                                with self.assertRaisesRegex(ValueError,"dedicated serving recovery"):
                                    owner.abort(sid,ri["digest"])
                                with self.assertRaisesRegex(ValueError,"dedicated serving recovery"):
                                    owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"],reverse=True)
                                with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                                    f.port_transition_restore_inventory(self.plane.conn)
                                with mock.patch("time.time",return_value=lease["expires_at"]+1):
                                    self.assertEqual(owner.commit_cold_publication(sid,ri["digest"],grant["digest"],
                                        review["digest"])["preparation"],prepared)
                                    reopened=ControlPlane(self.tmp,read_only=True)
                                    try:
                                        self.assertEqual(f._rollback_publication_preparation(reopened,sid,
                                            f._port_rollback_holds(reopened)[sid]),prepared)
                                        self.assertTrue(f.port_rollback_candidate_fenced(reopened,ri["candidate_proxy_name"]))
                                    finally:
                                        reopened.close()
                                with self.assertRaisesRegex(ValueError,"prior grant drain pending"):
                                    owner.review_committed_cold_recovery(sid,prepared["digest"],ri["server_epoch"])
                                epoch=v24.rotate_server_epoch(self.plane)
                                self.assertNotEqual(epoch,ri["server_epoch"])
                                # New boot and epoch must use a fresh independent
                                # absence receipt, never the old RunID proof.
                                new_cold={**cold,"boot_id":"22222222-2222-4222-8222-222222222222",
                                    "invocation":"9"*32,"master_pid":225,"master_start":"144","workers":[[226,"145"]]}
                                with mock.patch("time.time",return_value=lease["expires_at"]+1):
                                    # Synthetic new boot; use actual file offsets for the new journal.
                                    journal.seek(0);journal.truncate()
                                    journal.write(b"fresh fixture header\n");journal.flush()
                                    restart_offset=journal.tell()
                                    new_absence={**fresh(),"boot_id":new_cold["boot_id"],"invocation":"8"*32,
                                        "pid":223,"process_start":"142","journal_identity":f._main_frps_journal_identity(journal)}
                                    new_absence["digest"]=f._web_ingress_digest({k:v for k,v in new_absence.items() if k!="digest"})
                                    with mock.patch.object(f,"_port_cold_frontend_identity",return_value=new_cold), \
                                         mock.patch.object(f,"observe_port_rollback_candidate_absence",return_value=new_absence):
                                        with self.assertRaisesRegex(ValueError,"successor or epoch changed"):
                                            owner.review_committed_cold_recovery(sid,prepared["digest"],ri["server_epoch"])
                                        with self.assertRaisesRegex(ValueError,"preparation changed"):
                                            owner.review_committed_cold_recovery(sid,"0"*64,epoch)
                                        recovered=owner.review_committed_cold_recovery(sid,prepared["digest"],epoch)
                                        self.assertEqual(recovered["state"],"COLD_RECOVERY_OBSERVED")
                                        self.assertEqual(recovered["activation"],"NOT_ACTIVE")
                                        self.assertEqual(recovered["retained_epoch"],ri["server_epoch"])
                                        self.assertEqual(recovered["current_epoch"],epoch)
                                        self.assertEqual(recovered["absence"],new_absence)
                                        self.assertEqual(recovered["cold_frontend"],new_cold)
                                        self.assertEqual(f._rollback_publication_preparation(self.plane,sid,hold),prepared)
                                        with self.assertRaisesRegex(ValueError,"dedicated serving recovery"):
                                            owner.recover_stale_epoch(sid,ri["digest"],epoch)
                                        self.assertEqual(real.load_registry(),successor)
                                        # New epoch, new challenge; signed historical
                                        # observation is never a registration grant.
                                        f.withdraw_agent_rollback_launches(ap)
                                        with mock.patch.object(drlink_mcp_tls,"_read_private_relay_frontend_journal",return_value=None), \
                                             mock.patch.object(drlink_mcp_tls,"_read_web_resource_inventory",return_value={}):
                                            selected=owner.select_committed_cold_restart(sid,prepared["digest"],epoch)
                                            self.assertEqual(owner.select_committed_cold_restart(sid,prepared["digest"],epoch),selected)
                                            req=selected["request"]
                                            with self.assertRaisesRegex(ValueError,"exact signed restart observation"):
                                                owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                    registration_request=req["digest"])
                                            self.assertEqual(req["server_epoch"],epoch)
                                            self.assertEqual(req["retained_epoch"],ri["server_epoch"])
                                            self.assertNotIn("grant",req)
                                            restart_caps={**adopt_caps,"port_web_rollback_restart_v1":True}
                                            response=sync.server_report_agent_lifecycle(self.plane,auth,restart_caps)
                                            self.assertEqual(response["port_web_rollback_restart"],req)
                                            self.assertNotIn("port_web_rollback_registration_grant",response)
                                            self.assertNotIn("port_web_rollback_restart",sync.server_report_agent_lifecycle(self.plane,auth,adopt_caps))
                                            foreign=sync.MgmtAuthContext(OWNER_B,successor["clients"][OWNER_B],"fixture",1,allocator=real)
                                            with self.assertRaisesRegex(ValueError,"explicitly enrolled"):
                                                f.port_rollback_restart_delivery(self.plane,foreign,epoch)
                                            # The fixture's second owner is not enrolled. Isolate
                                            # owner selection after the enrollment boundary as well.
                                            with mock.patch.object(f,"_relay_management_identity",return_value="foreign"):
                                                self.assertEqual(f.port_rollback_restart_delivery(self.plane,foreign,epoch),{})
                                            with self.assertRaisesRegex(ValueError,"identity or epoch"):
                                                f.store_agent_rollback_restart_observation(ap,req,root=str(agent_root),observed_epoch=ri["server_epoch"])
                                            ack=f.store_agent_rollback_restart_observation(ap,req,root=str(agent_root),observed_epoch=epoch)
                                            self.assertEqual(f.store_agent_rollback_restart_observation(ap,req,root=str(agent_root),observed_epoch=epoch),ack)
                                            bad={**ack,"configuration_digest":"0"*64}
                                            with self.assertRaisesRegex(sync.MgmtSyncError,"not accepted"):
                                                sync.server_report_agent_lifecycle(self.plane,auth,{**restart_caps,"port_web_rollback_restart_ack":bad})
                                            response=sync.server_report_agent_lifecycle(self.plane,auth,{**restart_caps,"port_web_rollback_restart_ack":ack})
                                            self.assertEqual(response["port_web_rollback_restart_ack"],ack)
                                            saved=f._rollback_restart_record(self.plane,sid,hold,prepared)
                                            self.assertEqual(saved["ack"],ack)
                                            self.assertNotIn("port_web_rollback_restart_grant",response)
                                            with self.assertRaisesRegex(ValueError,"exact signed restart observation"):
                                                owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                    registration_request="0"*64)
                                            issued=owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                registration_request=req["digest"])
                                            self.assertEqual(issued["state"],"RESTART_REGISTRATION_SELECTED")
                                            new_grant=issued["registration"]["grant"]
                                            self.assertNotEqual(new_grant["digest"],grant["digest"])
                                            self.assertEqual(new_grant["native"],new_absence)
                                            self.assertEqual(new_grant["remote_port"],port)
                                            self.assertEqual(owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                registration_request=req["digest"]),issued)
                                            self.assertNotIn("port_web_rollback_restart_grant",
                                                sync.server_report_agent_lifecycle(self.plane,auth,restart_caps))
                                            registration_caps={**restart_caps,"port_web_rollback_restart_registration_v1":True}
                                            response=sync.server_report_agent_lifecycle(self.plane,auth,registration_caps)
                                            self.assertEqual(response["port_web_rollback_restart_grant"],new_grant)
                                            self.assertNotIn("port_web_rollback_registration_grant",response)
                                            proof=f.store_agent_restart_registration(ap,req,ack,new_grant,root=str(agent_root),
                                                observed_epoch=epoch)
                                            self.assertEqual(f.store_agent_restart_registration(ap,req,ack,new_grant,
                                                root=str(agent_root),observed_epoch=epoch),proof)
                                            self.assertEqual(proof["server_epoch"],epoch)
                                            self.assertEqual(proof["grant_digest"],new_grant["digest"])
                                            with self.assertRaises(ValueError):
                                                f.store_agent_restart_registration(ap,req,ack,grant,root=str(agent_root),
                                                    observed_epoch=epoch)
                                            with self.assertRaises(sync.MgmtSyncError):
                                                sync.server_report_agent_lifecycle(self.plane,auth,
                                                    {**registration_caps,"port_web_rollback_restart_proof":{**proof,"remote_port":port+1}})
                                            response=sync.server_report_agent_lifecycle(self.plane,auth,
                                                {**registration_caps,"port_web_rollback_restart_proof":proof})
                                            self.assertEqual(response["port_web_rollback_restart_proof"],proof)
                                            self.assertEqual(sync.server_report_agent_lifecycle(self.plane,auth,
                                                registration_caps)["port_web_rollback_restart_proof"],proof)
                                            self.assertEqual(f._rollback_restart_record(self.plane,sid,hold,prepared)["registration"],
                                                {"grant":new_grant,"proof":proof})
                                            # The new registration proof consumes exactly one launch and
                                            # one native permit. No old grant or public data admission.
                                            restart_launch=f.retain_agent_restart_launch(ap,req,new_grant,proof,
                                                invocation="b"*32,boot_id="12345678-1234-1234-1234-123456789abc",
                                                root=str(agent_root))
                                            self.assertEqual(restart_launch["version"],2)
                                            self.assertEqual(restart_launch["state"],"PENDING")
                                            with self.assertRaisesRegex(ValueError,"invocation changed"):
                                                f.retain_agent_restart_launch(ap,req,new_grant,proof,
                                                    invocation="c"*32,boot_id=restart_launch["boot_id"],root=str(agent_root))
                                            with self.assertRaisesRegex(ValueError,"unavailable or consumed"):
                                                f.consume_agent_rollback_launch(ap,restart_launch,invocation="c"*32,
                                                    boot_id=restart_launch["boot_id"],root=str(agent_root))
                                            restart_context=f.consume_agent_rollback_launch(ap,restart_launch,
                                                invocation=restart_launch["invocation"],boot_id=restart_launch["boot_id"],
                                                root=str(agent_root))
                                            self.assertEqual(set(supervisor.split_config(restart_context["wire"])),
                                                {ri["candidate_proxy_name"]})
                                            with self.assertRaisesRegex(ValueError,"unavailable or consumed"):
                                                f.consume_agent_rollback_launch(ap,restart_launch,
                                                    invocation=restart_launch["invocation"],boot_id=restart_launch["boot_id"],
                                                    root=str(agent_root))
                                            self.assertEqual(f.store_agent_restart_registration(ap,req,ack,new_grant,
                                                root=str(agent_root),observed_epoch=epoch),proof)
                                            self.assertEqual(f.retain_agent_restart_launch(ap,req,new_grant,proof,
                                                invocation=restart_launch["invocation"],boot_id=restart_launch["boot_id"],
                                                root=str(agent_root))["state"],"CONSUMED")
                                            self.assertFalse(gate(content))
                                            new_content={**content,"user":{"user":"","run_id":"restart-run",
                                                "metas":{"drlinkRollbackStage":req["stage_digest"],
                                                    "drlinkRollbackExecution":json.dumps(proof)}}}
                                            new_header={"tracking":True,"boot_id":new_absence["boot_id"],
                                                "invocation":new_absence["invocation"],
                                                "config":{"sha256":new_absence["config_sha256"]},
                                                "binary":{"sha256":new_absence["binary_sha256"]}}
                                            new_proc=SimpleNamespace(pid=new_absence["pid"],start=new_absence["process_start"],
                                                current=lambda:True)
                                            def restart_gate(body,h=new_header,proc=new_proc):
                                                journal.seek(restart_offset)
                                                event=f._main_frps_registration_event("NewProxy",body,"restart-permit")
                                                return f._main_frps_rollback_registration_allowed(self.plane,body,h,proc,journal,event)
                                            self.assertFalse(restart_gate({**new_content,"remote_port":port+1}))
                                            self.assertFalse(restart_gate(new_content,h={**new_header,"invocation":"0"*32}))
                                            self.assertFalse(restart_gate(new_content,proc=SimpleNamespace(pid=new_proc.pid+1,
                                                start=new_proc.start,current=lambda:True)))
                                            self.assertTrue(restart_gate(new_content))
                                            new_event=f._main_frps_registration_event("NewProxy",new_content,"restart-permit")
                                            journal.seek(0,2);journal.write((json.dumps(new_event)+"\n").encode());journal.flush()
                                            self.assertFalse(restart_gate(new_content))
                                            restart_obs={**{k:v for k,v in observation.items()
                                                if k not in ("adoption_digest","adoption_expires_at")},
                                                "grant_digest":new_grant["digest"],
                                                "stage_digest":req["stage_digest"],"invocation":restart_launch["invocation"],
                                                "boot_id":restart_launch["boot_id"],"pid":201,"parent_pid":200,
                                                "process_start":"21","parent_start":"20","run_id":"restart-run",
                                                "configuration_digest":supervisor.digest(restart_context["wire"]),
                                                "expires_at":new_grant["expires_at"],"observed_at":int(time.time())}
                                            child=f.sign_agent_restart_child(ap,req,new_grant,restart_obs,root=str(agent_root))
                                            with self.assertRaises(sync.MgmtSyncError):
                                                sync.server_report_agent_lifecycle(self.plane,auth,{**registration_caps,
                                                    "port_web_rollback_restart_child":{**child,"observation":{**restart_obs,"run_id":"foreign"}}})
                                            response=sync.server_report_agent_lifecycle(self.plane,auth,{**registration_caps,
                                                "port_web_rollback_restart_child":child})
                                            self.assertEqual(response["port_web_rollback_restart_child"],child)
                                            self.assertEqual(f._rollback_restart_record(self.plane,sid,hold,prepared)["registration"]["child"],child)
                                            with self.assertRaisesRegex(ValueError,"expired challenge"):
                                                owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                    retire_request=req["digest"])

                                            with self.assertRaises(sync.MgmtSyncError):
                                                sync.server_report_agent_lifecycle(self.plane,auth,{**registration_caps,
                                                    "port_web_rollback_restart_child":f.sign_agent_restart_child(ap,req,new_grant,
                                                        {**restart_obs,"run_id":"foreign"},root=str(agent_root))})
                                            def observe_restart_fixture(*,serving_admission=False):
                                                journal.seek(restart_offset)
                                                self.plane.conn.execute("BEGIN")
                                                try:
                                                    return f._restart_registration_native_snapshot(self.plane,hold,proof,req["stage_digest"],
                                                        new_header,new_proc,journal,{"name":ri["candidate_proxy_name"],"port":port},observe=True,
                                                        serving_admission=serving_admission)
                                                finally:
                                                    self.plane._rollback_open_transaction()
                                            listener={"family":"tcp","address":"00000000","inode":222}
                                            with mock.patch.object(f,"_main_frps_candidate_listener",return_value=listener) as listener_check:
                                                correlated=observe_restart_fixture()
                                                self.assertEqual(correlated["state"],"RESTART_NATIVE_CORRELATED")
                                                self.assertEqual(correlated["activation"],"NOT_ACTIVE")
                                                self.assertEqual(correlated["run_id"],restart_obs["run_id"])
                                                self.assertEqual(correlated["listener"],listener)
                                                listener_check.assert_called_once_with(new_proc,port,expected_bind="*")
                                                # A current native correlation can retain this exact child,
                                                # but must never mint another registration or data grant.
                                                continuation_caps={**registration_caps,"port_web_rollback_restart_continuation_v1":True}
                                                with mock.patch.object(f,"observe_committed_restart_registration",
                                                        side_effect=lambda *_:observe_restart_fixture()):
                                                    first=owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                        new_grant["digest"],retain_child=True)
                                                    first_lease=first["lease"]
                                                    self.assertEqual(first["anchor"],correlated)
                                                    self.assertGreater(first_lease["expires_at"],new_grant["expires_at"])
                                                    self.assertEqual(first_lease["sequence"],1)
                                                    self.assertEqual(owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                        new_grant["digest"],retain_child=True),first)
                                                    old_response=sync.server_report_agent_lifecycle(self.plane,auth,registration_caps)
                                                    self.assertNotIn("port_web_rollback_restart_grant",old_response)
                                                    self.assertNotIn("port_web_rollback_restart_continuation",old_response)
                                                    delivered=sync.server_report_agent_lifecycle(self.plane,auth,continuation_caps)
                                                    self.assertEqual(delivered["port_web_rollback_restart_continuation"],
                                                        {"request":req,"lease":first_lease})
                                                    self.assertNotIn("port_web_rollback_restart_grant",delivered)
                                                    raced=sync.server_report_agent_lifecycle(self.plane,auth,{**continuation_caps,
                                                        "port_web_rollback_restart_child":child})
                                                    self.assertEqual(raced["port_web_rollback_restart_continuation_superseded"],
                                                        {"kind":"CHILD","receipt_digest":f._web_ingress_digest(child)})
                                                    self.assertNotIn("port_web_rollback_restart_child",raced)
                                                    self.assertIsNone(f._rollback_restart_record(self.plane,sid,hold,prepared)["registration"]["continuation"]["receipt"])
                                                    self.assertFalse(restart_gate(new_content))
                                                    with self.assertRaisesRegex(ValueError,"local live child changed"):
                                                        f.retain_agent_restart_continuation(ap,req,first_lease,
                                                            {**restart_obs,"pid":202},root=str(agent_root),observed_epoch=epoch)
                                                    retained=f.retain_agent_restart_continuation(ap,req,first_lease,restart_obs,
                                                        root=str(agent_root),observed_epoch=epoch)
                                                    self.assertEqual(f.retain_agent_restart_continuation(ap,req,first_lease,restart_obs,
                                                        root=str(agent_root),observed_epoch=epoch),retained)
                                                    self.assertFalse(observe_restart_fixture())
                                                    # A signed current acknowledgement is required for renewal.
                                                    continued_obs={**restart_obs,"adoption_digest":first_lease["digest"],
                                                        "adoption_expires_at":first_lease["expires_at"]}
                                                    continued_receipt=f.sign_agent_restart_continuation(ap,first_lease,continued_obs,
                                                        root=str(agent_root))
                                                    with self.assertRaises(sync.MgmtSyncError):
                                                        sync.server_report_agent_lifecycle(self.plane,auth,{**continuation_caps,
                                                            "port_web_rollback_restart_continuation_receipt":{**continued_receipt,
                                                            "observation":{**continued_obs,"run_id":"foreign"}}})
                                                    reply=sync.server_report_agent_lifecycle(self.plane,auth,{**continuation_caps,
                                                        "port_web_rollback_restart_continuation_receipt":continued_receipt})
                                                    self.assertEqual(reply["port_web_rollback_restart_continuation_receipt"],continued_receipt)
                                                    self.assertEqual(observe_restart_fixture()["state"],"RESTART_CONTINUED_CORRELATED")
                                                    # Explicit serving selection uses the same current detached
                                                    # child, not a canonical frpc alias or new registration.
                                                    before_revision=self.plane.current_revision()
                                                    serving=owner.select_committed_restart_serving(sid,prepared["digest"],epoch,first_lease["digest"])
                                                    selection=serving["selection"]
                                                    self.assertEqual(serving["state"],"RESTART_SERVING_SELECTED")
                                                    serving_native=observe_restart_fixture(serving_admission=True)
                                                    projected=f._restart_serving_status_projection(sid,selection,serving_native)
                                                    self.assertEqual(projected,{"state":"RESTART_SERVING_NATIVE_OBSERVED",
                                                        "activation":"NOT_TESTED","publication_id":sid,"selection_digest":selection["digest"],
                                                        "port":port,"observed_at":serving_native["observed_at"],"traffic_verified":False})
                                                    with self.assertRaisesRegex(ValueError,"current native correlation unavailable"):
                                                        f._restart_serving_status_projection(sid,selection,{**serving_native,"run_id":"changed"})
                                                    with mock.patch.object(f,"observe_committed_restart_registration",return_value=projected) as status:
                                                        self.assertEqual(owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                            new_grant["digest"],serving_status=True),projected)
                                                        status.assert_called_once_with(self.plane,sid,new_grant["digest"],serving_status=True)
                                                    with self.assertRaisesRegex(ValueError,"cannot renew"):
                                                        owner.observe_committed_restart(sid,prepared["digest"],epoch,new_grant["digest"],
                                                            retain_child=True,serving_status=True)
                                                    self.assertEqual(self.plane.current_revision(),before_revision+1)
                                                    self.assertEqual(f.plan_pending_web_ingress(self.plane)["digest"],selection["plan_digest"])
                                                    self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),
                                                        {**review["successor_publication"],"enabled":1})
                                                    self.assertEqual(real.load_registry(),successor)
                                                    status=sync.server_report_remote_service_status(self.plane,auth,{"services":[{
                                                        "name":ri["name"],"status":"HEALTHY","runtime_verified":True,
                                                        "publication_id":sid,"publication_generation":req["generation"]}]})
                                                    self.assertEqual(status["services"][0]["status"],"DEGRADED")
                                                    self.assertEqual(status["services"][0]["endpoint_port"],port)
                                                    self.assertFalse(status["services"][0]["runtime_verified"])
                                                    self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM remote_service_meta WHERE service_id=?",(sid,)).fetchone()),
                                                        review["successor_metadata"])
                                                    self.assertEqual(owner.select_committed_restart_serving(sid,prepared["digest"],epoch,
                                                        first_lease["digest"])["selection"],selection)
                                                    callback={"proxy_name":ri["candidate_proxy_name"],"proxy_type":"tcp",
                                                        "remote_addr":"198.51.100.9:12345","user":{"run_id":restart_obs["run_id"]}}
                                                    peer=object()
                                                    with mock.patch.object(policy,"generation_status",return_value={
                                                            "healthy":True,"generation":self.plane.current_revision(),
                                                            "revision":self.plane.current_revision(),"mismatch":False}):
                                                        # Actual isolated roots cannot assert an installed native callback.
                                                        self.assertEqual(policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                                                            source_ip="198.51.100.9",restart_callback=(callback,peer))["decision"],"DENY")
                                                        self.assertEqual(policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                                                            source_ip="198.51.100.9")["reason"],"PORT_ROLLBACK_CANDIDATE_NOT_ACTIVE")
                                                        # Native-bound fixture exercises canonical policy without mocking its verdict.
                                                        def bound_callback(plane,name,content,connection):
                                                            self.assertIs(connection,peer)
                                                            selected=f._rollback_restart_record(plane,sid,hold,prepared)
                                                            f._restart_serving_current(selected,auth.client["mgmt_pubkey"])
                                                            self.assertEqual(name,ri["candidate_proxy_name"])
                                                            if content["user"]["run_id"]!=restart_obs["run_id"]:
                                                                raise ValueError("foreign callback")
                                                            return sid
                                                        with mock.patch.object(f,"current_restart_serving_publication",side_effect=bound_callback):
                                                            verdict=policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                                                                source_ip="198.51.100.9",restart_callback=(callback,peer))
                                                            self.assertEqual(verdict["decision"],"ALLOW",verdict)
                                                            denied=policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                                                                source_ip="203.0.113.9",restart_callback=({**callback,"remote_addr":"203.0.113.9:12345"},peer))
                                                            self.assertEqual(denied["decision"],"DENY",denied)
                                                            self.assertEqual(policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                                                                source_ip="198.51.100.9",restart_callback=({**callback,"user":{"run_id":"foreign"}},peer))["decision"],"DENY")
                                                            self.assertEqual(policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                                                                source_ip="203.0.113.9",restart_callback=(callback,peer))["decision"],"DENY")
                                                        for alias in ri.get("retired_names",hold["request"]["review"]["retired_names"]):
                                                            self.assertEqual(policy.authorize_remote(self.plane,proxy_name=alias,
                                                                source_ip="198.51.100.9")["decision"],"DENY")
                                                    with mock.patch("time.time",return_value=new_grant["expires_at"]+5):
                                                        # The expired registration is no longer launch authority,
                                                        # but the original consumed child remains eligible.
                                                        consumed=f.agent_rollback_launches(ap.conn)[new_grant["digest"]]
                                                        with self.assertRaisesRegex(ValueError,"expired"):
                                                            f.agent_rollback_launch_context(ap,consumed,root=str(agent_root))
                                                        self.assertEqual(f.agent_rollback_launch_context(ap,consumed,root=str(agent_root),
                                                            adoption=first_lease)["wire"],restart_context["wire"])
                                                        continued_obs={**continued_obs,"observed_at":int(time.time())}
                                                        continued_receipt=f.sign_agent_restart_continuation(ap,first_lease,
                                                            continued_obs,root=str(agent_root))
                                                        sync.server_report_agent_lifecycle(self.plane,auth,{**continuation_caps,
                                                            "port_web_rollback_restart_continuation_receipt":continued_receipt})
                                                        with mock.patch.object(f,"_main_frps_candidate_listener",
                                                                return_value={**listener,"inode":999}):
                                                            with self.assertRaisesRegex(ValueError,"native identity changed"):
                                                                owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                                    new_grant["digest"],retain_child=True,previous_lease=first_lease["digest"])
                                                        second=owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                            new_grant["digest"],retain_child=True,previous_lease=first_lease["digest"])
                                                        second_lease=second["lease"]
                                                        self.assertEqual(second_lease["sequence"],2)
                                                        self.assertEqual(second_lease["previous_digest"],first_lease["digest"])
                                                        self.assertEqual(second["previous"],{"lease":first_lease,"receipt":continued_receipt})
                                                        selected=f._rollback_restart_record(self.plane,sid,hold,prepared)
                                                        self.assertEqual(f._restart_serving_current(selected,auth.client["mgmt_pubkey"]),selection)
                                                        with mock.patch("time.time",return_value=first_lease["expires_at"]):
                                                            with self.assertRaises(ValueError):
                                                                f._restart_serving_current(selected,auth.client["mgmt_pubkey"])
                                                        raced=sync.server_report_agent_lifecycle(self.plane,auth,{**continuation_caps,
                                                            "port_web_rollback_restart_continuation_receipt":continued_receipt})
                                                        self.assertEqual(raced["port_web_rollback_restart_continuation_superseded"],
                                                            {"kind":"CONTINUATION","receipt_digest":f._web_ingress_digest(continued_receipt)})
                                                        self.assertEqual(raced["port_web_rollback_restart_continuation"]["lease"],second_lease)
                                                        self.assertNotIn("port_web_rollback_restart_continuation_receipt",raced)
                                                        self.assertIsNone(f._rollback_restart_record(self.plane,sid,hold,prepared)["registration"]["continuation"]["receipt"])
                                                        with self.assertRaises(sync.MgmtSyncError):
                                                            sync.server_report_agent_lifecycle(self.plane,auth,{**continuation_caps,
                                                                "port_web_rollback_restart_continuation_receipt":{**continued_receipt,
                                                                    "observation":{**continued_obs,"run_id":"foreign"}}})
                                                        self.assertGreater(second_lease["expires_at"],req["expires_at"])
                                                        self.assertEqual(owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                            new_grant["digest"],retain_child=True,previous_lease=first_lease["digest"]),second)
                                                        f.retain_agent_restart_continuation(ap,req,second_lease,continued_obs,
                                                            root=str(agent_root),observed_epoch=epoch)
                                                        with self.assertRaisesRegex(ValueError,"stale or changed"):
                                                            f.retain_agent_restart_continuation(ap,req,first_lease,continued_obs,
                                                                root=str(agent_root),observed_epoch=epoch)
                                                    with mock.patch("time.time",return_value=req["expires_at"]+1):
                                                        continued_obs={**continued_obs,"adoption_digest":second_lease["digest"],
                                                            "adoption_expires_at":second_lease["expires_at"],"observed_at":int(time.time())}
                                                        receipt=f.sign_agent_restart_continuation(ap,second_lease,continued_obs,
                                                            root=str(agent_root))
                                                        reply=sync.server_report_agent_lifecycle(self.plane,auth,{**continuation_caps,
                                                            "port_web_rollback_restart_continuation_receipt":receipt})
                                                        self.assertEqual(reply["port_web_rollback_restart_continuation_receipt"],receipt)
                                                        self.assertNotIn("port_web_rollback_restart_grant",reply)
                                                        self.assertEqual(observe_restart_fixture()["state"],"RESTART_CONTINUED_CORRELATED")
                                                        with self.assertRaisesRegex(ValueError,"withdrawal before cold recovery"):
                                                            # Fresh absence must not retire an enabled serving selection.
                                                            premature={**new_absence,"observed_at":int(time.time())}
                                                            premature["digest"]=f._web_ingress_digest({k:v for k,v in premature.items() if k!="digest"})
                                                            with mock.patch.object(f,"observe_port_rollback_candidate_absence",return_value=premature):
                                                                owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                                    retire_request=req["digest"])
                                                        selected_value=f._rollback_restart_record(self.plane,sid,hold,prepared)
                                                        self.assertEqual(f.restart_continuation_reconcile_selection(selected_value,epoch),
                                                            {"grant_digest":new_grant["digest"],"previous_lease":second_lease["digest"]})
                                                        self.assertIsNone(f.restart_continuation_reconcile_selection(selected_value,ri["server_epoch"]))
                                                        self.assertIsNone(f.restart_continuation_reconcile_selection(selected_value,epoch,
                                                            now=second_lease["expires_at"]))
                                                        third=owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                            new_grant["digest"],retain_child=True,previous_lease=second_lease["digest"])
                                                        third_lease=third["lease"]
                                                        self.assertEqual(third_lease["sequence"],3)
                                                        self.assertIsNone(f.restart_continuation_reconcile_selection(
                                                            f._rollback_restart_record(self.plane,sid,hold,prepared),epoch))
                                                        f.retain_agent_restart_continuation(ap,req,third_lease,continued_obs,
                                                            root=str(agent_root),observed_epoch=epoch)
                                                        with self.assertRaisesRegex(ValueError,"selected lease changed"):
                                                            owner.revoke_committed_restart_continuation(sid,prepared["digest"],epoch,second_lease["digest"])
                                                        with self.assertRaisesRegex(ControlPlaneError,"Retired legacy Port|reviewed native lifecycle"):
                                                            self.plane.set_published_service_enabled(ri["owner_id"],ri["name"],True)
                                                        with self.assertRaisesRegex(ControlPlaneError,"safety suspension no longer required"):
                                                            owner.withdraw_committed_restart_serving(sid,prepared["digest"],epoch,
                                                                selection["digest"],automatic=True)
                                                        with mock.patch.object(f,"restart_serving_withdrawal_selection",return_value=selection["digest"]):
                                                            withdrawn=owner.withdraw_committed_restart_serving(sid,prepared["digest"],epoch,
                                                                selection["digest"],automatic=True)
                                                        self.assertEqual(withdrawn["state"],"RESTART_SERVING_WITHDRAWN")
                                                        self.assertEqual(withdrawn["withdrawal"]["cause"],"safety_suspend")
                                                        suspended=f._rollback_restart_record(self.plane,sid,hold,prepared)
                                                        due=f._restart_attempt_deadline(suspended)
                                                        self.assertIsNone(f.restart_suspended_recovery_selection(suspended,epoch,now=due-1))
                                                        candidate=f.restart_suspended_recovery_selection(suspended,epoch,now=due)
                                                        self.assertEqual(candidate,{"request_digest":req["digest"],"current_epoch":epoch,
                                                            "withdrawal_digest":withdrawn["withdrawal"]["digest"]})
                                                        if commit_cold!="recover-suspended":
                                                            stopped=self.plane.set_published_service_enabled(ri["owner_id"],ri["name"],False)
                                                            self.assertEqual(stopped["state"],"RESTART_SERVING_NOT_ACTIVE")
                                                            retained_serving=f._rollback_restart_record(self.plane,sid,hold,prepared)["registration"]["serving"]
                                                            self.assertEqual(retained_serving["withdrawal"],withdrawn["withdrawal"])
                                                            self.assertEqual(retained_serving["operator_stop"]["withdrawal_digest"],withdrawn["withdrawal"]["digest"])
                                                            self.assertEqual(retained_serving["operator_stop"]["cause"],"operator_disable")
                                                            self.assertIsNone(f.restart_suspended_recovery_selection(
                                                                f._rollback_restart_record(self.plane,sid,hold,prepared),epoch,now=due))
                                                            self.plane.set_published_service_enabled(ri["owner_id"],ri["name"],False)
                                                            self.assertEqual(f._rollback_restart_record(self.plane,sid,hold,prepared)["registration"]["serving"],retained_serving)
                                                        if commit_cold!="recover-suspended":
                                                            self.assertEqual(owner.withdraw_committed_restart_serving(
                                                                sid,prepared["digest"],epoch,selection["digest"])["withdrawal"],withdrawn["withdrawal"])
                                                        self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),
                                                            review["successor_publication"])
                                                        status_revision=self.plane.current_revision()
                                                        reported=sync.server_report_remote_service_status(self.plane,auth,{"services":[{
                                                            "name":ri["name"],"status":"HEALTHY","runtime_verified":True,
                                                            "publication_id":sid,"publication_generation":req["generation"]}]})
                                                        self.assertEqual(reported["services"][0]["status"],"DISABLED")
                                                        self.assertFalse(reported["services"][0]["runtime_verified"])
                                                        self.assertEqual(reported["services"][0]["endpoint_port"],port)
                                                        self.assertEqual(self.plane.current_revision(),status_revision)
                                                        if commit_cold!="recover-suspended":
                                                            revoked=owner.revoke_committed_restart_continuation(sid,prepared["digest"],epoch,third_lease["digest"])
                                                            self.assertEqual(revoked["state"],"RESTART_CONTINUATION_REVOKED")
                                                            self.assertEqual(owner.revoke_committed_restart_continuation(
                                                                sid,prepared["digest"],epoch,third_lease["digest"]),revoked)
                                                        self.assertIsNone(f.restart_continuation_reconcile_selection(
                                                            f._rollback_restart_record(self.plane,sid,hold,prepared),epoch))
                                                        with self.assertRaisesRegex(ValueError,"revoked"):
                                                            owner.observe_committed_restart(sid,prepared["digest"],epoch,
                                                                new_grant["digest"],retain_child=True,previous_lease=second_lease["digest"])
                                                        self.assertNotIn("port_web_rollback_restart_continuation",
                                                            sync.server_report_agent_lifecycle(self.plane,auth,continuation_caps))
                                                        self.assertFalse(observe_restart_fixture())
                                                        self.assertFalse(restart_gate(new_content))
                                                    self.assertTrue(f.port_rollback_candidate_fenced(self.plane,ri["candidate_proxy_name"]))
                                            close=f._main_frps_registration_event("CloseProxy",new_content,"restart-close")
                                            journal.seek(0,2);journal.write((json.dumps(close)+"\n").encode());journal.flush()
                                            self.assertFalse(restart_gate(new_content))
                                            self.assertFalse(observe_restart_fixture())
                                            f.withdraw_agent_rollback_launches(ap)
                                            self.assertEqual(f.retain_agent_restart_launch(ap,req,new_grant,proof,
                                                invocation=restart_launch["invocation"],boot_id=restart_launch["boot_id"],
                                                root=str(agent_root))["state"],"WITHDRAWN")
                                            self.plane.conn.execute("BEGIN IMMEDIATE")
                                            try:
                                                changed={**recovered,"cold_frontend":{**new_cold,"workers":[[227,"146"]]}}
                                                changed["digest"]=f._web_ingress_digest({k:v for k,v in changed.items() if k!="digest"})
                                                with self.assertRaisesRegex(ValueError,"in-flight native generation changed"):
                                                    f._write_rollback_restart_selection(self.plane,hold,prepared,changed)
                                            finally:
                                                self.plane._rollback_open_transaction()
                                            self.assertTrue(f.port_rollback_candidate_fenced(self.plane,ri["candidate_proxy_name"]))
                                            self.assertFalse(f.main_frps_registration_allowed(self.plane,{"proxy_name":ri["candidate_proxy_name"],"proxy_type":"tcp","remote_port":port}))
                                            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),review["successor_publication"])
                                            self.assertEqual(config.read_bytes(),untouched_config)
                                            self.assertEqual(state_path.read_bytes(),untouched_state)
                                            self.assertTrue(all(l["state"]=="WITHDRAWN" for l in f.agent_rollback_launches(ap.conn).values()))
                                        with mock.patch("time.time",return_value=third_lease["expires_at"]):
                                            self.assertNotIn("port_web_rollback_restart_continuation",
                                                sync.server_report_agent_lifecycle(self.plane,auth,continuation_caps))
                                            self.assertNotIn("port_web_rollback_restart",sync.server_report_agent_lifecycle(self.plane,auth,restart_caps))
                                            with self.assertRaisesRegex(ValueError,"expired"):
                                                f.store_agent_restart_registration(ap,req,ack,new_grant,
                                                    root=str(agent_root),observed_epoch=epoch)
                                            with self.assertRaisesRegex(ValueError,"expired"):
                                                f.store_agent_rollback_restart_observation(ap,req,root=str(agent_root),observed_epoch=epoch)
                                            old_server=f._rollback_restart_record(self.plane,sid,hold,prepared)
                                            old_agent=f._read_port_web_operation(ap,f._PORT_WEB_AGENT_ROLLBACK_RESTART_PREFIX,sid)
                                            # Expiry is not an absence receipt; failed observation cannot rotate.
                                            with mock.patch.object(f,"_port_cold_frontend_identity",return_value=new_cold), \
                                                 mock.patch.object(f,"observe_port_rollback_candidate_absence",
                                                    side_effect=ValueError("native absence unavailable")):
                                                with self.assertRaisesRegex(ValueError,"native absence unavailable"):
                                                    owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                        retire_request=req["digest"])
                                            self.assertEqual(f._rollback_restart_record(self.plane,sid,hold,prepared),old_server)
                                            retired_absence={**new_absence,"observed_at":third_lease["expires_at"],
                                                "journal_identity":f._main_frps_journal_identity(journal)}
                                            retired_absence["digest"]=f._web_ingress_digest({k:v for k,v in retired_absence.items() if k!="digest"})
                                            with mock.patch.object(f,"_port_cold_frontend_identity",return_value=new_cold), \
                                                 mock.patch.object(f,"observe_port_rollback_candidate_absence",return_value=retired_absence), \
                                                 mock.patch.object(drlink_mcp_tls,"_read_private_relay_frontend_journal",return_value=None), \
                                                 mock.patch.object(drlink_mcp_tls,"_read_web_resource_inventory",return_value={}):
                                                with self.assertRaisesRegex(ValueError,"dedicated recovery"):
                                                    owner.select_committed_cold_restart(sid,prepared["digest"],epoch)
                                                with self.assertRaisesRegex(ValueError,"exact retained attempt"):
                                                    owner.select_committed_cold_restart(sid,prepared["digest"],epoch,retire_request="0"*64)
                                                exact={"retire_request":req["digest"]}
                                                digest=old_server["registration"]["serving"]["withdrawal"]["digest"]
                                                with self.assertRaisesRegex(ValueError,"recovery intent or authority changed"):
                                                    owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                        **exact,recovery_withdrawal=digest if commit_cold!="recover-suspended" else "0"*64)
                                                self.assertEqual(f._rollback_restart_record(self.plane,sid,hold,prepared),old_server)
                                                if commit_cold=="recover-suspended":
                                                    exact["recovery_withdrawal"]=digest
                                                replacement=owner.select_committed_cold_restart(sid,prepared["digest"],epoch,**exact)
                                                self.assertEqual(owner.select_committed_cold_restart(sid,prepared["digest"],epoch,**exact),replacement)
                                                successor_req=replacement["request"]
                                                self.assertNotEqual(successor_req["digest"],req["digest"])
                                                self.assertIsNone(replacement["ack"])
                                                self.assertNotIn("registration",replacement)
                                                history=f._restart_history_for_publication(self.plane,sid,hold,prepared)
                                                self.assertEqual(history[req["digest"]]["attempt"],old_server)
                                                self.assertEqual(history[req["digest"]]["successor"],{k:replacement[k] for k in ("request","review","ack")})
                                                response=sync.server_report_agent_lifecycle(self.plane,auth,registration_caps)
                                                self.assertEqual(response["port_web_rollback_restart"],successor_req)
                                                self.assertNotIn("port_web_rollback_restart_grant",response)
                                                # A retained unwithdrawn launch cannot authorize local retirement.
                                                ap.conn.execute("BEGIN IMMEDIATE")
                                                try:
                                                    f._write_agent_rollback_launch(ap,{**restart_launch,"state":"CONSUMED"})
                                                    with self.assertRaisesRegex(ValueError,"unrelated rollback launch"):
                                                        f._assert_restart_launch_cohort(ap,successor_req,old_agent)
                                                finally:
                                                    ap._rollback_open_transaction()
                                                next_ack=f.store_agent_rollback_restart_observation(ap,successor_req,
                                                    root=str(agent_root),observed_epoch=epoch)
                                                local_history=f._read_port_web_operation(ap,f._PORT_WEB_AGENT_ROLLBACK_RESTART_HISTORY_PREFIX,
                                                    sid+":"+req["digest"])
                                                self.assertEqual(local_history["attempt"],old_agent)
                                                self.assertEqual(local_history["successor"],successor_req)
                                                sync.server_report_agent_lifecycle(self.plane,auth,{**registration_caps,
                                                    "port_web_rollback_restart_ack":next_ack})
                                                next_issued=owner.select_committed_cold_restart(sid,prepared["digest"],epoch,
                                                    registration_request=successor_req["digest"])
                                                next_grant=next_issued["registration"]["grant"]
                                                self.assertNotEqual(next_grant["digest"],new_grant["digest"])
                                                next_proof=f.store_agent_restart_registration(ap,successor_req,next_ack,next_grant,
                                                    root=str(agent_root),observed_epoch=epoch)
                                                sync.server_report_agent_lifecycle(self.plane,auth,{**registration_caps,
                                                    "port_web_rollback_restart_proof":next_proof})
                                                self.assertFalse(restart_gate(new_content))
                                                self.assertTrue(f.port_rollback_candidate_fenced(self.plane,ri["candidate_proxy_name"]))
                                                self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),
                                                    review["successor_publication"])
                                                self.assertEqual(real.load_registry(),successor)
                                self.plane.conn.execute("BEGIN IMMEDIATE")
                                try:
                                    self.plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                                        (f._PORT_WEB_ROLLBACK_PUBLICATION_PREFIX+sid,))
                                    # An orphaned restart record fails closed.
                                    with self.assertRaisesRegex(ValueError,"orphan rollback restart"):
                                        f.port_rollback_candidate_fenced(self.plane,ri["candidate_proxy_name"])
                                finally:
                                    self.plane._rollback_open_transaction()
                                return reserved
                            renewed=owner.adopt_existing_child(sid,ri["digest"],grant["digest"])
                            self.assertEqual(owner.adopt_existing_child(sid,ri["digest"],grant["digest"]),renewed)
                        bad_native={**native_proof,"listener":{**native_proof["listener"],"inode":native_proof["listener"]["inode"]+1}}
                        bad_native["digest"]=f._web_ingress_digest({k:v for k,v in bad_native.items() if k!="digest"})
                        with self.assertRaisesRegex(ValueError,"native proof changed"):
                            f._validate_rollback_adopted_native_proof(bad_native,
                                f._port_rollback_generation(self.plane,sid),committed,prior,
                                public_key=auth.client["mgmt_pubkey"])
                        next_lease=renewed["lease"]
                        self.assertEqual(next_lease["sequence"],2)
                        self.assertEqual(next_lease["previous_digest"],lease["digest"])
                        self.assertGreater(next_lease["expires_at"],lease["expires_at"])
                        f.retain_agent_rollback_adoption(ap,next_lease,observation,root=str(agent_root),observed_epoch=ri["server_epoch"])
                        with self.assertRaisesRegex(ValueError,"stale or changed"):
                            f.retain_agent_rollback_adoption(ap,lease,observation,root=str(agent_root),observed_epoch=ri["server_epoch"])
                        with self.assertRaisesRegex(ValueError,"grant drain pending"):
                            owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"],reverse=True)
                        self.assertFalse(gate(content))
                    with mock.patch("time.time",return_value=next_lease["expires_at"]):
                        with self.assertRaisesRegex(ValueError,"expired"):
                            owner.adopt_existing_child(sid,ri["digest"],grant["digest"])
                        self.assertNotIn("port_web_rollback_adoption",
                            f.port_rollback_adoption_delivery(self.plane,auth,ri["server_epoch"]))
                        f.withdraw_agent_rollback_launches(ap)
                        self.assertEqual(f.retain_agent_rollback_launch(ap,active_stage,grant,
                            invocation=launch["invocation"],boot_id=launch["boot_id"])["state"],"WITHDRAWN")
                    replay={**content,"user":{**content["user"],"run_id":"run-two"}}
                    self.assertFalse(gate(replay,"request-two"))
                    close=f._main_frps_registration_event("CloseProxy",content,"close-one")
                    journal.seek(0,2);journal.write((json.dumps(close)+"\n").encode());journal.flush()
                    self.assertFalse(gate(replay,"request-three"))
                    journal.seek(offset)
                    with self.assertRaisesRegex(ValueError,"not uniquely pending"):
                        f._rollback_candidate_registration_event(journal,armed)
                    # SKIP_ACTIVATION intentionally leaves the fixture runtime
                    # generation stale. Keep the real mismatch denial, then
                    # qualify only the generation to exercise the candidate fence.
                    self.assertEqual(policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                        source_ip="198.51.100.9")["decision"],"DENY")
                    with mock.patch.object(policy,"generation_status",return_value={
                            "healthy":True,"generation":self.plane.current_revision(),
                            "revision":self.plane.current_revision(),"mismatch":False}):
                        decision=policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                            source_ip="198.51.100.9")
                        self.assertEqual(decision["decision"],"DENY")
                        self.assertEqual(decision["reason"],"PORT_ROLLBACK_CANDIDATE_NOT_ACTIVE")
                        # No accidental generic mapping can undo the hold.
                        with mock.patch.object(policy,"build_proxy_map",side_effect=AssertionError("ordinary map must not run")):
                            self.assertEqual(policy.authorize_remote(self.plane,proxy_name=ri["candidate_proxy_name"],
                                source_ip="198.51.100.9")["reason"],"PORT_ROLLBACK_CANDIDATE_NOT_ACTIVE")
                    self.assertEqual(config.read_bytes(),untouched_config)
                    self.assertEqual(state_path.read_bytes(),untouched_state)
                if recover_epoch:
                    self.assertFalse(f._web_relay_leases_locked(self.plane)[0])
                    new_epoch=v24.rotate_server_epoch(self.plane)
                    rotated_plan=f.plan_pending_web_ingress(self.plane)
                    with mock.patch("time.time",return_value=next_lease["expires_at"]-1):
                        with self.assertRaisesRegex(ValueError,"grant drain pending"):
                            owner.recover_stale_epoch(sid,ri["digest"],new_epoch)
                        self.assertEqual(f.port_rollback_adoption_delivery(self.plane,auth,new_epoch),{})
                    with mock.patch("time.time",return_value=next_lease["expires_at"]):
                        with self.assertRaisesRegex(ValueError,"held source or generation changed"):
                            owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"],reverse=True)
                        with self.assertRaisesRegex(ValueError,"exact new epoch"):
                            owner.recover_stale_epoch(sid,ri["digest"],ri["server_epoch"])
                        with mock.patch.object(mod,"atomic_write_json",side_effect=fail_live_effect):
                            with self.assertRaisesRegex(OSError,"injected effect live write fault"):
                                owner.recover_stale_epoch(sid,ri["digest"],new_epoch)
                        retained=f._port_rollback_holds(self.plane)[sid]
                        self.assertEqual(f._rollback_effect(self.plane,sid,retained)["state"],"REVERSING")
                        with mock.patch.object(f,"_commit_port_rollback_abort",side_effect=ValueError("injected abort commit fault")):
                            with self.assertRaisesRegex(ValueError,"injected abort commit fault"):
                                owner.recover_stale_epoch(sid,ri["digest"],new_epoch)
                        retained=f._port_rollback_holds(self.plane)[sid]
                        self.assertEqual(retained["state"],"ABORTING")
                        self.assertIn(port,real.protected_ports())
                        result=owner.recover_stale_epoch(sid,ri["digest"],new_epoch)
                        self.assertEqual(result["state"],"STALE_EPOCH_RECOVERED")
                        self.assertEqual(result["retained_epoch"],ri["server_epoch"])
                    self.assertEqual(f.read_port_rollback_holds(self.tmp),{})
                    self.assertEqual(f.plan_pending_web_ingress(self.plane),rotated_plan)
                    self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),before_row)
                    self.assertNotIn(port,real.protected_ports())
                    self.assertEqual(real.load_registry()["clients"],before["clients"])
                    return reserved
                with mock.patch("time.time",return_value=next_lease["expires_at"]):
                    self.assertFalse(gate(content,"request-four"))
                    self.assertNotIn("port_web_rollback_registration_grant",
                        f.port_rollback_generation_delivery(self.plane,auth,ri["server_epoch"],registration_capable=True))
                    # Reverse only after independent absence and grant drain.
                    # An interrupted mirror-first reversal is independently recoverable.
                    with mock.patch.object(mod,"atomic_write_json",side_effect=fail_live_effect):
                        with self.assertRaisesRegex(OSError,"injected effect live write fault"):
                            owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"],reverse=True)
                    hold=f._port_rollback_holds(self.plane)[sid]
                    self.assertEqual(f._rollback_effect(self.plane,sid,hold)["state"],"REVERSING")
                    self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
                    self.assertEqual(real.load_registry(),successor)
                    self.assertEqual(owner.reconcile_generation_registry(sid,ri["digest"],grant["digest"],reverse=True)["state"],"REGISTRY_REVERSED")
                    self.assertIsNone(f._rollback_effect(self.plane,sid,hold))
                    self.assertEqual(real.load_registry(),durable)
                    self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
            # An unrelated configuration revision invalidates compensation,
            # but must not prevent a freshly proven reserve-only withdrawal.
            if ri["phase"]=="RELEASED":
                v24.set_service_object(self.plane,"rollback-unrelated",type="tcp",port=19999,oneshot=True)
                self.assertGreater(self.plane.current_revision(),rb["review"]["revision"])
                with self.assertRaisesRegex(ValueError,"held source or generation changed"):
                    owner.run(sid,ri["digest"])
                before_plan=f.plan_pending_web_ingress(self.plane)
            # Explicit withdrawal is separately durable. Fault after removing
            # the registry hold must not free the SQLite claim or native fence.
            with mock.patch("time.time",return_value=ri["expires_at"]+2):
                with self.assertRaisesRegex(ValueError,"abort request changed"):
                    owner.abort(sid,"0"*64)
                with mock.patch.object(f,"_commit_port_rollback_abort",side_effect=ValueError("injected abort commit fault")):
                    with self.assertRaisesRegex(ValueError,"injected abort commit fault"):
                        owner.abort(sid,ri["digest"])
                aborting=f._port_rollback_holds(self.plane)[sid]
                self.assertEqual(aborting["state"],"ABORTING")
                self.assertIn("PORT_ROLLBACK_QUARANTINE",f.port_transition_quarantine_sources(self.plane)[port])
                self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
                self.assertIn(port,real.protected_ports())
                self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM port_reservations WHERE public_port=?",(port,)).fetchone()),aborting["claim"])
                self.assertFalse(f.main_frps_registration_allowed(self.plane,
                    {"proxy_name":"foreign","proxy_type":"tcp","remote_port":port}))
                with self.assertRaisesRegex(ValueError,"abort is retained"):
                    owner.run(sid,ri["digest"])
                if ri["phase"]=="RELEASED":
                    self.assertNotIn(port,real.load_registry()["reserved"])
                    with real.remote_service_transaction():
                        with self.assertRaisesRegex(mod.RegistrySchemaError,"must be preserved"):
                            real.save_registry(durable)
                else:
                    self.assertEqual(real.load_registry(),before)
                self.assertEqual(owner.abort(sid,ri["digest"])["state"],"ABORTED")
            self.assertEqual(f.read_port_rollback_holds(self.tmp),{})
            self.assertEqual(f.plan_pending_web_ingress(self.plane),before_plan)
            self.assertIsNone(f._port_rollback_record(self.plane,sid))
            self.assertIsNone(f._port_rollback_generation(self.plane,sid))
            self.assertFalse(f.main_frps_registration_allowed(self.plane,{"proxy_name":ri["candidate_proxy_name"],
                "proxy_type":"tcp","remote_port":port}))
            self.assertEqual(self.plane.conn.execute("SELECT released FROM port_reservations WHERE public_port=?",(port,)).fetchone()[0],
                1 if ri["phase"]=="RELEASED" else 0)
            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),before_row)
            if ri["phase"]=="RELEASED":
                self.assertNotIn(port,real.protected_ports())
                self.assertEqual(real.load_registry()["clients"],before["clients"])
            else:
                self.assertEqual(real.load_registry(),before)
            return reserved

    def test_verified_public_web_lease_uses_existing_remote_policy(self,migration=False,cutover=False,finalization_commit=False,registry_release=False,rollback_reserve=False):
        import frp_mgmt_auth as mgmt
        import drlink_mgmt_sync as sync
        import drlink_runtime_policy as policy
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        cfg={"role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
            "deployment_mode":"single443","frp_control_public_port":443,
            "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
        Path(self.tmp,"etc/drlink/config.json").write_text(json.dumps(cfg))
        v24.set_service_object(self.plane,"web-origin",type="tcp",port=19080,application="http",oneshot=True)
        self.plane.set_object_type("office","network")
        self.plane.set_object_value("office","198.51.100.0/24")
        self.plane.set_rule("remote","allow-office")
        self.plane.set_rule_source("remote","allow-office","office")
        self.plane.set_rule_destination("remote","allow-office","one")
        self.plane.set_rule_service("remote","allow-office","tcp",19080)
        self.plane.set_rule_action("remote","allow-office","allow")
        self.plane.set_rule_enabled("remote","allow-office",True)
        v24.ensure_policy_mode(self.plane,"remote","whitelist",oneshot=True)
        if migration:
            registry=Path(self.tmp,"var/lib/drlink/runtime/client-inventory.json")
            registry.parent.mkdir(parents=True,exist_ok=True)
            cfg["registry_file"]=str(registry)
            Path(self.tmp,"etc/drlink/config.json").write_text(json.dumps(cfg))
            if cutover:
                self.plane.refresh_agent_lifecycle(OWNER_A,"connected")
            sync.server_upsert_remote_service(self.plane,sync.MgmtAuthContext(OWNER_A,{},"fixture",1),
                {"name":"portal","destination":"this-host","service":"web-origin",
                 "enabled":True,"public_hostname":"old.web.example.com","runtime_verified":True})
            publication=dict(self.plane.conn.execute("SELECT * FROM published_services WHERE name='portal'").fetchone())
        else:
            publication=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
                destination="this-host",service="web-origin",enabled=True)
        owner_key=ec.generate_private_key(ec.SECP256R1())
        pem=owner_key.public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        identity={"mgmt_status":"enrolled","mgmt_alg":mgmt.MGMT_ALG,"mgmt_pubkey":pem,
                  "mgmt_fingerprint":mgmt.pubkey_fingerprint(pem),"mgmt_mac_key":"a"*64,
                  "mgmt_enrolled_at":"fixture"}
        allocator=mock.Mock()
        allocator.registry_lock.side_effect=contextlib.nullcontext
        if migration:
            state={"schema_version":2,"clients":{OWNER_A:{**identity,"hostname":"one","services":{"rs-portal":{
                "name":"portal","protocol":"tcp","local_ip":publication["target_host"],
                "local_port":publication["target_port"],"remote_port":publication["public_port"],
                "enabled":True,"v24_remote_service":True,"pool_class":"normal"}}},OWNER_B:{"services":{}}}}
            registry.write_text(json.dumps(state))
            snapshot=registry.read_bytes()
            row_before=dict(publication)
            review=frp_frontend.review_port_web_migration(self.plane,OWNER_A,"portal")
            self.assertEqual(review["source"]["status"],"HEALTHY")
            from drlink_control_cli import dispatch
            import frp_ctl_grammar as grammar
            cmd=["set","managed-host",OWNER_A,"remote-service","portal","migration","prepare",
                 "migration-review",review["digest"],"origin-host","origin.example.com"]
            self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
            with mock.patch("sys.stdin",io.StringIO("n\n")),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(dispatch(cmd,plane=self.plane),1)
            self.assertEqual(frp_frontend._port_web_migrations(self.plane),{})
            with mock.patch("sys.stdin",io.StringIO("y\n")),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(dispatch(cmd,plane=self.plane),0)
            prepared=frp_frontend._port_web_migrations(self.plane)[publication["id"]]
            self.assertEqual(prepared["origin"],{"origin_host":"origin.example.com"})
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(dispatch(["show","managed-host",OWNER_A,"remote-services","migration",
                    "portal","prepared"],plane=self.plane),0)
            self.assertEqual(json.loads(output.getvalue()),prepared)
            self.assertEqual(prepared["state"],"PREPARED")
            self.assertEqual(registry.read_bytes(),snapshot)
            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",
                (publication["id"],)).fetchone()),row_before)
            self.assertEqual(frp_frontend._port_web_migrations(self.plane),{publication["id"]:prepared})
            with self.assertRaisesRegex(ControlPlaneError,"reserved"):
                self.plane.reserve_pending_web_publication(OWNER_B,"collision",destination="this-host",
                    service="http",enabled=True,hostname=review["candidate"]["hostname"])
            allocator.load_registry.return_value=state
            auth=sync.MgmtAuthContext(OWNER_A,state["clients"][OWNER_A],"fixture",1,allocator=allocator)
            # Generic release must not bypass the reviewed cutover protocol.
            allocator.remote_service_transaction.side_effect=contextlib.nullcontext
            for release in (
                lambda:self.plane.unset_published_service(OWNER_A,"portal"),
                lambda:sync.server_delete_remote_service(self.plane,auth,"portal"),
                lambda:v24.queue_managed_remote_service(self.plane,OWNER_A,"portal",delete=True),
                lambda:self.plane.remove_client(OWNER_A),
            ):
                with self.assertRaisesRegex(ControlPlaneError,"Port migration.*retained"):
                    release()
            allocator.release_remote_service_endpoint.assert_not_called()
            allocator.reserve_remote_service_endpoint.return_value={"remote_port":publication["public_port"]+1}
            with self.assertRaisesRegex(ControlPlaneError,"Port migration.*retained"):
                sync.server_upsert_remote_service(self.plane,auth,{"name":"portal","destination":"this-host",
                    "service":"web-origin","enabled":True,"runtime_verified":True})
            self.assertTrue(allocator.reserve_remote_service_endpoint.call_args.kwargs["require_exact_port"])
            from drlink_upgrade_reconcile import apply_upgrade_reconciliation
            missing=json.loads(snapshot)
            del missing["clients"][OWNER_A]["services"]["rs-portal"]
            with self.assertRaisesRegex(ControlPlaneError,"Port migration.*retained"):
                apply_upgrade_reconciliation(self.plane,missing)
            self.assertEqual(registry.read_bytes(),snapshot)
            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",
                (publication["id"],)).fetchone()),row_before)
            self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations WHERE released=0 AND service_id=?",
                (publication["id"],)).fetchone()[0],1)
        else:
            allocator.load_registry.return_value={"clients":{OWNER_A:dict(identity)}}
            auth=sync.MgmtAuthContext(OWNER_A,dict(identity),"fixture",1,allocator=allocator)
        verifier=sync.AllocatorMgmtVerifier(allocator)
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        if migration:
            self.assertEqual(len(plan["routes"]),1)
            self.assertEqual(plan["routes"][0]["state"],"REVIEWED_INTENT",plan)
            self.assertEqual(plan["routes"][0]["migration_digest"],prepared["digest"])
            self.assertEqual(plan["routes"][0]["id"],publication["id"])
            self.assertEqual(plan["routes"][0]["hostname"],review["candidate"]["hostname"])
        with mock.patch.object(frp_frontend,"_web_relay_port_unoccupied",return_value=True):
            lease,control=frp_frontend._allocate_web_relay_lease(self.plane,auth,plan,
                private_ports=range(18000,18010),lease_seconds=900,shared_control=True)
        _,csr=frp_frontend.new_web_relay_agent_csr(OWNER_A,lease["lease_id"])
        body={"protocol_version":1,"lease_id":lease["lease_id"],"server_epoch":lease["scope"]["server_epoch"],
              "scope_digest":lease["scope"]["digest"],"csr_pem":csr,"control_review_digest":control["digest"]}
        with mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                mock.patch.object(sync,"_commit_auth_nonce"):
            issued=frp_frontend.issue_authenticated_web_relay_material(self.plane,verifier,{},json.dumps(body).encode(),shared_control=True)
        claimed=frp_frontend.claim_web_relay_runtime(self.plane,allocator,issued["lease"])
        binding=next(iter(claimed["scope"]["routes"].values()))
        proxy=binding["proxy_name"]
        def decide(source="198.51.100.9",proof=None,route=binding):
            args={"proxy_name":proxy,"source_ip":source,"expected_relay_binding":route}
            if proof is not None:
                args["verified_public_relay_lease"]=proof
            # SKIP_ACTIVATION leaves runtime generation zero in this test
            # root. Simulate its qualification; exercise the real policy
            # evaluation and durable lease/route checks, not a live reload.
            with mock.patch.object(policy,"generation_status",return_value={
                    "healthy":True,"generation":self.plane.current_revision(),
                    "revision":self.plane.current_revision(),"mismatch":False}):
                return policy.authorize_remote(self.plane,**args)
        self.assertEqual(decide()["decision"],"DENY")
        self.assertEqual(decide(proof=claimed)["decision"],"DENY") # real installed check rejects fixtures
        rev=self.plane.current_revision()
        # Only simulate the installed selection. Real durable lease, selector,
        # policy generation and policy evaluator remain exercised.
        with mock.patch.object(frp_frontend,"_managed_relay_selected",return_value=True):
            self.assertEqual(decide()["decision"],"DENY")
            self.assertEqual(decide(proof=issued["lease"])["decision"],"DENY")
            self.assertEqual(decide(proof=claimed,route={**binding,"generation":999})["decision"],"DENY")
            allowed=decide(proof=claimed)
            self.assertEqual(allowed["decision"],"ALLOW",allowed)
            self.assertEqual(decide(source="203.0.113.9",proof=claimed)["decision"],"DENY")
            with mock.patch("time.time",return_value=claimed["expires_at"]):
                self.assertEqual(decide(proof=claimed)["decision"],"DENY")
            with mock.patch.object(frp_frontend,"plan_pending_web_ingress",
                    return_value={**plan,"digest":"0"*64}):
                self.assertEqual(decide(proof=claimed)["decision"],"DENY")
            with mock.patch.object(policy,"generation_status",return_value={
                    "healthy":True,"generation":rev,"revision":rev,"mismatch":False}):
                self.assertEqual(policy.authorize_remote(self.plane,proxy_name=proxy,
                    source_ip="198.51.100.9")["decision"],"ALLOW" if migration else "DENY")
            self.assertEqual(self.plane.current_revision(),rev)
            self.assertEqual(policy.build_proxy_map(self.plane)[proxy]["enabled"],migration)
            if migration:
                self.assertNotIn(publication["public_port"],frp_frontend._web_relay_scope_ports(claimed["scope"]))
                with self.assertRaisesRegex(ValueError,"retired and released"):
                    frp_frontend.cancel_prepared_port_web_migration(self.plane,publication_id=publication["id"],digest=prepared["digest"])
                state["clients"][OWNER_A]["services"]["rs-portal"]["local_port"]+=1
                registry.write_text(json.dumps(state))
                self.assertFalse(frp_frontend.web_relay_lease_current(self.plane,allocator,claimed))
                self.assertEqual(decide(proof=claimed)["decision"],"DENY")
                state["clients"][OWNER_A]["services"]["rs-portal"]["local_port"]-=1
                registry.write_bytes(snapshot)
                if cutover:
                    import hashlib,runpy,threading,time
                    f=frp_frontend;tls=drlink_mcp_tls
                    sid=publication["id"]
                    route=plan["routes"][0]
                    config_path=Path(self.tmp,"etc/drlink/frontend.conf")
                    config_path.write_bytes(b"fixture exact active frontend")
                    sha=hashlib.sha256(config_path.read_bytes()).hexdigest()
                    resource={"transaction_id":"fixture","digest":"a"*64,"boot_id":tls._native_boot_id()}
                    web={"schema_version":1,"plan_digest":plan["digest"],"server_epoch":plan["server_epoch"],
                         "http_port":80,"ipv6":False,"public_http":True,
                         "routes":[{"publication_id":sid,"lease_id":claimed["lease_id"],
                             "relay_port":binding["relay_port"],**{k:route.get(k) for k in (
                                 "hostname","owner_id","proxy_name","generation","selector_digest","public_scheme",
                                 "application","tls_mode","certificate","origin_tls_name","origin_trust_sha256")}}]}
                    journal={"schema_version":3,"resource_phase":"ACTIVE","resource_record":resource,
                             "candidate":config_path.read_bytes(),"candidate_sha256":sha,
                             "current_reviews":[control],"current_web_review":web}
                    plugin=runpy.run_path(str(ROOT/"server/frp-access-plugin.py"))
                    owner=object.__new__(plugin["SharedRelayFrontendOwner"])
                    supervisor=mock.Mock(_plane=self.plane,_allocator=allocator,_lock=threading.RLock())
                    supervisor._draining_ingress=None
                    scheduler=mock.Mock(direct={})
                    scheduler.current.return_value=True
                    scheduler.lease_admission_current.return_value=True
                    scheduler._thread.is_alive.return_value=True
                    supervisor._ingress=scheduler
                    process=mock.Mock();process.poll.return_value=None
                    lane={"lease":claimed,"process":process,"stopping":threading.Event(),"fence":mock.Mock(retired=False)}
                    supervisor._lanes={claimed["lease_id"]:lane}
                    supervisor._authority_current.side_effect=lambda item:f.web_relay_lease_current(self.plane,allocator,item["lease"])
                    owner.supervisor=supervisor;owner.blocked=False;owner.reviews=[control]
                    owner._web_stage={"peer":scheduler.peer,"resources":mock.Mock(record_digest=resource["digest"])}
                    owner._web_successor=None;owner._web_predecessor=None;owner._retained_web_stages=[]
                    workers=frozenset({(123,"1")})
                    owner.generation=mock.Mock(base=Path(self.tmp),path=config_path,
                        verified_generation=(sha,workers),verified_web_review=web,reload_pending=False)
                    owner.generation._admission_workers.return_value=workers
                    owner.generation._source_boundary_current.return_value=True
                    owner.recheck_web_ingress=mock.Mock(return_value={"state":"VERIFIED"})
                    def legacy():
                        with mock.patch.object(policy,"generation_status",return_value={
                                "healthy":True,"generation":rev,"revision":rev,"mismatch":False}):
                            return policy.authorize_remote(self.plane,proxy_name=proxy,source_ip="198.51.100.9")
                    with mock.patch.object(tls,"_read_private_relay_frontend_journal",return_value=journal), \
                            mock.patch.object(tls,"_read_web_resource_inventory",return_value={"fixture":resource}):
                        cut=f.review_port_web_cutover(self.plane,sid)
                        self.assertEqual(cut["lease_id"],claimed["lease_id"])
                        with contextlib.redirect_stdout(io.StringIO()) as output:
                            self.assertEqual(dispatch(["show","managed-host",OWNER_A,"remote-services","migration","portal","cutover-review"],plane=self.plane),0)
                        self.assertEqual(json.loads(output.getvalue()),cut)
                        config_path.write_bytes(b"changed fixture frontend")
                        with self.assertRaisesRegex(ValueError,"active native Web generation"):
                            f.request_port_web_cutover(self.plane,sid,cut["digest"])
                        config_path.write_bytes(journal["candidate"])
                        with self.assertRaisesRegex(ValueError,"review changed"):
                            f.request_port_web_cutover(self.plane,sid,"0"*64)
                        cmd=["set","managed-host",OWNER_A,"remote-service","portal","migration","cutover","migration-review",cut["digest"]]
                        self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
                        with mock.patch("sys.stdin",io.StringIO("n\n")),contextlib.redirect_stdout(io.StringIO()):
                            self.assertEqual(dispatch(cmd,plane=self.plane),1)
                        self.assertIsNone(f._port_web_cutover(self.plane,sid))
                        with mock.patch("sys.stdin",io.StringIO("y\n")),contextlib.redirect_stdout(io.StringIO()):
                            self.assertEqual(dispatch(cmd,plane=self.plane),0)
                        request=f._port_web_cutover(self.plane,sid)
                        self.assertEqual(request["state"],"REQUESTED")
                        def assert_inventory(expected=None):
                            for argv in (["show","managed-services"],
                                    ["show","managed-host",OWNER_A,"remote-services"]):
                                with self.subTest(argv=argv),contextlib.redirect_stdout(io.StringIO()) as output:
                                    self.assertEqual(dispatch(argv,plane=self.plane),0)
                                    lines=[line for line in output.getvalue().splitlines()
                                        if "portal" in line.split()]
                                    self.assertEqual(len(lines),1,lines)
                                    line=lines[0]
                                    self.assertEqual(str(publication["public_port"]) in line,expected is None,line)
                                    if expected:
                                        self.assertTrue(line.endswith(expected),line)
                                    else:
                                        self.assertNotIn("LEGACY_FENCED",line)
                                    self.assertFalse(self.plane.conn.in_transaction)
                        assert_inventory()
                        self.assertEqual(legacy()["decision"],"ALLOW")
                        with self.assertRaisesRegex(ValueError,"native authority"):
                            f.fence_reviewed_port_web_cutover(self.plane,allocator,request,native_current=lambda:False)
                        with mock.patch("time.time",return_value=request["expires_at"]):
                            self.assertEqual(owner.reconcile_port_web_cutover(),"NOT_QUALIFIED")
                        self.assertEqual(f._port_web_cutover(self.plane,sid),request)
                        f.cancel_requested_port_web_cutover(self.plane,sid,request["digest"])
                        self.assertEqual(legacy()["decision"],"ALLOW")
                        request=f.request_port_web_cutover(self.plane,sid,cut["digest"])
                        scheduler.lease_admission_current.return_value=False
                        self.assertEqual(owner.reconcile_port_web_cutover(),"NOT_QUALIFIED")
                        self.assertEqual(legacy()["decision"],"ALLOW")
                        scheduler.lease_admission_current.return_value=True
                        owner.generation._source_boundary_current.return_value=False
                        self.assertEqual(owner.reconcile_port_web_cutover(),"NOT_QUALIFIED")
                        owner.generation._source_boundary_current.return_value=True
                        self.assertEqual(owner.reconcile_port_web_cutover(),"LEGACY_FENCED")
                        fenced=f._port_web_cutover(self.plane,sid)
                        self.assertEqual(fenced["state"],"LEGACY_FENCED")
                        assert_inventory("LEGACY_FENCED")
                        with mock.patch.object(f,"_port_web_cutover",side_effect=ValueError("invalid cutover")):
                            assert_inventory("PORT_STATUS_UNVERIFIED")
                        before_rollback_revision=self.plane.current_revision()
                        before_rollback_registry=registry.read_bytes()
                        rollback=f.review_port_web_rollback(self.plane,OWNER_A,"portal")
                        self.assertEqual(rollback["phase"],"LEGACY_FENCED")
                        self.assertEqual(rollback["allocation"],"RETAINED")
                        self.assertEqual(rollback["candidate_port"],publication["public_port"])
                        self.assertEqual(rollback["activation"],"NOT_ACTIVE")
                        self.assertFalse(rollback["agent_execution_retained"])
                        self.assertEqual(f.review_port_web_rollback(self.plane,OWNER_A,"portal"),rollback)
                        def operator_rollback(verb,*extra,error=None):
                            command=["show","managed-host",OWNER_A,"remote-services","migration","portal",verb,*extra]
                            self.assertEqual(grammar.match(command,"server")["action"],"control_plane")
                            reader=ControlPlane(self.tmp,read_only=True)
                            try:
                                with contextlib.redirect_stdout(io.StringIO()) as output, \
                                        contextlib.redirect_stderr(io.StringIO()) as err:
                                    rc=dispatch(command,plane=reader)
                                self.assertFalse(reader.conn.in_transaction)
                                if error is not None:
                                    self.assertNotEqual(rc,0)
                                    self.assertIn(error,output.getvalue()+err.getvalue())
                                    return None
                                self.assertEqual(rc,0,err.getvalue())
                                return json.loads(output.getvalue())
                            finally:
                                reader.close()
                        safe=operator_rollback("rollback-review")
                        self.assertEqual(safe["digest"],rollback["digest"])
                        self.assertEqual(safe["candidate_port"],publication["public_port"])
                        self.assertEqual(safe["activation"],"NOT_ACTIVE")
                        self.assertNotIn("enrollment_binding",safe)
                        self.assertNotIn("candidate_proxy_name",safe)
                        self.assertEqual(operator_rollback("rollback-status"),{"state":"REVIEW_REQUIRED",
                            "source_phase":"LEGACY_FENCED","publication_id":sid,"candidate_port":None,
                            "current_publication_mode":"port","current_publication_enabled":True,
                            "serving_verified":False})
                        operator_rollback("rollback-review","65536",error="Usage: migration")
                        with self.assertRaisesRegex(ValueError,"retains its original"):
                            f.review_port_web_rollback(self.plane,OWNER_A,"portal",
                                candidate_port=publication["public_port"]+1)
                        self.assertEqual(self.plane.current_revision(),before_rollback_revision)
                        self.assertEqual(registry.read_bytes(),before_rollback_registry)
                        self.assertEqual(f._port_web_cutover(self.plane,sid),fenced)
                        with contextlib.redirect_stdout(io.StringIO()) as output:
                            self.assertEqual(dispatch(["show","managed-host",OWNER_A,"remote-services","migration","portal","cutover-status"],plane=self.plane),0)
                        self.assertEqual(json.loads(output.getvalue()),fenced)
                        reopened=ControlPlane(self.tmp,read_only=True)
                        try:
                            self.assertTrue(f.port_web_legacy_fenced(reopened,sid))
                        finally:
                            reopened.close()
                        aliases=[k for k,v in policy.build_proxy_map(self.plane).items() if v["published_id"]==sid]
                        self.assertGreaterEqual(len(aliases),2)
                        with mock.patch.object(policy,"generation_status",return_value={
                                "healthy":True,"generation":rev,"revision":rev,"mismatch":False}):
                            for alias in aliases:
                                self.assertEqual(policy.authorize_remote(self.plane,proxy_name=alias,source_ip="198.51.100.9")["reason"],
                                    "PORT_MIGRATION_LEGACY_FENCED")
                        self.assertEqual(legacy()["reason"],"PORT_MIGRATION_LEGACY_FENCED")
                        for alias in aliases:
                            self.assertFalse(f.main_frps_registration_allowed(self.plane,
                                {"proxy_name":alias,"proxy_type":"tcp","remote_port":publication["public_port"]+1}))
                        self.assertFalse(f.main_frps_registration_allowed(self.plane,
                            {"proxy_name":"foreign","proxy_type":"tcp","remote_port":publication["public_port"]}))
                        self.assertFalse(f.main_frps_registration_allowed(self.plane,
                            {"proxy_name":"dynamic","proxy_type":"tcp"}))
                        self.assertTrue(f.main_frps_registration_allowed(self.plane,
                            {"proxy_name":"unrelated","proxy_type":"tcp","remote_port":publication["public_port"]+1}))
                        self.assertEqual(decide(proof=claimed)["decision"],"ALLOW")
                        self.assertEqual(decide(source="203.0.113.9",proof=claimed)["decision"],"DENY")
                        self.assertEqual(f.plan_pending_web_ingress(self.plane),plan)
                        # The actual heartbeat dispatcher signs this owner-only
                        # directive. Delivery and receipt do not stop a proxy.
                        body={"state":"connected","port_web_retirement_v1":True}
                        direct_intent=f.port_web_retirement_intent(self.plane,auth)
                        result=sync.server_report_agent_lifecycle(self.plane,auth,body)
                        intent=result["port_web_retirement_intent"]
                        self.assertEqual(intent,direct_intent)
                        self.assertEqual(intent["cutover_digest"],fenced["digest"])
                        self.assertEqual(intent["publication_id"],sid)
                        self.assertEqual(intent["port"],publication["public_port"])
                        self.assertNotIn("port_web_retirement_intent",sync.server_report_agent_lifecycle(
                            self.plane,auth,{"state":"connected"}))
                        other=sync.MgmtAuthContext(OWNER_B,identity,"fixture",1)
                        self.assertNotIn("port_web_retirement_intent",sync.server_report_agent_lifecycle(
                            self.plane,other,body))
                        wire=sync._with_response_mac(result,auth)
                        with mock.patch.object(sync,"_load_response_mac",return_value=identity["mgmt_mac_key"]):
                            self.assertEqual(sync._verify_response_mac(dict(wire),request_nonce=auth.nonce,
                                require_key=True)["port_web_retirement_intent"],intent)
                            with self.assertRaises(sync.MgmtSyncError):
                                sync._verify_response_mac(dict(wire),request_nonce="other",require_key=True)
                            with self.assertRaises(sync.MgmtSyncError):
                                sync._verify_response_mac({**wire,"port_web_retirement_intent":{**intent,"port":6001}},
                                    request_nonce=auth.nonce,require_key=True)
                        agent_root=Path(self.tmp,"retirement-agent")
                        (agent_root/"etc/frp").mkdir(parents=True)
                        (agent_root/"etc/drlink").mkdir(parents=True)
                        (agent_root/"etc/drlink/config.json").write_text('{"role":"agent"}')
                        agent_state=agent_root/"etc/frp/client-state.json"
                        agent_state.write_text(json.dumps({"machine_id":OWNER_A,"hostname":"one","services":{}}))
                        ap=ControlPlane(str(agent_root))
                        try:
                            v24.ensure_v2_schema(ap.conn)
                            ap.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES(?,?,?,?)",
                                ("service-object","web-origin",json.dumps({"port":19080}),"fixture"))
                            ap.conn.execute("INSERT INTO agent_remote_services(name,destination,service_object,enabled,status,endpoint_port,pending_allocation,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                                ("portal","this-host","web-origin",1,"HEALTHY",intent["port"],0,"fixture"))
                            ap.conn.commit()
                            prior=dict(ap.conn.execute("SELECT * FROM agent_remote_services WHERE name='portal'").fetchone())
                            if not finalization_commit:
                                # An unarmed local proxy cannot become executable
                                # merely because an operator has reviewed rollback.
                                caps={**body,"port_web_rollback_observation_v1":True,
                                    "remote_service_capabilities":list(v24.MANAGED_REQUEST_CAPABILITIES)}
                                with self.assertRaisesRegex(ValueError,"review changed"):
                                    f.request_port_web_rollback(self.plane,OWNER_A,"portal","0"*64)
                                request_rb=f.request_port_web_rollback(self.plane,OWNER_A,"portal",rollback["digest"])
                                rb_intent=request_rb["intent"]
                                self.assertEqual(rb_intent["next_generation"],rb_intent["generation"]+1)
                                self.assertEqual(len(rb_intent["candidate_proxy_id"]),32)
                                self.assertNotIn(rb_intent["candidate_proxy_name"],rollback["retired_names"])
                                def audit_count(plane):
                                    return plane.conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
                                after_request=audit_count(self.plane)
                                self.assertEqual(f.request_port_web_rollback(self.plane,OWNER_A,"portal",rollback["digest"]),request_rb)
                                self.assertEqual(audit_count(self.plane),after_request)
                                self.assertEqual(operator_rollback("rollback-status")["intent_status"],"WITHIN_REVIEW_WINDOW")
                                self.assertNotIn("port_web_rollback_intent",sync.server_report_agent_lifecycle(self.plane,auth,body))
                                rb_reply=sync.server_report_agent_lifecycle(self.plane,auth,caps)
                                self.assertEqual(rb_reply["port_web_rollback_intent"],rb_intent)
                                with self.assertRaisesRegex(ValueError,"identity or epoch"):
                                    f.store_agent_port_rollback_observation(ap,rb_intent,root=str(agent_root),observed_epoch="other")
                                rb_ack=f.store_agent_port_rollback_observation(ap,rb_intent,root=str(agent_root),
                                    observed_epoch=rb_intent["server_epoch"])
                                self.assertEqual(rb_ack["local_state"],"PORT_NOT_ARMED")
                                after_agent_ack=audit_count(ap)
                                self.assertEqual(f.store_agent_port_rollback_observation(ap,rb_intent,root=str(agent_root),
                                    observed_epoch=rb_intent["server_epoch"]),rb_ack)
                                self.assertEqual(audit_count(ap),after_agent_ack)
                                self.assertEqual(sync.server_report_agent_lifecycle(self.plane,auth,
                                    {**caps,"port_web_rollback_ack":rb_ack})["port_web_rollback_ack"],rb_ack)
                                after_server_ack=audit_count(self.plane)
                                self.assertEqual(f.port_rollback_delivery(self.plane,auth,rb_intent["server_epoch"],
                                    ack=rb_ack)["port_web_rollback_ack"],rb_ack)
                                self.assertEqual(audit_count(self.plane),after_server_ack)
                                native=mock.Mock(return_value=True)
                                self.assertEqual(f.review_port_rollback_readiness(self.plane,sid,native_current=native)["state"],
                                    "AGENT_RETIREMENT_PENDING")
                                native.assert_not_called()
                                with mock.patch.object(owner.generation,"base",Path("/")), \
                                     mock.patch.object(supervisor,"_qualification_http_port",80), \
                                     mock.patch("frp_server_config.load_config",return_value=cfg):
                                    self.assertEqual(owner.reconcile_port_rollback_readiness()["state"],"AGENT_RETIREMENT_PENDING")
                                with mock.patch("time.time",return_value=rb_intent["expires_at"]):
                                    self.assertEqual(operator_rollback("rollback-status")["state"],"REQUEST_EXPIRED")
                                    with self.assertRaisesRegex(ValueError,"outside its review window; cancel explicitly"):
                                        f.request_port_web_rollback(self.plane,OWNER_A,"portal",rollback["digest"])
                                    self.assertEqual(f._port_rollback_record(self.plane,sid)["intent"],rb_intent)
                                    self.assertEqual(f.port_rollback_delivery(self.plane,auth,rb_intent["server_epoch"]),{})
                                    with self.assertRaisesRegex(ValueError,"expired"):
                                        f.review_port_rollback_readiness(self.plane,sid,native_current=native)
                                self.assertEqual(f.cancel_port_web_rollback(self.plane,sid,rb_intent["digest"])["state"],"CANCELLED")
                                self.assertTrue(f.port_web_legacy_fenced(self.plane,sid))
                                self.assertEqual(dict(ap.conn.execute("SELECT * FROM agent_remote_services WHERE name='portal'").fetchone()),prior)
                            ack=f.store_agent_port_web_retirement_intent(ap,intent,root=str(agent_root))
                            self.assertEqual(ack["state"],"INTENT_STORED")
                            self.assertEqual(f.store_agent_port_web_retirement_intent(ap,intent,root=str(agent_root)),ack)
                            self.assertEqual(dict(ap.conn.execute("SELECT * FROM agent_remote_services WHERE name='portal'").fetchone()),prior)
                            bad={**intent,"port":intent["port"]+1}
                            bad["digest"]=f._web_ingress_digest({k:v for k,v in bad.items() if k!="digest"})
                            with self.assertRaisesRegex(ValueError,"endpoint changed"):
                                f.store_agent_port_web_retirement_intent(ap,bad,root=str(agent_root))
                            with self.assertRaises(ValueError):
                                f.acknowledge_port_web_retirement_intent(self.plane,other,ack)
                            self.assertEqual(sync.server_report_agent_lifecycle(self.plane,auth,
                                {**body,"port_web_retirement_ack":ack})["port_web_retirement_ack"],ack)
                            self.assertEqual(sync.server_report_agent_lifecycle(self.plane,auth,body)["port_web_retirement_ack"],ack)
                            # A preparation ACK alone has no runtime authority.
                            execution_body={**body,"port_web_retirement_execution_v1":True}
                            self.assertNotIn("port_web_retirement_execute",sync.server_report_agent_lifecycle(
                                self.plane,auth,execution_body))
                            owner.generation._source_boundary_current.return_value=False
                            self.assertEqual(owner.reconcile_port_web_cutover(),"NOT_QUALIFIED")
                            self.assertIsNone(f._port_web_execution(self.plane,sid))
                            owner.generation._source_boundary_current.return_value=True
                            self.assertEqual(owner.reconcile_port_web_cutover(),"EXECUTION_AUTHORIZED")
                            grant=sync.server_report_agent_lifecycle(self.plane,auth,execution_body)["port_web_retirement_execute"]
                            self.assertEqual(grant["state"],"EXECUTE_RETIREMENT")
                            self.assertNotIn("port_web_retirement_execute",sync.server_report_agent_lifecycle(
                                self.plane,auth,body))
                            self.assertNotIn("port_web_retirement_execute",sync.server_report_agent_lifecycle(
                                self.plane,other,execution_body))
                            self.assertEqual(f.plan_pending_web_ingress(self.plane),plan)
                            self.assertEqual(decide(proof=claimed)["decision"],"ALLOW")
                            self.assertEqual(legacy()["reason"],"PORT_MIGRATION_LEGACY_FENCED")
                            import drlink_v24_runtime as runtime
                            import drlink_frpc_supervisor as agent_supervisor
                            from drlink_upgrade_reconcile import _release_stale_port
                            with self.assertRaisesRegex(ControlPlaneError,"retained"):
                                self.plane.operate("test stale release","Test retained endpoint guard",
                                    lambda:_release_stale_port(self.plane,intent["port"]))
                            with self.assertRaisesRegex(sync.MgmtSyncError,"retirement is active"):
                                sync.server_upsert_remote_service(self.plane,auth,{"name":"portal",
                                    "destination":"this-host","service":"web-origin","enabled":True})
                            status=sync.server_report_remote_service_status(self.plane,auth,{"services":[
                                {"name":"portal","status":"HEALTHY","runtime_verified":True}]})
                            self.assertFalse(status["services"][0]["runtime_verified"])
                            # Isolated fixture of the installed supervisor proof.
                            # Actual file/SQLite state is changed; no live host
                            # service or real FRPS is modified by this fixture.
                            state=json.loads(agent_state.read_text())
                            proxy_id=runtime.remote_service_proxy_id(intent["name"])
                            state["host_id"]="one-"+OWNER_A[:8]
                            state["services"]=runtime.build_desired_runtime_services(ap,state,root=str(agent_root))
                            sibling={"id":"other","name":"other","local_ip":"127.0.0.1",
                                "local_port":22,"remote_port":intent["port"]+1,"enabled":True}
                            state["services"]["other"]=sibling
                            agent_state.write_text(json.dumps(state))
                            config=agent_root/"etc/frp/frpc.toml"
                            config.write_text(runtime.render_frpc_toml_text(server="fixture.example.com",
                                server_port=7000,token="fixture-only",host_id=state["host_id"],services=state["services"]))
                            original=config.read_text()
                            sibling_name=state["host_id"]+"-other"
                            child={"pid":111,"start":"10","ready":True}
                            before={"children":{intent["proxy_name"]:{"pid":112,"start":"11","ready":True},
                                sibling_name:child}}
                            after={"children":{sibling_name:child}}
                            with mock.patch.object(runtime,"runtime_should_apply",return_value=True), \
                                 mock.patch.object(runtime,"_supervised_invocation",return_value="a"*32), \
                                 mock.patch.object(agent_supervisor,"live_status",return_value=before), \
                                 mock.patch.object(runtime,"_atomic_write_text",side_effect=OSError("fixture write fault")):
                                with self.assertRaises(OSError):
                                    runtime.execute_agent_port_web_retirement(ap,intent,grant,root=str(agent_root))
                            self.assertEqual(config.read_text(),original)
                            self.assertIn("portal",f.agent_port_web_executions(ap.conn))
                            self.assertNotIn(proxy_id,runtime.build_desired_runtime_services(ap,state,root=str(agent_root)))
                            reopened_agent=ControlPlane(str(agent_root),read_only=True)
                            try:
                                self.assertIn("portal",f.agent_port_web_executions(reopened_agent.conn))
                            finally:
                                reopened_agent.close()
                            with mock.patch.object(runtime,"runtime_should_apply",return_value=True), \
                                 mock.patch.object(runtime,"_supervised_invocation",return_value="a"*32), \
                                 mock.patch.object(agent_supervisor,"live_status",side_effect=[None,after]):
                                result=runtime.execute_agent_port_web_retirement(ap,intent,grant,root=str(agent_root))
                            self.assertEqual(result["state"],"AGENT_PROXY_ABSENT")
                            self.assertEqual(set(agent_supervisor.split_config(config.read_text())),{sibling_name})
                            self.assertEqual(agent_supervisor.split_config(original)[sibling_name],
                                             agent_supervisor.split_config(config.read_text())[sibling_name])
                            self.assertNotIn(proxy_id,json.loads(agent_state.read_text())["services"])
                            self.assertEqual(ap.conn.execute("SELECT endpoint_port,runtime_verified FROM agent_remote_services WHERE name='portal'").fetchone()[0],intent["port"])
                            self.assertEqual(runtime.verified_remote_service_status(ap,"portal",root=str(agent_root))[0],"DEGRADED")
                            with self.assertRaises(ValueError):
                                f.acknowledge_port_web_agent_absence(self.plane,other,result)
                            self.assertEqual(sync.server_report_agent_lifecycle(self.plane,auth,
                                {**execution_body,"port_web_retirement_result":result})["port_web_retirement_result"],result)
                            self.assertEqual(f._port_web_execution(self.plane,sid)["result"],result)
                            armed_rollback=f.review_port_web_rollback(self.plane,OWNER_A,"portal")
                            self.assertTrue(armed_rollback["agent_execution_retained"])
                            self.assertNotEqual(armed_rollback["digest"],rollback["digest"])
                            if finalization_commit and not registry_release:
                                rb=f.request_port_web_rollback(self.plane,OWNER_A,"portal",armed_rollback["digest"])
                                ri=rb["intent"]
                                self.assertEqual(ri["retirement_intent_digest"],intent["digest"])
                                ra=f.store_agent_port_rollback_observation(ap,ri,root=str(agent_root),observed_epoch=ri["server_epoch"])
                                self.assertEqual(ra["local_state"],"PORT_ARMED")
                                self.assertEqual(f.port_rollback_delivery(self.plane,auth,ri["server_epoch"],ra)["port_web_rollback_ack"],ra)
                                self.assertEqual(f.review_port_rollback_readiness(self.plane,sid,native_current=lambda _:True)["state"],
                                    "PRIOR_GRANT_DRAIN_PENDING")
                                if rollback_reserve:
                                    import importlib.util
                                    spec=importlib.util.spec_from_file_location("fixture_rollback_allocator",ROOT/"server/frp-port-allocator.py")
                                    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
                                    real=object.__new__(mod.Allocator)
                                    real.cfg={**cfg,"port_start":6000,"port_end":6098,"control_plane_root":self.tmp}
                                    real.registry_file=str(registry)
                                    proof={"version":1,"state":"CANDIDATE_ABSENT_NOT_RESERVED",
                                        "intent_digest":ri["digest"],"target_digest":f._web_ingress_digest({
                                            "names":sorted(set(armed_rollback["retired_names"])|{ri["candidate_proxy_name"]}),
                                            "port":ri["candidate_port"]}),"boot_id":cut["boot_id"],
                                        "invocation":"f"*32,"pid":123,"process_start":"42","config_sha256":"a"*64,
                                        "binary_sha256":sorted(f._MAIN_FRPS_QUALIFIED_SHA256)[0],
                                        "journal_identity":[1,2,3,4,5],"observed_at":grant["expires_at"]+1}
                                    proof["digest"]=f._web_ingress_digest(proof)
                                    with mock.patch("time.time",return_value=grant["expires_at"]+1):
                                        held=self._exercise_port_rollback_reservation(f._port_rollback_record(self.plane,sid),
                                            proof,real,mod,registry,ap,agent_root,owner_key)
                                    self.assertEqual(held["registry_before"]["state"],"RETAINED")
                                    self.assertEqual(f.agent_port_web_executions(ap.conn)["portal"]["intent"],intent)
                                    self.assertEqual(legacy()["reason"],"PORT_MIGRATION_LEGACY_FENCED")
                                    return
                                self.assertEqual(f.cancel_port_web_rollback(self.plane,sid,ri["digest"])["state"],"CANCELLED")
                                self.assertEqual(f.agent_port_web_executions(ap.conn)["portal"]["intent"],intent)
                            self.assertEqual(f.plan_pending_web_ingress(self.plane),plan)
                            self.assertEqual(decide(proof=claimed)["decision"],"ALLOW")
                            # Detached finalization review cannot rely on the
                            # Agent receipt alone. The native FRPS observation
                            # is exercised separately by the real binary test.
                            with self.assertRaises(ValueError):
                                f.review_port_web_finalization(self.plane,sid)
                            target=f._legacy_port_registration_targets(self.plane)[0]
                            absence={"version":1,"state":"SERVER_ABSENCE_OBSERVED","publication_id":sid,
                                "intent_digest":intent["digest"],"agent_result_digest":f._web_ingress_digest(result),
                                "target_digest":f._web_ingress_digest(target),"boot_id":cut["boot_id"],
                                "invocation":"f"*32,"pid":123,"process_start":"42","config_sha256":"a"*64,
                                "binary_sha256":sorted(f._MAIN_FRPS_QUALIFIED_SHA256)[0],
                                "journal_identity":[1,2,3,4,5],"observed_at":result["observed_at"]}
                            absence["digest"]=f._web_ingress_digest(absence)
                            with mock.patch.object(f,"observe_main_frps_legacy_absence",return_value=absence) as observe:
                                self.assertEqual(f.record_main_frps_legacy_absence(self.plane,sid),absence)
                                self.assertEqual(f.record_main_frps_legacy_absence(self.plane,sid),absence)
                                self.assertEqual(observe.call_count,1)
                            preview=f.review_port_web_finalization(self.plane,sid)
                            self.assertEqual(preview["state"],"REVIEW_ONLY")
                            self.assertEqual(preview["activation"],"NOT_ACTIVE")
                            self.assertEqual(preview["prior_plan"],plan)
                            successor=preview["successor_plan"]
                            self.assertEqual(successor["revision"],rev+1)
                            self.assertEqual(preview["successor_publication"]["id"],sid)
                            self.assertEqual(preview["successor_publication"]["publication_mode"],"fqdn")
                            self.assertIsNone(preview["successor_publication"]["public_port"])
                            self.assertEqual(preview["successor_publication"]["row_version"],intent["generation"]+1)
                            self.assertEqual(preview["successor_bindings"][sid]["port"],binding["relay_port"])
                            self.assertEqual(preview["successor_bindings"][sid]["generation"],intent["generation"]+1)
                            self.assertNotIn("migration_digest",next(r for r in successor["routes"] if r["id"]==sid))
                            self.assertEqual(preview["release_candidate"]["port"],intent["port"])
                            self.assertEqual(f.review_port_web_finalization(self.plane,sid),preview)
                            original_scope=claimed["scope"]
                            projected=f._project_port_finalization_scopes(sid,preview["prior_plan"],
                                preview["successor_plan"],{claimed["lease_id"]:claimed},
                                preview["prior_bindings"],preview["successor_bindings"])[claimed["lease_id"]]
                            self.assertEqual(projected["digest"],preview["successor_scope_digests"][claimed["lease_id"]])
                            self.assertEqual(projected["plan_digest"],successor["digest"])
                            self.assertEqual(projected["routes"][binding["proxy_name"]]["generation"],binding["generation"]+1)
                            self.assertEqual(f._web_relay_scope_ports(projected),f._web_relay_scope_ports(original_scope))
                            self.assertEqual(claimed["scope"]["routes"][binding["proxy_name"]],binding)
                            self.assertEqual(f._web_relay_leases_locked(self.plane)[0][claimed["lease_id"]],claimed)
                            self.assertTrue(sync.server_report_agent_lifecycle(self.plane,auth,body)["web_relay_port_finalization_v6"])
                            candidate=f.port_finalization_candidate(preview)
                            request6={"protocol_version":6,"lease_id":claimed["lease_id"],
                                "server_epoch":claimed["scope"]["server_epoch"],
                                "scope_digest":claimed["scope"]["digest"]}
                            def consent6(body,authorize=False,identity=auth,observe=None):
                                with mock.patch.object(sync,"_authenticate_mgmt_api",return_value=identity), \
                                     mock.patch.object(sync,"_commit_auth_nonce"):
                                    return f.authenticated_port_finalization(self.plane,verifier,{},json.dumps(body).encode(),
                                        authorize=authorize,observe=observe or (lambda *_:(claimed,preview)))
                            receipt,status6=consent6(request6)
                            self.assertIsNone(receipt)
                            self.assertEqual(status6["candidate"],candidate)
                            self.assertEqual(status6["activation"],"NOT_ACTIVE")
                            self.assertNotIn("cohort",status6)
                            with self.assertRaisesRegex(ValueError,"scope changed"):
                                consent6(request6,identity=sync.MgmtAuthContext(
                                    OWNER_B,other.client,"fixture",1,allocator=allocator))
                            with self.assertRaisesRegex(ValueError,"candidate changed"):
                                consent6({**request6,**candidate,"binding_digest":"0"*64},True)
                            receipt,reply6=consent6({**request6,**candidate},True)
                            self.assertEqual(reply6["digest"],receipt["digest"])
                            self.assertEqual(reply6["state"],"AUTHORIZED_NOT_ACTIVE")
                            # Real P-256 signature and response HMAC through the
                            # production verifier adapter, isolated nonce store.
                            import base64,time
                            from cryptography.hazmat.primitives import hashes
                            nonces=set()
                            def verify6(client,owner,headers,raw,**kwargs):
                                return mgmt.verify_signed_mgmt_request(client["mgmt_pubkey"],owner,headers,raw,**kwargs)
                            def consume6(owner,nonce,now):
                                if (owner,nonce) in nonces:
                                    return "replayed request"
                                nonces.add((owner,nonce))
                            allocator.verify_mgmt_against_client.side_effect=verify6
                            allocator.commit_nonce.side_effect=consume6
                            raw6=json.dumps({**request6,**candidate}).encode()
                            timestamp=int(time.time());nonce=mgmt.new_nonce()
                            message=mgmt.signed_message(OWNER_A,raw6,timestamp,nonce,
                                op=mgmt.MGMT_OP_WEB_RELAY_PROMOTE,method="POST",path="/v1/web-relay/promote")
                            if isinstance(message,str):message=message.encode()
                            signature=base64.b64encode(owner_key.sign(message,ec.ECDSA(hashes.SHA256()))).decode()
                            headers6={"X-Machine-Id":OWNER_A,"X-Timestamp":str(timestamp),"X-Mgmt-Nonce":nonce,
                                "X-Mgmt-Signature":signature,"X-Mgmt-Auth":"1"}
                            signed_receipt,signed_reply=f.authenticated_port_finalization(self.plane,verifier,
                                headers6,raw6,authorize=True,observe=lambda *_:(claimed,preview))
                            self.assertEqual(signed_receipt,receipt)
                            mac=signed_reply.pop("response_hmac")
                            self.assertEqual(mac,mgmt.hmac_hex(auth.client["mgmt_mac_key"],mgmt.canonical_json(signed_reply)))
                            self.assertEqual(signed_reply["request_nonce"],nonce)
                            with self.assertRaisesRegex(sync.MgmtAuthError,"replayed"):
                                f.authenticated_port_finalization(self.plane,verifier,headers6,raw6,authorize=True,
                                    observe=lambda *_:(claimed,preview))
                            self.assertEqual(f.assert_port_finalization_consents(preview,{claimed["lease_id"]:receipt})["state"],
                                "AUTHORIZED_NOT_ACTIVE")
                            with self.assertRaisesRegex(ValueError,"every serving owner"):
                                f.assert_port_finalization_consents(preview,{})
                            with self.assertRaisesRegex(ValueError,"exact cohort"):
                                f.assert_port_finalization_consents(preview,{claimed["lease_id"]:{**receipt,"claim_id":"0"*32}})
                            with self.assertRaisesRegex(ValueError,"native authority changed"):
                                consent6({**request6,**candidate},True,observe=mock.Mock(
                                    side_effect=[(claimed,preview),(claimed,None)]))
                            # Multiple owners are mandatory, and an existing
                            # receipt cannot be repurposed for a changed cohort.
                            two={**preview,"cohort":{**preview["cohort"],"b"*32:{
                                "owner_id":OWNER_B,"scope_digest":"c"*64,"claim_id":"d"*32,"lease_digest":"e"*64}}}
                            two["digest"]=f._web_ingress_digest({k:v for k,v in two.items() if k!="digest"})
                            with self.assertRaisesRegex(ValueError,"every serving owner"):
                                f.assert_port_finalization_consents(two,{claimed["lease_id"]:receipt})
                            # Native journal/lease authority transformation.
                            # The fixture supplies the independently qualified
                            # resource/worker receipts; it does not claim a
                            # native reload or a real finalization transaction.
                            from copy import deepcopy
                            consents={claimed["lease_id"]:receipt}
                            records={claimed["lease_id"]:claimed}
                            self.assertEqual(f.assert_port_finalization_data_current(self.plane,preview,consents),preview)
                            legacy_sni_map=plan["topology"]["existing_frontend"]["legacy_sni"]
                            self.assertEqual(f.project_port_finalization_legacy_sni(preview,legacy_sni_map),
                                successor["topology"]["existing_frontend"]["legacy_sni"])
                            with self.assertRaisesRegex(ValueError,"legacy SNI changed"):
                                f.project_port_finalization_legacy_sni(preview,{**legacy_sni_map,"unrelated.example.com":12345})
                            detached=object.__new__(f.NativeWebIngressResources)
                            detached.port_finalization_review=preview
                            with self.assertRaisesRegex(ValueError,"cannot transfer before authority commit"):
                                detached.transfer(None)
                            before={**web,"socket_generation":"1"*32}
                            after={**deepcopy(before),"plan_digest":successor["digest"],"socket_generation":"2"*32}
                            after["routes"][0]["generation"]+=1
                            predecessor={"transaction_id":"1"*32,"socket_generation":"1"*32,
                                "plan_digest":plan["digest"],"candidate_sha256":sha,"phase":"STAGED","pending":None}
                            predecessor["digest"]=f._web_ingress_digest(predecessor)
                            staged={"transaction_id":"2"*32,"socket_generation":"2"*32,
                                "plan_digest":successor["digest"],"prior_sha256":sha,
                                "candidate_sha256":"3"*64,"phase":"STAGED","pending":None,
                                "port_finalization_successor":candidate}
                            staged["directory"]=str(Path(self.tmp,"sockets"))
                            staged["sockets"]={f.native_ingress_socket_path(staged["directory"],r,
                                socket_generation=staged["socket_generation"]):[1,2] for r in after["routes"]}
                            staged["digest"]=f._web_ingress_digest(staged)
                            fresh={**absence,"observed_at":int(time.time())}
                            fresh["digest"]=f._web_ingress_digest({k:v for k,v in fresh.items() if k!="digest"})
                            def native(**overrides):
                                return f.build_port_finalization_native_intent(preview,consents,**{
                                    "before":before,"after":after,"predecessor":predecessor,"snapshot":staged,
                                    "historical_absence":absence,"fresh_absence":fresh,
                                    "control_reviews":[control],**overrides})
                            native_intent=native()
                            self.assertTrue(tls._web_resource_review_matches(staged,after,
                                port_finalization_transition=native_intent))
                            self.assertFalse(tls._web_resource_review_matches(staged,after))
                            with mock.patch("time.time",return_value=fresh["observed_at"]+91):
                                with self.assertRaisesRegex(ValueError,"fresh main FRPS"):
                                    native()
                            changed=deepcopy(after);changed["routes"][0]["relay_port"]+=1
                            with self.assertRaisesRegex(ValueError,"successor route changed"):
                                native(after=changed)
                            commit={"schema_version":1,"intent_digest":native_intent["digest"],
                                "boot_id":absence["boot_id"],"workers":[[234,"2"]]}
                            prepared_set=f.prepare_port_finalization_lease_authorities(preview,consents,records,
                                native_intent=native_intent,native_commit=commit)
                            prepared_lease=prepared_set[claimed["lease_id"]]
                            self.assertEqual(prepared_lease["scope"],original_scope)
                            with self.assertRaisesRegex(ValueError,"awaits durable journal"):
                                f.web_relay_effective_plan_digest(prepared_lease)
                            with self.assertRaisesRegex(ValueError,"awaits durable journal"):
                                f.web_relay_policy_route(prepared_lease,binding)
                            native_journal={"resource_phase":"ACTIVE","resource_record":staged,
                                "web_predecessor":{"resource_record":predecessor},
                                "previous_web_review":before,"current_web_review":after,
                                "previous_sha256":sha,"candidate_sha256":staged["candidate_sha256"],
                                "previous_reviews":[control],"current_reviews":[control],
                                "worker_predecessor":{"boot_id":commit["boot_id"],"workers":[[123,"1"]]},
                                "port_finalization_transition":native_intent,"port_finalization_commit":commit}
                            def confirm(**overrides):
                                return f.confirm_port_finalization_lease_authorities(preview,consents,prepared_set,
                                    native_intent=native_intent,native_commit=commit,journal={**native_journal,**overrides})
                            with self.assertRaisesRegex(ValueError,"durable native journal"):
                                confirm(resource_phase="APPLYING")
                            with self.assertRaisesRegex(ValueError,"durable native journal"):
                                confirm(port_finalization_commit=None)
                            with self.assertRaisesRegex(ValueError,"durable native journal"):
                                confirm(current_reviews=[])
                            self.assertEqual(tls._validate_port_finalization_snapshot_commit(native_journal,staged),commit)
                            with self.assertRaises(ValueError):
                                tls._validate_port_finalization_snapshot_commit({**native_journal,"port_finalization_commit":None},staged)
                            with self.assertRaisesRegex(ValueError,"requires committed serving"):
                                tls._web_active_resource_inventory({"schema_version":3,"resource_phase":"ACTIVE",
                                    "resource_record":staged,"port_finalization_transition":native_intent})
                            with self.assertRaisesRegex(ValueError,"durable native journal"):
                                confirm(worker_predecessor={"boot_id":commit["boot_id"],"workers":commit["workers"]})
                            committed=confirm()[claimed["lease_id"]]
                            self.assertEqual(committed["scope"],original_scope)
                            self.assertEqual(committed["material_receipt"],claimed["material_receipt"])
                            self.assertEqual(committed["runtime_claim"],claimed["runtime_claim"])
                            self.assertEqual(f._web_relay_effective_scope(committed),projected)
                            self.assertEqual(f._web_relay_publication_bindings(committed),preview["successor_bindings"])
                            self.assertEqual(f.web_relay_policy_route(committed,binding),projected["routes"][proxy])
                            with self.assertRaisesRegex(ValueError,"signed wire"):
                                f.web_relay_policy_route(committed,projected["routes"][proxy])
                            bad=deepcopy(committed);bad["port_finalization_authority"]["projected_scope_digest"]="9"*64
                            bad["port_finalization_authority"]["digest"]=f._web_ingress_digest(
                                {k:v for k,v in bad["port_finalization_authority"].items() if k!="digest"})
                            with self.assertRaisesRegex(ValueError,"effective scope changed"):
                                f.web_relay_effective_plan_digest(bad)
                            if finalization_commit:
                                # Actual SQLite revision commit, independent
                                # read-only quarantine lookup and journal
                                # confirmation. Native evidence is synthetic.
                                def prepare():
                                    return f._write_port_finalization_sqlite_preparation(self.plane,preview,consents,
                                        native_intent=native_intent,native_commit=commit,native_journal=native_journal)
                                def interrupted():
                                    prepare()
                                    raise ValueError("injected precommit fault")
                                with self.assertRaisesRegex(ControlPlaneError,"injected precommit fault"):
                                    self.plane._mutate("fixture-prepare","fixture",interrupted)
                                self.assertEqual(self.plane.current_revision(),rev)
                                self.assertEqual(f._port_finalization_holds(self.plane),{})
                                self.assertEqual(f.plan_pending_web_ingress(self.plane),plan)
                                self.assertEqual(registry.read_bytes(),snapshot)
                                transaction=self.plane._mutate("fixture-prepare","fixture",prepare)
                                hold=transaction["hold"]
                                self.assertEqual(transaction["prepared_leases"],prepared_set)
                                self.assertEqual(self.plane.current_revision(),rev+1)
                                self.assertEqual(f.plan_pending_web_ingress(self.plane),successor)
                                self.assertEqual(f.read_port_finalization_quarantined_ports(self.tmp),{intent["port"]})
                                self.assertIn(intent["port"],f.web_relay_protected_ports(self.plane))
                                self.assertEqual(f._port_web_migrations(self.plane),{})
                                def assert_cutover_status(state):
                                    before=(self.plane.current_revision(),registry.read_bytes())
                                    reader=ControlPlane(self.tmp,read_only=True)
                                    try:
                                        with contextlib.redirect_stdout(io.StringIO()) as output:
                                            self.assertEqual(dispatch(["show","managed-host",OWNER_A,"remote-services",
                                                "migration","PORTAL","cutover-status"],plane=reader),0)
                                        self.assertFalse(reader.conn.in_transaction)
                                        with self.assertRaisesRegex(ValueError,"preparation unavailable"):
                                            f.port_web_cutover_status(reader,OWNER_B,"portal")
                                        self.assertFalse(reader.conn.in_transaction)
                                    finally:
                                        reader.close()
                                    self.assertEqual(json.loads(output.getvalue()),{
                                        "state":state,"publication_id":sid,"source_port":intent["port"],
                                        "legacy_port_disposition":"RELEASE_RECORDED" if state=="RELEASED" else "QUARANTINED",
                                        "current_publication_mode":"fqdn","current_fqdn":cut["hostname"],
                                        "serving_verified":False})
                                    self.assertEqual((self.plane.current_revision(),registry.read_bytes()),before)
                                assert_cutover_status("PREPARED")
                                self.assertEqual(f._port_finalization_holds(self.plane),{sid:hold})
                                self.assertEqual(registry.read_bytes(),snapshot)
                                f.assert_port_finalization_registry_preserved(self.tmp,json.loads(snapshot))
                                changed_registry=json.loads(snapshot)
                                changed_registry["clients"][OWNER_A]["services"].pop("rs-portal")
                                with self.assertRaisesRegex(ValueError,"must be preserved"):
                                    f.assert_port_finalization_registry_preserved(self.tmp,changed_registry)
                                changed_registry=json.loads(snapshot)
                                changed_registry["clients"][OWNER_A]["services"]["rs-portal"]["remote_port"]+=1
                                with self.assertRaisesRegex(ValueError,"must be preserved"):
                                    f.assert_port_finalization_registry_preserved(self.tmp,changed_registry)
                                self.assertFalse(f.main_frps_registration_allowed(self.plane,
                                    {"proxy_name":"unrelated","proxy_type":"tcp","remote_port":intent["port"]}))
                                self.assertFalse(f.main_frps_registration_allowed(self.plane,
                                    {"proxy_name":proxy,"proxy_type":"tcp","remote_port":intent["port"]+1}))
                                self.assertEqual(decide(proof=prepared_lease)["decision"],"DENY")
                                with self.assertRaisesRegex(ControlPlaneError,"quarantine"):
                                    apply_upgrade_reconciliation(self.plane,json.loads(snapshot))
                                def confirm_write(journal_receipt):
                                    return f._write_port_finalization_journal_confirmation(self.plane,preview,consents,
                                        prepared_set,hold,native_intent=native_intent,native_commit=commit,journal=journal_receipt)
                                with self.assertRaisesRegex(ValueError,"durable native journal"):
                                    self.plane.operate("fixture-confirm","fixture",lambda:confirm_write(
                                        {**native_journal,"port_finalization_commit":None}))
                                self.assertEqual(f._port_finalization_holds(self.plane),{sid:hold})
                                if registry_release=="cold":
                                    cold_receipt={"version":1,"state":"COLD_RETIRED",
                                        "predecessor_digest":f._port_release_predecessor_identity(hold),
                                        "frontend_sha256":"6"*64,"boot_id":commit["boot_id"],
                                        "invocation":"5"*32,"master_pid":301,"master_start":"3",
                                        "workers":[[302,"4"]],
                                        "resource_digests":hold["frontend_predecessors"]["resource_digests"],
                                        "observed_at":int(time.time())}
                                    cold_receipt["digest"]=f._web_ingress_digest(cold_receipt)
                                    def cold_write(receipt):
                                        return f._write_port_cold_retirement(self.plane,hold,receipt)
                                    with self.assertRaisesRegex(ValueError,"quarantined private leases"):
                                        self.plane.operate("fixture-cold","fixture",lambda:cold_write(cold_receipt))
                                    f.recover_web_relay_leases(self.plane,allocator)
                                    invalid={**cold_receipt,"workers":commit["workers"]}
                                    invalid["digest"]=f._web_ingress_digest({k:v for k,v in invalid.items() if k!="digest"})
                                    with self.assertRaisesRegex(ValueError,"reused a predecessor"):
                                        self.plane.operate("fixture-cold","fixture",lambda:cold_write(invalid))
                                    cold_hold=self.plane.operate("fixture-cold","fixture",lambda:cold_write(cold_receipt))
                                    self.assertEqual(cold_hold["state"],"COLD_CONFIRMED")
                                    assert_cutover_status("COLD_CONFIRMED")
                                    self.assertEqual(f._port_finalization_holds(self.plane),{sid:cold_hold})
                                    self.assertEqual(decide(proof=committed)["decision"],"DENY")
                                    self.assertEqual(f.read_port_finalization_quarantined_ports(self.tmp),{intent["port"]})
                                    self.assertEqual(registry.read_bytes(),snapshot)
                                    confirmed={"hold":cold_hold,"committed_leases":{}}
                                else:
                                    confirmed=self.plane.operate("fixture-confirm","fixture",lambda:confirm_write(native_journal))
                                if registry_release!="cold":
                                    self.assertEqual(confirmed["hold"]["state"],"JOURNAL_CONFIRMED")
                                    assert_cutover_status("JOURNAL_CONFIRMED")
                                    self.assertEqual(confirmed["committed_leases"],{claimed["lease_id"]:committed})
                                    self.assertEqual(decide(proof=committed)["decision"],"ALLOW")
                                    self.assertTrue(f.web_relay_lease_current(self.plane,allocator,committed))
                                self.assertEqual(decide(proof=claimed)["decision"],"DENY")
                                self.assertEqual(f.read_port_finalization_quarantined_ports(self.tmp),{intent["port"]})
                                self.assertEqual(registry.read_bytes(),snapshot)
                                self.assertEqual(self.plane.current_revision(),rev+1)
                                release_request={**body,"port_web_release_intents":[intent["digest"]]}
                                self.assertEqual(sync.server_report_agent_lifecycle(self.plane,auth,
                                    release_request)["port_web_release_receipts"],[])
                                if registry_release!="cold":
                                    _,adopted_status=consent6(request6,observe=lambda *_:(committed,None))
                                    self.assertEqual(adopted_status["committed"],candidate)
                                    self.assertEqual(adopted_status["effective_plan_digest"],successor["digest"])
                                    self.assertEqual(adopted_status["original_plan_digest"],plan["digest"])
                                    self.assertIsNone(adopted_status["candidate"])
                                    with mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                                         mock.patch.object(sync,"_commit_auth_nonce"):
                                        status5=f.observe_authenticated_web_certificate_successor(self.plane,verifier,{},
                                            json.dumps({**request6,"protocol_version":5}).encode(),
                                            observe=lambda *_:(committed,None))
                                    self.assertEqual(status5["effective_plan_digest"],plan["digest"])
                                    self.assertIsNone(status5["committed"])
                                    self.assertTrue(sync.server_report_agent_lifecycle(self.plane,auth,body)[
                                        "web_relay_port_finalization_v6"])
                                if registry_release:
                                    # Real registry writer + SQLite transactions
                                    # with synthetic native observations, never
                                    # an installed listener/worker proof.
                                    import importlib.util
                                    from types import SimpleNamespace
                                    spec=importlib.util.spec_from_file_location("fixture_port_allocator",
                                        ROOT/"server/frp-port-allocator.py")
                                    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
                                    real=object.__new__(mod.Allocator)
                                    real.cfg={**cfg,"port_start":6000,"port_end":6098,
                                        "control_plane_root":self.tmp}
                                    real.registry_file=str(registry)
                                    old_state=real.load_registry()
                                    # Registry legacy mirror: must retire both,
                                    # without replacing unrelated fields.
                                    mirror=registry.parent.parent/"registry.json"
                                    mirror.write_text(json.dumps({**old_state,"fixture_unrelated":True}))
                                    release_owner=object.__new__(f.NativePortRegistryRetirement)
                                    release_owner.plane=self.plane
                                    release_owner.allocator=real
                                    release_owner.generation=SimpleNamespace(base=Path(self.tmp))
                                    release_owner.proof=mock.Mock(return_value="8"*64)
                                    if registry_release=="cold":
                                        # No real installed generation is present
                                        # in the fixture. Exercise the cold ledger
                                        # and actual filesystem CAS, not native reload.
                                        release_owner._qualify_cold=mock.Mock()
                                    with mock.patch.object(f,"observe_main_frps_legacy_absence",return_value=fresh):
                                        # Inject loss after registry write but
                                        # before final SQLite ledger commit.
                                        actual_commit=f._commit_port_registry_retirement
                                        with mock.patch.object(f,"_commit_port_registry_retirement",
                                                side_effect=ValueError("injected release commit fault")):
                                            with self.assertRaisesRegex(ValueError,"injected release commit fault"):
                                                release_owner.run(sid)
                                        retiring=f._port_finalization_holds(self.plane)[sid]
                                        self.assertEqual(retiring["state"],"REGISTRY_RETIRING")
                                        assert_cutover_status("REGISTRY_RETIRING")
                                        self.assertEqual(f.read_port_finalization_quarantined_ports(self.tmp),{intent["port"]})
                                        self.assertEqual(f._port_release_registry_projection(retiring,real.load_registry())["state"],"ABSENT")
                                        self.assertEqual(f._port_release_registry_projection(retiring,json.loads(mirror.read_text()))["state"],"ABSENT")
                                        self.assertTrue(json.loads(mirror.read_text())["fixture_unrelated"])
                                        self.assertEqual(f.port_transition_quarantine_sources(self.plane),
                                            {intent["port"]:{"PORT_FINALIZATION_QUARANTINE"}})
                                        # Move the original public range out of the way only in this
                                        # disposable fixture to expose the ledger as the sole conflict.
                                        def check_private_pool_change(blocked):
                                            import sqlite3
                                            from contextlib import closing
                                            from drlink_control_db import db_path
                                            import frp_server_config as scfg
                                            # Isolate the exact Port ledger from unrelated private
                                            # Relay leases that still own their own pool elsewhere.
                                            with tempfile.TemporaryDirectory() as directory:
                                                root=Path(directory)
                                                config_file=root/"etc/drlink/config.json"
                                                config_file.parent.mkdir(parents=True)
                                                clone_registry=root/"var/lib/drlink/runtime/client-inventory.json"
                                                clone_registry.parent.mkdir(parents=True)
                                                clone_registry.write_bytes(registry.read_bytes())
                                                candidate={**cfg,"port_start":7500,"port_end":7598,
                                                           "registry_file":str(clone_registry)}
                                                config_file.write_text(json.dumps(candidate))
                                                start=intent["port"]
                                                with closing(sqlite3.connect(db_path(directory))) as clone:
                                                    self.plane.conn.backup(clone)
                                                    clone.execute("DELETE FROM system_meta WHERE key GLOB 'web_relay_lease:*'")
                                                    clone.commit()
                                                    clone.row_factory=sqlite3.Row
                                                    inventory=SimpleNamespace(root=directory,conn=clone)
                                                    self.assertEqual(start in f._web_relay_forbidden_ports(
                                                        inventory,registry=real.load_registry()),blocked)
                                                env=dict(os.environ,FRP_DEPLOY_TEST_ROOT=directory,
                                                         PYTHONDONTWRITEBYTECODE="1")
                                                saved=config_file.read_bytes()
                                                command=[sys.executable,str(ROOT/"tools/frp-server-set"),
                                                    "web-relay-pool",str(start),str(start+3)]
                                                reviewed=subprocess.run(command+["--review"],env=env,
                                                    capture_output=True,text=True,timeout=15)
                                                self.assertEqual(config_file.read_bytes(),saved)
                                                if blocked:
                                                    self.assertNotEqual(reviewed.returncode,0)
                                                    self.assertIn("retained Port transition quarantine",reviewed.stderr)
                                                else:
                                                    self.assertEqual(reviewed.returncode,0,reviewed.stderr)
                                                    self.assertEqual(json.loads(reviewed.stdout)["state"],"REVIEWED_ONLY")
                                                result=subprocess.run(command,env=env,
                                                    capture_output=True,text=True,timeout=15)
                                                if blocked:
                                                    self.assertNotEqual(result.returncode,0)
                                                    self.assertIn("retained Port transition quarantine",result.stderr)
                                                    self.assertEqual(config_file.read_bytes(),saved)
                                                else:
                                                    self.assertEqual(result.returncode,0,result.stderr)
                                                    self.assertEqual(scfg.load_config(config_file)["web_relay_port_start"],start)
                                        if registry_release=="cold":
                                            check_private_pool_change(True)
                                        # Ordinary registry mutation preserves
                                        # the already-absent half; old replay
                                        # and stale identity are forbidden.
                                        unrelated=real.load_registry()
                                        unrelated["clients"][OWNER_B]["note"]="retained unrelated edit"
                                        with real.remote_service_transaction():
                                            real.save_registry(unrelated)
                                            with self.assertRaisesRegex(mod.RegistrySchemaError,"must be preserved"):
                                                real.save_registry(old_state)
                                        release_owner.proof.return_value="9"*64
                                        with self.assertRaisesRegex(ValueError,"predecessor identity changed"):
                                            release_owner.run(sid)
                                        release_owner.proof.return_value="8"*64
                                        with mock.patch.object(f,"_commit_port_registry_retirement",wraps=actual_commit) as writer:
                                            released=release_owner.run(sid)
                                            writer.assert_called_once()
                                    self.assertEqual(released["state"],"RELEASED")
                                    assert_cutover_status("RELEASED")
                                    if registry_release!="cold":
                                        self.assertTrue(f.web_relay_lease_current(self.plane,allocator,committed))
                                        self.assertEqual(decide(proof=committed)["decision"],"ALLOW")
                                    if registry_release=="cold":
                                        self.assertEqual(released["cold_retirement"],cold_receipt)
                                        self.assertTrue(release_owner._qualify_cold.called)
                                        self.assertEqual(decide(proof=committed)["decision"],"DENY")
                                    self.assertEqual(f._port_finalization_holds(self.plane),{})
                                    self.assertEqual(f._port_finalization_records(self.plane)[sid],released)
                                    self.assertEqual(f.read_port_finalization_quarantined_ports(self.tmp),set())
                                    self.assertEqual(f.port_transition_quarantine_sources(self.plane),{})
                                    if registry_release=="cold":
                                        check_private_pool_change(False)
                                    self.assertEqual(real.load_registry()["clients"][OWNER_B]["note"],"retained unrelated edit")
                                    self.assertTrue(f.main_frps_registration_allowed(self.plane,
                                        {"proxy_name":"unrelated","proxy_type":"tcp","remote_port":intent["port"]}))
                                    self.assertFalse(f.main_frps_registration_allowed(self.plane,
                                        {"proxy_name":proxy,"proxy_type":"tcp","remote_port":intent["port"]+1}))
                                    with self.assertRaisesRegex(ControlPlaneError,"Retired legacy Port name"):
                                        self.plane.set_published_service(OWNER_A,"portal",public_port=intent["port"])
                                    with real.remote_service_transaction():
                                        with self.assertRaisesRegex(mod.RegistrySchemaError,"Retired legacy Port name"):
                                            real.save_registry(old_state)
                                    # A different owner can acquire the numeric
                                    # endpoint; released history stays sticky.
                                    self.plane.set_published_service(OWNER_B,"new-port",public_port=intent["port"])
                                    reuse=real.load_registry()
                                    reuse["clients"][OWNER_B]["services"]["new-port"]={
                                        "name":"new-port","protocol":"tcp","remote_port":intent["port"],
                                        "local_ip":"127.0.0.1","local_port":22,"enabled":True}
                                    with real.remote_service_transaction():
                                        real.save_registry(reuse)
                                    self.assertEqual(real.load_registry(),reuse)
                                    self.assertNotIn(intent["port"],real.protected_ports())
                                    self.assertEqual(f._port_finalization_records(self.plane)[sid],released)
                                    before_review_revision=self.plane.current_revision()
                                    before_review_registry=registry.read_bytes()
                                    with self.assertRaisesRegex(ValueError,"explicit candidate Port"):
                                        f.review_port_web_rollback(self.plane,OWNER_A,"portal")
                                    with self.assertRaisesRegex(ValueError,"already reserved or protected"):
                                        f.review_port_web_rollback(self.plane,OWNER_A,"portal",candidate_port=intent["port"])
                                    review_rollback=f.review_port_web_rollback(self.plane,OWNER_A,"portal",
                                        candidate_port=intent["port"]+1)
                                    self.assertEqual(review_rollback["phase"],"RELEASED")
                                    self.assertEqual(review_rollback["allocation"],"NEW_RESERVATION_REQUIRED")
                                    self.assertEqual(review_rollback["activation"],"NOT_ACTIVE")
                                    self.assertEqual(review_rollback["history"]["release_digest"],released["digest"])
                                    self.assertTrue(review_rollback["agent_execution_retained"])
                                    operator_rollback("rollback-review",error="explicit candidate Port")
                                    operator_rollback("rollback-review",str(intent["port"]),
                                                      error="already reserved or protected")
                                    proposed=operator_rollback("rollback-review",str(intent["port"]+1))
                                    self.assertEqual(proposed["digest"],review_rollback["digest"])
                                    self.assertEqual(proposed["allocation"],"NEW_RESERVATION_REQUIRED")
                                    self.assertEqual(operator_rollback("rollback-status")["source_phase"],"RELEASED")
                                    self.assertEqual(f.review_port_web_rollback(self.plane,OWNER_A,"portal",
                                        candidate_port=intent["port"]+1),review_rollback)
                                    self.assertEqual(self.plane.current_revision(),before_review_revision)
                                    self.assertEqual(registry.read_bytes(),before_review_registry)
                                    self.assertEqual(f._port_finalization_records(self.plane)[sid],released)
                                    # Actual released tombstone and reused numeric endpoint:
                                    # a stale archive must never erase name suppression.
                                    from contextlib import closing
                                    with tempfile.TemporaryDirectory() as backup_root:
                                        from importlib.machinery import SourceFileLoader
                                        from importlib.util import spec_from_loader,module_from_spec
                                        loader=SourceFileLoader("hsi_restore_floor",str(ROOT/"tools/frp-restore"))
                                        spec=spec_from_loader(loader.name,loader)
                                        restore=module_from_spec(spec)
                                        loader.exec_module(restore)
                                        extracted=Path(backup_root)
                                        candidate=extracted/"payload"/restore.CONTROL_DB_REL
                                        candidate.parent.mkdir(parents=True)
                                        with closing(sqlite3.connect(candidate)) as archived:
                                            self.plane.conn.backup(archived)
                                            self.assertEqual(f.assert_port_transition_restore_floor(
                                                self.plane.conn,archived)[sid]["hold"],released)
                                            restore.assert_port_restore_floor(Path(self.tmp),extracted)
                                            initial=archived.execute("SELECT value FROM system_meta WHERE key=?",
                                                (f._PORT_WEB_SERVER_ABSENCE_PREFIX+sid,)).fetchone()[0]
                                            archived.execute("DELETE FROM system_meta WHERE key IN (?,?)",
                                                (f._PORT_FINALIZATION_HOLD_PREFIX+sid,f._PORT_WEB_SERVER_ABSENCE_PREFIX+sid))
                                            archived.commit()
                                            with self.assertRaisesRegex(restore.RestoreError,"PORT_TRANSITION_FLOOR.*history differs"):
                                                restore.assert_port_restore_floor(Path(self.tmp),extracted)
                                            with self.assertRaisesRegex(ValueError,"history differs"):
                                                f.assert_port_transition_restore_floor(archived,self.plane.conn)
                                            archived.execute("INSERT INTO system_meta(key,value) VALUES (?,?)",
                                                (f._PORT_FINALIZATION_HOLD_PREFIX+sid,json.dumps(released)))
                                            archived.execute("INSERT INTO system_meta(key,value) VALUES (?,?)",
                                                (f._PORT_WEB_SERVER_ABSENCE_PREFIX+sid,initial))
                                            archived.execute("INSERT INTO system_meta(key,value) VALUES (?,?)",
                                                (f._PORT_WEB_CUTOVER_PREFIX+sid,"{}"))
                                            archived.commit()
                                            with self.assertRaisesRegex(restore.RestoreError,"requires reviewed recovery"):
                                                restore.assert_port_restore_floor(Path(self.tmp),extracted)
                                            archived.execute("DELETE FROM system_meta WHERE key=?",
                                                (f._PORT_WEB_CUTOVER_PREFIX+sid,))
                                            archived.execute("INSERT INTO port_reservations(public_port,client_id,service_id,service_name,released,created_at) "
                                                "VALUES(?,?,?,?,0,'fixture') ON CONFLICT(public_port) DO UPDATE SET "
                                                "client_id=excluded.client_id,service_id=excluded.service_id,"
                                                "service_name=excluded.service_name,released=0",
                                                (intent["port"],OWNER_A,sid,"portal"))
                                            archived.commit()
                                            with self.assertRaisesRegex(restore.RestoreError,"legacy Port reservation"):
                                                restore.assert_port_restore_floor(Path(self.tmp),extracted)
                                    self.assertEqual(f.requested_agent_port_releases(str(agent_root)),[intent["digest"]])
                                    delivery=sync.server_report_agent_lifecycle(self.plane,auth,release_request)
                                    receipts=delivery["port_web_release_receipts"]
                                    self.assertEqual(len(receipts),1)
                                    handoff=receipts[0]
                                    self.assertEqual(handoff["release_digest"],released["digest"])
                                    self.assertEqual(handoff["publication"]["id"],sid)
                                    self.assertEqual(handoff["publication"]["generation"],intent["generation"]+1)
                                    self.assertIsNone(handoff["publication"]["public_port"])
                                    self.assertNotIn("port_web_release_receipts",sync.server_report_agent_lifecycle(self.plane,auth,body))
                                    other_auth=sync.MgmtAuthContext(OWNER_B,old_state["clients"][OWNER_B],"fixture",1,allocator=allocator)
                                    with self.assertRaises(sync.MgmtSyncError):
                                        sync.server_report_agent_lifecycle(self.plane,other_auth,release_request)
                                    signed=sync._with_response_mac(delivery,auth)
                                    with mock.patch.object(sync,"_load_response_mac",return_value=auth.client["mgmt_mac_key"]):
                                        self.assertEqual(sync._verify_response_mac(dict(signed),request_nonce=auth.nonce,
                                            require_key=True)["port_web_release_receipts"],receipts)
                                        with self.assertRaises(sync.MgmtSyncError):
                                            sync._verify_response_mac({**signed,"port_web_release_receipts":[]},
                                                request_nonce=auth.nonce,require_key=True)
                                    bad={**handoff,"retired_port":intent["port"]+1}
                                    bad["digest"]=f._web_ingress_digest({k:v for k,v in bad.items() if k!="digest"})
                                    with self.assertRaisesRegex(ValueError,"invalid Agent Port release"):
                                        f.adopt_agent_port_release(ap,bad,root=str(agent_root))
                                    self.assertIn("portal",f.agent_port_web_executions(ap.conn))
                                    observed_epoch=None
                                    if registry_release=="cold":
                                        # Same immutable RELEASED history survives a Server epoch
                                        # rotation. Old protocol clients cannot adopt across it.
                                        original_receipt=handoff
                                        self.assertEqual(v24.current_server_epoch(self.plane),intent["server_epoch"])
                                        observed_epoch=v24.rotate_server_epoch(self.plane)
                                        self.assertEqual(f._port_finalization_records(self.plane)[sid],released)
                                        self.assertEqual(sync.server_report_agent_lifecycle(self.plane,auth,
                                            release_request)["port_web_release_receipts"],[])
                                        modern={**release_request,"port_web_release_epoch_v2":True,
                                            "remote_service_capabilities":list(v24.MANAGED_REQUEST_CAPABILITIES)}
                                        self.assertEqual(f.port_release_delivery(self.plane,auth,[intent["digest"]],
                                            rebind_epoch=intent["server_epoch"]),[])
                                        updated=sync.server_report_agent_lifecycle(self.plane,auth,modern)
                                        self.assertEqual(updated["server_epoch"],observed_epoch)
                                        handoff,=updated["port_web_release_receipts"]
                                        self.assertEqual(handoff["version"],2)
                                        self.assertEqual(handoff["retirement_epoch"],intent["server_epoch"])
                                        self.assertEqual(handoff["server_epoch"],observed_epoch)
                                        self.assertEqual(handoff["release_digest"],original_receipt["release_digest"])
                                        self.assertEqual(handoff["publication"],{**original_receipt["publication"],
                                            "server_epoch":observed_epoch})
                                        signed=sync._with_response_mac(updated,auth)
                                        with mock.patch.object(sync,"_load_response_mac",return_value=auth.client["mgmt_mac_key"]):
                                            self.assertEqual(sync._verify_response_mac(dict(signed),request_nonce=auth.nonce,
                                                require_key=True)["port_web_release_receipts"],[handoff])
                                        with self.assertRaisesRegex(ValueError,"authenticated current epoch"):
                                            f.adopt_agent_port_release(ap,handoff,root=str(agent_root),observed_epoch=intent["server_epoch"])
                                        bad_epoch={**handoff,"retirement_epoch":"foreign"}
                                        bad_epoch["digest"]=f._web_ingress_digest({k:v for k,v in bad_epoch.items() if k!="digest"})
                                        with self.assertRaisesRegex(ValueError,"invalid Agent Port release"):
                                            f.adopt_agent_port_release(ap,bad_epoch,root=str(agent_root),observed_epoch=observed_epoch)
                                        # A conflicting newer local projection is never overwritten.
                                        def cache(pub):
                                            with ap.conn:
                                                ap.conn.execute("DELETE FROM agent_object_catalog WHERE kind='pending-web-publication' AND name='portal'")
                                                ap.conn.execute("INSERT INTO agent_object_catalog(kind,name,payload,synced_at) VALUES(?,?,?,?)",
                                                    ("pending-web-publication","portal",json.dumps(pub),"fixture"))
                                        cache({**handoff["publication"],"generation":handoff["publication"]["generation"]+1})
                                        with self.assertRaisesRegex(ValueError,"cached FQDN changed"):
                                            f.adopt_agent_port_release(ap,handoff,root=str(agent_root),observed_epoch=observed_epoch)
                                        cache(original_receipt["publication"])
                                    self.assertTrue(f.adopt_agent_port_release(ap,handoff,root=str(agent_root),observed_epoch=observed_epoch))
                                    self.assertFalse(f.adopt_agent_port_release(ap,handoff,root=str(agent_root),observed_epoch=observed_epoch))
                                    self.assertIsNone(ap.conn.execute("SELECT 1 FROM agent_remote_services WHERE name='portal'").fetchone())
                                    self.assertEqual(v24.pending_web_agent_record(ap,"portal"),handoff["publication"])
                                    guard=f.agent_port_web_executions(ap.conn)
                                    self.assertEqual(guard["portal"]["release"],handoff)
                                    self.assertEqual(f.requested_agent_port_releases(str(agent_root)),[])
                                    # RELEASED: independently reallocated historical number
                                    # is never taken back; propose only the reviewed candidate.
                                    current_rb=f.review_port_web_rollback(self.plane,OWNER_A,"portal",
                                        candidate_port=intent["port"]+1)
                                    rb=f.request_port_web_rollback(self.plane,OWNER_A,"portal",current_rb["digest"],
                                        candidate_port=intent["port"]+1)
                                    ri=rb["intent"]
                                    self.assertEqual(ri["release_digest"],released["digest"])
                                    self.assertEqual(ri["server_epoch"],handoff["publication"]["server_epoch"])
                                    self.assertEqual(f.review_port_web_rollback(self.plane,OWNER_A,"portal",
                                        candidate_port=intent["port"]+1),current_rb)
                                    with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                                        f.port_transition_restore_inventory(self.plane.conn)
                                    self.assertEqual(f.review_port_rollback_readiness(self.plane,sid,native_current=lambda _:True)["state"],
                                        "AGENT_OBSERVATION_PENDING")
                                    ra=f.store_agent_port_rollback_observation(ap,ri,root=str(agent_root),observed_epoch=ri["server_epoch"])
                                    self.assertEqual(ra["local_state"],"FQDN_ADOPTED")
                                    actual_auth=sync.MgmtAuthContext(OWNER_A,real.load_registry()["clients"][OWNER_A],
                                        "fixture",1,allocator=real)
                                    caps={**body,"port_web_rollback_observation_v1":True,
                                        "remote_service_capabilities":list(v24.MANAGED_REQUEST_CAPABILITIES)}
                                    rb_response=sync.server_report_agent_lifecycle(self.plane,actual_auth,{**caps,"port_web_rollback_ack":ra})
                                    self.assertEqual(rb_response["port_web_rollback_ack"],ra)
                                    signed=sync._with_response_mac(rb_response,actual_auth)
                                    with mock.patch.object(sync,"_load_response_mac",return_value=actual_auth.client["mgmt_mac_key"]):
                                        self.assertEqual(sync._verify_response_mac(dict(signed),request_nonce=actual_auth.nonce,
                                            require_key=True)["port_web_rollback_ack"],ra)
                                        with self.assertRaises(sync.MgmtSyncError):
                                            sync._verify_response_mac({**signed,"port_web_rollback_ack":None},
                                                request_nonce=actual_auth.nonce,require_key=True)
                                    drift=real.load_registry()
                                    drift["clients"][OWNER_B]["note"]="rollback fixture drift"
                                    with real.remote_service_transaction():
                                        real.save_registry(drift)
                                    self.assertEqual(f.port_rollback_delivery(self.plane,actual_auth,ri["server_epoch"]),{})
                                    with self.assertRaisesRegex(ValueError,"not owned or stale"):
                                        f.port_rollback_delivery(self.plane,actual_auth,ri["server_epoch"],ra)
                                    with real.remote_service_transaction():
                                        real.save_registry(reuse)
                                    # Readback after opening independent SQLite connections.
                                    reopened=ControlPlane(self.tmp,read_only=True)
                                    try:
                                        self.assertEqual(f._port_rollback_record(reopened,sid)["ack"],ra)
                                    finally:
                                        reopened.close()
                                    self.assertEqual(f.agent_port_web_executions(ap.conn),guard)
                                    proof={k:fresh[k] for k in ("version","boot_id","invocation","pid",
                                        "process_start","config_sha256","binary_sha256","journal_identity")}
                                    proof.update(state="CANDIDATE_ABSENT_NOT_RESERVED",intent_digest=ri["digest"],
                                        target_digest=f._web_ingress_digest({"names":sorted(set(current_rb["retired_names"])|
                                            {ri["candidate_proxy_name"]}),"port":ri["candidate_port"]}),
                                        observed_at=int(time.time()))
                                    proof["digest"]=f._web_ingress_digest(proof)
                                    with self.assertRaisesRegex(ValueError,"native frontend authority"):
                                        f.review_port_rollback_readiness(self.plane,sid,native_current=lambda _:False,
                                            native_observe=lambda *_:proof)
                                    self.assertEqual(f.review_port_rollback_readiness(self.plane,sid,native_current=lambda _:True,
                                        native_observe=lambda *_:proof)["state"],"CANDIDATE_OBSERVED_NOT_ACTIVE")
                                    current=mock.Mock(side_effect=[True,False])
                                    with self.assertRaisesRegex(ValueError,"authority changed"):
                                        f.review_port_rollback_readiness(self.plane,sid,native_current=current,native_observe=lambda *_:proof)
                                    if rollback_reserve:
                                        held=self._exercise_port_rollback_reservation(f._port_rollback_record(self.plane,sid),
                                            proof,real,mod,registry,ap,agent_root,owner_key,
                                            recover_epoch=registry_release=="cold",commit_cold=rollback_reserve if rollback_reserve in ("commit-cold","recover-suspended") else False,
                                            interrupt_pre_sql=rollback_reserve=="interrupt-pre-sql")
                                        self.assertEqual(held["registry_before"]["state"],"ABSENT")
                                        self.assertEqual(f._port_finalization_records(self.plane)[sid],released)
                                        self.assertEqual(f.agent_port_web_executions(ap.conn),guard)
                                        self.assertTrue(f.main_frps_registration_allowed(self.plane,
                                            {"proxy_name":"unrelated","proxy_type":"tcp","remote_port":intent["port"]}))
                                        return
                                    self.assertEqual(f.cancel_port_web_rollback(self.plane,sid,ri["digest"])["state"],"CANCELLED")
                                    self.assertEqual(f._port_finalization_records(self.plane)[sid],released)
                                    self.assertEqual(f.port_transition_restore_inventory(self.plane.conn)[sid]["hold"],released)
                                    self.assertEqual(real.load_registry(),reuse)
                                    self.assertFalse(f.main_frps_registration_allowed(self.plane,
                                        {"proxy_name":proxy,"proxy_type":"tcp","remote_port":ri["candidate_port"]}))
                                    with self.assertRaisesRegex(ControlPlaneError,"retirement retained"):
                                        v24.set_remote_service_agent(ap,"portal",enabled=False,
                                            root=str(agent_root),server_reachable=False)
                                    with self.assertRaisesRegex(ValueError,"already adopted"):
                                        f.store_agent_port_web_retirement_intent(ap,intent,root=str(agent_root))
                                    # A stale enrollment seed and stale TOML cannot
                                    # resurrect the name; a different service can
                                    # use the released numeric endpoint locally.
                                    stale_state={**state,"services":{"portal":{"id":"portal","remote_port":intent["port"],
                                        "local_ip":intent["target_host"],"local_port":intent["target_port"],"enabled":True}}}
                                    self.assertEqual(v24.project_enrolled_services_into_agent_catalog(ap,
                                        root=str(agent_root),state=stale_state),[])
                                    self.assertNotIn("portal",runtime.build_desired_runtime_services(ap,stale_state,root=str(agent_root)))
                                    reuse_state={**stale_state,"services":{**stale_state["services"],
                                        "other":{**sibling,"remote_port":intent["port"]}}}
                                    desired=runtime.build_desired_runtime_services(ap,reuse_state,root=str(agent_root))
                                    self.assertEqual(set(desired),{"other"})
                                    self.assertEqual(desired["other"]["remote_port"],intent["port"])
                                    new_config=original.replace('remotePort = '+str(sibling["remote_port"]),
                                        'remotePort = '+str(intent["port"]))
                                    filtered=agent_supervisor.split_config(
                                        agent_supervisor.suppress_retired_proxy_config(new_config,guard))
                                    self.assertEqual(set(filtered),{sibling_name})
                                    self.assertIn('remotePort = '+str(intent["port"]),filtered[sibling_name])
                                    return
                                # A cold process losing all private leases still
                                # has the independent numeric hold in SQLite.
                                self.plane.operate("fixture-retirement","Synthetic lease removal",
                                    lambda:self.plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                                        (f._WEB_RELAY_LEASE_PREFIX+claimed["lease_id"],)))
                                self.assertEqual(f.read_port_finalization_quarantined_ports(self.tmp),{intent["port"]})
                                self.assertFalse(f.main_frps_registration_allowed(self.plane,
                                    {"proxy_name":proxy,"proxy_type":"tcp","remote_port":intent["port"]}))
                                self.assertEqual(f._port_finalization_holds(self.plane),{sid:confirmed["hold"]})
                                return
                            # Exercise real SQLite ledger parsing and the
                            # canonical policy in a rolled-back fixture.
                            self.plane.conn.execute("BEGIN IMMEDIATE")
                            try:
                                f._web_relay_store_lease(self.plane,prepared_lease)
                                self.assertEqual(f._web_relay_leases_locked(self.plane)[0][claimed["lease_id"]],prepared_lease)
                                self.assertEqual(decide(proof=prepared_lease)["decision"],"DENY")
                                f._web_relay_store_lease(self.plane,committed)
                                self.assertEqual(decide(proof=committed)["decision"],"DENY") # prior plan cannot serve new authority
                                pub=preview["successor_publication"]
                                self.plane.conn.execute("UPDATE published_services SET publication_mode=?,public_port=?,public_hostname=?,"
                                    "publication_intent_json=?,enabled=?,row_version=? WHERE id=?",
                                    (pub["publication_mode"],pub["public_port"],pub["public_hostname"],pub["publication_intent_json"],
                                     pub["enabled"],pub["row_version"],sid))
                                with mock.patch.object(f,"plan_pending_web_ingress",return_value=successor):
                                    self.assertTrue(f.assert_current_public_web_admission(self.plane,projected["routes"][proxy],committed))
                                    self.assertEqual(decide(proof=committed)["decision"],"ALLOW")
                                    self.assertEqual(decide(proof=claimed)["decision"],"DENY")
                                    self.assertEqual(decide(proof=committed,route=projected["routes"][proxy])["decision"],"DENY")
                                    self.assertEqual(decide(source="203.0.113.9",proof=committed)["decision"],"DENY")
                            finally:
                                self.plane._rollback_open_transaction()
                            self.assertEqual(self.plane.current_revision(),rev)
                            self.assertEqual(f.plan_pending_web_ingress(self.plane),plan)
                            self.assertEqual(f._port_web_execution(self.plane,sid)["result"],result)
                            self.assertEqual(registry.read_bytes(),snapshot)
                            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),row_before)
                            self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations WHERE released=0 AND service_id=?",(sid,)).fetchone()[0],1)
                            self.assertEqual(decide(proof=claimed)["decision"],"ALLOW")
                        finally:
                            ap.close()
                        with self.assertRaisesRegex(ValueError,"unexecuted"):
                            f.cancel_requested_port_web_cutover(self.plane,sid,fenced["digest"])
                        with mock.patch("time.time",return_value=fenced["expires_at"]+1):
                            self.assertEqual(legacy()["reason"],"PORT_MIGRATION_LEGACY_FENCED")
                        self.plane.operate("fixture-retire","Retire exact test lease",
                            lambda:f._web_relay_store_lease(self.plane,{**claimed,"phase":"RETIRING"}))
                        self.assertEqual(decide(proof=claimed)["decision"],"DENY")
                        self.assertEqual(legacy()["reason"],"PORT_MIGRATION_LEGACY_FENCED")
                        self.assertNotIn("port_web_retirement_intent",sync.server_report_agent_lifecycle(self.plane,auth,body))
                        with self.assertRaises(sync.MgmtSyncError):
                            sync.server_report_agent_lifecycle(self.plane,auth,{**body,"port_web_retirement_ack":ack})
                        self.assertEqual(registry.read_bytes(),snapshot)
                        self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",(sid,)).fetchone()),row_before)
                        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations WHERE released=0 AND service_id=?",(sid,)).fetchone()[0],1)
                        return
            self.plane.operate("fixture-retire","Retire exact test lease",
                lambda:frp_frontend._web_relay_store_lease(self.plane,{**claimed,"phase":"RETIRING"}))
            self.assertEqual(decide(proof=claimed)["decision"],"DENY")
        row=self.plane.conn.execute("SELECT enabled,public_port FROM published_services WHERE id=?",(publication["id"],)).fetchone()
        self.assertEqual(tuple(row),(1,publication["public_port"]) if migration else (0,None))
        if migration:
            self.plane.operate("fixture-absence","Simulate exact independent native lease absence",
                lambda:self.plane.conn.execute("DELETE FROM system_meta WHERE key=?",
                    (frp_frontend._WEB_RELAY_LEASE_PREFIX+claimed["lease_id"],)))
            with self.assertRaisesRegex(ControlPlaneError,"preparation changed"):
                frp_frontend.cancel_prepared_port_web_migration(self.plane,publication_id=publication["id"],digest="0"*64)
            cmd=["set","managed-host",OWNER_A,"remote-service","portal","migration","cancel","migration-review",prepared["digest"]]
            self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
            with mock.patch("sys.stdin",io.StringIO("n\n")),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(dispatch(cmd,plane=self.plane),1)
            self.assertEqual(frp_frontend._port_web_migrations(self.plane)[publication["id"]],prepared)
            with mock.patch("sys.stdin",io.StringIO("y\n")),contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(dispatch(cmd,plane=self.plane),0)
            self.assertEqual(json.loads(output.getvalue()[output.getvalue().index("{"):])["state"],"CANCELLED")
            self.assertEqual(frp_frontend.plan_pending_web_ingress(self.plane)["routes"],[])
            self.assertEqual(registry.read_bytes(),snapshot)
            self.assertEqual(dict(self.plane.conn.execute("SELECT * FROM published_services WHERE id=?",
                (publication["id"],)).fetchone()),row_before)
            self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations WHERE released=0 AND service_id=?",
                (publication["id"],)).fetchone()[0],1)

    def test_parallel_port_web_preparation_uses_exact_native_lease_and_preserves_legacy(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True)

    def test_port_web_cutover_fences_only_after_native_owner_confirmation(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True)

    def test_port_finalization_sqlite_commit_retains_numeric_quarantine(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True)

    def test_port_finalization_registry_release_recovers_after_commit_loss(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,registry_release=True)

    def test_port_finalization_cold_recovery_preserves_quarantine_until_release(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,registry_release="cold")

    def test_port_rollback_fenced_reservation_retains_exact_original(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,rollback_reserve=True)

    def test_port_rollback_released_reservation_recovers_partial_registry_write(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,registry_release=True,rollback_reserve=True)

    def test_port_rollback_cold_publication_commit_keeps_candidate_fenced(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,registry_release=True,rollback_reserve="commit-cold")

    def test_suspended_port_uses_exact_fresh_challenge_and_registration(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,registry_release=True,rollback_reserve="recover-suspended")

    def test_interrupted_pre_sql_rollback_withdraws_with_history(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,registry_release=True,rollback_reserve="interrupt-pre-sql")

    def test_port_rollback_cold_reservation_recovers_after_epoch_rotation(self):
        self.test_verified_public_web_lease_uses_existing_remote_policy(migration=True,cutover=True,
            finalization_commit=True,registry_release="cold",rollback_reserve=True)

    def test_managed_relay_discovery_hint_is_owner_and_selection_scoped(self):
        import drlink_mgmt_sync as mgmt
        cfg={"role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
            "deployment_mode":"single443","frp_control_public_port":443,
            "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
        Path(self.tmp,"etc/drlink/config.json").write_text(json.dumps(cfg))
        self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="http",enabled=True)
        auth=mgmt.MgmtAuthContext(OWNER_A,{"mgmt_mac_key":"a"*64},"fixture",1)
        other=mgmt.MgmtAuthContext(OWNER_B,{"mgmt_mac_key":"b"*64},"fixture",1)
        legacy=mgmt.MgmtAuthContext(OWNER_A,{},"fixture",1)
        with mock.patch.object(frp_frontend,"_managed_relay_selected",return_value=True):
            response=mgmt.server_report_agent_lifecycle(self.plane,auth,{"state":"connected"})
            self.assertIs(response["web_relay_review_v3"],True)
            self.assertNotIn("web_relay_port_finalization_v6",response)
            for identity,state in ((other,"connected"),(legacy,"connected"),(auth,"disconnected")):
                response=mgmt.server_report_agent_lifecycle(self.plane,identity,{"state":state})
                self.assertNotIn("web_relay_review_v3",response)
        with mock.patch.object(frp_frontend,"_managed_relay_selected",return_value=False):
            self.assertNotIn("web_relay_review_v3",mgmt.server_report_agent_lifecycle(
                self.plane,auth,{"state":"connected"}))

    def test_managed_operational_renewal_keeps_exact_runtime_and_credential_cap(self):
        import frp_mgmt_auth as mgmt
        import drlink_mgmt_sync as sync
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        cfg={"role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
            "deployment_mode":"single443","frp_control_public_port":443,
            "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
        Path(self.tmp,"etc/drlink/config.json").write_text(json.dumps(cfg))
        self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="http",enabled=True)
        pem=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        identity={"mgmt_status":"enrolled","mgmt_alg":mgmt.MGMT_ALG,"mgmt_pubkey":pem,
                  "mgmt_fingerprint":mgmt.pubkey_fingerprint(pem),"mgmt_mac_key":"a"*64,
                  "mgmt_enrolled_at":"fixture"}
        allocator=mock.Mock()
        allocator.registry_lock.side_effect=contextlib.nullcontext
        allocator.load_registry.return_value={"clients":{OWNER_A:dict(identity)}}
        auth=sync.MgmtAuthContext(OWNER_A,dict(identity),"fixture",1,allocator=allocator)
        verifier=sync.AllocatorMgmtVerifier(allocator)
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        rev=self.plane.current_revision()
        with mock.patch.object(frp_frontend,"_managed_relay_selected",return_value=True), \
                mock.patch.object(frp_frontend,"_web_relay_port_unoccupied",return_value=True), \
                mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                mock.patch.object(sync,"_commit_auth_nonce"):
            raw=json.dumps({"protocol_version":3,"server_epoch":plan["server_epoch"],
                "plan_digest":plan["digest"],"managed_attempt":{"attempt_id":"a"*32,"sequence":1}}).encode()
            lease,reply=frp_frontend.reserve_authenticated_web_relay_lease(self.plane,verifier,{},raw,
                plan=plan,private_ports=range(18000,18010),shared_control=True)
            self.assertEqual(lease["expires_at"]-lease["created_at"],3600)
            self.assertEqual(lease["renew_until"]-lease["created_at"],900)
            self.assertEqual(reply["renew_until"],lease["renew_until"])
            key,csr=frp_frontend.new_web_relay_agent_csr(OWNER_A,lease["lease_id"])
            body={"protocol_version":1,"lease_id":lease["lease_id"],"server_epoch":plan["server_epoch"],
                  "scope_digest":lease["scope"]["digest"],"csr_pem":csr,
                  "control_review_digest":reply["control_endpoint"]["review_digest"]}
            issued=frp_frontend.issue_authenticated_web_relay_material(self.plane,verifier,{},
                json.dumps(body).encode(),shared_control=True)
            claimed=frp_frontend.claim_web_relay_runtime(self.plane,allocator,issued["lease"])
            ports=frp_frontend.web_relay_leased_ports(self.plane)
            status_request={k:body[k] for k in ("protocol_version","lease_id","server_epoch","scope_digest")}
            status_request["protocol_version"]=2
            def status(observed):
                return frp_frontend.authenticated_web_relay_lease_action(self.plane,verifier,{},
                    json.dumps(status_request).encode(),action="status",
                    observe_ingress=lambda owner,request:observed)
            ready=status(claimed)
            self.assertEqual(ready["ingress_state"],"INGRESS_READY")
            self.assertEqual(ready["ready_routes"],[
                {"publication_id":route["publication_id"],"generation":route["generation"]}
                for route in claimed["scope"]["routes"].values()])
            self.assertEqual(status(issued["lease"])["ready_routes"],[])
            self.assertEqual(status(None)["ingress_state"],"UNVERIFIED")
            self.assertEqual(status({**claimed,"phase":"RETIRING"})["ready_routes"],[])
            with mock.patch("time.time",return_value=claimed["renew_until"]):
                self.assertEqual(status(claimed)["ready_routes"],[])
            request={k:body[k] for k in ("protocol_version","lease_id","server_epoch","scope_digest")}
            request["expected_until"]=claimed["renew_until"]
            def renew(request,observed=claimed):
                return frp_frontend.renew_authenticated_web_relay_lease(self.plane,verifier,{},
                    json.dumps(request).encode(),owned_lease=lambda _:observed)
            with mock.patch("time.time",return_value=lease["created_at"]+600):
                with self.assertRaisesRegex(ValueError,"identity"):
                    renew(request,observed=issued["lease"])
                with self.assertRaisesRegex(ValueError,"identity"):
                    renew({**request,"scope_digest":"0"*64})
                updated,receipt=renew(request)
                self.assertEqual(updated,{**claimed,"renew_until":lease["created_at"]+1500})
                self.assertEqual(receipt["renew_until"],updated["renew_until"])
                self.assertEqual(receipt["previous_until"],claimed["renew_until"])
                self.assertEqual(receipt["expires_at"],claimed["expires_at"])
                mac=receipt.pop("response_hmac")
                self.assertEqual(mac,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(receipt)))
                with self.assertRaisesRegex(ValueError,"deadline"):
                    renew(request)
                self.assertTrue(frp_frontend.web_relay_lease_current(self.plane,allocator,claimed))
            with mock.patch("time.time",return_value=claimed["renew_until"]+1):
                self.assertTrue(frp_frontend.web_relay_lease_current(self.plane,allocator,claimed))
            with mock.patch("time.time",return_value=updated["renew_until"]):
                self.assertFalse(frp_frontend.web_relay_lease_current(self.plane,allocator,updated))
                with self.assertRaises(ValueError):
                    renew({**request,"expected_until":updated["renew_until"]},observed=updated)
            # Advance deterministically within each currently valid window.
            # At the absolute credential cap no further extension is possible.
            for elapsed in (1200,1800,2400,3000):
                with mock.patch("time.time",return_value=lease["created_at"]+elapsed):
                    updated,_=renew({**request,"expected_until":updated["renew_until"]},observed=updated)
            self.assertEqual(updated["renew_until"],lease["expires_at"])
            with mock.patch("time.time",return_value=lease["expires_at"]-1):
                with self.assertRaisesRegex(ValueError,"cannot extend"):
                    renew({**request,"expected_until":updated["renew_until"]},observed=updated)
            with mock.patch("time.time",return_value=lease["expires_at"]):
                self.assertFalse(frp_frontend.web_relay_lease_current(self.plane,allocator,updated))
            self.assertEqual(frp_frontend.web_relay_leased_ports(self.plane),ports)
            self.assertEqual(self.plane.current_revision(),rev)

    def test_live_ingress_display_matches_exact_generation_and_epoch(self):
        record={"id":"service-a","generation":2,"server_epoch":"epoch","name":"portal",
                "public_hostname":"portal.example.com","public_scheme":"https","tls_mode":"server",
                "desired_enabled":True}
        observation={"ingress_state":"INGRESS_READY","server_epoch":"epoch",
                     "ready_routes":[{"publication_id":"service-a","generation":2}]}
        for observed,expected in ((observation,"INGRESS_READY"),
                ({**observation,"server_epoch":"other"},"PENDING_INGRESS"),
                ({**observation,"ready_routes":[{"publication_id":"service-a","generation":1}]},"PENDING_INGRESS"),
                (None,"PENDING_INGRESS")):
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                cli._print_pending_web(record,observed=observed)
            self.assertIn("Status: "+expected,out.getvalue())
            if expected=="INGRESS_READY":
                self.assertIn("target health not verified",out.getvalue())
                self.assertIn("Remote Access policy applies",out.getvalue())
            else:
                self.assertIn("live ingress unverified",out.getvalue())

    @unittest.skipUnless(sys.platform=="linux","native Linux listener proof")
    def test_main_frps_journal_counts_uncompleted_permits_and_replayed_closes(self):
        f=frp_frontend
        target={"names":["legacy","historical"],"port":6001}
        def event(op,rid,name="legacy",port=6001,run="run1"):
            return f._main_frps_registration_event(op,{"user":{"run_id":run},
                "proxy_name":name,"proxy_type":"tcp","remote_port":port},rid)
        a=event("NewProxy","permit1")
        b=event("NewProxy","permit2",name="foreign",port=6001)
        c=event("CloseProxy","close1")
        d=event("CloseProxy","close2",name="foreign")
        dynamic=event("NewProxy","dynamic",name="unknown",port=0)
        sibling=event("NewProxy","sibling",name="other",port=6002)
        def pending(events):
            with tempfile.TemporaryFile() as stream:
                for item in events:
                    stream.write((json.dumps(item)+"\n").encode())
                stream.seek(0)
                return f._main_frps_registration_pending(stream,target)
        self.assertEqual(pending([a,b,sibling,c]),1)
        self.assertEqual(pending([a,b,sibling,c,c,d]),0)
        self.assertEqual(pending([a,a,c]),1)
        self.assertEqual(pending([dynamic]),1)
        self.assertEqual(pending([sibling]),0)
        with self.assertRaisesRegex(ValueError,"unmatched"):
            pending([c])
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            pending([a,{**a,"port":6002}])
        with self.assertRaisesRegex(ValueError,"invalid"):
            pending([{"op":"forged"}])

    def test_main_frps_kernel_observation_includes_active_accepted_stream(self):
        import socket
        f=frp_frontend
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));listener.listen(1)
            port=listener.getsockname()[1]
            self.assertFalse(f._legacy_port_kernel_empty(port))
            with socket.create_connection(("127.0.0.1",port),timeout=2) as client:
                accepted,_=listener.accept()
                try:
                    listener.close()
                    self.assertFalse(f._legacy_port_kernel_empty(port))
                finally:
                    accepted.close()

    def test_main_frps_qualified_native_registration_and_close_callbacks(self):
        """Real stock Go FRPS/frpc and kernel peer; isolated systemd adapter."""
        import platform
        import socket
        import tarfile
        import threading
        import time
        import runpy
        import http.client
        from http.server import ThreadingHTTPServer
        from drlink_frpc_supervisor import process_start
        f=frp_frontend
        arch={"x86_64":"amd64","aarch64":"arm64"}.get(platform.machine())
        if os.geteuid()!=0 or not arch or not hasattr(os,"pidfd_open"):
            self.skipTest("qualified native Linux root fixture unavailable")
        base=Path(self.tmp,"main-frps");base.mkdir(mode=0o700)
        archive=ROOT/"third_party/frp/v0.71.0/binaries"/("frp_0.71.0_linux_"+arch+".tar.gz")
        if not archive.is_file():
            self.skipTest("qualified FRP binary fixture unavailable")
        with tarfile.open(archive) as package:
            for name in ("frps","frpc"):
                member=next(m for m in package.getmembers() if m.name.endswith("/"+name))
                (base/name).write_bytes(package.extractfile(member).read())
                (base/name).chmod(0o700)
        plugin=runpy.run_path(str(ROOT/"server/frp-access-plugin.py"))
        fixture_root=self.tmp
        class Cache:
            def open_isolated(self):
                plane=ControlPlane(fixture_root,read_only=True)
                # Installed branch of callback with only a disposable DB and
                # paths. No installed service, listener or host DB is touched.
                plane.root="/"
                return plane,None,{}
            def release_isolated(self,plane,reusable):
                plane.close()
        server=ThreadingHTTPServer(("127.0.0.1",0),plugin["make_handler"](Cache(),"/access-auth"))
        self.addCleanup(server.server_close)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(lambda:(server.shutdown(),thread.join(2)))
        callback_port=server.server_address[1]
        sockets=[socket.socket() for _ in range(3)]
        try:
            for sock in sockets:sock.bind(("127.0.0.1",0))
            control,port,other=[sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets:sock.close()
        config=base/"frps.toml"
        config.write_text(f'bindAddr = "127.0.0.1"\nbindPort = {control}\nproxyBindAddr = "127.0.0.1"\n'
            f'auth.method = "token"\nauth.token = "fixture-token"\ntransport.tls.force = false\n'
            f'allowPorts = [{{ start = {port}, end = {port} }}, {{ start = {other}, end = {other} }}]\n'
            f'[[httpPlugins]]\nname = "frp-access"\naddr = "127.0.0.1:{callback_port}"\n'
            'path = "/access-auth"\nops = ["NewProxy", "CloseProxy", "NewUserConn"]\n')
        config.chmod(0o600)
        journal=base/"registration.jsonl"
        fenced=threading.Event()
        target={"publication_id":"fixture","names":["legacy","historical"],"port":port}
        processes=[]
        logs=[]
        def stop(process):
            if process.poll() is None:
                process.terminate()
                try:process.wait(timeout=3)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=3)
        def start(binary,path):
            log=(base/(path.stem+".log")).open("wb")
            logs.append(log)
            process=subprocess.Popen([str(base/binary),"-c",str(path)],stdout=log,stderr=subprocess.STDOUT)
            processes.append(process)
            return process
        def wait_for(condition):
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                if condition():return
                time.sleep(.05)
            self.fail("native FRP fixture did not converge: "+str(
                [(p.pid,p.poll()) for p in processes]))
        def client(name,p):
            path=base/(name+".toml")
            path.write_text(f'serverAddr = "127.0.0.1"\nserverPort = {control}\n'
                'auth.method = "token"\nauth.token = "fixture-token"\ntransport.tls.enable = true\n'
                f'[[proxies]]\nname = "{name}"\ntype = "tcp"\nlocalIP = "127.0.0.1"\nlocalPort = 22\nremotePort = {p}\n')
            return start("frpc",path)
        try:
            with mock.patch.object(f,"_MAIN_FRPS_JOURNAL",journal), \
                 mock.patch.object(f,"_MAIN_FRPS_CONFIG",config), \
                 mock.patch.object(f,"_MAIN_FRPS_BINARY",base/"frps"), \
                 mock.patch.object(f,"_MAIN_FRPS_CALLBACK_PORT",callback_port), \
                 mock.patch.object(f,"_main_frps_unit_prestart",return_value="a"*32), \
                 mock.patch.object(f,"_legacy_port_registration_targets",side_effect=lambda _:[target] if fenced.is_set() else []):
                self.assertTrue(f.record_main_frps_prestart())
                frps=start("frps",config)
                wait_for(lambda:not f._legacy_port_kernel_empty(control))
                class Identity:
                    pid=frps.pid
                    start=process_start(frps.pid)
                    def current(self):
                        return frps.poll() is None and process_start(frps.pid)==self.start
                    def close(self):pass
                with mock.patch.object(f,"_main_frps_native_identity",side_effect=lambda _:Identity()):
                    def pending():
                        with f._open_main_frps_journal() as stream:
                            f._read_main_frps_header(stream)
                            return f._main_frps_registration_pending(stream,target)
                    original=client("legacy",port)
                    wait_for(lambda:pending()==1 and not f._legacy_port_kernel_empty(port))
                    fenced.set()
                    sibling=client("sibling",other)
                    wait_for(lambda:not f._legacy_port_kernel_empty(other))
                    # Local HTTP callers cannot forge native removal receipts.
                    conn=http.client.HTTPConnection("127.0.0.1",callback_port,timeout=5)
                    try:
                        conn.request("POST","/access-auth?op=CloseProxy",json.dumps({
                            "op":"CloseProxy","content":{"proxy_name":"legacy","user":{"run_id":"forged"}}}),
                            {"X-Frp-Reqid":"forged"})
                        self.assertTrue(json.loads(conn.getresponse().read())["reject"])
                    finally:conn.close()
                    self.assertEqual(pending(),1)
                    stop(original)
                    wait_for(lambda:pending()==0 and f._legacy_port_kernel_empty(port))
                    self.assertIsNone(sibling.poll())
                    self.assertFalse(f._legacy_port_kernel_empty(other))
                    # A different name cannot reacquire the quarantined Port.
                    denied=client("foreign",port)
                    wait_for(lambda:"PORT_MIGRATION_LEGACY_FENCED" in (base/"foreign.log").read_text(errors="replace")
                        or "start error" in (base/"foreign.log").read_text(errors="replace"))
                    self.assertTrue(f._legacy_port_kernel_empty(port))
                    self.assertEqual(pending(),0)
                    stop(denied)
                    self.assertIsNone(sibling.poll())
        finally:
            for process in reversed(processes):stop(process)
            for log in logs:log.close()

    def test_native_relay_listener_observation_requires_exact_process(self):
        import socket,os
        peer=object.__new__(frp_frontend.LinuxRelayProcessPeer)
        peer._pid=os.getpid()
        peer._uid=os.geteuid()
        with socket.socket() as listener, socket.socket() as unbound:
            listener.bind(("127.0.0.1",0))
            listener.listen()
            unbound.bind(("127.0.0.1",0))
            port=listener.getsockname()[1]
            with mock.patch.object(peer,"_current",return_value=True):
                self.assertTrue(peer.listening_ports_current([port]))
                self.assertFalse(peer.listening_ports_current([port,unbound.getsockname()[1]]))
                listener.close()
                self.assertFalse(peer.listening_ports_current([port]))

    def test_native_inventory_waits_for_same_owned_socket_before_credentials(self):
        import http.client
        peer=mock.Mock(spec=frp_frontend.LinuxRelayProcessPeer)
        scope={"inventory_port":19000}
        secret="a"*64
        for observations,current,success in (
                ([False,True,True],True,True),([False],False,False),
                ([False,True,False],True,False)):
            with self.subTest(observations=observations,current=current):
                peer.reset_mock()
                conn=mock.Mock()
                connected=conn.sock
                conn.getresponse.return_value.status=200
                conn.getresponse.return_value.read.return_value=b"[]"
                peer.owns.side_effect=observations
                peer._current.return_value=current
                with mock.patch.object(frp_frontend,"_validate_web_relay_scope"), \
                        mock.patch.object(http.client,"HTTPConnection",return_value=conn), \
                        mock.patch("time.sleep"):
                    if success:
                        self.assertEqual(frp_frontend.read_private_native_relay_inventory(
                            scope,peer,inventory_password=secret),[])
                    else:
                        with self.assertRaisesRegex(ValueError,"inventory unavailable"):
                            frp_frontend.read_private_native_relay_inventory(
                                scope,peer,inventory_password=secret)
                conn.connect.assert_called_once()
                conn.close.assert_called_once()
                self.assertTrue(all(c.args==(connected,) and c.kwargs=={"peer_port":19000}
                                    for c in peer.owns.call_args_list))
                if len(observations)==1:
                    conn.request.assert_not_called()
                else:
                    conn.request.assert_called_once()

    def test_private_relay_kernel_socket_identity_contract(self):
        import socket
        import struct
        diag=mock.MagicMock()
        diag.__enter__.return_value=diag
        diag.getsockname.return_value=(1234,0)
        def response(*,wrong_tuple=False,wrong_seq=False,truncated=False):
            packet=diag.sendto.call_args.args[0]
            length,kind,flags,seq,pid=struct.unpack_from("=IHHII",packet)
            self.assertEqual((length,kind,flags,pid),(72,20,1,1234))
            sid=packet[24:72]
            msg=bytearray(72)
            msg[0]=socket.AF_INET
            msg[1]=1
            msg[4:52]=sid
            if wrong_tuple:
                msg[4:6]=struct.pack("!H",4444)
            struct.pack_into("=II",msg,44,123,456)
            struct.pack_into("=II",msg,64,0,9876)
            header=struct.pack("=IHHII",88,20,0,seq+(1 if wrong_seq else 0),1234)
            return header+msg,[],socket.MSG_TRUNC if truncated else 0,(0,0)
        with mock.patch.object(socket,"socket",return_value=diag):
            diag.recvmsg.side_effect=lambda *_:response()
            self.assertEqual(frp_frontend._linux_tcp_socket_identity(
                ("127.0.0.1",19000),("127.0.0.1",19001)),(0,9876,(123,456)))
            for failure in ("wrong_tuple","wrong_seq","truncated"):
                diag.recvmsg.side_effect=lambda *_,failure=failure:response(**{failure:True})
                with self.subTest(failure=failure),self.assertRaises(ValueError):
                    frp_frontend._linux_tcp_socket_identity(("127.0.0.1",19000),("127.0.0.1",19001))

    @unittest.skipUnless(sys.platform=="linux","Linux native process socket contract")
    def test_private_relay_peer_rejects_socket_cookie_change(self):
        import socket
        peer=object.__new__(frp_frontend.LinuxRelayProcessPeer)
        peer._pid=123
        peer._uid=0
        conn=mock.Mock()
        conn.family=socket.AF_INET
        conn.getsockopt.side_effect=lambda level,option:socket.SOCK_STREAM if option==socket.SO_TYPE else socket.IPPROTO_TCP
        conn.getsockname.return_value=("127.0.0.1",19001)
        conn.getpeername.return_value=("127.0.0.1",19000)
        entries=mock.MagicMock()
        entries.__enter__.return_value=[mock.Mock(path="/proc/123/fd/8")]
        with mock.patch.object(peer,"_current",return_value=True), \
             mock.patch.object(os,"scandir",return_value=entries), \
             mock.patch.object(os,"readlink",return_value="socket:[9876]"), \
             mock.patch.object(frp_frontend,"_linux_tcp_socket_identity",side_effect=[(0,9876,(1,2)),(0,9876,(1,3))]):
            self.assertFalse(peer.callback(conn,callback_port=19001))
        with mock.patch.object(peer,"_current",return_value=False):
            self.assertFalse(peer.callback(conn,callback_port=19001))

    def test_authenticated_owner_relay_scope_and_one_shot_native_control(self):
        import frp_mgmt_auth as mgmt
        import drlink_mgmt_sync as sync
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        root=Path(self.tmp)
        config={"role":"server","public_ip":"control.example.com","publication_domain":"web.example.com",
                "deployment_mode":"single443","web_relay_port_start":18000,"web_relay_port_end":18009}
        (root/"etc/drlink/config.json").write_text(json.dumps(config))
        v24.set_service_object(self.plane,"relay-http",type="tcp",port=19080,application="http",oneshot=True)
        v24.set_service_object(self.plane,"relay-alt",type="tcp",port=19081,application="http",oneshot=True)
        first=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="relay-http",enabled=True)
        second=self.plane.reserve_pending_web_publication(OWNER_A,"alternate",
            destination="this-host",service="relay-alt",enabled=True)
        foreign=self.plane.reserve_pending_web_publication(OWNER_B,"portal",
            destination="this-host",service="relay-http",enabled=True)
        pem=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        identity={"mgmt_status":"enrolled","mgmt_alg":mgmt.MGMT_ALG,"mgmt_pubkey":pem,
                  "mgmt_fingerprint":mgmt.pubkey_fingerprint(pem),"mgmt_mac_key":"a"*64,
                  "mgmt_enrolled_at":"fixture"}
        allocator=mock.Mock()
        allocator.registry_lock.side_effect=contextlib.nullcontext
        registry={"clients":{OWNER_A:dict(identity)}}
        allocator.load_registry.return_value=registry
        auth=sync.MgmtAuthContext(OWNER_A,dict(identity),"fixture",1,allocator=allocator)
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        by_id={r["id"]:r for r in plan["routes"]}
        def binding(receipt,port):
            r=by_id[receipt["id"]]
            return dict(owner_id=r["owner_id"],generation=r["generation"],
                proxy_name=r["proxy_name"],selector_digest=r["selector_digest"],address="127.0.0.1",port=port)
        bindings={first["id"]:binding(first,16001),second["id"]:binding(second,16002)}
        args=dict(relay_bindings=bindings,control_port=17001,callback_port=17101,inventory_port=17201)
        revision=self.plane.current_revision()
        scope=frp_frontend.review_authenticated_web_relay_scope(self.plane,auth,plan,**args)
        self.assertEqual(len(scope["routes"]),2)
        self.assertNotIn(foreign["id"],json.dumps(scope))
        self.assertNotIn(identity["mgmt_mac_key"],json.dumps(scope))
        frp_frontend.assert_web_relay_scope_current(self.plane,auth,plan,scope)
        for bad in ({**bindings,foreign["id"]:binding(foreign,16003)},
                    {first["id"]:binding(first,17001),second["id"]:binding(second,16002)}):
            with self.assertRaises(ValueError):
                frp_frontend.review_authenticated_web_relay_scope(self.plane,auth,plan,**dict(args,relay_bindings=bad))
        material={k:"/private/server/"+k for k in ("token","certificate","private_key","peer_ca")}
        agent={k:"C:/private/agent/"+k for k in material}
        server,client=frp_frontend.render_web_relay_session_configs(scope,
            control_host="control.example.com",control_public_port=443,control_tls_name="control.example.com",
            server_material=material,agent_material=agent,callback_path="/fixture-private-callback",inventory_password="d"*64)
        self.assertIn('proxyBindAddr = "127.0.0.1"',server)
        self.assertIn('maxPortsPerClient = 2',server)
        self.assertIn('webServer.addr = "127.0.0.1"',server)
        self.assertIn('webServer.port = 17201',server)
        self.assertNotIn("d"*64,json.dumps(scope))
        self.assertIn('transport.tls.trustedCaFile',server)
        self.assertIn('clientID = "'+OWNER_A+'"',client)
        self.assertNotIn(foreign["id"],client)
        fence=frp_frontend.WebRelaySessionFence(scope)
        proxy=by_id[first["id"]]["proxy_name"]
        callback={"user":{"user":"","run_id":"run-1"},"proxy_name":proxy,
                  "proxy_type":"tcp","remote_port":16001}
        with self.assertRaises(ValueError):
            fence.callback_binding("NewProxy",callback)
        fence.review_login({"client_id":OWNER_A})
        with self.assertRaises(ValueError):
            fence.review_login({"client_id":OWNER_A,"run_id":"run-1"})
        online=[{"online":True,"user":"","clientID":OWNER_A,"runID":"run-1"}]
        self.assertFalse(fence.online_control_current(online))
        fence.bind_native_control(online)
        self.assertTrue(fence.online_control_current(online))
        self.assertFalse(fence.online_control_current([{**online[0],"runID":"other"}]))
        self.assertFalse(fence.online_control_current([]))
        self.assertFalse(fence.retired)
        self.assertEqual(fence.callback_binding("NewProxy",callback)["publication_id"],first["id"])
        for op,bad in (("NewProxy",dict(callback,remote_port=16002)),
                       ("NewProxy",dict(callback,group="other")),
                       ("NewUserConn",dict(callback,remote_addr="192.0.2.1")),
                       ("NewWorkConn",dict(callback,run_id="run-2")),
                       ("Ping",dict(callback,user={"user":"","run_id":"run-2"})),
                       ("NewProxy",dict(callback,proxy_name=by_id[foreign["id"]]["proxy_name"]))):
            with self.subTest(op=op,bad=bad),self.assertRaises(ValueError):
                fence.callback_binding(op,bad)
        accepted_binding=fence.callback_binding("NewUserConn",dict(callback,remote_addr="192.0.2.1:443"))
        self.assertEqual(accepted_binding["owner_id"],OWNER_A)
        # Correlate IPv4/IPv6 ingress to the exact reserved downstream tuple,
        # without opening any sockets in this deterministic source regression.
        import socket
        import threading
        import time
        peer=mock.Mock(spec=frp_frontend.LinuxRelayProcessPeer)
        peer.owns.return_value=True
        source_bindings=frp_frontend.NativeWebIngressSourceBindings(scope,
            authority_current=lambda:True,peer_current=lambda:peer)
        for family,address,expected in (
            (socket.AF_INET,("192.0.2.1",49200),"192.0.2.1"),
            (socket.AF_INET6,("2001:db8::1",49200,0,0),"2001:db8::1"),
            (socket.AF_INET6,("::ffff:192.0.2.1",49200,0,0),"192.0.2.1")):
            ingress=mock.Mock()
            ingress.family=family
            ingress.getpeername.return_value=address
            ingress.getsockopt.side_effect=lambda level,option: {
                socket.SO_TYPE:socket.SOCK_STREAM,socket.SO_PROTOCOL:socket.IPPROTO_TCP,
                socket.SO_ACCEPTCONN:0}[option]
            self.assertEqual(source_bindings._tcp_source(ingress),expected)
            upstream=mock.Mock()
            upstream.getsockname.return_value=("127.0.0.1",49201)
            key=(proxy,49201)
            source_bindings.pending[key]={"ingress":ingress,"upstream":upstream,
                "source":expected,"route":accepted_binding,"deadline":time.monotonic()+10,
                "consumed":False,"decision":None,"decided":threading.Event()}
            with self.assertRaises(ValueError):
                source_bindings.consume(accepted_binding,"127.0.0.1:49202")
            self.assertEqual(source_bindings.consume(accepted_binding,"127.0.0.1:49201"),expected)
            with self.assertRaises(ValueError):
                source_bindings.consume(accepted_binding,"127.0.0.1:49201")
            self.assertTrue(source_bindings.complete(accepted_binding,"127.0.0.1:49201",False))
            self.assertFalse(source_bindings.wait_admission(key,ingress,upstream))
            source_bindings.close_connection(key,ingress,upstream)
        self.assertTrue(source_bindings.empty())
        ingress.getpeername.return_value=("::1",49200,0,0)
        with self.assertRaises(ValueError):
            source_bindings._tcp_source(ingress)
        import drlink_runtime_policy as policy
        verdict=policy.authorize_remote(self.plane,proxy_name=proxy,source_ip="192.0.2.1:443",
            expected_relay_binding=accepted_binding)
        self.assertEqual(verdict["decision"],policy.DECISION_DENY)
        # Binding verification is only an additional restriction; pending rows
        # must stay denied even with a valid native owner scope.
        self.assertFalse(policy.build_proxy_map(self.plane)[proxy]["enabled"])
        with self.assertRaises(ValueError):
            fence.bind_native_control([{"online":True,"user":"","clientID":OWNER_A,"runID":"run-2"}])
        with self.assertRaises(ValueError):
            fence.callback_binding("NewProxy",callback)
        registry["clients"][OWNER_A]["mgmt_mac_key"]="b"*64
        with self.assertRaisesRegex(ValueError,"enrollment changed"):
            frp_frontend.assert_web_relay_scope_current(self.plane,auth,plan,scope)
        registry["clients"][OWNER_A]=dict(identity)
        registry["clients"][OWNER_B]=dict(identity)
        with self.assertRaisesRegex(ValueError,"shared across owners"):
            frp_frontend.review_authenticated_web_relay_scope(self.plane,auth,plan,**args)
        del registry["clients"][OWNER_B]
        # No real socket binding is needed in this deterministic lifecycle test.
        pool=range(18000,18010)
        verifier=sync.AllocatorMgmtVerifier(allocator)
        def review(available=True,version=1):
            with mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                 mock.patch.object(sync,"_commit_auth_nonce") as nonce:
                reply=frp_frontend.review_authenticated_web_relay_plan(self.plane,verifier,{},
                    json.dumps({'protocol_version':version}).encode(),private_ports=pool,available=available)
                nonce.assert_called_once()
                mac=reply.pop("response_hmac")
                self.assertEqual(mac,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(reply)))
                self.assertEqual(reply["request_nonce"],auth.nonce)
                self.assertNotIn(foreign["id"],json.dumps(reply))
                self.assertEqual(reply["route_count"],2)
                return reply
        reviewed=review()
        self.assertEqual(reviewed["state"],"REVIEWED_INTENT")
        self.assertEqual(reviewed["plan_digest"],plan["digest"])
        self.assertIsNone(reviewed["retained_lease"])
        self.assertEqual(review(False)["state"],"NOT_READY")
        managed=review(version=2)
        self.assertEqual(managed["protocol_version"],2)
        self.assertFalse(managed["managed_lifecycle"])
        self.assertEqual(managed["state"],"NOT_READY")
        self.assertEqual(self.plane.current_revision(),revision)
        with mock.patch.object(frp_frontend,"_web_relay_port_unoccupied",return_value=True):
            lease=frp_frontend._allocate_web_relay_lease(self.plane,auth,plan,
                private_ports=pool,lease_seconds=900)
            retained=review()
            self.assertEqual(retained["state"],"RETIRE_REQUIRED")
            self.assertEqual(retained["retained_lease"]["lease_id"],lease["lease_id"])
            self.assertEqual(retained["retained_lease"]["scope_digest"],lease["scope"]["digest"])
            ports=set(frp_frontend._web_relay_scope_ports(lease["scope"]))
            self.assertEqual(ports,set(range(18000,18005)))
            control=frp_frontend.review_web_relay_control_endpoint(self.plane,lease)
            self.assertEqual(control["private_port"],18000)
            self.assertEqual(control["control_host"],"control.example.com")
            self.assertEqual(control["control_tls_name"],"drlink-relay-"+lease["lease_id"]+".control.example.com")
            with self.assertRaisesRegex(ValueError,"Direct control topology"):
                frp_frontend.review_web_relay_control_endpoint(self.plane,lease,config={**config,"deployment_mode":"direct"})
            module=root/"ngx_stream_module.so"
            module.write_bytes(b"fixture path")
            render_args=dict(public_host=control["control_host"],frontend_port=443,
                allocator_listen_port=6099,control_listen_port=7000,ca_cert="/etc/drlink/pki/ca.crt",
                server_cert="/etc/drlink/pki/server.crt",server_key="/etc/drlink/pki/server.key",
                relay_control_reviews=[control],stream_module_path=str(module))
            rendered=frp_frontend.render_nginx_conf(**render_args)
            self.assertIn(control["control_tls_name"]+" 127.0.0.1:18000;",rendered)
            self.assertIn('default "";',rendered)
            self.assertIn("control.example.com 127.0.0.1:6443;",rendered)
            self.assertNotIn("listen 18000;",rendered)
            # Source-only regression: mock a separately provisioned worker
            # identity; never create an account or change fixture ownership.
            from types import SimpleNamespace
            worker_dir=root/"source"
            worker_dir.mkdir(mode=0o700)
            uid=os.geteuid() or 12345
            original_stat=Path.stat
            def worker_stat(path,*args,**kwargs):
                info=original_stat(path,*args,**kwargs)
                if path==worker_dir:
                    return SimpleNamespace(st_uid=uid,st_mode=info.st_mode)
                return info
            opts=dict(render_args,external_root=root,
                isolated_source_socket_dir=worker_dir,isolated_source_worker="fixture-worker")
            with mock.patch("pwd.getpwnam",return_value=SimpleNamespace(pw_uid=uid,pw_gid=uid)), \
                 mock.patch("grp.getgrgid",return_value=SimpleNamespace(gr_name="fixture-worker")), \
                 mock.patch.object(Path,"stat",worker_stat):
                source=frp_frontend.render_nginx_conf(**opts)
                self.assertIn("listen unix:"+str(worker_dir/"management.sock")+" ssl proxy_protocol;",source)
                self.assertIn("listen unix:"+str(worker_dir/"relay.sock")+" proxy_protocol;",source)
                self.assertIn("set_real_ip_from unix:;",source)
                self.assertIn("real_ip_header proxy_protocol;",source)
                self.assertIn("proxy_protocol on;",source)
                self.assertIn("proxy_protocol off;",source)
                self.assertNotIn("listen 443 proxy_protocol;",source)
                # Pure renderer test: isolate owner A's reviewed routes,
                # recompute the candidate digest, use actual scoped ports.
                # The lifecycle must still re-read the complete plan.
                from copy import deepcopy
                web_plan=deepcopy(plan)
                web_plan["routes"]=[r for r in web_plan["routes"] if r["owner_id"]==OWNER_A]
                web_plan.pop("digest")
                web_plan["digest"]=frp_frontend._web_ingress_digest(web_plan)
                web_bindings={r["publication_id"]:dict(owner_id=r["owner_id"],
                    generation=r["generation"],proxy_name=r["proxy_name"],
                    selector_digest=r["selector_digest"],address="127.0.0.1",port=r["relay_port"])
                    for r in lease["scope"]["routes"].values()}
                web=dict(plan=web_plan,relay_bindings=web_bindings,certificate_files={},
                    origin_trust_files={},http_port=18480,ipv6=True)
                combined=frp_frontend.render_nginx_conf(**opts,reviewed_web_ingress=web)
                self.assertIn("listen [::1]:443 ipv6only=on;",combined)
                self.assertIn("listen [::1]:18480 default_server ipv6only=on;",combined)
                self.assertIn("listen 127.0.0.1:18480 default_server;",combined)
                external=frp_frontend.render_nginx_conf(**opts,reviewed_web_ingress=dict(web,
                    destinations={"ipv4":"10.254.1.2","ipv6":"fd00::2"}))
                self.assertIn("listen 10.254.1.2:18480 default_server;",external)
                self.assertIn("listen [fd00::2]:18480 default_server ipv6only=on;",external)
                self.assertIn("listen [fd00::2]:443 ipv6only=on;",external)
                self.assertIn("listen 443;",external)
                self.assertIn("listen unix:"+str(worker_dir/"management.sock")+" ssl proxy_protocol;",external)
                self.assertIn("proxy_set_header X-Real-IP $remote_addr;",combined)
                self.assertIn("proxy_pass http://unix:",combined)
                self.assertIn(control["control_tls_name"]+" 127.0.0.1:18000;",combined)
                self.assertEqual(combined.count("\nstream {"),1)
                self.assertEqual(combined.count("\nhttp {"),1)
                successor_id="1"*32 if control["lease_id"]!="1"*32 else "2"*32
                candidate={**control,"lease_id":successor_id,"private_port":18009,
                    "scope_digest":"f"*64,
                    "control_tls_name":"drlink-relay-"+successor_id+"."+control["control_host"],
                    "replacement":{"predecessor_lease_id":control["lease_id"],
                        "predecessor_scope_digest":control["scope_digest"],
                        "predecessor_attempt":{"attempt_id":"3"*32,"sequence":1},
                        "attempt":{"attempt_id":"4"*32,"sequence":2}}}
                candidate.pop("digest")
                candidate["digest"]=frp_frontend._web_ingress_digest(candidate)
                pair_opts={**opts,"relay_control_reviews":[control,candidate]}
                paired=frp_frontend.render_nginx_conf(**pair_opts,reviewed_web_ingress=web)
                new_mapping=candidate["control_tls_name"]+" 127.0.0.1:18009;"
                self.assertIn(new_mapping,paired)
                self.assertIn(control["control_tls_name"]+" 127.0.0.1:18000;",paired)
                self.assertNotIn("listen 18009;",paired)
                self.assertEqual(drlink_mcp_tls._web_frontend_review(web,[control,candidate]),
                                 drlink_mcp_tls._web_frontend_review(web,[control]))
                for port in (443,18000,6099):
                    with self.assertRaises(ValueError):
                        frp_frontend.render_nginx_conf(**opts,reviewed_web_ingress=dict(web,http_port=port))
                with self.assertRaises(ValueError):
                    frp_frontend.render_nginx_conf(**render_args,reviewed_web_ingress=web)
                combined_check=frp_frontend.rewrite_listen_for_syntax_check(combined)
                self.assertNotIn("listen unix:",combined_check)
                self.assertNotIn("ipv6only=",combined_check)
                self.assertIn("default_server;",combined_check)
                check=frp_frontend.rewrite_listen_for_syntax_check(source)
                self.assertNotIn("listen unix:",check)
                self.assertIn("ssl proxy_protocol;",check)
                with self.assertRaisesRegex(ValueError,"isolated dedicated topology"):
                    frp_frontend.render_nginx_conf(**opts,service_sni_routes={"legacy.example.com":6013})
            for conflict in ({control["control_tls_name"]:6013},{"legacy.example.com":18000}):
                with self.assertRaises(ValueError):
                    frp_frontend.render_nginx_conf(**render_args,service_sni_routes=conflict)
            self.assertTrue(frp_frontend.web_relay_lease_current(self.plane,allocator,lease))
            self.assertEqual(frp_frontend.web_relay_leased_ports(self.plane),ports)
            self.assertEqual(frp_frontend.read_web_relay_leased_ports(self.tmp),ports)
            with self.assertRaisesRegex(ValueError,"already holds"):
                frp_frontend._allocate_web_relay_lease(self.plane,auth,plan,private_ports=pool,lease_seconds=900)
            with self.assertRaisesRegex(ControlPlaneError,"private web relay lease"):
                self.plane.set_published_service(OWNER_B,"legacy-port",public_port=18000)
            with mock.patch("time.time",return_value=lease["expires_at"]):
                self.assertFalse(frp_frontend.web_relay_lease_current(self.plane,allocator,lease))
            self.assertEqual(frp_frontend.web_relay_leased_ports(self.plane),ports)
            # These source regressions exercise issuance only in the isolated
            # fixture when the later batch test campaign runs.
            import time
            key,csr=frp_frontend.new_web_relay_agent_csr(OWNER_A,lease["lease_id"])
            body={"protocol_version":1,"lease_id":lease["lease_id"],
                  "server_epoch":lease["scope"]["server_epoch"],
                  "scope_digest":lease["scope"]["digest"],"csr_pem":csr}
            verifier=sync.AllocatorMgmtVerifier(allocator)
            with mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                 mock.patch.object(sync,"_commit_auth_nonce") as consume:
                issue=frp_frontend.issue_authenticated_web_relay_material
                for change in ({"scope_digest":"0"*64},{"lease_id":"0"*32}):
                    with self.assertRaises(ValueError):
                        issue(self.plane,verifier,{},json.dumps({**body,**change}).encode(),
                              control_tls_name="control.example.com")
                shared_body={**body,"control_review_digest":control["digest"]}
                with self.assertRaisesRegex(ValueError,"review changed"):
                    issue(self.plane,verifier,{},json.dumps({**shared_body,
                        "control_review_digest":"0"*64}).encode(),shared_control=True)
                issued=issue(self.plane,verifier,{},json.dumps(shared_body).encode(),shared_control=True)
                self.assertEqual(consume.call_args.args,(verifier,auth))
                with self.assertRaisesRegex(ValueError,"already issued"):
                    issue(self.plane,verifier,{},json.dumps(body).encode(),
                          control_tls_name="control.example.com")
            lease=issued["lease"]
            self.assertEqual(lease["material_receipt"]["control_review"],control)
            reply=dict(issued["agent_response"])
            response_hmac=reply.pop("response_hmac")
            self.assertEqual(response_hmac,mgmt.hmac_hex(identity["mgmt_mac_key"],mgmt.canonical_json(reply)))
            self.assertEqual(reply.pop("request_nonce"),auth.nonce)
            self.assertNotIn("private_key",reply)
            self.assertNotIn("inventory_password",reply)
            args=dict(owner_id=OWNER_A,lease_id=lease["lease_id"],server_epoch=body["server_epoch"],
                      scope_digest=body["scope_digest"],control_tls_name=control["control_tls_name"],now=int(time.time()))
            material=frp_frontend.validate_web_relay_agent_material(key,reply,**args)
            self.assertIs(material["private_key"],key)
            connection=material["connection"]
            self.assertEqual(connection,frp_frontend.web_relay_agent_connection(lease["scope"],
                control_host="control.example.com",control_public_port=443,
                control_tls_name=control["control_tls_name"]))
            self.assertNotIn("enrollment_binding",json.dumps(connection))
            self.assertNotIn(foreign["id"],json.dumps(connection))
            with self.assertRaises(ValueError):
                frp_frontend.validate_web_relay_agent_connection({**connection,
                    "routes":connection["routes"]+connection["routes"]})
            with self.assertRaises(ValueError):
                frp_frontend.validate_web_relay_agent_material(key,{**reply,"connection":{
                    **connection,"control_tls_name":"other.example.com"}},**args)
            self.assertEqual(material["token"],issued["server_material"]["token"])
            self.assertNotEqual(material["peer_ca"],issued["server_material"]["peer_ca"])
            self.assertNotIn(material["token"],json.dumps(lease))
            self.assertNotIn("BEGIN "+"PRIVATE KEY",json.dumps(lease))
            self.assertTrue(frp_frontend.web_relay_lease_current(self.plane,allocator,lease))
            if os.name=="posix":
                import stat
                workspace=root/"private-relay-runtime"
                workspace.mkdir(mode=0o700)
                directory,files=frp_frontend.stage_private_web_relay_material(workspace,
                    issued["server_material"],expected_certificate_sha256=lease["material_receipt"]["server_certificate_sha256"])
                try:
                    self.assertEqual(set(files),{"token","certificate","private_key","peer_ca"})
                    self.assertTrue(all(stat.S_IMODE(Path(f).stat().st_mode)==0o600 for f in files.values()))
                    self.assertEqual(Path(files["token"]).read_text(),material["token"])
                finally:
                    directory.cleanup()
                self.assertFalse(Path(directory.name).exists())
                with self.assertRaisesRegex(ValueError,"receipt"):
                    frp_frontend.stage_private_web_relay_material(workspace,
                        issued["server_material"],expected_certificate_sha256="0"*64)
            other,_=frp_frontend.new_web_relay_agent_csr(OWNER_A,lease["lease_id"])
            with self.assertRaises(ValueError):
                frp_frontend.validate_web_relay_agent_material(other,reply,**args)
            with self.assertRaises(ValueError):
                frp_frontend.validate_web_relay_agent_material(key,
                    {**reply,"peer_ca":reply["certificate_issuer"]},**args)
            claimed=frp_frontend.claim_web_relay_runtime(self.plane,allocator,lease)
            self.assertIn("runtime_claim",claimed)
            self.assertEqual(claimed["material_receipt"],lease["material_receipt"])
            self.assertFalse(frp_frontend.web_relay_lease_current(self.plane,allocator,lease))
            self.assertTrue(frp_frontend.web_relay_lease_current(self.plane,allocator,claimed))
            for previous in (lease,claimed):
                with self.assertRaisesRegex(ValueError,"runtime claim conflict"):
                    frp_frontend.claim_web_relay_runtime(self.plane,allocator,previous)
            action_body={k:body[k] for k in ("protocol_version","lease_id","server_epoch","scope_digest")}
            action_raw=json.dumps(action_body).encode()
            action=frp_frontend.authenticated_web_relay_lease_action
            with mock.patch.object(sync,"_authenticate_mgmt_api",return_value=auth), \
                 mock.patch.object(sync,"_commit_auth_nonce"):
                observed=action(self.plane,verifier,{},action_raw,action="status")
                self.assertTrue(observed["authority_current"])
                self.assertTrue(observed["runtime_claimed"])
                self.assertNotIn("token",observed)
                self.assertNotIn("routes",observed)
                with self.assertRaises(ValueError):
                    action(self.plane,verifier,{},json.dumps({**action_body,
                        "scope_digest":"0"*64}).encode(),action="revoke")
                self.assertTrue(frp_frontend.web_relay_lease_current(self.plane,allocator,claimed))
                revoked=action(self.plane,verifier,{},action_raw,action="revoke")
                self.assertEqual(revoked["phase"],"RETIRING")
                self.assertFalse(revoked["authority_current"])
                self.assertFalse(frp_frontend.web_relay_lease_current(self.plane,allocator,claimed))
                self.assertEqual(frp_frontend.web_relay_leased_ports(self.plane),ports)
            # Simulate a persisted Direct receipt from a previous
            # supervisor lifetime. This fixture exercises reservation and
            # recovery, not raw passthrough adoption or real traffic.
            retained=frp_frontend._web_relay_leases_locked(self.plane)[0][claimed["lease_id"]]
            # Durable boot-bound claims remain valid in the existing SQLite
            # reader; historical claims do not gain reboot evidence.
            f=frp_frontend
            old_boot={"host_digest":"a"*64,"boot_id":"11111111-1111-4111-8111-111111111111",
                      "service_invocation":"1"*32}
            new_boot={**old_boot,"boot_id":"22222222-2222-4222-8222-222222222222"}
            self.assertFalse(f.ended_web_relay_claim(self.plane,retained,new_boot))
            self.plane.conn.execute("SAVEPOINT reboot_claim")
            try:
                durable={**retained,"runtime_claim":{**retained["runtime_claim"],"native_boot":old_boot}}
                f._web_relay_store_lease(self.plane,durable)
                read=f._web_relay_leases_locked(self.plane)[0][claimed["lease_id"]]
                self.assertEqual(read,durable)
                self.assertTrue(f.ended_web_relay_claim(self.plane,read,new_boot))
                self.assertFalse(f.ended_web_relay_claim(self.plane,read,old_boot))
                # An earlier invocation of the unit ended within this boot.
                self.assertTrue(f.ended_web_relay_claim(self.plane,read,{**old_boot,"service_invocation":"2"*32}))
                # A claim of an older release has no invocation to compare.
                historical={**read,"runtime_claim":{**read["runtime_claim"],"native_boot":{
                    k:v for k,v in old_boot.items() if k!="service_invocation"}}}
                self.assertFalse(f.ended_web_relay_claim(self.plane,historical,{**old_boot,"service_invocation":"2"*32}))
                self.assertTrue(f.ended_web_relay_claim(self.plane,historical,new_boot))
                self.assertFalse(f.ended_web_relay_claim(self.plane,read,{**new_boot,"host_digest":"b"*64}))
                self.assertFalse(f.ended_web_relay_claim(self.plane,{**read,"direct_ingress":{}},new_boot))
                self.assertFalse(f.ended_web_relay_claim(self.plane,{**read,"phase":"RESERVED"},new_boot))
                bad={**durable,"runtime_claim":{**durable["runtime_claim"],"native_boot":{**old_boot,"boot_id":"invalid"}}}
                f._web_relay_store_lease(self.plane,bad)
                with self.assertRaisesRegex(ValueError,"invalid durable relay runtime claim"):
                    f._web_relay_leases_locked(self.plane)
            finally:
                self.plane.conn.execute("ROLLBACK TO reboot_claim")
                self.plane.conn.execute("RELEASE reboot_claim")
            direct_proxy=next(iter(retained["scope"]["routes"]))
            route=retained["scope"]["routes"][direct_proxy]
            retained["direct_ingress"]={direct_proxy:{
                "address":"10.254.1.2","port":18481,"inode":12345,"device":1,
                "route_digest":frp_frontend._web_ingress_digest(route),
                "claim_id":retained["runtime_claim"]["claim_id"]}}
            self.plane.operate("fixture-direct-receipt","Synthetic cold recovery receipt",
                               lambda:frp_frontend._web_relay_store_lease(self.plane,retained))
            ports.add(18481)
            self.assertEqual(frp_frontend.read_web_relay_leased_ports(self.tmp),ports)
            self.assertEqual(frp_frontend.read_web_relay_port_inventory(self.tmp),
                             (ports-{18481},{18481}))
            retired=frp_frontend.recover_web_relay_leases(self.plane,allocator)[0]
            self.assertEqual(retired["direct_ingress"],retained["direct_ingress"])
            self.assertEqual(retired["runtime_claim"],claimed["runtime_claim"])
            self.assertEqual(retired["phase"],"RETIRING")
            self.assertFalse(frp_frontend.web_relay_lease_current(self.plane,allocator,lease))
            with self.assertRaisesRegex(ValueError,"retirement receipt conflict"):
                frp_frontend.record_web_relay_runtime_retired(self.plane,allocator,retired,
                    local_absence=lambda _:False)
            retired=frp_frontend.record_web_relay_runtime_retired(self.plane,allocator,retired,
                local_absence=lambda _:True)
            self.assertEqual(retired["retirement_receipt"]["claim_id"],claimed["runtime_claim"]["claim_id"])
            self.assertEqual(frp_frontend.recover_web_relay_leases(self.plane,allocator),[retired])
            self.assertEqual(frp_frontend.read_web_relay_leased_ports(self.tmp),ports)
            with self.assertRaisesRegex(ValueError,"not confirmed"):
                frp_frontend.release_retired_web_relay_lease(self.plane,allocator,retired,
                    supervisor_absence=lambda _:False)
            with mock.patch.object(frp_frontend,"_direct_ingress_kernel_absent",return_value=False):
                with self.assertRaisesRegex(ValueError,"kernel listener remains"):
                    frp_frontend.release_retired_web_relay_lease(self.plane,allocator,retired,
                        supervisor_absence=lambda _:True)
            with mock.patch.object(frp_frontend,"_direct_ingress_kernel_absent",return_value=True) as absent:
                with mock.patch.object(frp_frontend,"_web_relay_port_unoccupied",return_value=False):
                    with self.assertRaisesRegex(ValueError,"occupied"):
                        frp_frontend.release_retired_web_relay_lease(self.plane,allocator,retired,
                            supervisor_absence=lambda _:True)
                self.assertEqual(frp_frontend.web_relay_leased_ports(self.plane),ports)
                self.assertEqual(frp_frontend.release_retired_web_relay_lease(self.plane,allocator,retired,
                    supervisor_absence=lambda _:True)["state"],"RELEASED")
                absent.assert_called_with(18481,12345)
            self.assertEqual(frp_frontend.web_relay_leased_ports(self.plane),set())
        self.assertEqual(self.plane.current_revision(),revision)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)

    @unittest.skipUnless(os.name=="posix","native POSIX material ownership")
    def test_private_relay_material_cleanup_refuses_unknown_and_replaced_files(self):
        import gc
        base=Path(self.tmp)/"owned-material"
        base.mkdir(mode=0o700)
        directory=frp_frontend.PrivateRelayMaterialDirectory(base)
        token=Path(directory.write_file("token",b"synthetic"))
        config=Path(directory.write_file("frpc.toml",b"fixture"))
        unknown=Path(directory.name)/"foreign"
        unknown.write_bytes(b"unowned")
        with self.assertRaisesRegex(ValueError,"unknown or missing"):
            directory.cleanup()
        self.assertTrue(token.exists())
        self.assertTrue(config.exists())
        unknown.unlink()
        # Retain the original file inode, replace the expected pathname.
        saved=token.with_name("saved")
        token.rename(saved)
        token.write_bytes(b"synthetic")
        token.chmod(0o600)
        with self.assertRaisesRegex(ValueError,"unknown or missing"):
            directory.cleanup()
        self.assertTrue(config.exists())
        saved.unlink()
        with self.assertRaisesRegex(ValueError,"replaced or modified"):
            directory.cleanup()
        self.assertTrue(config.exists())
        path=Path(directory.name)
        del directory
        gc.collect()
        self.assertTrue(path.exists())
        self.assertTrue(token.exists())

    def test_private_agent_relay_ambiguous_acquisition_never_retries(self):
        from drlink_frpc_supervisor import PrivateWebRelayAgent
        import drlink_mgmt_sync as sync
        import time
        agent=object.__new__(PrivateWebRelayAgent)
        agent.root=Path(self.tmp)
        agent._attempted=False
        agent._retired=False
        agent._process=None
        agent._directory=None
        agent._lease_id=None
        lease={"lease_id":"a"*32,"expires_at":int(time.time())+120}
        with mock.patch.object(sync,"request_private_web_relay_material",
                side_effect=sync.MgmtAmbiguousWriteError("delivery uncertain")) as request, \
             mock.patch("subprocess.Popen") as spawn:
            with self.assertRaises(sync.MgmtAmbiguousWriteError):
                agent.start(lease,control_tls_name="control.example.com")
            self.assertTrue(agent._retired)
            with self.assertRaisesRegex(ValueError,"new lease lifecycle"):
                agent.start(lease,control_tls_name="control.example.com")
            request.assert_called_once()
            spawn.assert_not_called()

    def test_relay_maintenance_refuses_retained_lease_and_frontend_evidence(self):
        root=Path(self.tmp)
        frp_frontend.assert_web_relay_quiescent(root)
        directory=root/"etc/drlink"
        for filename in ("private-relay-frontend-transition.json","private-web-resource-ownership.json"):
            record=directory/filename
            record.write_text("{}")
            with self.assertRaisesRegex(ValueError,"recovery required"):
                frp_frontend.assert_web_relay_quiescent(root)
            record.unlink()
        frontend=directory/"frontend.conf"
        frontend.write_text("# DRLINK_PRIVATE_WEB_INGRESS_SHA256="+"a"*64)
        with self.assertRaisesRegex(ValueError,"retirement required"):
            frp_frontend.assert_web_relay_quiescent(root)
        frontend.unlink()
        # Even malformed retained evidence must not be discarded by restore.
        self.plane.operate("fixture-relay","Synthetic retained lease",
            lambda:self.plane.conn.execute("INSERT INTO system_meta(key,value) VALUES (?,?)",
                ("web_relay_lease:"+"a"*32,"{}")))
        with self.assertRaisesRegex(ValueError,"retired and released"):
            frp_frontend.assert_web_relay_quiescent(root)

    def test_relay_maintenance_rejects_nonregular_frontend_evidence(self):
        root=Path(self.tmp)
        frontend=root/"etc/drlink/frontend.conf"
        absent=frontend.with_name("missing-frontend.conf")
        frontend.symlink_to(absent)
        with self.assertRaisesRegex(ValueError,"frontend.*unavailable"):
            frp_frontend.assert_web_relay_quiescent(root)
        self.assertTrue(frontend.is_symlink())
        frontend.unlink()
        frontend.mkdir()
        with self.assertRaisesRegex(ValueError,"frontend.*unavailable"):
            frp_frontend.assert_web_relay_quiescent(root)
        frontend.rmdir()
        frp_frontend.assert_web_relay_quiescent(root)

    def test_private_relay_pool_explicit_and_disjoint(self):
        from frp_infrastructure_ports import web_relay_port_pool,protected_listen_ports
        self.assertEqual(web_relay_port_pool({}),set())
        cfg={"web_relay_port_start":18000,"web_relay_port_end":18009}
        self.assertEqual(web_relay_port_pool(cfg),set(range(18000,18010)))
        self.assertTrue(web_relay_port_pool(cfg)<=protected_listen_ports(cfg))
        from frp_server_config import assert_private_web_relay_config_change,ConfigError
        path=Path(self.tmp,"etc/drlink/config.json")
        path.write_text(json.dumps({"role":"server",**cfg}))
        self.assertEqual(frp_frontend.web_relay_protected_ports(self.plane),set(range(18000,18010)))
        with self.assertRaisesRegex(ControlPlaneError,"private web relay"):
            self.plane.set_published_service(OWNER_A,"pool-conflict",public_port=18004)
        with mock.patch.object(frp_frontend,"read_web_relay_port_inventory",return_value=({18004},set())):
            with self.assertRaisesRegex(ConfigError,"retired"):
                assert_private_web_relay_config_change(path,{"role":"server"})
        with mock.patch.object(frp_frontend,"read_web_relay_port_inventory",
                               return_value=({18004},{18481})):
            assert_private_web_relay_config_change(path,{"role":"server",**cfg})
            with self.assertRaisesRegex(ConfigError,"retained Direct"):
                assert_private_web_relay_config_change(path,{"role":"server",
                    "web_relay_port_start":18000,"web_relay_port_end":18481})
        for bad in ({"web_relay_port_start":18000},
                    {**cfg,"web_relay_port_start":True},
                    {**cfg,"port_start":18000,"port_end":18009},
                    {**cfg,"tcp_relay_port_start":18000,"tcp_relay_port_end":18009},
                    {**cfg,"allocator_public_port":18004}):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                web_relay_port_pool(bad)

    def test_web_relay_fixture_keeps_control_and_tcp_ports_internal(self):
        import hashlib
        root=Path(self.tmp)
        (root/"etc/drlink/config.json").write_text(json.dumps({"role":"server",
            "public_ip":"control.example.com","publication_domain":"web.example.com"}))
        v24.set_service_object(self.plane,"fixture-http",type="tcp",port=19080,application="http",oneshot=True)
        v24.set_service_object(self.plane,"fixture-https",type="tcp",port=19443,application="https",oneshot=True)
        first=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="fixture-http",enabled=True)
        second=self.plane.reserve_pending_web_publication(OWNER_B,"secure",
            destination="this-host",service="fixture-https",enabled=True,tls_mode="passthrough")
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        routes={r["id"]:r for r in plan["routes"]}
        bindings={}
        for receipt,port in ((first,16001),(second,16002)):
            r=routes[receipt["id"]]
            bindings[r["id"]]=dict(owner_id=r["owner_id"],generation=r["generation"],
                proxy_name=r["proxy_name"],selector_digest=r["selector_digest"],address="127.0.0.1",port=port)
        control={first["id"]:17001,second["id"]:17002}
        access={first["id"]:17101,second["id"]:17102}
        args=dict(workspace=root,relay_bindings=bindings,control_ports=control,access_ports=access,
                  reserved_ports=(18080,18443,16443))
        before=self.plane.current_revision()
        directory,manifest=frp_frontend.prepare_web_relay_fixture(self.plane,plan,**args)
        try:
            base=Path(directory.name)
            self.assertEqual(manifest["state"],"NOT_ACTIVE")
            self.assertEqual(manifest["plan_digest"],plan["digest"])
            tokens=[]
            for rid,rec in manifest["routes"].items():
                server=Path(rec["frps_config"])
                agent=Path(rec["frpc_config"])
                server_text=server.read_text()
                agent_text=agent.read_text()
                self.assertIn('bindAddr = "127.0.0.1"',server_text)
                self.assertIn('proxyBindAddr = "127.0.0.1"',server_text)
                self.assertIn('allowPorts = [{ single = %d }]'%bindings[rid]["port"],server_text)
                self.assertIn('ops = ["NewProxy", "NewUserConn"]',server_text)
                self.assertIn('transport.tls.force = true',server_text)
                self.assertIn('transport.tls.trustedCaFile = ',agent_text)
                self.assertIn('name = "%s"'%routes[rid]["proxy_name"],agent_text)
                self.assertIn('remotePort = %d'%bindings[rid]["port"],agent_text)
                self.assertEqual(rec["frps_sha256"],hashlib.sha256(server.read_bytes()).hexdigest())
                self.assertEqual(rec["frpc_sha256"],hashlib.sha256(agent.read_bytes()).hexdigest())
                self.assertNotIn("server_token",server_text)
                self.assertNotIn("0.0.0.0",server_text)
                token=server.parent/"token"
                tokens.append(token.read_bytes())
                for path in (server,agent,token,server.parent/"control.key"):
                    self.assertEqual(path.stat().st_mode & 0o777,0o600)
                self.assertNotIn(tokens[-1].decode(),json.dumps(manifest))
            self.assertNotEqual(tokens[0],tokens[1])
        finally:
            directory.cleanup()
        self.assertFalse(base.exists())
        self.assertEqual(self.plane.current_revision(),before)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM port_reservations").fetchone()[0],0)
        self.assertFalse((root/"etc/frp/frps.toml").exists())
        for bad in ({first["id"]:16001,second["id"]:17002},{first["id"]:6001,second["id"]:17002},
                    {first["id"]:18080,second["id"]:17002},{first["id"]:17002,second["id"]:17002}):
            with self.subTest(bad=bad),self.assertRaisesRegex(ValueError,"reserved or duplicated"):
                frp_frontend.prepare_web_relay_fixture(self.plane,plan,**dict(args,control_ports=bad))
        with mock.patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":"/"}):
            with self.assertRaisesRegex(ValueError,"explicitly selected"):
                frp_frontend.prepare_web_relay_fixture(self.plane,plan,**args)
        # The new fixture does not authorize the pending policy proxy.
        from drlink_runtime_policy import authorize_remote
        route=routes[first["id"]]
        verdict=authorize_remote(self.plane,proxy_name=route["proxy_name"],source_ip="127.0.0.2")
        self.assertEqual(verdict["decision"],"DENY")

    def test_pending_ingress_review_fences_dependency_changes(self):
        Path(self.tmp,"etc/drlink/config.json").write_text(json.dumps({"role":"server",
            "public_ip":"control.example.com","publication_domain":"web.example.com"}))
        v24.set_service_object(self.plane,"web-origin",type="tcp",port=8080,application="http",oneshot=True)
        r=self.plane.reserve_pending_web_publication(OWNER_A,"portal",
            destination="this-host",service="web-origin",enabled=True)
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        self.assertEqual(plan["routes"][0]["state"],"REVIEWED_INTENT")
        v24.set_service_object(self.plane,"web-origin",port=8081,oneshot=True)
        with self.assertRaisesRegex(ValueError,"stale"):
            frp_frontend.assert_pending_web_ingress_plan_current(self.plane,plan)
        candidate=frp_frontend.plan_pending_web_ingress(self.plane)["routes"][0]
        self.assertEqual(candidate["id"],r["id"])
        # The existing Server rematerializes dependent target ports; the old
        # review and its selector-bound relay binding must still be invalid.
        self.assertEqual(candidate["state"],"REVIEWED_INTENT")
        self.assertEqual(candidate["selector"]["service"]["port"],8081)
        self.assertNotEqual(candidate["selector_digest"],plan["routes"][0]["selector_digest"])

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

    def test_public_plan_binds_legacy_and_external_route_inventory(self):
        cfg=Path(self.tmp,"etc/drlink/config.json")
        cfg.write_text(json.dumps({"role":"server","deployment_mode":"single443",
            "public_ip":"control.example.com","publication_domain":"web.example.com",
            "web_relay_port_start":18000,"web_relay_port_end":18099,
            "web_relay_public_ingress":True,"remote_service_sni_enabled":True}))
        self._service(OWNER_A,"old",public_hostname="old.example.com")
        plan=frp_frontend.plan_pending_web_ingress(self.plane)
        self.assertEqual(plan["topology"]["existing_frontend"],{
            "legacy_sni":{"old.example.com":6000},"external_digest":"ABSENT"})
        external=[{"hostname":"external.example.com","backend_port":19000,
                   "certificate":"/etc/ssl/external.crt","private_key":"/etc/ssl/external.key"}]
        with mock.patch.object(frp_frontend,"load_external_vhosts",return_value=external):
            changed=frp_frontend.plan_pending_web_ingress(self.plane)
            self.assertNotEqual(plan["digest"],changed["digest"])
            self.assertEqual(changed["topology"]["existing_frontend"]["external_digest"],
                             frp_frontend.external_vhost_digest(external))
            with self.assertRaisesRegex(ValueError,"stale"):
                frp_frontend.assert_pending_web_ingress_plan_current(self.plane,plan)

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

    def test_private_relay_frontend_transition_cas_and_rollback(self):
        import hashlib
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        original=b"prior frontend"
        path.write_bytes(original)
        review={"lease_id":"a"*32}
        expected=hashlib.sha256(original).hexdigest()
        tls=drlink_mcp_tls
        reload=mock.Mock()
        verification=mock.Mock(side_effect=[True,False,True])
        kwargs=dict(expected_sha256=expected,previous_reviews=[],current_reviews=[review],
            review_current=lambda:[review],reload_exact=reload,verify_exact=verification)
        with mock.patch.object(tls,"_render_current_frontend_config",return_value=("candidate frontend",443)), \
             mock.patch.object(tls,"_validate_frontend_candidate"):
            with self.assertRaisesRegex(tls.McpTlsError,"previous generation restored"):
                tls.transition_private_relay_frontend(root,**kwargs)
            self.assertEqual(path.read_bytes(),original)
            self.assertEqual(reload.call_count,2)
            self.assertEqual(verification.call_args.args[0]["config_sha256"],expected)
            reload.reset_mock()
            kwargs["verify_exact"]=mock.Mock(return_value=True)
            result=tls.transition_private_relay_frontend(root,**kwargs)
            self.assertEqual(result["activation"],"NOT_ACTIVE")
            self.assertEqual(result["config_sha256"],hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertIn(b"DRLINK_PRIVATE_RELAY_CONTROL_SHA256=",path.read_bytes())
            with self.assertRaisesRegex(tls.McpTlsError,"prior frontend changed"):
                tls.transition_private_relay_frontend(root,**kwargs)
            with self.assertRaisesRegex(tls.McpTlsError,"owns this mapping"):
                tls.refresh_frontend_config(root)
            # Retirement is an explicit empty review, not an implicit fallback.
            removal=dict(kwargs,expected_sha256=result["config_sha256"],
                previous_reviews=[review],current_reviews=[],review_current=lambda:[])
            tls.transition_private_relay_frontend(root,**removal)
            self.assertNotIn(b"DRLINK_PRIVATE_RELAY_CONTROL_SHA256=",path.read_bytes())

    def test_shared_web_generation_journal_retains_retired_route_identity(self):
        import hashlib
        from copy import deepcopy
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        original=b"prior frontend"
        path.write_bytes(original)
        owner="a"*32
        route=dict(id="pub",owner_id=owner,hostname="portal.example.com",
            proxy_name="proxy",generation=1,selector_digest="b"*64,
            state="REVIEWED_INTENT",blockers=[],application="http",public_scheme="http",
            tls_mode=None)
        plan=dict(schema_version=1,activation="NOT_ACTIVE",transport="LOOPBACK_QUALIFICATION_ONLY",
            server_epoch="epoch",topology={},routes=[route])
        plan["digest"]=frp_frontend._web_ingress_digest(plan)
        bindings={"pub":dict(owner_id=owner,generation=1,proxy_name="proxy",
            selector_digest="b"*64,address="127.0.0.1",port=18001)}
        web=dict(plan=plan,relay_bindings=bindings,certificate_files={},origin_trust_files={},
            http_port=18480,ipv6=False)
        review={"lease_id":"c"*32,"owner_id":owner,"server_epoch":"epoch"}
        expected=hashlib.sha256(original).hexdigest()
        verifier=mock.Mock(return_value=True)
        kwargs=dict(expected_sha256=expected,previous_reviews=[],current_reviews=[review],
            review_current=lambda:[review],reload_exact=mock.Mock(),verify_exact=verifier,
            reviewed_web_ingress=web,web_review_current=lambda:deepcopy(web))
        with mock.patch.object(tls,"_render_current_frontend_config",return_value=("candidate frontend",443)), \
             mock.patch.object(tls,"_validate_frontend_candidate"):
            result=tls.transition_private_relay_frontend(root,**kwargs)
            journal=tls._read_private_relay_frontend_journal(root)
            self.assertEqual(journal["schema_version"],2)
            self.assertEqual(journal["current_web_review"],result["web_review"])
            self.assertEqual(tls._web_frontend_marker(path.read_bytes()),result["web_review_digest"])
            self.assertEqual(verifier.call_args.args[0]["web_review"],result["web_review"])
            self.assertNotIn("certificate_files",json.dumps(journal["current_web_review"]))
            with self.assertRaisesRegex(tls.McpTlsError,"recovery required"):
                tls.transition_private_relay_frontend(root,**kwargs)
            with self.assertRaisesRegex(tls.McpTlsError,"recovery required"):
                tls.refresh_frontend_config(root)
            # Recovery must not forget public route absence after its first
            # attempt writes the clean configuration but proof fails.
            negative=mock.Mock(return_value=False)
            with self.assertRaisesRegex(tls.McpTlsError,"generation unconfirmed"):
                tls.recover_private_relay_frontend(root,quarantine=lambda:True,
                    reload_exact=mock.Mock(),verify_exact=negative)
            self.assertEqual(path.read_bytes(),original)
            self.assertEqual(negative.call_args.args[0]["retired_web_reviews"],[result["web_review"]])
            retained=tls._read_private_relay_frontend_journal(root)
            self.assertEqual(retained["retired_web_reviews"],[result["web_review"]])
            proof=mock.Mock(return_value=True)
            tls.recover_private_relay_frontend(root,quarantine=lambda:True,
                reload_exact=mock.Mock(),verify_exact=proof)
            self.assertEqual(proof.call_args.args[0]["retired_web_reviews"],[result["web_review"]])
            self.assertIsNone(tls._read_private_relay_frontend_journal(root))

    def test_bound_native_transition_promotes_only_verified_candidate(self):
        import hashlib
        from copy import deepcopy
        from types import SimpleNamespace
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        original=b"prior frontend"
        path.write_bytes(original)
        owner="a"*32
        route=dict(id="pub",owner_id=owner,hostname="portal.example.com",
            proxy_name="proxy",generation=1,selector_digest="b"*64,
            state="REVIEWED_INTENT",blockers=[],application="http",public_scheme="http",
            tls_mode=None)
        plan=dict(schema_version=1,activation="NOT_ACTIVE",transport="LOOPBACK_QUALIFICATION_ONLY",
            server_epoch="epoch",topology={},routes=[route])
        plan["digest"]=frp_frontend._web_ingress_digest(plan)
        bindings={"pub":dict(owner_id=owner,generation=1,proxy_name="proxy",
            selector_digest="b"*64,address="127.0.0.1",port=18001)}
        web=dict(plan=plan,relay_bindings=bindings,certificate_files={},origin_trust_files={},
            http_port=18480,ipv6=False,socket_generation="e"*32)
        review={"lease_id":"c"*32,"owner_id":owner,"server_epoch":"epoch"}
        phases=[]
        class FixtureGeneration(tls.NativeRelayFrontendGeneration):
            def reload_exact(self):
                self.reload_pending=True
            def verify_exact(self,expected):
                if expected.get("web_review") is not None:
                    phases.append(tls._read_private_relay_frontend_journal(root)["resource_phase"])
                self.reload_pending=False
                self.verified_generation=(expected["config_sha256"],frozenset(self._workers()))
                self.verified_web_review=expected.get("web_review")
                self.verified_web_peer=self.peer if self.verified_web_review else None
                return True
            def _workers(self):
                return {(42,"123")}
            def _master_current(self):
                return True
        generation=object.__new__(FixtureGeneration)
        generation.base=root
        generation.path=path
        generation._initialize_generation_state(mock.Mock(),15)
        directory=root/"web-sockets"
        material=root/"shared-web-test"
        directory.mkdir()
        material.mkdir()
        with mock.patch.object(tls,"_render_current_frontend_config",return_value=("candidate frontend",443)), \
                mock.patch.object(tls,"_validate_frontend_candidate"):
            candidate,port=tls.render_reviewed_relay_generation(root,[review],web)
            digest=hashlib.sha256(candidate).hexdigest()
            resource=dict(schema_version=1,transaction_id="e"*32,plan_digest=plan["digest"],
                prior_sha256=hashlib.sha256(original).hexdigest(),candidate_sha256=digest,phase="STAGED",
                directory=str(directory),directory_identity=[1,2],material_dir=str(material),
                material_identity=[1,3],worker_uid=1000,files={},sockets={
                    frp_frontend.native_ingress_socket_path(directory,{"publication_id":"pub"},
                        socket_generation="e"*32):[1,4]},pending=None,socket_generation="e"*32)
            resource_digest=tls._store_web_resource_record(root,resource,previous_digest=None)
            stage=object.__new__(frp_frontend.NativeWebIngressResources)
            stage.root=root
            stage.transferred=False
            stage.record_digest=resource_digest
            stage.assert_record_current=mock.Mock()
            stage.peer=SimpleNamespace(generation=generation,digest=digest)
            generation.peer=stage.peer
            probe=object.__new__(tls.NativeWebRouteProof)
            probe.peer=stage.peer
            probe.used=False
            probe.sources=["192.168.1.2"]
            probe.destinations={}
            probe.port=port
            generation.web_probe=probe
            result=tls.transition_private_relay_frontend(root,
                expected_sha256=resource["prior_sha256"],previous_reviews=[],current_reviews=[review],
                review_current=lambda:[review],reload_exact=generation.reload_exact,
                verify_exact=generation.verify_exact,reviewed_web_ingress=web,
                web_review_current=lambda:deepcopy(web),web_resources=stage)
        self.assertEqual(phases,["APPLYING"])
        self.assertEqual(result["activation"],"NOT_ACTIVE")
        journal=tls._read_private_relay_frontend_journal(root)
        self.assertEqual(journal["resource_phase"],"ACTIVE")
        self.assertEqual(journal["candidate"],candidate)
        self.assertEqual(journal["resource_record"],tls._read_web_resource_record(root))
        # Transfer is gated by the actual durable phase, not a probe alone.
        import base64
        stage.peer.current=lambda:True
        stage.candidate_sha256=digest
        applying={**journal,"resource_phase":"APPLYING",
                  "previous":base64.b64encode(journal["previous"]).decode(),
                  "candidate":base64.b64encode(journal["candidate"]).decode()}
        tls._store_private_relay_frontend_journal(root,applying)
        with self.assertRaisesRegex(ValueError,"committed active generation"):
            stage.transfer(stage.peer)
        self.assertFalse(stage.transferred)
        tls._store_private_relay_frontend_journal(root,{**applying,"resource_phase":"ACTIVE"})
        stage.transfer(stage.peer)
        self.assertTrue(stage.transferred)

    def test_native_web_activation_verifies_new_workers_while_exact_predecessor_drains(self):
        import base64
        import hashlib
        import signal
        import socket
        import struct
        import time
        from copy import deepcopy
        from types import SimpleNamespace
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        owner="a"*32
        review={"lease_id":"c"*32,"owner_id":owner,"server_epoch":"epoch"}
        original=tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest([review]).encode()+b"\nprior"
        path.write_bytes(original)
        route=dict(id="pub",owner_id=owner,hostname="portal.example.com",
            proxy_name="proxy",generation=1,selector_digest="b"*64,state="REVIEWED_INTENT",
            blockers=[],application="http",public_scheme="http",tls_mode=None)
        plan=dict(schema_version=1,activation="NOT_ACTIVE",transport="LOOPBACK_QUALIFICATION_ONLY",
            server_epoch="epoch",topology={"idle_timeout_seconds":60},routes=[route])
        plan["digest"]=frp_frontend._web_ingress_digest(plan)
        bindings={"pub":dict(owner_id=owner,generation=1,proxy_name="proxy",
            selector_digest="b"*64,address="127.0.0.1",port=18001)}
        web=dict(plan=plan,relay_bindings=bindings,certificate_files={},origin_trust_files={},
            http_port=18480,ipv6=False,socket_generation="e"*32)
        generation=object.__new__(tls.NativeRelayFrontendGeneration)
        generation.base=root
        generation.path=path
        generation.pidfd=42
        generation._initialize_generation_state(object.__new__(tls.NativeRelayRouteProof),0.2)
        old=(111,"10")
        new=(222,"20")
        cohort={old}
        titles={old:b"nginx: worker process",new:b"nginx: worker process"}
        starts={111:"10"}
        generation._workers=lambda:set(cohort)
        generation._master_current=lambda:True
        generation._worker_title=lambda w:titles.get(w)
        generation._source_boundary_current=mock.Mock(return_value=True)
        directory=root/"web-sockets"
        material=root/"shared-web-test"
        directory.mkdir(mode=0o700)
        material.mkdir(mode=0o700)
        with mock.patch.object(tls,"_render_current_frontend_config",return_value=("candidate frontend",443)), \
                mock.patch.object(tls,"_validate_frontend_candidate"), \
                mock.patch("drlink_frpc_supervisor.process_start",side_effect=lambda pid:starts.get(pid,"")), \
                mock.patch.object(signal,"pidfd_send_signal",create=True) as send:
            candidate,port=tls.render_reviewed_relay_generation(root,[review],web)
            digest=hashlib.sha256(candidate).hexdigest()
            resource=dict(schema_version=1,transaction_id="e"*32,plan_digest=plan["digest"],
                prior_sha256=hashlib.sha256(original).hexdigest(),candidate_sha256=digest,phase="STAGED",
                directory=str(directory),directory_identity=[1,2],material_dir=str(material),
                material_identity=[1,3],worker_uid=1000,files={},sockets={
                    frp_frontend.native_ingress_socket_path(directory,{"publication_id":"pub"},
                        socket_generation="e"*32):[1,4]},pending=None,socket_generation="e"*32)
            stage=object.__new__(frp_frontend.NativeWebIngressResources)
            stage.root=root
            stage.transferred=False
            stage.record_digest=tls._store_web_resource_record(root,resource,previous_digest=None)
            stage.assert_record_current=mock.Mock()
            stage.peer=SimpleNamespace(generation=generation,digest=digest)
            probe=object.__new__(tls.NativeWebRouteProof)
            probe.peer=stage.peer
            probe.used=False
            probe.sources=["192.168.1.2"]
            probe.destinations={}
            probe.port=port
            generation.web_probe=probe
            def prove(expected,deadline=None):
                if expected.get("web_review") is not None:
                    self.assertEqual(generation._admission_workers(),{new})
                    generation.verified_web_peer=stage.peer
                return True
            generation._verify_route_behavior=prove
            def reload(fd,sig):
                self.assertEqual((fd,sig),(42,signal.SIGHUP))
                journal=tls._read_private_relay_frontend_journal(root)
                self.assertEqual(journal["resource_phase"],"APPLYING")
                self.assertEqual(journal["worker_predecessor"]["workers"],[[111,"10"]])
                cohort.add(new)
                starts[222]="20"
                # Until the old worker is actually draining, no new
                # worker admission can be proven.
                self.assertEqual(generation._admission_workers(),set())
                titles[old]=b"nginx: worker process is shutting down"
            send.side_effect=reload
            result=tls.transition_private_relay_frontend(root,
                expected_sha256=resource["prior_sha256"],previous_reviews=[review],current_reviews=[review],
                review_current=lambda:[review],reload_exact=generation.reload_exact,
                verify_exact=generation.verify_exact,reviewed_web_ingress=web,
                web_review_current=lambda:deepcopy(web),web_resources=stage)
            self.assertEqual(result["activation"],"NOT_ACTIVE")
            journal=tls._read_private_relay_frontend_journal(root)
            self.assertEqual(journal["resource_phase"],"ACTIVE")
            self.assertEqual(generation.verified_generation,(digest,frozenset({new})))
            self.assertEqual(generation.previous_workers,{old})
            self.assertEqual(generation._workers(),{old,new})
            self.assertEqual(generation._admission_workers(),{new})
            # Peer verification must reject a draining predecessor even
            # if it still has the expected OS UID and a live socket.
            peer=object.__new__(frp_frontend.NativeWebIngressFrontendPeer)
            peer.generation=generation
            peer.digest=digest
            peer.directory=directory
            peer.socket_generation="e"*32
            peer.uid=1000
            peer.current=mock.Mock(return_value=True)
            peer._route_listener_current=mock.Mock(return_value=True)
            route={"publication_id":"pub"}
            conn=mock.Mock(family=socket.AF_UNIX)
            conn.getsockname.return_value=next(iter(resource["sockets"]))
            conn.getsockopt.return_value=struct.pack("3i",old[0],1000,1000)
            with self.assertRaisesRegex(ValueError,"not owned frontend worker"):
                peer.receipt(conn,route)
            conn.getsockopt.return_value=struct.pack("3i",new[0],1000,1000)
            self.assertEqual(peer.receipt(conn,route),(new[0],1000,new[1]))
            # An unrelated/shutdown worker cannot enter the current cohort.
            titles[new]=b"nginx: worker process is shutting down"
            self.assertEqual(generation._admission_workers(),set())
            titles[new]=b"nginx: worker process"
            with mock.patch.object(tls.time,"monotonic_ns",return_value=journal["worker_predecessor"]["deadline_ns"]):
                self.assertEqual(generation._admission_workers(),{new})
            # Expiry cannot manufacture retirement. A disappeared exact
            # predecessor (including PID reuse) restores only current proof.
            cohort.remove(old)
            with self.assertRaisesRegex(ValueError,"membership changed"):
                generation._admission_workers()
            starts[111]="11"
            self.assertEqual(generation._admission_workers(),{new})
            expected=tls._expected_relay_generation(candidate,[review],journal["current_web_review"])
            # Tampering with the durable cohort is not a new authorization.
            disk={**journal,"previous":base64.b64encode(original).decode(),
                "candidate":base64.b64encode(candidate).decode()}
            altered=deepcopy(disk)
            altered["worker_predecessor"]["workers"]=[[333,"30"]]
            tls._store_private_relay_frontend_journal(root,altered)
            with self.assertRaisesRegex(ValueError,"overlap authority changed"):
                generation._admission_workers()
            tls._store_private_relay_frontend_journal(root,disk)
            self.assertTrue(generation.verify_exact(expected))
            self.assertEqual(generation.previous_workers,set())
            self.assertIsNone(generation._worker_overlap)
            # A cold owner must not inherit the active receipt.
            cold=object.__new__(tls.NativeRelayFrontendGeneration)
            cold._initialize_generation_state(mock.Mock(),1)
            self.assertIsNone(cold._worker_overlap)
            # A later clean retirement reverts to the strict all-worker fence.
            generation._worker_overlap=journal["worker_predecessor"]
            send.side_effect=None
            with self.assertRaisesRegex(ValueError,"cannot be replayed"):
                generation.reload_exact()
            retirement=tls._plan_installed_reboot_web_retirement(candidate,b"clean",journal,
                journal["resource_record"])
            tls._store_private_relay_frontend_journal(root,retirement)
            path.write_bytes(b"clean")
            generation.reload_exact()
            self.assertIsNone(generation._worker_overlap)
            self.assertEqual(generation.previous_workers,{new})
            self.assertTrue(generation.reload_pending)

    def test_native_web_successor_commits_only_after_exact_new_cohort_proof(self):
        self._exercise_native_web_successor(control_addition=False)

    def test_native_web_control_successor_keeps_serving_lease_during_new_sni_proof(self):
        self._exercise_native_web_successor(control_addition=True)

    def test_native_settled_anchor_journal_survives_successor_and_recovery(self):
        self._exercise_native_web_successor(control_addition=True,settled=True)

    def test_native_committed_removal_preserves_serving_route_and_quarantines_failure(self):
        self._exercise_native_web_successor(control_addition=False,committed_removal=True)

    def _exercise_native_web_successor(self,*,control_addition,settled=False,committed_removal=False):
        import base64
        import hashlib
        import signal
        import socket
        from copy import deepcopy
        from types import SimpleNamespace
        tls=drlink_mcp_tls
        for fail in (False,True):
            with self.subTest(probe_failure=fail):
                root=Path(self.tmp)/("failed" if fail else "success")
                (root/"etc/drlink").mkdir(parents=True)
                path=root/"etc/drlink/frontend.conf"
                directory=root/"sockets"
                directory.mkdir(mode=0o700)
                owner="a"*32
                def review_for(lid,scope,port,link=None):
                    r={"schema_version":1,"activation":"NOT_ACTIVE","deployment_mode":"single443",
                       "lease_id":lid,"owner_id":owner,"server_epoch":"epoch","scope_digest":scope,
                       "control_host":"control.example.com","control_port":443,
                       "control_tls_name":"drlink-relay-"+lid+".control.example.com","private_port":port}
                    if link is not None:
                        r["replacement"]=link
                    r["digest"]=frp_frontend._web_ingress_digest(r)
                    return r
                review=review_for("c"*32,"d"*64,18002)
                link={"predecessor_lease_id":review["lease_id"],"predecessor_scope_digest":review["scope_digest"],
                      "predecessor_attempt":{"attempt_id":"e"*32,"sequence":1},
                      "attempt":{"attempt_id":"f"*32,"sequence":2}}
                extra=review_for("1"*32,"2"*64,18003,link)
                anchors=None
                if settled:
                    historical=review
                    review=extra
                    def material(r):
                        return dict(csr_sha256="a"*64,agent_certificate_sha256="b"*64,
                            server_certificate_sha256="c"*64,issued_at=20,control_review=r)
                    previous_material=material(historical)
                    current_material=material(review)
                    intent=dict(schema_version=1,transaction_id="9"*32,predecessor_claim_id="6"*32,
                        candidate_claim_id="7"*32,prior_sha256="3"*64,candidate_sha256="4"*64,
                        previous_web_digest="5"*64,current_web_digest="6"*64,
                        predecessor_material_digest=frp_frontend._web_ingress_digest(previous_material),
                        candidate_material_digest=frp_frontend._web_ingress_digest(current_material))
                    commit=dict(schema_version=1,intent_digest=frp_frontend._web_ingress_digest(intent),
                        boot_id=tls._native_boot_id(),workers=[[100,"10"]])
                    retirement=dict(claim_id="6"*32,scope_digest=historical["scope_digest"],
                        material_digest=intent["predecessor_material_digest"],
                        direct_digest=frp_frontend._web_ingress_digest({}),retired_at=30)
                    anchor=dict(schema_version=1,predecessor_material=previous_material,
                        predecessor_retirement=retirement,commit_digest=frp_frontend._web_ingress_digest(commit))
                    anchor["digest"]=frp_frontend._web_ingress_digest(anchor)
                    anchors=[dict(created_at=10,replacement=link,runtime_claim={"claim_id":"7"*32,"claimed_at":21},
                        material_receipt=current_material,promotion_intent=intent,promotion_commit=commit,
                        promotion_anchor=anchor)]
                    extra=review_for("3"*32,"4"*64,18004,
                        {"predecessor_lease_id":review["lease_id"],"predecessor_scope_digest":review["scope_digest"],
                         "predecessor_attempt":link["attempt"],"attempt":{"attempt_id":"8"*32,"sequence":3}})
                selection={"serving_anchors":anchors} if settled else {}
                reviews=[review,extra] if control_addition else [review]
                previous_controls=[review,extra] if committed_removal else [review]
                if committed_removal:
                    reviews=[extra]
                if control_addition and not settled:
                    self.assertEqual(frp_frontend.validate_web_relay_control_routes(reviews,
                        public_host="control.example.com",frontend_port=443),
                        {review["control_tls_name"]:18002,extra["control_tls_name"]:18003})
                    for invalid in ([extra],[review,review_for("3"*32,"4"*64,18004)],
                            [review,review_for("3"*32,"4"*64,18004,{**link,"predecessor_scope_digest":"0"*64})],
                            [review,extra,review_for("3"*32,"4"*64,18004,link)]):
                        with self.assertRaises(ValueError):
                            frp_frontend.validate_web_relay_control_routes(invalid,
                                public_host="control.example.com",frontend_port=443)
                    self.assertTrue(frp_frontend.web_relay_control_successor_reviews([review],reviews))
                    self.assertTrue(frp_frontend.web_relay_control_successor_reviews(reviews,[review]))
                    self.assertFalse(frp_frontend.web_relay_control_successor_reviews([review],[extra]))
                route=dict(id="pub",owner_id=owner,hostname="portal.example.com",
                    proxy_name="proxy",generation=1,selector_digest="b"*64,
                    state="REVIEWED_INTENT",blockers=[],application="http",
                    public_scheme="http",tls_mode=None)
                plan=dict(schema_version=1,activation="NOT_ACTIVE",transport="LOOPBACK_QUALIFICATION_ONLY",
                    server_epoch="epoch",topology={"idle_timeout_seconds":60},routes=[route])
                plan["digest"]=frp_frontend._web_ingress_digest(plan)
                bindings={"pub":dict(owner_id=owner,generation=1,proxy_name="proxy",
                    selector_digest="b"*64,address="127.0.0.1",port=18001)}
                web=dict(plan=plan,relay_bindings=bindings,certificate_files={},origin_trust_files={},
                    http_port=18480,ipv6=False,socket_generation="a"*32)
                successor=dict(web,socket_generation="b"*32)
                generation=object.__new__(tls.NativeRelayFrontendGeneration)
                generation.base=root
                generation.path=path
                generation.pidfd=42
                generation._initialize_generation_state(object.__new__(tls.NativeRelayRouteProof),0.1)
                old,new=(111,"10"),(222,"20")
                cohort={old}
                starts={111:"10"}
                titles={old:b"nginx: worker process",new:b"nginx: worker process"}
                generation._workers=lambda:set(cohort)
                generation._master_current=lambda:True
                generation._worker_title=lambda w:titles.get(w)
                generation._source_boundary_current=mock.Mock(return_value=True)
                def sha(raw):
                    return hashlib.sha256(raw).hexdigest()
                def encode(raw):
                    return base64.b64encode(raw).decode()
                def stage(w,prior,candidate,predecessor=None):
                    gid=w["socket_generation"]
                    material=root/("shared-web-"+gid)
                    material.mkdir(mode=0o700)
                    def identity(p):
                        info=Path(p).lstat()
                        return [info.st_dev,info.st_ino]
                    listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
                    self.addCleanup(listener.close)
                    sockpath=frp_frontend.native_ingress_socket_path(directory,{"publication_id":"pub"},
                        socket_generation=gid)
                    listener.bind(sockpath)
                    listener.listen(1)
                    record=dict(schema_version=1,transaction_id=gid,plan_digest=plan["digest"],
                        prior_sha256=sha(prior),candidate_sha256=sha(candidate),phase="STAGED",
                        directory=str(directory),directory_identity=identity(directory),material_dir=str(material),
                        material_identity=identity(material),worker_uid=os.geteuid(),files={},
                        sockets={sockpath:identity(sockpath)},pending=None,socket_generation=gid)
                    resource=object.__new__(frp_frontend.NativeWebIngressResources)
                    resource.root=root
                    resource.listeners={'pub':listener}
                    resource.transaction_id=gid
                    resource.transferred=predecessor is None
                    resource.predecessor_digest=predecessor
                    resource.record_digest=tls._store_web_resource_record(root,record,
                        previous_digest=None,predecessor_digest=predecessor)
                    resource.assert_record_current=mock.Mock()
                    resource.candidate_sha256=sha(candidate)
                    resource.peer=SimpleNamespace(generation=generation,digest=sha(candidate),current=lambda:True)
                    return resource
                with mock.patch.object(tls,"_render_current_frontend_config",return_value=("candidate frontend",443)), \
                        mock.patch.object(tls,"_validate_frontend_candidate"), \
                        mock.patch("drlink_frpc_supervisor.process_start",side_effect=lambda pid:starts.get(pid,"")), \
                        mock.patch.object(signal,"pidfd_send_signal",create=True) as send:
                    prior=tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest([review]).encode()+b"\nprior"
                    if settled:
                        prior=tls._PRIVATE_RELAY_ANCHOR_MARKER+tls._relay_anchor_digest([review],anchors).encode()+b"\n"+prior
                    if committed_removal:
                        # Actual durable resource records and Unix listeners;
                        # simulated native worker/probe proof as in this fixture.
                        older_web=dict(web,socket_generation="9"*32)
                        older_raw,port=tls.render_reviewed_relay_generation(root,previous_controls,older_web)
                        older_review=tls._web_frontend_review(older_web,previous_controls)
                        older=stage(older_web,prior,older_raw)
                        older_record=tls._read_web_resource_record(root)
                        web=dict(web,relay_bindings={"pub":{**bindings["pub"],"port":18005}})
                        successor=dict(web,socket_generation="b"*32)
                        unselected=tls._web_frontend_review(web,previous_controls)
                        first_review=deepcopy(unselected)
                        first_review["routes"][0]["lease_id"]=extra["lease_id"]
                        active,port=tls.render_reviewed_relay_generation(root,previous_controls,web)
                        active=active.replace(tls._web_frontend_review_digest(unselected).encode(),
                            tls._web_frontend_review_digest(first_review).encode(),1)
                        def material(r):
                            return dict(csr_sha256="a"*64,agent_certificate_sha256="b"*64,
                                server_certificate_sha256="c"*64,issued_at=20,control_review=r)
                        prior_material=material(review)
                        current_material=material(extra)
                        intent=dict(schema_version=1,transaction_id=web["socket_generation"],
                            predecessor_claim_id="6"*32,candidate_claim_id="7"*32,
                            prior_sha256=sha(older_raw),candidate_sha256=sha(active),
                            previous_web_digest=tls._web_frontend_review_digest(older_review),
                            current_web_digest=tls._web_frontend_review_digest(first_review),
                            predecessor_material_digest=frp_frontend._web_ingress_digest(prior_material),
                            candidate_material_digest=frp_frontend._web_ingress_digest(current_material))
                        commit=dict(schema_version=1,intent_digest=frp_frontend._web_ingress_digest(intent),
                            boot_id=tls._native_boot_id(),workers=[list(old)])
                        projection=dict(created_at=10,replacement=link,runtime_claim={"claim_id":"7"*32,"claimed_at":21},
                            material_receipt=current_material,promotion_intent=intent,promotion_commit=commit,
                            predecessor_material=prior_material)
                        anchors=[projection]
                        selection={"serving_anchors":anchors}
                        path.write_bytes(older_raw)
                        tls._store_private_relay_frontend_journal(root,dict(schema_version=3,
                            previous=encode(prior),candidate=encode(older_raw),
                            previous_sha256=sha(prior),candidate_sha256=sha(older_raw),
                            previous_reviews=[review],current_reviews=previous_controls,
                            previous_web_review=None,current_web_review=older_review,retired_web_reviews=[],
                            resource_record=older_record,resource_phase="ACTIVE",termination_identity=None))
                        first=stage(web,older_raw,active,older.record_digest)
                        first.transferred=True
                        first_record=tls._read_web_resource_record(root,first.transaction_id)
                        older.listeners["pub"].close()
                        for socket_path in older_record["sockets"]:
                            Path(socket_path).unlink()
                        Path(older_record["material_dir"]).rmdir()
                        tls._write_web_resource_inventory(root,{first.transaction_id:first_record})
                        self.assertTrue(tls._web_resource_paths_absent(older_record))
                        prior=older_raw
                        journal=dict(schema_version=3,previous=encode(prior),candidate=encode(active),
                            previous_sha256=sha(prior),candidate_sha256=sha(active),
                            previous_reviews=previous_controls,current_reviews=previous_controls,
                            previous_web_review=older_review,current_web_review=first_review,retired_web_reviews=[],
                            resource_record=first_record,resource_phase="ACTIVE",termination_identity=None,
                            promotion_intent=intent,promotion_controls=previous_controls,
                            web_predecessor={"resource_record":older_record,"review":older_review,
                                "termination_identity":None,"reaped":True})
                    else:
                        active,port=tls.render_reviewed_relay_generation(root,[review],web,**selection)
                        first=stage(web,prior,active)
                        first_record=tls._read_web_resource_record(root)
                        first_review=tls._web_frontend_review(web,[review],**selection)
                        journal=dict(schema_version=3,previous=encode(prior),candidate=encode(active),
                            previous_sha256=sha(prior),candidate_sha256=sha(active),
                            previous_reviews=[review],current_reviews=[review],previous_web_review=None,
                            current_web_review=first_review,retired_web_reviews=[],resource_record=first_record,
                            resource_phase="ACTIVE",termination_identity=None)
                    candidate,_=tls.render_reviewed_relay_generation(root,reviews,successor,**selection)
                    path.write_bytes(active)
                    if settled:
                        journal.update(previous_serving_anchors=deepcopy(anchors),
                                       current_serving_anchors=deepcopy(anchors))
                        for side in ("previous","current"):
                            damaged=deepcopy(journal)
                            damaged.pop(side+"_serving_anchors")
                            tls._store_private_relay_frontend_journal(root,damaged)
                            with self.assertRaises(ValueError):
                                tls._read_private_relay_frontend_journal(root)
                        damaged=deepcopy(journal)
                        damaged["current_serving_anchors"][0]["promotion_commit"]["workers"]=[[101,"11"]]
                        tls._store_private_relay_frontend_journal(root,damaged)
                        with self.assertRaises(ValueError):
                            tls._read_private_relay_frontend_journal(root)
                    tls._store_private_relay_frontend_journal(root,journal)
                    generation.verified_generation=(sha(active),frozenset({old}))
                    generation.verified_web_review=first_review
                    generation.verified_web_peer=first.peer
                    if committed_removal:
                        first.peer._route_listener_current=lambda *_:True
                        def prior_removal_proof(expected,retiring,current,**kw):
                            self.assertEqual(expected["reviews"],previous_controls)
                            self.assertEqual(retiring,review)
                            self.assertEqual(current,reviews)
                            self.assertEqual(kw["committed_selection"],projection)
                            self.assertEqual(kw["current_anchors"],anchors)
                            return True
                        generation.verify_routes.verify_removal_prior=prior_removal_proof
                    second=stage(successor,active,candidate,first.record_digest)
                    pair=tls._read_web_resource_inventory(root)
                    probe=object.__new__(tls.NativeWebRouteProof)
                    probe.generation=generation
                    probe.peer=second.peer
                    probe.used=False
                    probe.sources=["192.168.1.2"]
                    probe.destinations={}
                    probe.port=port
                    def prove(expected,deadline=None):
                        if expected["config_sha256"]==sha(active):
                            self.assertIsNone(generation.web_probe)
                            self.assertIs(generation.verified_web_peer,first.peer)
                            return True
                        self.assertEqual(generation._admission_workers(),{new})
                        self.assertEqual(expected["reviews"],reviews)
                        self.assertEqual(expected["web_review"]["routes"],first_review["routes"])
                        if generation.web_probe is None:
                            return generation.verified_web_peer is second.peer
                        self.assertIs(generation.web_probe,probe)
                        self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_phase"],"APPLYING")
                        if fail:
                            return False
                        generation.web_probe=None
                        generation.verified_web_peer=second.peer
                        return True
                    generation._verify_route_behavior=prove
                    fenced=[]
                    def fence(receipt):
                        record=tls._read_private_relay_frontend_journal(root)
                        self.assertEqual(record["resource_phase"],"APPLYING")
                        self.assertEqual(record["web_predecessor"]["resource_record"],first_record)
                        self.assertEqual(record["worker_predecessor"],receipt)
                        self.assertEqual(path.read_bytes(),active)
                        self.assertIsNone(generation.web_probe)
                        fenced.append(receipt)
                        return True
                    def reload(fd,sig):
                        self.assertEqual((fd,sig),(42,signal.SIGHUP))
                        self.assertEqual(len(fenced),1)
                        self.assertEqual(path.read_bytes(),candidate)
                        cohort.add(new)
                        starts[222]="20"
                        titles[old]=b"nginx: worker process is shutting down"
                    send.side_effect=reload
                    args=dict(expected_sha256=sha(active),previous_reviews=previous_controls,current_reviews=reviews,
                        review_current=lambda:reviews,reload_exact=generation.reload_exact,
                        verify_exact=generation.verify_exact,reviewed_web_ingress=successor,
                        web_review_current=lambda:deepcopy(successor),web_resources=second,
                        predecessor_resources=first,successor_probe=probe,fence_predecessor=fence,**selection)
                    if settled:
                        with self.assertRaises(ValueError):
                            tls.transition_private_relay_frontend(root,**{**args,"serving_anchors":None})
                    if committed_removal:
                        args.update(committed_removal=projection,
                            observe_committed_selection=lambda:deepcopy(projection))
                        with self.assertRaisesRegex(tls.McpTlsError,"exact promoted generation"):
                            tls.transition_private_relay_frontend(root,**{**args,
                                "observe_committed_selection":lambda:None})
                        self.assertEqual(path.read_bytes(),active)
                        self.assertEqual(tls._read_private_relay_frontend_journal(root)["promotion_intent"],intent)
                        send.assert_not_called()
                    if fail:
                        with self.assertRaisesRegex(tls.McpTlsError,"paired quarantine required"):
                            tls.transition_private_relay_frontend(root,**args)
                        self.assertIsNone(generation.verified_generation)
                    else:
                        result=tls.transition_private_relay_frontend(root,**args)
                        self.assertEqual(result["config_sha256"],sha(candidate))
                        self.assertEqual(generation.verified_generation,(sha(candidate),frozenset({new})))
                        self.assertIs(generation.verified_web_peer,second.peer)
                        self.assertEqual(generation.previous_workers,{old})
                    record=tls._read_private_relay_frontend_journal(root)
                    self.assertEqual(record["resource_phase"],"APPLYING" if fail else "ACTIVE")
                    self.assertEqual(record["current_reviews"],reviews)
                    if settled:
                        self.assertEqual(record["previous_serving_anchors"],anchors)
                        self.assertEqual(record["current_serving_anchors"],anchors)
                        self.assertEqual(tls._relay_anchor_marker(candidate),tls._relay_anchor_digest(reviews,anchors))
                        # A clean recovery target must not carry a live
                        # serving marker; observed-side proof remains exact.
                        target=b"clean fixture"
                        retiring=tls._plan_installed_reboot_web_retirement(candidate,target,record,
                            record["resource_record"])
                        self.assertEqual(retiring["previous_serving_anchors"],anchors)
                        self.assertNotIn("current_serving_anchors",retiring)
                        tls._store_private_relay_frontend_journal(root,retiring)
                        self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_phase"],"RETIRING")
                        restored=dict(record)
                        restored["previous"]=encode(record["previous"])
                        restored["candidate"]=encode(record["candidate"])
                        tls._store_private_relay_frontend_journal(root,restored)
                    if committed_removal:
                        self.assertEqual(record["committed_removal"]["selection"],projection)
                        self.assertEqual(record["current_serving_anchors"],anchors)
                        self.assertNotIn("previous_serving_anchors",record)
                        for observed in (active,candidate):
                            retiring=tls._plan_installed_reboot_web_retirement(observed,b"clean fixture",
                                record,record["resource_record"])
                            self.assertEqual(retiring["committed_removal"],record["committed_removal"])
                            tls._store_private_relay_frontend_journal(root,retiring)
                            self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_phase"],"RETIRING")
                        restored=dict(record)
                        restored["previous"]=encode(record["previous"])
                        restored["candidate"]=encode(record["candidate"])
                        tls._store_private_relay_frontend_journal(root,restored)
                    self.assertEqual(record["current_web_review"]["routes"],first_review["routes"])
                    self.assertEqual(record["web_predecessor"]["resource_record"],first_record)
                    self.assertEqual(tls._read_web_resource_inventory(root),pair)
                    self.assertEqual(path.read_bytes(),candidate)
                    self.assertFalse(second.transferred)
                    self.assertEqual(len(fenced),1)
                    send.assert_called_once()
                    if not fail:
                        # No listener ownership is released while its FD or
                        # its exact worker identity is still live.
                        with self.assertRaisesRegex(ValueError,"scheduler teardown"):
                            tls.reap_web_generation_predecessor(generation,first)
                        first.listeners["pub"].close()
                        self.assertFalse(tls.reap_web_generation_predecessor(generation,first))
                        self.assertEqual(tls._read_web_resource_inventory(root),pair)
                        # The old scheduler has fenced accepts and its bounded
                        # Web drain is independent of a long-lived FRP stream.
                        # Current admission must not inherit the retired worker,
                        # or stop solely because that worker outlives Web drain.
                        with mock.patch.object(tls.time,"monotonic_ns",return_value=record["worker_predecessor"]["deadline_ns"]):
                            self.assertEqual(generation._admission_workers(),{new})
                            self.assertTrue(generation.verify_exact(tls._expected_relay_generation(
                                candidate,reviews,record["current_web_review"])))
                            self.assertFalse(tls.reap_web_generation_predecessor(generation,first))
                            self.assertEqual(tls._read_web_resource_inventory(root),pair)
                            titles[old]=b"nginx: worker process"
                            self.assertEqual(generation._admission_workers(),set())
                            titles[old]=b"nginx: worker process is shutting down"
                        cohort.remove(old)
                        starts[111]="11"
                        # Crash after durable reaped receipt, before ledger
                        # reduction: retry must not remove current resources.
                        with mock.patch.object(tls,"_write_web_resource_inventory",side_effect=SystemExit(137)):
                            with self.assertRaises(SystemExit):
                                tls.reap_web_generation_predecessor(generation,first)
                        retained=tls._read_private_relay_frontend_journal(root)
                        self.assertTrue(retained["web_predecessor"]["reaped"])
                        self.assertEqual(tls._read_web_resource_inventory(root),pair)
                        self.assertTrue(tls.reap_web_generation_predecessor(generation,first))
                        self.assertEqual(tls._read_web_resource_inventory(root),
                            {second.transaction_id:pair[second.transaction_id]})
                        self.assertTrue(tls._web_resource_paths_absent(first_record))
                        self.assertEqual(second.listeners["pub"].getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN),1)
                        self.assertEqual(path.read_bytes(),candidate)
                        self.assertTrue(tls.reap_web_generation_predecessor(generation,first))

    def test_bound_web_journal_keeps_original_resource_identity_through_retirement(self):
        self._assert_bound_web_journal_identity(None)

    def test_generation_bound_web_journal_keeps_original_resource_identity(self):
        self._assert_bound_web_journal_identity("e"*32)

    def _assert_bound_web_journal_identity(self,socket_generation):
        import base64
        import hashlib
        from copy import deepcopy
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        prior=b"prior frontend"
        path.write_bytes(prior)
        review={"lease_id":"c"*32,"owner_id":"a"*32,"server_epoch":"epoch"}
        web={"schema_version":1,"plan_digest":"b"*64,"server_epoch":"epoch",
             "http_port":18480,"ipv6":False,"routes":[
                 {"publication_id":"pub","hostname":"portal.example.com","owner_id":"a"*32,
                  "proxy_name":"proxy","generation":1,"selector_digest":"d"*64,
                  "relay_port":18001,"lease_id":"c"*32,"public_scheme":"http",
                  "application":"http","tls_mode":None,"certificate":None,
                  "origin_tls_name":None,"origin_trust_sha256":None}]}
        if socket_generation is not None:
            web["socket_generation"]=socket_generation
        candidate=(tls._PRIVATE_WEB_FRONTEND_MARKER+tls._web_frontend_review_digest(web).encode()+b"\n"+
            tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest([review]).encode()+b"\ncandidate")
        directory=root/"web-sockets"
        material=root/"shared-web-test"
        socket_path=frp_frontend.native_ingress_socket_path(directory,web["routes"][0],
            socket_generation=socket_generation)
        resource=dict(schema_version=1,transaction_id="e"*32,plan_digest=web["plan_digest"],
            prior_sha256=hashlib.sha256(prior).hexdigest(),
            candidate_sha256=hashlib.sha256(candidate).hexdigest(),phase="STAGED",
            directory=str(directory),directory_identity=[1,2],material_dir=str(material),
            material_identity=[1,3],worker_uid=1000,files={},sockets={socket_path:[1,4]},pending=None)
        if socket_generation is not None:
            resource["socket_generation"]=socket_generation
        digest=tls._store_web_resource_record(root,resource,previous_digest=None)
        if socket_generation is not None:
            with self.assertRaisesRegex(ValueError,"generation cannot change"):
                tls._store_web_resource_record(root,{**resource,"transaction_id":"f"*32,
                    "socket_generation":"f"*32},previous_digest=digest)
        snapshot=tls._read_web_resource_record(root)
        journal=dict(schema_version=3,previous=base64.b64encode(prior).decode(),
            candidate=base64.b64encode(candidate).decode(),previous_sha256=resource["prior_sha256"],
            candidate_sha256=resource["candidate_sha256"],previous_reviews=[],current_reviews=[review],
            previous_web_review=None,current_web_review=web,retired_web_reviews=[],
            resource_record=snapshot,resource_phase="APPLYING",termination_identity=None)
        tls._store_private_relay_frontend_journal(root,journal)
        self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_record"],snapshot)
        if socket_generation is not None:
            wrong=deepcopy(journal)
            wrong["current_web_review"]["socket_generation"]="f"*32
            wrong_candidate=(tls._PRIVATE_WEB_FRONTEND_MARKER+
                tls._web_frontend_review_digest(wrong["current_web_review"]).encode()+b"\n"+
                tls._PRIVATE_RELAY_FRONTEND_MARKER+
                tls._relay_frontend_review_digest([review]).encode()+b"\ncandidate")
            wrong["candidate"]=base64.b64encode(wrong_candidate).decode()
            wrong["candidate_sha256"]=hashlib.sha256(wrong_candidate).hexdigest()
            # A wrong review cannot adopt the old ledger even if its
            # candidate hash and marker are internally consistent.
            tls._store_private_relay_frontend_journal(root,wrong)
            with self.assertRaises(ValueError):
                tls._read_private_relay_frontend_journal(root)
            tls._store_private_relay_frontend_journal(root,journal)
        # Both old APPLYING receipts and committed ACTIVE receipts remain
        # readable, and retirement retains the original resource identity.
        journal["resource_phase"]="ACTIVE"
        tls._store_private_relay_frontend_journal(root,journal)
        self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_phase"],"ACTIVE")
        # The retirement transaction has different config hashes, but the
        # original immutable resource snapshot is not rewritten.
        clean=b"canonical clean frontend"
        retirement=dict(journal,previous=journal["candidate"],previous_sha256=journal["candidate_sha256"],
            candidate=base64.b64encode(clean).decode(),candidate_sha256=hashlib.sha256(clean).hexdigest(),
            previous_reviews=[review],current_reviews=[],previous_web_review=web,current_web_review=None,
            retired_web_reviews=[web],resource_phase="RETIRING")
        tls._store_private_relay_frontend_journal(root,retirement)
        self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_record"],snapshot)
        tampered=deepcopy(retirement)
        tampered["resource_record"]["sockets"]={}
        tls._store_private_relay_frontend_journal(root,tampered)
        with self.assertRaises(ValueError):
            tls._read_private_relay_frontend_journal(root)
        tls._store_private_relay_frontend_journal(root,retirement)
        # Simulate the crash window after cleanup and resource record
        # clearance, but before journal clearance.
        tls._clear_web_resource_record(root,digest)
        self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_record"],snapshot)
        tls._store_private_relay_frontend_journal(root,journal)
        with self.assertRaisesRegex(ValueError,"resource binding mismatch"):
            tls._read_private_relay_frontend_journal(root)

    def test_private_relay_frontend_crash_journal_retains_uncertain_state(self):
        import hashlib
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        original=b"prior frontend"
        path.write_bytes(original)
        tls=drlink_mcp_tls
        review={"lease_id":"a"*32}
        with mock.patch.object(tls,"_render_current_frontend_config",return_value=("candidate frontend",443)), \
             mock.patch.object(tls,"_validate_frontend_candidate"):
            with self.assertRaisesRegex(tls.McpTlsError,"rollback unconfirmed"):
                tls.transition_private_relay_frontend(root,expected_sha256=hashlib.sha256(original).hexdigest(),
                    previous_reviews=[],current_reviews=[review],review_current=lambda:[review],
                    reload_exact=mock.Mock(),verify_exact=mock.Mock(side_effect=[True,False,False]))
        journal=tls._private_relay_frontend_journal_path(root)
        self.assertTrue(journal.exists())
        record=tls._read_private_relay_frontend_journal(root)
        self.assertEqual(record["previous"],original)
        path.write_bytes(record["candidate"])
        with self.assertRaisesRegex(tls.McpTlsError,"quarantine unconfirmed"):
            tls.recover_private_relay_frontend(root,quarantine=lambda:False,
                reload_exact=mock.Mock(),verify_exact=mock.Mock())
        self.assertEqual(path.read_bytes(),record["candidate"])
        reload=mock.Mock()
        with self.assertRaisesRegex(tls.McpTlsError,"generation unconfirmed"):
            tls.recover_private_relay_frontend(root,quarantine=lambda:True,
                reload_exact=reload,verify_exact=lambda _:False)
        self.assertTrue(journal.exists())
        result=tls.recover_private_relay_frontend(root,quarantine=lambda:True,
            reload_exact=reload,verify_exact=lambda _:True)
        self.assertIn(result["state"],("RESTORED_PRIOR","REMOVED_PRIVATE_ROUTES"))
        self.assertEqual(path.read_bytes(),original)
        self.assertFalse(journal.exists())

    def test_private_relay_recover_nonempty_mapping_requires_exact_review(self):
        import hashlib
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        review={"lease_id":"a"*32}
        digest=tls._relay_frontend_review_digest([review])
        old=tls._PRIVATE_RELAY_FRONTEND_MARKER+digest.encode()+b"\nprior relay frontend"
        path.write_bytes(old)
        args=dict(quarantine=lambda:True,reload_exact=mock.Mock(),verify_exact=lambda _:True)
        with self.assertRaisesRegex(tls.McpTlsError,"lacks exact durable review"):
            tls.recover_private_relay_frontend(root,**args)
        self.assertEqual(path.read_bytes(),old)
        with mock.patch.object(tls,"_render_current_frontend_config",return_value=("canonical empty",443)), \
             mock.patch.object(tls,"_validate_frontend_candidate"):
            result=tls.recover_private_relay_frontend(root,retained_reviews=lambda:[review],**args)
        self.assertEqual(result["state"],"REMOVED_PRIVATE_ROUTES")
        self.assertEqual(path.read_bytes(),b"canonical empty")
        self.assertFalse(tls._private_relay_frontend_journal_path(root).exists())

    @unittest.skipUnless(sys.platform=="linux","Linux durable web resource recovery")
    def test_unapplied_web_resource_recovery_retains_uncertain_creation(self):
        import hashlib
        import socket
        tls=drlink_mcp_tls
        if os.geteuid()==0:
            self.skipTest("requires unprivileged fixture worker")
        root=Path(self.tmp).resolve()
        directory=root/"web-sockets"
        material=root/"shared-web-fixture"
        directory.mkdir(mode=0o700)
        material.mkdir(mode=0o700)
        def identity(path):
            info=path.lstat()
            return [info.st_dev,info.st_ino]
        prior=b"prior frontend"
        path=Path(frp_frontend.native_ingress_socket_path(directory,{"publication_id":"pub"}))
        key=material/"fixture.key"
        key.write_bytes(b"fixture only")
        key.chmod(0o600)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            listener.listen(1)
            record=dict(schema_version=1,transaction_id="a"*32,plan_digest="b"*64,
                prior_sha256=hashlib.sha256(prior).hexdigest(),candidate_sha256=None,
                phase="STAGING",directory=str(directory),directory_identity=identity(directory),
                material_dir=str(material),material_identity=identity(material),
                worker_uid=os.geteuid(),files={str(key):identity(key)+[
                    hashlib.sha256(key.read_bytes()).hexdigest()]},
                sockets={str(path):identity(path)},pending=None)
            digest=tls._store_web_resource_record(root,record,previous_digest=None)
            retained=tls._read_web_resource_record(root)
            with self.assertRaisesRegex(ValueError,"kernel listener still live"):
                tls._recover_unapplied_web_resource_record(root,retained,prior)
        unknown=material/"unknown.key"
        unknown.write_bytes(b"not owned")
        record["pending"]={"kind":"file","path":str(unknown)}
        digest=tls._store_web_resource_record(root,record,previous_digest=digest)
        with self.assertRaisesRegex(ValueError,"unreceipted"):
            tls._recover_unapplied_web_resource_record(root,tls._read_web_resource_record(root),prior)
        self.assertTrue(path.exists())
        self.assertTrue(key.exists())
        self.assertEqual(unknown.read_bytes(),b"not owned")
        unknown.unlink()
        with self.assertRaisesRegex(ValueError,"not proven unpublished"):
            tls._recover_unapplied_web_resource_record(root,tls._read_web_resource_record(root),b"other config")
        tls._recover_unapplied_web_resource_record(root,tls._read_web_resource_record(root),prior)
        self.assertFalse(path.exists())
        self.assertFalse(material.exists())
        self.assertIsNone(tls._read_web_resource_record(root))

    @unittest.skipUnless(sys.platform=="linux","Linux Unix listener ownership contract")
    def test_web_resource_retirement_preserves_replaced_path(self):
        import socket
        from unittest import mock
        directory=Path(self.tmp)
        resources=frp_frontend.NativeWebIngressResources.__new__(frp_frontend.NativeWebIngressResources)
        resources._directory_current=mock.Mock(return_value=True)
        path=directory/"owned.sock"
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            listener.listen(1)
            info=path.lstat()
            resources.socket_paths={path:(info.st_dev,info.st_ino)}
            resources.listeners={"pub":listener}
            with self.assertRaisesRegex(ValueError,"teardown unconfirmed"):
                resources.remove_closed_listeners()
            listener.close()
            # Move the old inode aside to avoid immediate inode reuse.
            retained=directory/"retained.sock"
            path.rename(retained)
            path.write_text("independent replacement")
            with self.assertRaisesRegex(ValueError,"replaced"):
                resources.remove_closed_listeners()
            self.assertEqual(path.read_text(),"independent replacement")
            path.unlink()
            retained.rename(path)
            resources.remove_closed_listeners()
            self.assertFalse(path.exists())

    @unittest.skipUnless(sys.platform=="linux","Linux generation resource recovery")
    def test_generation_cleanup_preserves_other_owned_namespace(self):
        import socket
        root=Path(self.tmp).resolve()
        directory=root/"sockets"
        directory.mkdir(mode=0o700)
        material=root/"shared-web-old"
        material.mkdir(mode=0o700)
        generation="a"*32
        other="b"*32
        def path(g):
            return frp_frontend.native_ingress_socket_path(directory,{"publication_id":"pub"},
                socket_generation=g)
        def identity(p):
            info=Path(p).lstat()
            return [info.st_dev,info.st_ino]
        old,new=path(generation),path(other)
        old_tls=frp_frontend.native_web_tls_socket_path(directory,socket_generation=generation)
        new_tls=frp_frontend.native_web_tls_socket_path(directory,socket_generation=other)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as retired:
            retired.bind(old)
            retired.listen(1)
        record=dict(schema_version=1,transaction_id=generation,socket_generation=generation,
            plan_digest="d"*64,prior_sha256="e"*64,candidate_sha256="f"*64,phase="STAGED",
            directory=str(directory),directory_identity=identity(directory),
            material_dir=str(material),material_identity=identity(material),worker_uid=os.geteuid(),
            files={},sockets={old:identity(old)},pending=None)
        record["digest"]=frp_frontend._web_ingress_digest(record)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as replacement, \
                socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as replacement_tls:
            replacement.bind(new)
            replacement.listen(1)
            replacement_tls.bind(new_tls)
            replacement_tls.listen(1)
            before=identity(new),identity(new_tls)
            with self.assertRaisesRegex(ValueError,"references staged"):
                drlink_mcp_tls._remove_retired_web_resources(root,record,old_tls.encode())
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as unknown:
                unknown.bind(old_tls)
                unknown.listen(1)
                with self.assertRaisesRegex(ValueError,"unreceipted web termination"):
                    drlink_mcp_tls._remove_retired_web_resources(root,record,b"clean")
            Path(old_tls).unlink()  # isolated test fixture only
            drlink_mcp_tls._remove_retired_web_resources(root,record,(new+" "+new_tls).encode())
            self.assertFalse(Path(old).exists())
            self.assertFalse(material.exists())
            self.assertEqual((identity(new),identity(new_tls)),before)
            self.assertEqual(replacement.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN),1)

    @unittest.skipUnless(sys.platform=="linux","Linux durable generation ledger")
    def test_active_and_unpublished_candidate_have_independent_durable_ownership(self):
        import base64
        import hashlib
        import socket
        from copy import deepcopy
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        directory=root/"sockets"
        directory.mkdir(mode=0o700)
        path=root/"etc/drlink/frontend.conf"
        def sha(raw):
            return hashlib.sha256(raw).hexdigest()
        def identity(p):
            info=Path(p).lstat()
            return [info.st_dev,info.st_ino]
        prior=b"prior frontend"
        review={"lease_id":"c"*32,"owner_id":"a"*32,"server_epoch":"epoch"}
        web={"schema_version":1,"plan_digest":"b"*64,"server_epoch":"epoch",
             "http_port":18480,"ipv6":False,"socket_generation":"a"*32,"routes":[
                 {"publication_id":"pub","hostname":"portal.example.com","owner_id":"a"*32,
                  "proxy_name":"proxy","generation":1,"selector_digest":"d"*64,
                  "relay_port":18001,"lease_id":"c"*32,"public_scheme":"http",
                  "application":"http","tls_mode":None,"certificate":None,
                  "origin_tls_name":None,"origin_trust_sha256":None}]}
        active=(tls._PRIVATE_WEB_FRONTEND_MARKER+tls._web_frontend_review_digest(web).encode()+b"\n"+
                tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest([review]).encode()+b"\nactive")
        path.write_bytes(active)
        def resource(generation,base_bytes,candidate_bytes,listener):
            material=root/("shared-web-"+generation)
            material.mkdir(mode=0o700)
            listener_path=frp_frontend.native_ingress_socket_path(directory,{"publication_id":"pub"},
                socket_generation=generation)
            listener.bind(listener_path)
            listener.listen(1)
            return dict(schema_version=1,transaction_id=generation,socket_generation=generation,
                plan_digest=web["plan_digest"],prior_sha256=sha(base_bytes),
                candidate_sha256=sha(candidate_bytes),phase="STAGED",directory=str(directory),
                directory_identity=identity(directory),material_dir=str(material),
                material_identity=identity(material),worker_uid=os.geteuid(),
                files={},sockets={listener_path:identity(listener_path)},pending=None)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as old, \
                socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as new:
            first=resource("a"*32,prior,active,old)
            first_digest=tls._store_web_resource_record(root,first,previous_digest=None)
            snapshot=tls._read_web_resource_record(root)
            journal=dict(schema_version=3,previous=base64.b64encode(prior).decode(),
                candidate=base64.b64encode(active).decode(),previous_sha256=sha(prior),
                candidate_sha256=sha(active),previous_reviews=[],current_reviews=[review],
                previous_web_review=None,current_web_review=web,retired_web_reviews=[],
                resource_record=snapshot,resource_phase="ACTIVE",termination_identity=None)
            tls._store_private_relay_frontend_journal(root,journal)
            second=resource("b"*32,active,b"candidate",new)
            with self.assertRaises(ValueError):
                tls._store_web_resource_record(root,second,previous_digest=None)
            with self.assertRaises(ValueError):
                tls._store_web_resource_record(root,second,previous_digest=None,
                    predecessor_digest="f"*64)
            second_digest=tls._store_web_resource_record(root,second,previous_digest=None,
                predecessor_digest=first_digest)
            self.assertEqual(tls._read_web_resource_record(root,"a"*32),snapshot)
            retained=tls._read_web_resource_record(root,"b"*32)
            self.assertEqual(retained["digest"],second_digest)
            self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_record"],snapshot)
            with self.assertRaises(ValueError):
                tls._read_web_resource_record(root)
            with self.assertRaises(ValueError):
                tls._clear_web_resource_record(root,first_digest)
            with self.assertRaises(ValueError):
                tls._clear_web_resource_record(root,first_digest,generation_id="a"*32)
            with self.assertRaisesRegex(ValueError,"absence unconfirmed"):
                tls._clear_web_resource_record(root,second_digest,generation_id="b"*32)
            third=dict(second,transaction_id="d"*32,socket_generation="d"*32)
            with self.assertRaises(ValueError):
                tls._store_web_resource_record(root,third,previous_digest=None,
                    predecessor_digest=first_digest)
            with self.assertRaises(ValueError):
                tls._store_web_resource_record(root,dict(second,prior_sha256="f"*64),
                    previous_digest=second_digest)
            with self.assertRaisesRegex(ValueError,"kernel listener still live"):
                tls._discard_unpublished_web_candidate(root,retained,active)
            new.close()
            tls._discard_unpublished_web_candidate(root,retained,active)
            self.assertEqual(tls._read_web_resource_record(root),snapshot)
            self.assertEqual(tls._read_private_relay_frontend_journal(root)["resource_phase"],"ACTIVE")
            self.assertEqual(path.read_bytes(),active)
            self.assertFalse(Path(second["material_dir"]).exists())
            self.assertFalse(Path(next(iter(second["sockets"]))).exists())
            self.assertEqual(identity(next(iter(first["sockets"]))),next(iter(first["sockets"].values())))
            self.assertEqual(old.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN),1)

            # Exercise the existing resource owner, not just raw ledger CAS.
            predecessor=object.__new__(frp_frontend.NativeWebIngressResources)
            predecessor.root=root
            predecessor.directory=directory
            predecessor.uid=os.geteuid()
            predecessor.transferred=True
            predecessor.peer=mock.Mock()
            predecessor.peer.current.return_value=True
            predecessor.candidate_sha256=sha(active)
            predecessor.installed_generation=None
            predecessor.transaction_id="a"*32
            predecessor.record_digest=first_digest
            predecessor._record=mock.Mock(return_value={k:v for k,v in snapshot.items() if k!="digest"})
            workspace=root/"workspace"
            workspace.mkdir(mode=0o700)
            route=dict(id="pub",owner_id="a"*32,hostname="portal.example.com",
                proxy_name="proxy",generation=1,selector_digest="d"*64,
                state="REVIEWED_INTENT",blockers=[],application="http",
                public_scheme="http",tls_mode=None)
            plan=dict(schema_version=1,activation="NOT_ACTIVE",transport="LOOPBACK_QUALIFICATION_ONLY",
                server_epoch="epoch",topology={},routes=[route])
            plan["digest"]=frp_frontend._web_ingress_digest(plan)
            bindings={"pub":dict(owner_id="a"*32,generation=1,proxy_name="proxy",
                selector_digest="d"*64,address="127.0.0.1",port=18001)}
            with mock.patch.object(frp_frontend,"assert_pending_web_ingress_plan_current"):
                successor=frp_frontend.NativeWebIngressResources(self.plane,plan,
                    workspace=workspace,relay_bindings=bindings,directory=directory,
                    worker_uid=os.geteuid(),http_port=18480,prior_sha256=sha(active),
                    predecessor=predecessor)
                successor.provision(self.plane)
                generation=object.__new__(tls.NativeRelayFrontendGeneration)
                generation.base=root
                generation.path=path
                successor.prepare_peer(generation,sha(b"next candidate"))
                predecessor.assert_record_current()
                successor.assert_record_current()
                self.assertEqual(len(tls._read_web_resource_inventory(root)),2)
                successor.discard_unpublished_successor()
                predecessor.assert_record_current()
                self.assertEqual(tls._read_web_resource_record(root),snapshot)
                self.assertEqual(old.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN),1)
                self.assertFalse(successor.material_dir.exists())

                # Cold recovery must not reload or drop evidence while a
                # successor still has a live socket. Retry after exact
                # closure reduces it, then retires the predecessor normally.
                successor=frp_frontend.NativeWebIngressResources(self.plane,plan,
                    workspace=workspace,relay_bindings=bindings,directory=directory,
                    worker_uid=os.geteuid(),http_port=18480,prior_sha256=sha(active),
                    predecessor=predecessor)
                successor.provision(self.plane)
                successor.prepare_peer(generation,sha(b"replacement"))
                class RecoveryGeneration(tls.NativeRelayFrontendGeneration):
                    def reload_exact(self):
                        old.close()
                    def verify_exact(self,expected):
                        return sha(self.path.read_bytes())==expected["config_sha256"]
                recovery=object.__new__(RecoveryGeneration)
                recovery.base=root
                recovery.path=path
                quarantine=mock.Mock(return_value=True)
                args=dict(quarantine=quarantine,reload_exact=recovery.reload_exact,
                    verify_exact=recovery.verify_exact)
                pair=tls._read_web_resource_inventory(root)
                with self.assertRaisesRegex(ValueError,"kernel listener still live"):
                    tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(tls._read_web_resource_inventory(root),pair)
                self.assertEqual(path.read_bytes(),active)
                self.assertEqual(old.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN),1)
                successor.close_untransferred()
                result=tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(result["activation"],"NOT_ACTIVE")
                self.assertEqual(quarantine.call_count,2)
                self.assertEqual(path.read_bytes(),prior)
                self.assertEqual(tls._read_web_resource_inventory(root),{})
                self.assertIsNone(tls._read_private_relay_frontend_journal(root))
                self.assertFalse(successor.material_dir.exists())
                self.assertFalse(Path(first["material_dir"]).exists())

    @unittest.skipUnless(sys.platform=="linux","native applied pair recovery")
    def test_applied_web_pair_preserves_both_snapshots_through_interrupted_recovery(self):
        import base64
        import hashlib
        import socket
        from copy import deepcopy
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        directory=root/"sockets"
        directory.mkdir(mode=0o700)
        def sha(raw):
            return hashlib.sha256(raw).hexdigest()
        def encoded(raw):
            return base64.b64encode(raw).decode()
        def identity(p):
            info=Path(p).lstat()
            return [info.st_dev,info.st_ino]
        review={"lease_id":"c"*32,"owner_id":"a"*32,"server_epoch":"epoch"}
        control=tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest([review]).encode()+b"\n"
        prior=control+b"prior"
        web={"schema_version":1,"plan_digest":"b"*64,"server_epoch":"epoch",
             "http_port":18480,"ipv6":False,"socket_generation":"a"*32,"routes":[
                 {"publication_id":"pub","hostname":"portal.example.com","owner_id":"a"*32,
                  "proxy_name":"proxy","generation":1,"selector_digest":"d"*64,
                  "relay_port":18001,"lease_id":"c"*32,"public_scheme":"http",
                  "application":"http","tls_mode":None,"certificate":None,
                  "origin_tls_name":None,"origin_trust_sha256":None}]}
        next_web=dict(web,socket_generation="b"*32)
        def marked(w):
            return tls._PRIVATE_WEB_FRONTEND_MARKER+tls._web_frontend_review_digest(w).encode()+b"\n"+control
        active,candidate=marked(web),marked(next_web)
        def resource(w,previous,current,listener):
            generation=w["socket_generation"]
            material=root/("shared-web-"+generation)
            material.mkdir(mode=0o700)
            listener_path=frp_frontend.native_ingress_socket_path(directory,{"publication_id":"pub"},
                socket_generation=generation)
            listener.bind(listener_path)
            listener.listen(1)
            return dict(schema_version=1,transaction_id=generation,socket_generation=generation,
                plan_digest=w["plan_digest"],prior_sha256=sha(previous),
                candidate_sha256=sha(current),phase="STAGED",directory=str(directory),
                directory_identity=identity(directory),material_dir=str(material),
                material_identity=identity(material),worker_uid=os.geteuid(),
                files={},sockets={listener_path:identity(listener_path)},pending=None)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as old, \
                socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as new:
            path.write_bytes(active)
            first=resource(web,prior,active,old)
            first_digest=tls._store_web_resource_record(root,first,previous_digest=None)
            first=tls._read_web_resource_record(root)
            journal=dict(schema_version=3,previous=encoded(prior),candidate=encoded(active),
                previous_sha256=sha(prior),candidate_sha256=sha(active),
                previous_reviews=[review],current_reviews=[review],
                previous_web_review=None,current_web_review=web,retired_web_reviews=[],
                resource_record=first,resource_phase="ACTIVE",termination_identity=None)
            tls._store_private_relay_frontend_journal(root,journal)
            second=resource(next_web,active,candidate,new)
            tls._store_web_resource_record(root,second,previous_digest=None,predecessor_digest=first_digest)
            second=tls._read_web_resource_record(root,"b"*32)
            pair=tls._read_web_resource_inventory(root)
            applied=dict(schema_version=3,previous=encoded(active),candidate=encoded(candidate),
                previous_sha256=sha(active),candidate_sha256=sha(candidate),
                previous_reviews=[review],current_reviews=[review],
                previous_web_review=web,current_web_review=next_web,retired_web_reviews=[],
                resource_record=second,resource_phase="APPLYING",termination_identity=None,
                web_predecessor={"resource_record":first,"review":web,
                                 "termination_identity":None,"reaped":False})
            tls._store_private_relay_frontend_journal(root,applied)
            decoded=tls._read_private_relay_frontend_journal(root)
            self.assertEqual(tls._recovery_web_resource_pair(root,decoded,pair,active),(second,None))
            self.assertEqual(tls._recovery_web_resource_pair(root,decoded,pair,candidate),(second,None))
            with self.assertRaises(ValueError):
                tls._discard_unpublished_web_candidate(root,second,active)
            for observed in (active,candidate):
                retirement=tls._plan_installed_reboot_web_retirement(observed,b"clean",decoded,second)
                self.assertEqual(retirement["web_predecessor"],applied["web_predecessor"])
                self.assertEqual(retirement["resource_record"],second)
                self.assertEqual(retirement["retired_web_reviews"],tls._retired_web_reviews(web,next_web))
            altered=deepcopy(applied)
            altered["web_predecessor"]["reaped"]=True
            altered["resource_phase"]="ACTIVE"
            tls._store_private_relay_frontend_journal(root,altered)
            with self.assertRaisesRegex(ValueError,"binding mismatch"):
                tls._read_private_relay_frontend_journal(root)
            applied["resource_phase"]="ACTIVE"
            tls._store_private_relay_frontend_journal(root,applied)
            path.write_bytes(candidate)
            class RecoveryGeneration(tls.NativeRelayFrontendGeneration):
                def reload_exact(self):
                    self.reload_pending=True
                def _workers(self):
                    return {(42,"123")}
                def verify_exact(self,expected):
                    if sha(self.path.read_bytes())!=expected["config_sha256"]:
                        return False
                    self.reload_pending=False
                    self.verified_generation=(expected["config_sha256"],frozenset(self._workers()))
                    self.proofs.append(expected)
                    return True
            generation=object.__new__(RecoveryGeneration)
            generation.base=root
            generation.path=path
            generation._initialize_generation_state(mock.Mock(),1)
            generation.proofs=[]
            args=dict(quarantine=mock.Mock(return_value=True),reload_exact=generation.reload_exact,
                      verify_exact=generation.verify_exact)
            with mock.patch.object(tls,"_render_current_frontend_config",return_value=("clean",443)), \
                    mock.patch.object(tls,"_validate_frontend_candidate"):
                with self.assertRaisesRegex(ValueError,"kernel listener still live"):
                    tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(tls._read_web_resource_inventory(root),pair)
                self.assertEqual(path.read_bytes(),b"clean")
                retained=tls._read_private_relay_frontend_journal(root)
                self.assertEqual(retained["resource_phase"],"RETIRING")
                self.assertEqual(retained["web_predecessor"]["resource_record"],first)
                # Recover after only the successor's listener is gone.
                # The prior live listener still forbids ledger clearance.
                new.close()
                with self.assertRaisesRegex(ValueError,"kernel listener still live"):
                    tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(tls._read_web_resource_inventory(root),pair)
                self.assertFalse(Path(second["material_dir"]).exists())
                self.assertTrue(Path(first["material_dir"]).exists())
                old.close()
                # Interrupt after the atomic pair ledger CAS; journal
                # alone remains sufficient to retry exact retirement.
                with mock.patch.object(tls,"_clear_private_relay_frontend_journal",
                                       side_effect=SystemExit(137)):
                    with self.assertRaises(SystemExit):
                        tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(tls._read_web_resource_inventory(root),{})
                self.assertIsNotNone(tls._read_private_relay_frontend_journal(root))
                result=tls.recover_private_relay_frontend(root,**args)
            self.assertEqual(result["activation"],"NOT_ACTIVE")
            self.assertIsNone(tls._read_private_relay_frontend_journal(root))
            self.assertEqual(tls._read_web_resource_inventory(root),{})
            self.assertFalse(Path(first["material_dir"]).exists())
            self.assertFalse(Path(second["material_dir"]).exists())
            self.assertEqual(generation.proofs[-1]["retired_web_reviews"],tls._retired_web_reviews(web,next_web))

    @unittest.skipUnless(sys.platform=="linux","native retained generation chain")
    def test_retained_web_generation_chain_recovers_all_four_snapshots(self):
        import base64
        import hashlib
        import socket
        from contextlib import ExitStack
        from copy import deepcopy
        tls=drlink_mcp_tls
        root=Path(self.tmp).resolve()
        path=root/"etc/drlink/frontend.conf"
        directory=root/"sockets"
        directory.mkdir(mode=0o700)
        def sha(raw):
            return hashlib.sha256(raw).hexdigest()
        def encoded(raw):
            return base64.b64encode(raw).decode()
        def identity(p):
            info=Path(p).lstat()
            return [info.st_dev,info.st_ino]
        def seal(record):
            record.pop("digest",None)
            record["digest"]=frp_frontend._web_ingress_digest(record)
            return record
        review={"lease_id":"c"*32,"owner_id":"a"*32,"server_epoch":"epoch"}
        control=tls._PRIVATE_RELAY_FRONTEND_MARKER+tls._relay_frontend_review_digest([review]).encode()+b"\n"
        web={"schema_version":1,"plan_digest":"b"*64,"server_epoch":"epoch",
             "http_port":18480,"ipv6":False,"routes":[
                 {"publication_id":"pub","hostname":"portal.example.com","owner_id":"a"*32,
                  "proxy_name":"proxy","generation":1,"selector_digest":"d"*64,
                  "relay_port":18001,"lease_id":"c"*32,"public_scheme":"http",
                  "application":"http","tls_mode":None,"certificate":None,
                  "origin_tls_name":None,"origin_trust_sha256":None}]}
        webs=[dict(web,socket_generation=c*32) for c in "abcd"]
        raw=[control+b"prior"]+[tls._PRIVATE_WEB_FRONTEND_MARKER+
             tls._web_frontend_review_digest(w).encode()+b"\n"+control for w in webs]
        boot=tls._native_boot_id()
        def worker(i):
            return dict(boot_id=boot,prior_sha256=sha(raw[i]),
                candidate_sha256=sha(raw[i+1]),workers=[[100+i,str(i+1)]],
                started_ns=(i+1)*10**9,deadline_ns=(i+61)*10**9)
        with ExitStack() as stack:
            listeners=[]
            records=[]
            for i,w in enumerate(webs):
                gid=w["socket_generation"]
                material=root/("shared-web-"+gid)
                material.mkdir(mode=0o700)
                listener_path=frp_frontend.native_ingress_socket_path(directory,
                    {"publication_id":"pub"},socket_generation=gid)
                listener=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_STREAM))
                listener.bind(listener_path)
                listener.listen(1)
                listeners.append(listener)
                records.append(seal(dict(schema_version=1,transaction_id=gid,socket_generation=gid,
                    plan_digest=w["plan_digest"],prior_sha256=sha(raw[i]),
                    candidate_sha256=sha(raw[i+1]),phase="STAGED",directory=str(directory),
                    directory_identity=identity(directory),material_dir=str(material),
                    material_identity=identity(material),worker_uid=os.geteuid(),
                    files={},sockets={listener_path:identity(listener_path)},pending=None)))
            inventory={r["transaction_id"]:r for r in records}
            tls._write_web_resource_inventory(root,inventory)
            self.assertEqual(tls._read_web_resource_inventory(root),inventory)
            # A non-branching, contiguous chain only. Re-seal bad records
            # so failure exercises the structural validator, not digest check.
            for prior_hash in (records[0]["candidate_sha256"],"f"*64,records[3]["candidate_sha256"]):
                invalid=deepcopy(inventory)
                invalid[records[2]["transaction_id"]]["prior_sha256"]=prior_hash
                seal(invalid[records[2]["transaction_id"]])
                with self.assertRaisesRegex(ValueError,"predecessor binding"):
                    tls._validate_web_resource_inventory(root,invalid)
            invalid=deepcopy(inventory)
            invalid[records[3]["transaction_id"]]["worker_uid"]+=1
            seal(invalid[records[3]["transaction_id"]])
            with self.assertRaisesRegex(ValueError,"same source topology"):
                tls._validate_web_resource_inventory(root,invalid)
            with self.assertRaisesRegex(ValueError,"inventory size"):
                tls._validate_web_resource_inventory(root,{**inventory,"extra":records[0]})
            def snapshot(i):
                return dict(resource_record=records[i],review=webs[i],termination_identity=None,reaped=False,scheduler_drained=True)
            journal=dict(schema_version=3,previous=encoded(raw[3]),candidate=encoded(raw[4]),
                previous_sha256=sha(raw[3]),candidate_sha256=sha(raw[4]),
                previous_reviews=[review],current_reviews=[review],previous_web_review=webs[2],
                current_web_review=webs[3],retired_web_reviews=[],resource_record=records[3],
                resource_phase="ACTIVE",termination_identity=None,
                web_predecessor=snapshot(2),worker_predecessor=worker(3),
                retained_predecessors=[dict(worker=worker(0),web=None),
                    dict(worker=worker(1),web=snapshot(0)),dict(worker=worker(2),web=snapshot(1))])
            path.write_bytes(raw[4])
            tls._store_private_relay_frontend_journal(root,journal)
            decoded=tls._read_private_relay_frontend_journal(root)
            self.assertEqual(tls._recovery_web_resource_pair(root,decoded,inventory,raw[4]),(records[3],None))
            self.assertEqual(tls._recovery_web_resource_pair(root,decoded,inventory,raw[3]),(records[3],None))
            for mutation in ("pid","boot","hash","resource","order","reaped"):
                altered=deepcopy(journal)
                item=altered["retained_predecessors"][1]
                if mutation=="pid":
                    item["worker"]["workers"]=worker(3)["workers"]
                elif mutation=="boot":
                    item["worker"]["boot_id"]="11111111-1111-1111-1111-111111111111"
                elif mutation=="hash":
                    item["worker"]["candidate_sha256"]="f"*64
                elif mutation=="resource":
                    item["web"]=snapshot(1)
                elif mutation=="order":
                    altered["retained_predecessors"].reverse()
                else:
                    item["web"]["reaped"]=True
                tls._store_private_relay_frontend_journal(root,altered)
                with self.assertRaises(ValueError):
                    tls._read_private_relay_frontend_journal(root)
            tls._store_private_relay_frontend_journal(root,journal)
            decoded=tls._read_private_relay_frontend_journal(root)
            retirement=tls._plan_installed_reboot_web_retirement(raw[4],b"clean",decoded,records[3])
            self.assertEqual(retirement["retained_predecessors"],journal["retained_predecessors"])
            self.assertEqual(retirement["retired_web_reviews"],tls._retired_web_reviews(*webs))
            with self.assertRaisesRegex(ValueError,"references Web predecessor"):
                tls._plan_installed_reboot_web_retirement(raw[4],
                    records[0]["material_dir"].encode(),decoded,records[3])
            class RecoveryGeneration(tls.NativeRelayFrontendGeneration):
                def reload_exact(self):
                    self.reload_pending=True
                def _workers(self):
                    return {(42,"123")}
                def verify_exact(self,expected):
                    if sha(self.path.read_bytes())!=expected["config_sha256"]:
                        return False
                    self.reload_pending=False
                    self.verified_generation=(expected["config_sha256"],frozenset(self._workers()))
                    self.proofs.append(expected)
                    return True
            generation=object.__new__(RecoveryGeneration)
            generation.base=root
            generation.path=path
            generation._initialize_generation_state(mock.Mock(),1)
            generation.proofs=[]
            args=dict(quarantine=mock.Mock(return_value=True),reload_exact=generation.reload_exact,
                      verify_exact=generation.verify_exact)
            with mock.patch.object(tls,"_render_current_frontend_config",return_value=("clean",443)), \
                    mock.patch.object(tls,"_validate_frontend_candidate"):
                with self.assertRaisesRegex(ValueError,"kernel listener still live"):
                    tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(tls._read_web_resource_inventory(root),inventory)
                self.assertEqual(path.read_bytes(),b"clean")
                retained=tls._read_private_relay_frontend_journal(root)
                self.assertEqual(retained["retained_predecessors"],journal["retained_predecessors"])
                self.assertEqual(retained["retired_web_reviews"],tls._retired_web_reviews(*webs))
                for listener in listeners[1:]:
                    listener.close()
                with self.assertRaisesRegex(ValueError,"kernel listener still live"):
                    tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(tls._read_web_resource_inventory(root),inventory)
                listeners[0].close()
                with mock.patch.object(tls,"_clear_private_relay_frontend_journal",
                                       side_effect=SystemExit(137)):
                    with self.assertRaises(SystemExit):
                        tls.recover_private_relay_frontend(root,**args)
                self.assertEqual(tls._read_web_resource_inventory(root),{})
                self.assertIsNotNone(tls._read_private_relay_frontend_journal(root))
                tls.recover_private_relay_frontend(root,**args)
            self.assertIsNone(tls._read_private_relay_frontend_journal(root))
            self.assertEqual(tls._read_web_resource_inventory(root),{})
            self.assertTrue(all(tls._web_resource_paths_absent(r) for r in records))
            self.assertEqual(generation.proofs[-1]["retired_web_reviews"],tls._retired_web_reviews(*webs))

    @unittest.skipUnless(sys.platform=="linux","Linux generation socket namespace")
    def test_same_publication_can_own_distinct_generation_socket_paths(self):
        import socket
        from contextlib import ExitStack
        directory=Path(self.tmp)
        route={"publication_id":"pub"}
        generations=[None,"a"*32,"b"*32]
        paths=[frp_frontend.native_ingress_socket_path(directory,route,socket_generation=g)
               for g in generations]
        tls_paths=[frp_frontend.native_web_tls_socket_path(directory,socket_generation=g)
                   for g in generations]
        self.assertEqual(len(set(paths+tls_paths)),6)
        with ExitStack() as stack:
            for path in paths+tls_paths:
                listener=stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_STREAM))
                listener.bind(path)
                listener.listen(1)
                self.assertEqual(listener.getsockname(),path)
            self.assertTrue(all(Path(path).exists() for path in paths+tls_paths))
        for invalid in ("../bad","a"*31,"A"*32,True):
            with self.assertRaises(ValueError):
                frp_frontend.native_ingress_socket_path(directory,route,socket_generation=invalid)
            with self.assertRaises(ValueError):
                frp_frontend.native_web_tls_socket_path(directory,socket_generation=invalid)

    @unittest.skipUnless(sys.platform=="linux","Linux Unix listener identity contract")
    def test_native_ingress_listener_rejects_path_replacement_and_wrong_route(self):
        import socket
        peer=frp_frontend.NativeWebIngressFrontendPeer.__new__(frp_frontend.NativeWebIngressFrontendPeer)
        peer.uid=os.geteuid()
        directory=Path(self.tmp)
        route={"publication_id":"publication-a","owner_id":"owner-a","proxy_name":"proxy-a",
               "generation":1,"selector_digest":"digest-a","relay_port":16001,"server_epoch":"epoch-a"}
        path=frp_frontend.native_ingress_socket_path(directory,route)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as original:
            original.bind(path)
            original.listen(1)
            identity=peer._listener_identity(original,path)
            peer.listeners={route["publication_id"]:(original,path,identity)}
            peer.routes={route["publication_id"]:("owner-a","proxy-a",1,"digest-a",16001,"epoch-a")}
            self.assertTrue(peer._route_listener_current(route,original))
            self.assertFalse(peer._route_listener_current(dict(route,generation=2),original))
            self.assertFalse(peer._route_listener_current(dict(route,owner_id="owner-b"),original))
            os.unlink(path)
            self.assertFalse(peer._route_listener_current(route,original))
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as replacement:
                replacement.bind(path)
                replacement.listen(1)
                self.assertFalse(peer._route_listener_current(route,original))
                self.assertFalse(peer._route_listener_current(route,replacement))
            os.unlink(path)

    def test_native_frontend_source_frames_preserve_application_payload(self):
        from unittest import mock
        import socket
        frame=b"PROXY TCP6 2001:db8::1 2001:db8::2 49300 443\r\n"
        connection=mock.Mock()
        connection.gettimeout.return_value=None
        connection.recv.side_effect=[bytes([b]) for b in frame]
        self.assertEqual(frp_frontend._read_native_ingress_source(connection,"TLS_PASSTHROUGH"),
                         "2001:db8::1")
        self.assertEqual(connection.recv.call_count,len(frame))
        connection.reset_mock()
        connection.recv.side_effect=None
        connection.recv.return_value=b"GET / HTTP/1.1\r\nHost: origin.test\r\nX-Real-IP: 192.0.2.1\r\n\r\n"
        self.assertEqual(frp_frontend._read_native_ingress_source(connection,"HTTP"),"192.0.2.1")
        connection.recv.assert_called_once_with(16385,socket.MSG_PEEK)
        for headers in (b"X-Real-IP: 127.0.0.1",b"X-Real-IP: 192.0.2.1\r\nX-Real-IP: 192.0.2.2",
                        b"X-Forwarded-For: 192.0.2.1"):
            connection.recv.return_value=b"GET / HTTP/1.1\r\n"+headers+b"\r\n\r\n"
            with self.assertRaises(ValueError):
                frp_frontend._read_native_ingress_source(connection,"HTTP")

    def test_isolated_native_source_observation_reuses_backend_trust_rule(self):
        from email.message import Message
        observer=drlink_mcp_tls.NativeManagementSourceObserver(self.tmp)
        headers=Message()
        headers["X-DRLink-Native-Probe"]="a"*32
        headers["X-Forwarded-For"]="192.0.2.77, 10.254.0.1"
        headers["X-Real-IP"]="192.0.2.77"
        observer.arm("a"*32,"/healthz")
        observer.observe("127.0.0.1",headers,"/healthz")
        self.assertEqual(observer("a"*32,"/healthz"),"10.254.0.1")
        self.assertIsNone(observer("a"*32,"/healthz"))
        observer.arm("a"*32,"/healthz")
        observer.observe("127.0.0.1",headers,"/healthz")
        observer.observe("127.0.0.1",headers,"/healthz")
        self.assertIsNone(observer("a"*32,"/healthz"))
        observer.arm("a"*32,"/healthz")
        observer.observe("10.254.0.2",headers,"/healthz")
        self.assertEqual(observer("a"*32,"/healthz"),"10.254.0.2")

    def test_native_mcp_observer_requires_agreement_and_private_arming(self):
        import drlink_mcp_control as control
        observer=drlink_mcp_tls.NativeManagementSourceObserver(self.tmp)
        bridge=mock.Mock()
        bridge.oauth_metadata.return_value={"resource":"https://mcp.example.test/mcp"}
        bridge.as_metadata.return_value={}
        bridge.canonical_public_base.return_value="https://mcp.example.test"
        nonce="a"*32
        path="/.well-known/oauth-protected-resource/mcp"
        arm={"op":"native_source_arm","nonce":nonce,"path":path}
        read={**arm,"op":"native_source_read"}
        probe={"nonce":nonce,"path":path,"peer":"127.0.0.1",
               "forwarded_headers":{"X-Forwarded-For":"10.254.0.1"},
               "native_source":"10.254.0.1"}
        metadata={"op":"oauth_metadata","native_source_probe":probe}
        dispatch=lambda request:control._dispatch(bridge,request,native_source_observer=observer)
        self.assertFalse(control._dispatch(bridge,arm)["ok"])
        self.assertTrue(dispatch(arm)["ok"])
        reply=dispatch({"op":"oauth_metadata","native_source_probe":{**probe,"native_source":"10.254.0.2"}})
        self.assertNotIn("native_source_probe",reply)
        self.assertIsNone(dispatch(read)["source"])
        self.assertTrue(dispatch(arm)["ok"])
        self.assertEqual(dispatch(metadata),control._dispatch(bridge,{"op":"oauth_metadata"}))
        self.assertEqual(dispatch(read)["source"],"10.254.0.1")
        self.assertIsNone(dispatch(read)["source"])
        self.assertTrue(dispatch(arm)["ok"])
        dispatch(metadata)
        dispatch(metadata)
        self.assertIsNone(dispatch(read)["source"])

    def test_installed_source_observation_requires_explicit_canonical_service(self):
        tls=drlink_mcp_tls
        with mock.patch.object(tls.os,'geteuid',return_value=0), \
                mock.patch.object(tls,'installed_native_source_peer_current',
                    side_effect=lambda pid,unit: unit=='drlink-allocator.service'):
            with self.assertRaises(ValueError):
                tls.NativeManagementSourceObserver('/')
            with self.assertRaises(ValueError):
                tls.NativeManagementSourceObserver('/',installed_service='drlink-mcp-bridge.service')
            observer=tls.NativeManagementSourceObserver('/',installed_service='drlink-allocator.service')
            observer.arm('a'*32,'/healthz')
            with self.assertRaises(ValueError):
                observer.arm('b'*32,'/.well-known/oauth-protected-resource/mcp')
            with self.assertRaises(ValueError):
                tls.NativeManagementSourceObserver(self.tmp,installed_service='drlink-allocator.service')

    def test_installed_mcp_observation_uses_distinct_service_peers(self):
        import drlink_mcp_control as control
        tls=drlink_mcp_tls
        with mock.patch.object(tls,'_require_installed_source_service'):
            observer=tls.NativeManagementSourceObserver('/',installed_service='drlink-mcp-bridge.service')
        bridge=mock.Mock()
        bridge.oauth_metadata.return_value={'resource':'https://mcp.example.test/mcp'}
        bridge.as_metadata.return_value={}
        bridge.canonical_public_base.return_value='https://mcp.example.test'
        path='/.well-known/oauth-protected-resource/mcp'
        arm={'op':'native_source_arm','nonce':'a'*32,'path':path}
        read={**arm,'op':'native_source_read'}
        probe={'op':'oauth_metadata','native_source_probe':{
            'nonce':'a'*32,'path':path,'peer':'127.0.0.1',
            'forwarded_headers':{'X-Forwarded-For':'10.254.0.1'},
            'native_source':'10.254.0.1'}}
        expected_units={101:'drlink-allocator.service',102:'drlink-mcp-bridge.service'}
        def dispatch(pid,request):
            selected=control._source_observer_for_peer(observer,pid,request)
            return control._dispatch(bridge,request,native_source_observer=selected)
        with mock.patch.object(tls,'installed_native_source_peer_current',
                side_effect=lambda pid,unit:expected_units.get(pid)==unit):
            self.assertFalse(dispatch(102,arm)['ok'])
            self.assertFalse(dispatch(999,arm)['ok'])
            self.assertTrue(dispatch(101,arm)['ok'])
            ordinary=control._dispatch(bridge,{'op':'oauth_metadata'})
            self.assertEqual(dispatch(999,probe),ordinary)
            self.assertIsNone(dispatch(101,read)['source'])
            self.assertTrue(dispatch(101,arm)['ok'])
            self.assertEqual(dispatch(102,probe),ordinary)
            self.assertFalse(dispatch(102,read)['ok'])
            self.assertEqual(dispatch(101,read)['source'],'10.254.0.1')
            self.assertIsNone(dispatch(101,read)['source'])

    def test_installed_mcp_client_requires_canonical_private_socket(self):
        tls=drlink_mcp_tls
        with mock.patch.object(tls,'_require_installed_source_service'):
            with self.assertRaises(ValueError):
                tls.NativeMcpSourceObserverClient('/',tls._INSTALLED_MCP_CONTROL_SOCKET)
            with self.assertRaisesRegex(ValueError,'canonical socket'):
                tls.NativeMcpSourceObserverClient('/','/tmp/foreign.sock',installed=True)
            with self.assertRaises(ValueError):
                tls.NativeMcpSourceObserverClient(self.tmp,Path(self.tmp)/'mcp.sock',installed=True)
        # Do not assume any installed socket exists on the development host.
        with mock.patch.object(tls,'_require_installed_source_service'), \
                mock.patch.object(tls,'_installed_mcp_control_parent') as parent, \
                mock.patch.object(tls.NativeMcpSourceObserverClient,'_socket_identity',return_value=(1,2)):
            client=tls.NativeMcpSourceObserverClient('/',tls._INSTALLED_MCP_CONTROL_SOCKET,installed=True)
            self.assertEqual(client.identity,(1,2))
            parent.assert_called_once_with(tls._INSTALLED_MCP_CONTROL_SOCKET)

    def test_native_web_probe_requires_exact_payload_and_source(self):
        import socket
        from contextlib import closing
        tls=drlink_mcp_tls
        probe=object.__new__(tls.NativeWebRouteProof)
        probe.source="10.254.0.1"
        probe.port=443
        route={"hostname":"portal.example.test","tls_mode":"passthrough","public_scheme":"https"}
        expected={"web_review":{"http_port":18480}}
        hello=probe._hello(route["hostname"])
        self.assertTrue(hello)
        for source,payload,accepted in ((probe.source,hello,True),
                ("10.254.0.2",hello,False),(probe.source,b"x"*len(hello),False)):
            client,remote=socket.socketpair()
            ingress,writer=socket.socketpair()
            with closing(client),closing(remote),closing(ingress),closing(writer):
                writer.sendall(("PROXY TCP4 "+source+" 127.0.0.1 49200 443\r\n").encode()+payload)
                with mock.patch.object(probe,"_hello",return_value=hello), \
                     mock.patch.object(probe,"_open",return_value=client), \
                     mock.patch.object(probe,"_accept",return_value=ingress):
                    self.assertEqual(probe._positive(route,expected,set()),accepted)
                remote.settimeout(2)
                self.assertEqual(tls.NativeWebRouteProof._read_exact(remote,len(hello)),hello)
                # The probe only sent its ClientHello; no application origin
                # response or policy decision is fabricated.

    def test_frontend_retirement_retries_exact_final_verification_without_recovery_replay(self):
        import hashlib
        import runpy
        import threading
        from types import SimpleNamespace
        plugin=runpy.run_path(str(ROOT/"server/frp-access-plugin.py"))
        owner=object.__new__(plugin["SharedRelayFrontendOwner"])
        root=Path(self.tmp)
        path=root/"etc/drlink/frontend.conf"
        clean=b"stream { }\n"
        digest=hashlib.sha256(clean).hexdigest()
        path.write_bytes(b"old frontend\n")
        scheduler=mock.Mock()
        scheduler.reaped.return_value=True
        scheduler.paths_absent.return_value=True
        predecessor=mock.Mock()
        predecessor.reaped.return_value=True
        predecessor.paths_absent.return_value=True
        resources=mock.Mock(transferred=True)
        stage={"resources":resources}
        owner._web_stage=stage
        owner._web_successor=None
        owner._web_predecessor={"previous":True}
        owner._retained_web_stages=[]
        owner.blocked=False
        owner.sha256="0"*64
        owner.reviews=[{"lease_id":"retiring-lease"}]
        owner.generation=mock.Mock(base=root,path=path)
        owner.generation.verify_exact.return_value=False
        supervisor=SimpleNamespace(_lock=threading.RLock(),_ingress=scheduler,
            _draining_ingress=predecessor,_web_resources=resources,_plane=self.plane,
            _allocator=mock.Mock(),_lanes={},stop=mock.Mock())
        owner.supervisor=supervisor
        result={"state":"RECOVERED","config_sha256":digest,"activation":"NOT_ACTIVE"}
        def native_retired(*args,**kwargs):
            path.write_bytes(clean)
            return result
        tls=drlink_mcp_tls
        with mock.patch.object(tls,"recover_private_relay_frontend",side_effect=native_retired) as retire:
            with self.assertRaisesRegex(ValueError,"generation verification failed"):
                owner.retire_web_generation()
            self.assertIs(owner._web_stage,stage)
            self.assertIs(supervisor._ingress,scheduler)
            self.assertIs(supervisor._draining_ingress,predecessor)
            self.assertTrue(owner.blocked)
            self.assertEqual(owner.sha256,"0"*64)
            path.write_bytes(b"foreign frontend\n")
            with self.assertRaisesRegex(ValueError,"retirement remains unconfirmed"):
                owner.reconcile_lifecycle()
            path.write_bytes(clean)
            predecessor.paths_absent.return_value=False
            with self.assertRaisesRegex(ValueError,"retirement remains unconfirmed"):
                owner.reconcile_lifecycle()
            predecessor.paths_absent.return_value=True
            # A native check that observes a concurrent write cannot publish a receipt.
            def unstable(expected):
                path.write_bytes(b"changed during proof\n")
                return True
            owner.generation.verify_exact.side_effect=unstable
            with self.assertRaisesRegex(ValueError,"retirement remains unconfirmed"):
                owner.reconcile_lifecycle()
            self.assertIs(owner._web_stage,stage)
            path.write_bytes(clean)
            owner.generation.verify_exact.side_effect=None
            owner.generation.verify_exact.return_value=True
            self.assertEqual(owner.reconcile_lifecycle(),result)
            retire.assert_called_once()
        self.assertEqual(owner.generation.verify_exact.call_args.args[0],
                         tls._expected_relay_generation(clean,[]))
        self.assertEqual(owner.sha256,digest)
        self.assertFalse(owner.blocked)
        self.assertIsNone(owner._web_stage)
        self.assertIsNone(supervisor._ingress)
        self.assertIsNone(supervisor._draining_ingress)
        self.assertIsNone(supervisor._web_resources)
        self.assertIsNone(owner._pending_web_retirement_verification)
        supervisor.stop.assert_not_called()

    def test_ingress_scheduler_startup_fences_partial_listener_registration(self):
        import runpy
        import selectors
        import socket
        import threading
        from types import SimpleNamespace
        plugin=runpy.run_path(str(ROOT/"server/frp-access-plugin.py"))
        scheduler_class=plugin["SharedRelayIngressScheduler"]
        real_selector=selectors.DefaultSelector
        for mode in ("DIRECT","SHARED"):
            with self.subTest(mode=mode):
                supervisor=object.__new__(plugin["PrivateWebRelaySupervisor"])
                supervisor._plane=self.plane
                supervisor._lock=threading.RLock()
                supervisor._ingress=None
                supervisor._direct_ingress={}
                supervisor._web_resources=None
                supervisor._lanes={}
                supervisor._authority_current=lambda lane:True
                listeners=[]
                paths=[]
                routes={}
                shared={}
                for n in range(2):
                    rid="pub-%d"%n
                    lease_id="lease-%d"%n
                    proxy="route-%d"%n
                    route={"proxy_name":proxy,"publication_id":rid,"generation":1}
                    listener=socket.socket(socket.AF_INET if mode=="DIRECT" else socket.AF_UNIX,socket.SOCK_STREAM)
                    listeners.append(listener)
                    self.addCleanup(listener.close)
                    if mode=="DIRECT":
                        listener.bind(("127.0.0.1",0))
                        listener.listen(1)
                        # The isolated fixture alone uses loopback; no production selector changes.
                        with mock.patch.object(frp_frontend,"validate_isolated_web_destinations"):
                            owner=frp_frontend.NativeDirectIngressListener(listener,route)
                        supervisor._direct_ingress[(lease_id,proxy)]=owner
                        supervisor._lanes[lease_id]={"lease":{"scope":{"routes":{proxy:route}},
                            "direct_ingress":{proxy:{"port":owner.endpoint[1],
                                                    "device":owner.identity[0],"inode":owner.identity[1]}}}}
                    else:
                        path=Path(self.tmp)/("scheduler-"+rid+".sock")
                        listener.bind(str(path))
                        listener.listen(1)
                        paths.append(path)
                        self.addCleanup(path.unlink,missing_ok=True)
                        shared[rid]=(listener,path,None)
                        routes[rid]={"lease_id":lease_id,"route":route,"mode":"HTTP"}
                if mode=="SHARED":
                    peer=object.__new__(frp_frontend.NativeWebIngressFrontendPeer)
                    peer.generation=SimpleNamespace(base=Path(self.tmp))
                    peer.listeners=shared
                    peer.current=lambda:True
                    peer._route_listener_current=lambda route,listener:True
                    scheduler=scheduler_class(supervisor,peer,routes)
                    supervisor._ingress=scheduler
                    launch=scheduler.start
                else:
                    launch=supervisor.start_direct_ingress
                real=real_selector()
                registrations=[]
                def register(*args):
                    registrations.append(args)
                    if len(registrations)==2:
                        raise OSError("fixture second descriptor rejected")
                    return real.register(*args)
                with mock.patch.object(real,"register",side_effect=register), \
                        mock.patch.object(selectors,"DefaultSelector",return_value=real), \
                        mock.patch("threading.Thread.start") as thread_start:
                    with self.assertRaisesRegex(OSError,"second descriptor rejected"):
                        launch()
                    thread_start.assert_not_called()
                failed=supervisor._ingress
                self.assertEqual(len(registrations),2)
                self.assertTrue(failed.reaped())
                self.assertFalse(failed.current())
                self.assertEqual(real.get_map(),None)
                self.assertTrue(all(listener.fileno()==-1 for listener in listeners))
                self.assertFalse(failed.lease_admission_current("lease-0"))
                if mode=="DIRECT":
                    with mock.patch.object(frp_frontend.NativeDirectIngressListener,"absent",return_value=False):
                        with self.assertRaisesRegex(ValueError,"retirement unconfirmed"):
                            supervisor.reap_direct_ingress()
                    self.assertTrue(supervisor.reap_direct_ingress())
                    self.assertIn("lease-0",supervisor._lanes)  # no durable release
                else:
                    self.assertTrue(all(path.exists() for path in paths))
                    self.assertFalse(failed.paths_absent())

    def test_direct_fixture_listener_receipt_fences_replacement_and_route(self):
        import socket
        route={"proxy_name":"proxy","publication_id":"pub","generation":1}
        listener=mock.Mock()
        listener.family=socket.AF_INET
        listener.getsockname.return_value=("10.254.0.2",18481)
        listener.getsockopt.return_value=0
        listener.gettimeout.return_value=0.0
        with mock.patch.object(frp_frontend.NativeDirectIngressListener,
                               "_identity",return_value=(1,2)) as identity:
            owner=frp_frontend.NativeDirectIngressListener(listener,route)
            self.assertTrue(owner.current(route))
            self.assertFalse(owner.current(dict(route,generation=2)))
            identity.return_value=(1,3)
            self.assertFalse(owner.current(route))
            identity.return_value=(1,2)
            listener.getsockname.return_value=("10.254.0.3",18481)
            self.assertFalse(owner.current(route))
            listener.getsockname.return_value=owner.endpoint
            owner.retire()
            self.assertFalse(owner.current(route))
            listener.close.assert_called_once()
            listener.fileno.return_value=-1
            import io
            with mock.patch("builtins.open",side_effect=lambda *a,**k:io.StringIO(
                    "header\n 0: 0200FE0A:4831 00000000:0000 0A 0:0 0:0 0 0 0 2\n")):
                self.assertFalse(owner.absent())
            with mock.patch("builtins.open",side_effect=lambda *a,**k:io.StringIO("header\n")):
                self.assertTrue(owner.absent())

    def test_explicit_web_destinations_are_private_and_family_bound(self):
        validate=frp_frontend.validate_isolated_web_destinations
        self.assertEqual(validate({"ipv4":"10.1.2.3","ipv6":"FD00:0::2"},True),
                         {"ipv4":"10.1.2.3","ipv6":"fd00::2"})
        for value,ipv6 in (({"ipv4":"0.0.0.0"},True),({"ipv4":"127.0.0.1"},True),
                           ({"ipv4":"8.8.8.8"},True),({"ipv6":"::"},True),
                           ({"ipv6":"fd00::2"},False),({"ipv6":"fd00::2%eth0"},True)):
            with self.assertRaises(ValueError):
                validate(value,ipv6)

    def test_native_web_probe_ipv6_source_and_total_deadline(self):
        import socket
        import time
        from contextlib import closing
        tls=drlink_mcp_tls
        probe=object.__new__(tls.NativeWebRouteProof)
        self.assertEqual(probe.validate_ipv6_source("FD00:0:0::1"),"fd00::1")
        for invalid in ("::1","::","::ffff:10.1.1.1","fe80::1","fd00::1%eth0","8.8.8.8"):
            with self.assertRaises(ValueError):
                probe.validate_ipv6_source(invalid)
        probe.source="fd00::1"
        probe.port=443
        probe.deadline=time.monotonic()+10
        route={"hostname":"portal.example.test","tls_mode":"passthrough","public_scheme":"https"}
        expected={"web_review":{"http_port":18480}}
        hello=probe._hello(route["hostname"])
        for source,accepted in (("fd00::1",True),("fd00::2",False)):
            client,remote=socket.socketpair()
            ingress,writer=socket.socketpair()
            with closing(client),closing(remote),closing(ingress),closing(writer):
                writer.sendall(("PROXY TCP6 "+source+" ::1 49200 443\r\n").encode()+hello)
                with mock.patch.object(probe,"_hello",return_value=hello), \
                     mock.patch.object(probe,"_open",return_value=client), \
                     mock.patch.object(probe,"_accept",return_value=ingress):
                    self.assertEqual(probe._positive(route,expected,set()),accepted)
        with mock.patch.object(tls.socket,"create_connection") as connect:
            connect.return_value.getsockname.return_value=("fd00::1",49200,0,0)
            connect.return_value.getpeername.return_value=("::1",443,0,0)
            probe._open(443)
            self.assertEqual(connect.call_args.args[0],("::1",443))
            self.assertEqual(connect.call_args.kwargs["source_address"],("fd00::1",0))
            probe.destination="fd00::2"
            connect.return_value.getpeername.return_value=("fd00::2",443,0,0)
            probe._open(443)
            self.assertEqual(connect.call_args.args[0],("fd00::2",443))
            connect.return_value.getpeername.return_value=("fd00::3",443,0,0)
            with self.assertRaisesRegex(ValueError,"bind changed"):
                probe._open(443)
            probe.deadline=time.monotonic()-1
            connect.reset_mock()
            with self.assertRaisesRegex(ValueError,"deadline"):
                probe._open(443)
            connect.assert_not_called()

    def test_native_web_probe_http_rejects_forged_source_and_forwarded(self):
        import socket
        from contextlib import closing
        tls=drlink_mcp_tls
        probe=object.__new__(tls.NativeWebRouteProof)
        probe.source="10.254.0.1"
        probe.port=443
        route={"hostname":"portal.example.test","tls_mode":None,"public_scheme":"http"}
        expected={"web_review":{"http_port":18480}}
        nonce="a"*32
        for source,forwarded,extra,accepted in (
                (probe.source,probe.source,"",True),
                ("192.0.2.77",probe.source,"",False),
                (probe.source,"192.0.2.77","",False),
                (probe.source,probe.source,"Forwarded: for=192.0.2.77\r\n",False)):
            client,remote=socket.socketpair()
            ingress,writer=socket.socketpair()
            with closing(client),closing(remote),closing(ingress),closing(writer):
                request=("GET /__drlink_native_probe/"+nonce+" HTTP/1.1\r\n"
                         "Host: portal.example.test\r\nX-Real-IP: "+source+"\r\n"
                         "X-Forwarded-For: "+forwarded+"\r\n"+extra+"\r\n")
                writer.sendall(request.encode())
                with mock.patch.object(tls.secrets,"token_hex",return_value=nonce), \
                     mock.patch.object(probe,"_open",return_value=client), \
                     mock.patch.object(probe,"_accept",return_value=ingress):
                    self.assertEqual(probe._positive(route,expected,set()),accepted)

    def test_native_probe_reader_rejects_slow_trickle_after_absolute_deadline(self):
        tls=drlink_mcp_tls
        conn=mock.Mock()
        conn.recv_into.return_value=1
        reader=tls._NativeProbeReader(conn,10.0)
        with mock.patch.object(tls.time,"monotonic",side_effect=[8.5,8.6,9.5,10.1]):
            self.assertEqual(reader.readinto(bytearray(8)),1)
            with self.assertRaises(TimeoutError):
                reader.readinto(bytearray(8))
        self.assertEqual(conn.settimeout.call_args_list,[mock.call(1.5),mock.call(0.5)])
        reader.close()
        conn.close.assert_not_called()

    def test_native_route_proof_does_not_start_next_probe_after_deadline(self):
        tls=drlink_mcp_tls
        review={"lease_id":"a"*32,"control_tls_name":"relay.example.com","control_port":443}
        proof=tls.NativeRelayRouteProof(port=443,
            management={"hostname":"control.example.com","ca_pem":"fixture","fingerprint":"b"*64},
            relay_peers=lambda:{"relay.example.com":{"review":review,"ca_pem":"fixture","fingerprint":"a"*64}},
            retired_names=lambda:set(),management_contract=lambda _:True)
        expected={"reviews":[review],"review_digest":tls._relay_frontend_review_digest([review])}
        with mock.patch.object(tls.time,"monotonic",side_effect=[1.0,1.5,3.0]), \
             mock.patch.object(tls,"_probe_private_relay_tls",return_value=True) as control, \
             mock.patch.object(tls,"_probe_relay_management_health") as health:
            self.assertFalse(proof(expected,deadline=2.0))
            self.assertEqual(control.call_args.kwargs["deadline"],2.0)
            health.assert_not_called()

    def test_native_source_observer_expired_deadline_does_not_arm(self):
        tls=drlink_mcp_tls
        observer=tls.NativeManagementSourceObserver(self.tmp)
        with mock.patch.object(tls.time,"monotonic",return_value=10.0):
            with self.assertRaises(TimeoutError):
                observer.arm("a"*32,"/healthz",deadline=9.0)
        self.assertEqual(observer.pending,{})

    def test_native_control_removal_prior_proof_keeps_all_surviving_checks(self):
        tls=drlink_mcp_tls
        f=frp_frontend
        def review(lid,owner,digest,port,link=None):
            r={"schema_version":1,"activation":"NOT_ACTIVE","deployment_mode":"single443",
               "lease_id":lid,"owner_id":owner,"server_epoch":"epoch","scope_digest":digest,
               "control_host":"control.example.com","control_port":443,
               "control_tls_name":"drlink-relay-"+lid+".control.example.com","private_port":port}
            if link is not None:
                r["replacement"]=link
            r["digest"]=f._web_ingress_digest(r)
            return r
        old=review("a"*32,"b"*32,"c"*64,18001)
        link={"predecessor_lease_id":old["lease_id"],"predecessor_scope_digest":old["scope_digest"],
              "predecessor_attempt":{"attempt_id":"d"*32,"sequence":1},
              "attempt":{"attempt_id":"e"*32,"sequence":2}}
        candidate=review("f"*32,"b"*32,"1"*64,18002,link)
        other=review("2"*32,"3"*32,"4"*64,18003)
        previous=[old,candidate,other]
        current=[old,other]
        peers={r["control_tls_name"]:{"review":r,"ca_pem":"fixture","fingerprint":"a"*64}
               for r in previous}
        management=mock.Mock(return_value=True)
        proof=tls.NativeRelayRouteProof(port=443,
            management={"hostname":"control.example.com","ca_pem":"fixture","fingerprint":"b"*64},
            relay_peers=lambda:peers,retired_names=lambda:{"retired.example.com"},
            management_contract=management)
        expected={"reviews":previous,"review_digest":tls._relay_frontend_review_digest(previous)}
        def positive(port,name,*args,**kwargs):
            return name!=candidate["control_tls_name"]
        with mock.patch.object(tls,"_probe_private_relay_tls",side_effect=positive) as control, \
                mock.patch.object(tls,"_probe_relay_management_health",return_value=True) as health, \
                mock.patch.object(tls,"_probe_absent_relay_sni",return_value=True) as absent:
            self.assertFalse(proof(expected))
            control.reset_mock()
            self.assertTrue(proof.verify_removal_prior(expected,candidate,current))
            self.assertEqual([c.args[1] for c in control.call_args_list],
                             [old["control_tls_name"],other["control_tls_name"]])
            absent.assert_called_once_with(443,"retired.example.com",deadline=None)
            management.assert_called_once_with(expected)
            self.assertFalse(proof.verify_removal_prior(expected,old,[candidate,other]))
            self.assertFalse(proof.verify_removal_prior(expected,candidate,[old]))
            self.assertFalse(proof.verify_removal_prior({**expected,"review_digest":"0"*64},candidate,current))
            control.return_value=False
            control.side_effect=lambda port,name,*args,**kw:name==old["control_tls_name"]
            self.assertFalse(proof.verify_removal_prior(expected,candidate,current))
            control.side_effect=positive
            health.return_value=False
            self.assertFalse(proof.verify_removal_prior(expected,candidate,current))
            health.return_value=True
            management.return_value=False
            self.assertFalse(proof.verify_removal_prior(expected,candidate,current))
            management.return_value=True
            # Only the full successor proof establishes removed-SNI absence.
            successor={"reviews":current,"review_digest":tls._relay_frontend_review_digest(current)}
            absent.side_effect=lambda port,name,**kw:name!=candidate["control_tls_name"]
            self.assertFalse(proof(successor))
            absent.side_effect=None
            absent.return_value=True
            self.assertTrue(proof(successor))

    def test_native_relay_route_proof_requires_exact_peers_and_management_contract(self):
        tls=drlink_mcp_tls
        review={"lease_id":"a"*32,"control_tls_name":"relay.example.com","control_port":443}
        peers={"relay.example.com":{"review":review,"ca_pem":"fixture","fingerprint":"a"*64}}
        proof=tls.NativeRelayRouteProof(port=443,
            management={"hostname":"control.example.com","ca_pem":"fixture","fingerprint":"b"*64},
            relay_peers=lambda:peers,retired_names=lambda:{"retired.example.com"},
            management_contract=lambda _:True)
        expected={"reviews":[review],"review_digest":tls._relay_frontend_review_digest([review])}
        with mock.patch.object(tls,"_probe_private_relay_tls",return_value=True), \
             mock.patch.object(tls,"_probe_relay_management_health",return_value=True), \
             mock.patch.object(tls,"_probe_absent_relay_sni",return_value=True) as absent:
            self.assertTrue(proof(expected))
            absent.assert_called_once_with(443,"retired.example.com",deadline=None)
            self.assertFalse(proof({**expected,"review_digest":"0"*64}))
            proof.management_contract=lambda _:False
            self.assertFalse(proof(expected))
        with mock.patch.object(tls,"_probe_private_relay_tls",return_value=False):
            self.assertFalse(proof(expected))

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
        text=run(["","https","","none","2","4","3"])
        self.assertIn("Publication : FQDN (PENDING_INGRESS",text)
        self.assertEqual(self.plane.current_revision(),before)
        text=run(["","https","","none","2","4","1"])
        self.assertIn("TLS Mode    : server",text)
        row=v24.pending_web_managed_record(self.plane,OWNER_A,"portal")
        self.assertEqual(row["destination"],"this-host")
        self.assertEqual(row["public_hostname"],"portal.web.example.com")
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
        self.assertIn("PENDING_INGRESS",text)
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
        self.assertEqual(record["public_hostname"],"portal.web.example.com")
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
        # Bare new-service requests only; any explicit field keeps legacy semantics.
        eligible=v24.fqdn_first_fields_eligible
        self.assertTrue(eligible({"service":"https","enabled":"yes"}))
        self.assertTrue(eligible({"service":"https","enabled":"yes","destination":"this-host"}))
        self.assertFalse(eligible({"service":"https"}))
        self.assertFalse(eligible({"service":"https","enabled":"yes","publication":"port"}))
        self.assertFalse(eligible({"service":"https","enabled":"yes","hostname":"a.example.com"}))
        self.assertFalse(eligible({"service":"https","enabled":"yes","tls":"server"}))
        # Agent: an existing Port definition or a Server-owned name never takes the default.
        self.assertTrue(v24.agent_new_web_fqdn_first(self.plane,"fresh","https",catalog=catalog_domain(self,mgmt)))
        self.plane.conn.execute("INSERT INTO agent_remote_services(name,destination,service_object,enabled,updated_at)"
            " VALUES('old-port','this-host','https',0,'now')")
        self.assertFalse(v24.agent_new_web_fqdn_first(self.plane,"OLD-PORT","https",catalog=catalog_domain(self,mgmt)))
        owned={**catalog_domain(self,mgmt),"ownedRemoteServices":[{"name":"served"}]}
        self.assertFalse(v24.agent_new_web_fqdn_first(self.plane,"Served","https",catalog=owned))
        with mock.patch.object(mgmt,"fetch_server_catalog",side_effect=mgmt.MgmtUnavailableError("offline")):
            self.assertFalse(v24.agent_new_web_fqdn_first(self.plane,"fresh","https"))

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


    def test_restart_serving_scope_survives_unrelated_policy_revision_and_fails_closed(self):
        """Selected serving binds its own route scope, not the global plan revision."""
        f = frp_frontend

        def plan(*, revision=7, epoch="epoch-a", reserved=("a.example.com",), routes=None, idle=60):
            value = {"schema_version": 1, "server_epoch": epoch, "revision": revision,
                     "activation": "NOT_ACTIVE", "transport": "LOOPBACK_QUALIFICATION_ONLY",
                     "topology": {"deployment_mode": "relay", "reserved_authorities": list(reserved),
                                  "idle_timeout_seconds": idle},
                     "routes": routes}
            value["digest"] = f._web_ingress_digest({k: v for k, v in value.items() if k != "digest"})
            return value

        mine = {"id": "svc-1", "generation": 3, "hostname": "mine.example.com", "state": "REVIEWED_INTENT",
                "activation": "NOT_ACTIVE", "blockers": [], "selector_digest": "a" * 64}
        other = {"id": "svc-2", "generation": 1, "hostname": "other.example.com", "state": "REVIEWED_INTENT",
                 "activation": "NOT_ACTIVE", "blockers": [], "selector_digest": "b" * 64}
        base = plan(routes=[mine, other])
        scope = f._restart_serving_scope_digest(base, "svc-1")
        self.assertRegex(scope, r"^[0-9a-f]{64}$")

        # Unrelated canonical policy changes keep the same scope.
        for unrelated in (
                plan(revision=9, routes=[mine, other]),
                plan(routes=[mine, {**other, "generation": 2, "hostname": "moved.example.com"}]),
                plan(routes=[mine, other, {**other, "id": "svc-3"}]),
                plan(routes=[mine], reserved=("a.example.com", "b.example.com"))):
            self.assertEqual(f._restart_serving_scope_digest(unrelated, "svc-1"), scope)
            # The whole plan ignores only the revision of unrelated objects.
            (self.assertEqual if unrelated["routes"] == base["routes"]
             and unrelated["topology"] == base["topology"] else self.assertNotEqual)(
                unrelated["digest"], base["digest"])

        # Anything that can alter this route or the shared topology fails closed.
        for changed in (
                plan(routes=[{**mine, "generation": 4}, other]),
                plan(routes=[{**mine, "selector_digest": "c" * 64}, other]),
                plan(routes=[{**mine, "hostname": "new.example.com"}, other]),
                plan(routes=[{**mine, "blockers": ["hostname conflicts with another or reserved authority"]}, other]),
                plan(routes=[other]),
                plan(routes=[mine, {**mine}, other]),
                plan(epoch="epoch-b", routes=[mine, other]),
                plan(idle=90, routes=[mine, other])):
            self.assertNotEqual(f._restart_serving_scope_digest(changed, "svc-1"), scope)

        selected = {"registration": {"serving": {"publication_id": "svc-1", "scope_digest": scope}},
                    "review": {"plan_digest": base["digest"]}}
        self.assertTrue(f._restart_plan_current(None, selected, plan(revision=9, routes=[mine, other])))
        self.assertFalse(f._restart_plan_current(None, selected, plan(routes=[{**mine, "generation": 4}, other])))
        # Unselected and withdrawn reviews still require the exact whole-plan digest.
        for review_only in ({"review": {"plan_digest": base["digest"]}},
                            {"registration": {"serving": {"publication_id": "svc-1", "scope_digest": scope,
                                                          "withdrawal": {}}},
                             "review": {"plan_digest": base["digest"]}}):
            self.assertTrue(f._restart_plan_current(None, review_only, base))
            self.assertTrue(f._restart_plan_current(None, review_only, plan(revision=9, routes=[mine, other])))
            self.assertFalse(f._restart_plan_current(None, review_only, plan(routes=[mine])))


    def test_restart_auto_recovery_bound_and_serving_reselection_only_after_safety_suspend(self):
        """Unattended recovery is bounded; desired serving returns only from a safety suspend."""
        f = frp_frontend
        now = 1_800_000_000

        def attempt(tag, *, issued, serving=None):
            registration = {} if serving is None else {"serving": serving}
            return {"request": {"digest": tag * 64, "issued_at": issued, "server_epoch": "e1"},
                    "registration": registration}

        suspended = {"withdrawal": {"version": 2, "cause": "safety_suspend"}}
        stopped = {"withdrawal": {"version": 2, "cause": "safety_suspend"}, "operator_stop": {}}
        manual = {"withdrawal": {"version": 2, "cause": "operator_disable"}}

        def history(*pairs):
            return {old["request"]["digest"]: {"attempt": old, "successor": new} for old, new in pairs}

        def ack(value, lease_digest="l" * 64):
            value["registration"]["continuation"] = {
                "lease": {"issued_at": now - 5, "expires_at": now + 100, "digest": lease_digest},
                "receipt": {"observation": {"observed_at": now}}}
            return value

        a0 = attempt("a", issued=now - 300, serving=suspended)
        a1 = attempt("b", issued=now - 200)
        a2 = attempt("c", issued=now - 100)
        current = attempt("d", issued=now - 10)

        # Chain a0 -> a1 -> a2 -> current: three automatic restarts inside the window.
        chain = history((a0, a1), (a1, a2), (a2, current))
        self.assertEqual([x["request"]["digest"] for x in f._restart_attempt_predecessors(current, chain)],
                         ["c" * 64, "b" * 64, "a" * 64])
        self.assertFalse(f.restart_auto_recovery_allowed(current, chain, now=now))
        # Older attempts fall out of the 24h window; fewer than three leave room for one more.
        self.assertTrue(f.restart_auto_recovery_allowed(current, chain, now=now + 86400 - 150))
        self.assertTrue(f.restart_auto_recovery_allowed(current, history((a2, current)), now=now))
        self.assertTrue(f.restart_auto_recovery_allowed(current, {}, now=now))
        # A history cycle fails closed instead of looping.
        cyc = history((a1, a2), (a2, a1))
        with self.assertRaises(ValueError):
            f._restart_attempt_predecessors(a1, cyc)

        # Reselection: only an acknowledged fresh child whose predecessor holding desired
        # serving was safety-suspended and never operator-stopped.
        fresh = ack(attempt("e", issued=now - 10))
        h = history((a0, fresh))
        self.assertEqual(f.restart_serving_reselection_selection(fresh, h, "e1", now=now),
                         {"lease_digest": "l" * 64})
        self.assertIsNone(f.restart_serving_reselection_selection(fresh, h, "e2", now=now))
        for bad in (stopped, manual):
            bad_prior = attempt("a", issued=now - 300, serving=bad)
            self.assertIsNone(f.restart_serving_reselection_selection(
                fresh, history((bad_prior, fresh)), "e1", now=now))
        never_served = attempt("a", issued=now - 300)
        self.assertIsNone(f.restart_serving_reselection_selection(
            fresh, history((never_served, fresh)), "e1", now=now))
        # Unacknowledged, revoked, expired, or already-selected children are never reselected.
        unacked = attempt("e", issued=now - 10)
        unacked["registration"]["continuation"] = {
            "lease": {"issued_at": now - 5, "expires_at": now + 100, "digest": "l" * 64}, "receipt": None}
        self.assertIsNone(f.restart_serving_reselection_selection(unacked, history((a0, unacked)), "e1", now=now))
        revoked = ack(attempt("e", issued=now - 10))
        revoked["registration"]["continuation"]["revocation"] = {}
        self.assertIsNone(f.restart_serving_reselection_selection(revoked, history((a0, revoked)), "e1", now=now))
        self.assertIsNone(f.restart_serving_reselection_selection(fresh, h, "e1", now=now + 1000))
        selected = ack(attempt("e", issued=now - 10, serving={"state": "RESTART_SERVING_SELECTED"}))
        self.assertIsNone(f.restart_serving_reselection_selection(selected, history((a0, selected)), "e1", now=now))


    def test_retained_detached_status_distinguishes_failure_pending_traffic_and_operator_stop(self):
        """Status reads only the recorded native evidence and never reports HEALTHY."""
        import time
        import drlink_upgrade_reconcile as ur
        f = frp_frontend
        now = int(time.time())
        pub = {"id": "svc", "enabled": 1}

        def record(serving=None, continuation=None):
            registration = {}
            if serving is not None:
                registration["serving"] = serving
            if continuation is not None:
                registration["continuation"] = continuation
            return {"request": {"digest": "r" * 64}, "registration": registration}

        def status(value, enabled=1):
            with mock.patch.object(f, "_port_rollback_holds", return_value={"svc": {"h": 1}}), \
                 mock.patch.object(f, "_rollback_publication_preparation", return_value={"digest": "p" * 64}), \
                 mock.patch.object(f, "_rollback_restart_record", return_value=value):
                return ur.retained_detached_port_status({"id": "svc", "enabled": enabled}, self.plane)

        acked = {"lease": {"issued_at": now - 5, "expires_at": now + 60},
                 "receipt": {"observation": {"observed_at": now - 2}}}
        state, reason, stale = status(record(continuation=acked))
        self.assertEqual((state, stale), ("DEGRADED", False))
        self.assertIn("복구 확인됨 · 트래픽 검증 대기", reason)
        # A selected (desired serving) child with a current ack is still only pending traffic.
        state, reason, _ = status(record(serving={"state": "RESTART_SERVING_SELECTED"}, continuation=acked))
        self.assertEqual(state, "DEGRADED")
        self.assertIn("트래픽 검증 대기", reason)
        # Expired continuation, safety withdrawal: actual failure, never pending.
        expired = {"lease": {"issued_at": now - 90, "expires_at": now - 1},
                   "receipt": {"observation": {"observed_at": now - 30}}}
        state, reason, _ = status(record(continuation=expired))
        self.assertEqual(state, "DEGRADED")
        self.assertIn("복구 실패", reason)
        state, reason, _ = status(record(serving={"withdrawal": {"cause": "safety_suspend"}}, continuation=acked))
        self.assertIn("복구 실패", reason)
        self.assertIn("safety_suspend", reason)
        # Operator stop is distinct and wins over any acknowledgement.
        state, reason, _ = status(record(serving={"operator_stop": {}, "withdrawal": {"cause": "safety_suspend"}},
                                         continuation=acked))
        self.assertEqual(state, "DISABLED")
        self.assertIn("운영자 중지됨", reason)
        # Unacknowledged, revoked, or absent evidence keeps the original conservative reason.
        for value in (record(continuation={"lease": acked["lease"], "receipt": None}),
                      record(continuation={**acked, "revocation": {}}), None):
            state, reason, _ = status(value)
            self.assertEqual(state, "DEGRADED")
            self.assertIn("use native verification", reason)
        # Disabled publication stays DISABLED without reading any record.
        self.assertEqual(ur.retained_detached_port_status({"id": "svc", "enabled": 0}, self.plane)[0], "DISABLED")
        # Without a plane the legacy behavior is unchanged.
        self.assertIn("use native verification", ur.retained_detached_port_status(pub)[1])



def catalog_domain(test, mgmt):
    test._fqdn_first_environment()
    return mgmt.build_catalog_payload(test.plane,machine_id=OWNER_A)

if __name__ == "__main__":
    unittest.main()
