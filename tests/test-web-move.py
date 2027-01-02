#!/usr/bin/env python3
"""Moving a Port service to a hostname: the Port works until the operator gives it up."""
import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_mgmt_sync as mgmt  # noqa: E402
import drlink_web_publication as publication  # noqa: E402
from drlink_control_db import ControlPlaneError  # noqa: E402
from web_publishing_fixture import Publications  # noqa: E402


VERIFIED = {"state": "VERIFIED", "detail": ""}


class Move(Publications, unittest.TestCase):
    def setUp(self):
        check = unittest.mock.patch("drlink_web_check.verify", return_value=VERIFIED)
        self.verify = check.start()
        self.addCleanup(check.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.populate()
        self.config.write_text(json.dumps({"control_plane_root": str(self.root), "public_ip": "192.0.2.8",
                                           "publication_domain": "web.example.com", "web_publishing": True}))
        with self.change():
            self.insert("service_objects", id="web", name="web", type="tcp", port=8080, application="http")
            self.insert("published_services", id="p1", client_id="agent1", name="portal", service_type="tcp",
                        target_mode="self", target_host="127.0.0.1", target_port=8080, public_port=6001, enabled=1,
                        released=0, publication_mode="port")
            self.insert("remote_service_meta", service_id="p1", service_object_id="web", destination_name="agent1",
                        destination_client_id="agent1", pending_allocation=0, delete_pending=0, runtime_verified=1)

    def row(self):
        return dict(self.conn.execute("SELECT * FROM published_services WHERE id='p1'").fetchone())

    def names(self):
        return {e["id"]: e["hostname"] for e in publication.publications(self.plane) if publication.servable(e)}

    def delete(self):
        return mgmt.server_delete_remote_service(self.plane, SimpleNamespace(machine_id="agent1", allocator=None), "portal")

    def test_both_work_until_finished_and_the_same_service_lives_on(self):
        before = self.row()
        started = publication.start_move(self.plane, "agent1", "portal")
        self.assertEqual(self.row(), before)
        self.assertEqual(self.names()["p1"], started["hostname"])
        self.assertTrue(started["hostname"].endswith(".web.example.com"))
        with self.assertRaisesRegex(Exception, "Finish or cancel the move first"):
            self.delete()
        publication.finish_move(self.plane, "agent1", "portal")
        self.assertEqual(self.names()["p1"], started["hostname"])
        self.assertEqual(self.row()["public_port"], 6001)
        self.delete()
        after = self.row()
        self.assertEqual((after["publication_mode"], after["public_hostname"], after["public_port"], after["released"]),
                         ("fqdn", started["hostname"], None, 0))
        self.assertEqual(self.names()["p1"], started["hostname"])
        self.assertEqual(publication.moving(self.plane), {})

    def test_no_commit_of_a_move_shows_a_revision_that_is_not_active(self):
        """A reader between the two would have to refuse every connection of every Agent."""
        from drlink_control_plane import ControlPlane
        from drlink_runtime_policy import generation_status

        commit, seen = self.plane._commit_open_transaction, []

        def committed():
            commit()
            reader = ControlPlane(str(self.root), read_only=True)
            try:
                seen.append(generation_status(reader, "remote")["mismatch"])
            finally:
                reader.close()

        with unittest.mock.patch.object(self.plane, "_commit_open_transaction", committed):
            publication.start_move(self.plane, "agent1", "portal")
            publication.finish_move(self.plane, "agent1", "portal")
            self.delete()
        self.assertGreaterEqual(len(seen), 3)
        self.assertEqual(set(seen), {False})

    def test_cancel_leaves_the_port_service_as_it_was(self):
        before = self.row()
        publication.start_move(self.plane, "agent1", "portal", hostname="portal.example.com")
        publication.cancel_move(self.plane, "agent1", "portal")
        self.assertEqual(self.row(), before)
        self.assertNotIn("p1", self.names())
        with self.assertRaisesRegex(ControlPlaneError, "not being moved"):
            publication.cancel_move(self.plane, "agent1", "portal")

    def test_a_service_keeps_the_name_it_already_has_on_its_port(self):
        with self.change():
            self.conn.execute("UPDATE published_services SET public_hostname='portal.example.com' WHERE id='p1'")
            self.insert("published_services", id="p2", client_id="agent1", name="other", service_type="tcp",
                        target_mode="self", target_host="127.0.0.1", target_port=8080, public_port=6002, enabled=1,
                        released=0, publication_mode="port", public_hostname="other.example.com")
        with self.assertRaisesRegex(ControlPlaneError, "The name other.example.com is already used"):
            publication.start_move(self.plane, "agent1", "portal", hostname="other.example.com")
        started = publication.start_move(self.plane, "agent1", "portal", hostname="portal.example.com")
        self.assertEqual((started["hostname"], self.names()["p1"]), ("portal.example.com",) * 2)
        publication.finish_move(self.plane, "agent1", "portal")
        self.delete()
        self.assertEqual((self.row()["publication_mode"], self.row()["public_hostname"]), ("fqdn", "portal.example.com"))
        self.assertEqual(self.names()["p1"], "portal.example.com")

    def test_a_move_cannot_take_a_name_or_an_unknown_protocol(self):
        with self.assertRaisesRegex(ControlPlaneError, "."):
            publication.start_move(self.plane, "agent1", "portal", hostname="one.example.com")
        with self.assertRaisesRegex(ControlPlaneError, "already|enabled Remote Service with a Port"):
            publication.start_move(self.plane, "agent1", "s1")
        with self.change():
            self.conn.execute("UPDATE service_objects SET application=NULL WHERE id='web'")
        with self.assertRaisesRegex(ControlPlaneError, "http or https"):
            publication.start_move(self.plane, "agent1", "portal")
        self.assertEqual(publication.moving(self.plane), {})

    def test_a_move_that_changed_during_the_check_is_not_finished(self):
        """The check takes seconds. Whoever cancels meanwhile was told that the Port stays."""
        publication.start_move(self.plane, "agent1", "portal", hostname="portal.example.com")
        before = self.row()

        def cancelled(*_args, **_kwargs):
            publication.cancel_move(self.plane, "agent1", "portal")
            return VERIFIED
        with self.assertRaisesRegex(ControlPlaneError, "changed while"):
            publication.finish_move(self.plane, "agent1", "portal", verify=cancelled)
        self.assertEqual((self.row(), publication.moving(self.plane)), (before, {}))
        self.assertIsNone(self.conn.execute("SELECT 1 FROM managed_remote_service_requests WHERE name='portal'").fetchone())

    def test_a_finish_that_the_agent_has_not_received_can_be_cancelled(self):
        publication.start_move(self.plane, "agent1", "portal")
        publication.finish_move(self.plane, "agent1", "portal")
        publication.cancel_move(self.plane, "agent1", "portal")
        self.assertEqual(publication.moving(self.plane), {})
        self.assertEqual([tuple(row) for row in self.conn.execute(
            "SELECT status, reason FROM managed_remote_service_requests")], [("FAILED", "CANCELLED")])

    def test_a_finishing_move_can_be_repeated_but_not_cancelled(self):
        publication.start_move(self.plane, "agent1", "portal")
        publication.finish_move(self.plane, "agent1", "portal")
        self.assertEqual(publication.finish_move(self.plane, "agent1", "portal")["state"], "FINISHING")
        with self.change():
            self.conn.execute("UPDATE managed_remote_service_requests SET delivered_at='now'")
        with self.assertRaisesRegex(ControlPlaneError, "no longer be cancelled"):
            publication.cancel_move(self.plane, "agent1", "portal")

    # -- the other direction ------------------------------------------------
    def capable(self, *capabilities):
        with self.change():
            self.conn.execute("CREATE TABLE IF NOT EXISTS managed_remote_service_agent_capabilities("
                              "client_id TEXT PRIMARY KEY, capabilities_json TEXT NOT NULL)")
            self.insert("managed_remote_service_agent_capabilities", client_id="agent1", capabilities_json=json.dumps(capabilities))

    def by_hostname(self, hostname="portal.example.com"):
        """portal as a service that has only a hostname."""
        publication.start_move(self.plane, "agent1", "portal", hostname=hostname)
        publication.finish_move(self.plane, "agent1", "portal")
        self.delete()
        with self.change():
            self.conn.execute("DELETE FROM managed_remote_service_requests")
            self.conn.execute("DELETE FROM published_services WHERE id='s1'")   # the same destination and service
        self.capable("ack_v1", "epoch_v1", "move_v1")
        return self.row()

    def requested(self):
        import drlink_v24 as v24
        return v24.deliver_pending_remote_service_requests(self.plane, "agent1")

    def agent_opens(self, request=None, **more):
        body = {"name": "portal", "destination": "agent1", "destination_client_id": "agent1", "service": "web",
                "enabled": True, "pool_class": "normal", **more}
        if request:
            body["managed_request"] = {"id": request["id"], "epoch": request["epoch"]}
        return mgmt.server_upsert_remote_service(self.plane, SimpleNamespace(machine_id="agent1", allocator=None), body)

    def hidden(self):
        return [r["name"] for r in mgmt.build_catalog_payload(self.plane, machine_id="agent1")["ownedPendingWebPublications"]]

    def test_a_hostname_service_gets_a_port_beside_its_name_and_then_only_the_port(self):
        before = self.by_hostname()
        started = publication.start_move_to_port(self.plane, "agent1", "portal")
        self.assertEqual((started["state"], started["hostname"]), ("OPENING", "portal.example.com"))
        self.assertEqual(self.row(), before)
        self.assertEqual(self.names()["p1"], "portal.example.com")
        with self.assertRaisesRegex(ControlPlaneError, "already being moved"):
            publication.start_move_to_port(self.plane, "agent1", "portal")
        with self.assertRaisesRegex(ControlPlaneError, "has not opened the Port yet"):
            publication.finish_move(self.plane, "agent1", "portal")
        self.assertNotIn("portal", self.hidden())
        (request,) = self.requested()
        self.assertEqual((request["move"], request["expected"], request["desired"]["service"]), (True, None, "web"))
        opened = self.agent_opens(request)
        row = self.row()
        self.assertEqual((row["publication_mode"], row["public_port"], row["enabled"], row["public_hostname"], row["released"]),
                         ("port", opened["endpoint_port"], 1, None, 0))
        self.assertEqual(self.names()["p1"], "portal.example.com")
        state = publication.move_state(self.plane, "agent1", "PORTAL")
        self.assertEqual((state["to"], state["state"], state["port"], state["problem"]), ("port", "BOTH", opened["endpoint_port"], None))
        checked = []
        done = publication.finish_move(self.plane, "agent1", "portal", reviewed=state,
                                       verify=lambda plane, seen: checked.append(seen["port"]) or VERIFIED)
        self.assertEqual((done["state"], checked), ("DONE", [opened["endpoint_port"]]))
        self.assertNotIn("p1", self.names())
        self.assertIsNone(publication.move_state(self.plane, "agent1", "portal"))
        self.assertEqual((self.row()["id"], self.row()["publication_mode"], self.row()["public_port"]), ("p1", "port", opened["endpoint_port"]))

    def test_the_hostname_stays_until_the_port_is_verified(self):
        self.by_hostname()
        publication.start_move_to_port(self.plane, "agent1", "portal")
        self.agent_opens(self.requested()[0])
        with self.assertRaisesRegex(ControlPlaneError, "portal.example.com stays, because Port .* is not verified yet"):
            publication.finish_move(self.plane, "agent1", "portal")
        self.assertEqual(self.names()["p1"], "portal.example.com")
        self.assertEqual(publication.move_state(self.plane, "agent1", "portal")["state"], "BOTH")

    def test_the_port_is_verified_by_a_visit_or_by_a_visitor_that_the_policy_allows(self):
        import http.server
        import threading

        self.by_hostname()
        publication.start_move_to_port(self.plane, "agent1", "portal")
        self.agent_opens(self.requested()[0], runtime_verified=True)
        self.conn.execute("UPDATE remote_service_meta SET status='HEALTHY',runtime_verified=1 WHERE service_id='p1'")

        class Service(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args):
                pass
        served = http.server.HTTPServer(("127.0.0.1", 0), Service)
        threading.Thread(target=served.serve_forever, daemon=True).start()
        self.addCleanup(served.server_close)
        self.addCleanup(served.shutdown)
        state = publication.move_state(self.plane, "agent1", "portal")
        with unittest.mock.patch.dict("os.environ", {"DRLINK_HOST": "127.0.0.1"}):
            self.assertEqual(publication.verify_port(self.plane, dict(state, port=served.server_port))["state"], "VERIFIED")
            closed = publication.verify_port(self.plane, dict(state, port=1))
            self.assertEqual(closed["state"], "UNREACHABLE")
            with unittest.mock.patch.object(publication, "_visit_port", return_value={"state": "SERVICE_FAILED", "detail": "closed"}), \
                    unittest.mock.patch.object(publication, "_port_visits", side_effect=[(True, False), (True, True), (False, True)]):
                refused = publication.verify_port(self.plane, state)
                self.assertEqual(refused["state"], "NOT_ALLOWED")
                self.assertIn("once from an address that the policy allows", refused["advice"])
                self.assertEqual(publication.verify_port(self.plane, state)["state"], "VERIFIED")
                self.assertEqual(publication.verify_port(self.plane, state)["state"], "SERVICE_FAILED")

    def test_cancelling_keeps_the_hostname_at_every_step(self):
        before = self.by_hostname()
        publication.start_move_to_port(self.plane, "agent1", "portal")
        publication.cancel_move(self.plane, "agent1", "portal")
        self.assertEqual((self.row(), self.requested()), (before, []))
        publication.start_move_to_port(self.plane, "agent1", "portal")
        (request,) = self.requested()
        with self.assertRaisesRegex(ControlPlaneError, "opening the Port now"):
            publication.cancel_move(self.plane, "agent1", "portal")
        self.agent_opens(request)
        with self.change():
            self.conn.execute("UPDATE managed_remote_service_requests SET status='APPLIED'")
        cancelled = publication.cancel_move(self.plane, "agent1", "portal")
        self.assertEqual((cancelled["state"], self.names()["p1"]), ("FINISHING", "portal.example.com"))
        with self.assertRaisesRegex(ControlPlaneError, "being cancelled"):
            publication.finish_move(self.plane, "agent1", "portal")
        (release,) = self.requested()
        self.assertEqual(release["operation"], "delete")
        self.delete()
        after = self.row()
        self.assertEqual((after["id"], after["publication_mode"], after["public_hostname"], after["public_port"], after["publication_intent_json"]),
                         ("p1", "fqdn", "portal.example.com", None, before["publication_intent_json"]))
        self.assertEqual(self.names()["p1"], "portal.example.com")
        self.assertIsNone(publication.move_state(self.plane, "agent1", "portal"))

    def test_a_host_that_dies_while_it_opens_the_port_can_be_retired(self):
        self.by_hostname()
        publication.start_move_to_port(self.plane, "agent1", "portal")
        self.requested()                    # delivered; the Agent never answers
        with self.change():
            self.conn.execute("DELETE FROM rule_destinations WHERE ref_id='host-agent1'")
        try:
            self.plane.unset_managed_host("agent1", confirm=True)
        except ControlPlaneError as exc:
            self.fail("a host that will never answer cannot be removed: %s" % exc)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM published_services WHERE client_id='agent1' AND released=0").fetchone()[0], 0)
        self.assertEqual((publication.opening(self.plane), publication.moving(self.plane)), ({}, {}))

    def test_retiring_a_host_still_asks_to_end_a_move_that_can_be_ended(self):
        publication.start_move(self.plane, "agent1", "portal", hostname="portal.example.com")
        with self.change():
            self.conn.execute("DELETE FROM rule_destinations WHERE ref_id='host-agent1'")
        with self.assertRaisesRegex(ControlPlaneError, "Finish or cancel the move first"):
            self.plane.unset_managed_host("agent1", confirm=True)

    def test_a_port_that_the_agent_gives_back_leaves_the_move_open_to_be_tried_again(self):
        self.by_hostname()
        publication.start_move_to_port(self.plane, "agent1", "portal")
        self.agent_opens(self.requested()[0])
        self.delete()       # what the Agent does when the Port does not come up
        self.delete()
        self.assertEqual((self.row()["publication_mode"], self.names()["p1"]), ("fqdn", "portal.example.com"))
        with self.change():
            self.conn.execute("UPDATE managed_remote_service_requests SET status='FAILED', reason='APPLY_FAILED'")
        state = publication.move_state(self.plane, "agent1", "portal")
        self.assertEqual(state["state"], "OPENING")
        self.assertIn("rejected", state["problem"])
        publication.start_move_to_port(self.plane, "agent1", "portal")
        (request,) = self.requested()
        self.agent_opens(request)
        self.assertEqual(publication.move_state(self.plane, "agent1", "portal")["state"], "BOTH")

    def test_only_the_port_that_was_asked_for_may_open(self):
        self.by_hostname()
        with self.assertRaisesRegex(Exception, "published by hostname"):
            self.agent_opens()
        with self.change():
            self.insert("service_objects", id="web2", name="web2", type="tcp", port=8081, application="http")
        publication.start_move_to_port(self.plane, "agent1", "portal")
        with self.assertRaisesRegex(Exception, "published by hostname"):
            self.agent_opens(service="web2")
        self.assertEqual(self.row()["publication_mode"], "fqdn")
        import drlink_v24 as v24
        with self.assertRaisesRegex(ControlPlaneError, "being moved from portal.example.com to a Port"):
            mgmt.server_cancel_pending_web(self.plane, SimpleNamespace(machine_id="agent1", allocator=None), "portal", {
                "protocol_version": 1, "expected_server_epoch": v24.current_server_epoch(self.plane),
                "expected_publication_version": {"id": "p1", "generation": self.row()["row_version"]}})

    def test_an_older_agent_and_a_disabled_service_are_refused(self):
        self.by_hostname()
        self.capable("ack_v1", "epoch_v1")
        with self.assertRaisesRegex(ControlPlaneError, "Update it"):
            publication.start_move_to_port(self.plane, "agent1", "portal")
        self.capable("move_v1")
        with self.change():
            intent = dict(json.loads(self.row()["publication_intent_json"]), desired_enabled=False)
            self.conn.execute("UPDATE published_services SET publication_intent_json=? WHERE id='p1'", (json.dumps(intent),))
        with self.assertRaisesRegex(ControlPlaneError, "enabled Remote Service with a hostname"):
            publication.start_move_to_port(self.plane, "agent1", "portal")
        self.assertEqual(publication.opening(self.plane), {})

    def test_an_answer_to_an_older_question_about_a_move_is_refused(self):
        publication.start_move(self.plane, "agent1", "portal", hostname="portal.example.com")
        reviewed = publication.move_state(self.plane, "agent1", "portal")
        publication.cancel_move(self.plane, "agent1", "portal")
        publication.start_move(self.plane, "agent1", "portal", hostname="other.example.com")
        for answer in (publication.finish_move, publication.cancel_move):
            with self.assertRaisesRegex(ControlPlaneError, "since you reviewed it"):
                answer(self.plane, "agent1", "portal", reviewed=reviewed)
        self.assertEqual(self.names()["p1"], "other.example.com")

    def test_finishing_a_move_is_in_the_audit(self):
        publication.start_move(self.plane, "agent1", "portal")
        publication.finish_move(self.plane, "agent1", "portal")
        row = self.conn.execute("SELECT revision, entity_id FROM audit_events WHERE operation='move-finish'").fetchone()
        self.assertEqual((row["entity_id"], row["revision"]), ("p1", self.plane.current_revision()))


if __name__ == "__main__":
    unittest.main()
