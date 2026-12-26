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


if __name__ == "__main__":
    unittest.main()
