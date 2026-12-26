#!/usr/bin/env python3
"""What an OAuth application may leave behind, and what a copied credential is worth."""
import hashlib
import base64
import json
import shutil
import sys
import tempfile
import sqlite3
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_control_plane as cp  # noqa: E402
import drlink_mcp_control as control  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
import product_fixtures  # noqa: E402,F401

RESOURCE = "https://mcp.example.test/mcp"
REDIRECT = "https://app.example.test/callback"
VERIFIER = "v" * 43
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")


class Base(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="drlink-oauth-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        self.plane.set_ai_principal("ops", enabled=True)
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='verified', auth_mode='oauth' WHERE name='ops'")
        self.plane.commit_if_autonomous()

    def register(self, **kwargs):
        return self.plane.register_oauth_client(dict({"redirect_uris": [REDIRECT]}, **kwargs))

    def pending(self, client_id, **kwargs):
        return self.plane.create_oauth_pending(**dict(
            dict(client_id=client_id, redirect_uri=REDIRECT, code_challenge=CHALLENGE, resource=RESOURCE, state="s"), **kwargs))

    def code(self, client_id):
        request = self.pending(client_id)
        self.plane.approve_oauth_pending(request["id"], "ops")
        return self.plane.complete_oauth_pending_browser(request["completion_token"])["code"]

    def sign_in(self, client_id, secret=""):
        return self.plane.exchange_authorization_code(
            code=self.code(client_id), verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE,
            client_id=client_id, client_secret=secret)

    def refresh(self, client_id, token, secret=""):
        return self.plane.exchange_refresh_token(refresh_token=token, client_id=client_id, resource=RESOURCE, client_secret=secret)

    def works(self, issued):
        return self.plane.authenticate_oauth_token(issued["access_token"], RESOURCE) is not None

    def test_a_decision_about_an_application_is_on_record(self):
        client = self.register()["client_id"]
        for decide, decision in ((self.plane.approve_oauth_pending, "approve"),
                                 (lambda request, name: self.plane.deny_oauth_pending(request, principal_name=name), "deny")):
            with self.subTest(decision=decision):
                request, revision = self.pending(client), self.plane.current_revision()
                decide(request["id"], "ops")
                self.assertEqual(self.plane.current_revision(), revision + 1)
                found = [dict(r) for r in self.plane.conn.execute("SELECT * FROM audit_events WHERE operation=?", ("oauth-" + decision,))]
                self.assertEqual(len(found), 1)
                self.assertEqual((found[0]["revision"], found[0]["action"]),
                                 (revision + 1, "set ai-identity ops %s %s" % (decision, request["id"])))
                self.assertIn(client, found[0]["after_summary"])
                self.assertNotIn(request["completion_token"], json.dumps(found))
                decide(request["id"], "ops")       # the same answer again
                self.assertEqual(self.plane.current_revision(), revision + 1)

    def count(self, table):
        return self.plane.conn.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]

    def later(self, seconds):
        moment = datetime.now(timezone.utc) + timedelta(seconds=seconds)
        stamp = lambda t: t.replace(microsecond=0).isoformat().replace("+00:00", "Z")  # noqa: E731
        for patch in (mock.patch.object(cp, "utc_now_iso", side_effect=lambda: stamp(moment)),
                      mock.patch.object(ControlPlane, "_iso_plus_seconds",
                                        lambda _self, plus: stamp(moment + timedelta(seconds=int(plus))))):
            patch.start()
            self.addCleanup(patch.stop)


class RegistrationTests(Base):
    def test_registrations_nobody_approved_do_not_pile_up(self):
        used = self.register()["client_id"]
        self.sign_in(used)
        waiting = self.register()["client_id"]
        self.pending(waiting)
        with mock.patch.object(cp, "OAUTH_UNUSED_CLIENTS_MAX", 5):
            made = [self.register()["client_id"] for _ in range(20)]
        kept = {row[0] for row in self.plane.conn.execute("SELECT client_id FROM ai_oauth_dcr_clients")}
        self.assertEqual(kept, {used, waiting, *made[-5:]})
        self.later(cp.OAUTH_UNUSED_CLIENT_SECONDS + 5)
        self.plane.conn.execute("DELETE FROM ai_oauth_pending")
        last = self.register()["client_id"]
        self.assertEqual({row[0] for row in self.plane.conn.execute("SELECT client_id FROM ai_oauth_dcr_clients")}, {used, last})
        self.pending(used)  # an approved application is known for good

    def test_an_issued_secret_is_asked_for(self):
        for method in ("client_secret_post", "client_secret_basic"):
            app = self.register(token_endpoint_auth_method=method)
            for wrong in ("", "drcs_guess", app["client_secret"] + "x"):
                with self.assertRaises(cp.OAuthClientAuthError):
                    self.sign_in(app["client_id"], wrong)
            issued = self.sign_in(app["client_id"], app["client_secret"])
            with self.assertRaises(cp.OAuthClientAuthError):
                self.refresh(app["client_id"], issued["refresh_token"])
            self.assertTrue(self.refresh(app["client_id"], issued["refresh_token"], app["client_secret"]))
        self.assertTrue(self.sign_in(self.register()["client_id"]), "a public client has no secret")

    def test_the_endpoint_says_invalid_client(self):
        bridge = mock.Mock()
        bridge.issue_oauth_token.side_effect = cp.OAuthClientAuthError("no")
        with mock.patch.object(control, "bridge_module"):
            reply = control._dispatch(bridge, {"op": "oauth_token", "fields": {"grant_type": "authorization_code"}})
        self.assertEqual(reply, {"ok": False, "kind": "invalid_client"})

    def test_pkce_values_have_their_form(self):
        client = self.register()["client_id"]
        for challenge in ("", "a" * 42, "a" * 44, "a" * 42 + "=", "\u00e9" * 43):
            with self.subTest(challenge=challenge), self.assertRaisesRegex(ControlPlaneError, "code_challenge"):
                self.pending(client, code_challenge=challenge)
        code = self.code(client)
        for verifier in ("", "short", "\u00e9" * 43, "v" * 129, VERIFIER + "\n"):
            self.assertIsNone(self.plane.exchange_authorization_code(
                code=code, verifier=verifier, redirect_uri=REDIRECT, resource=RESOURCE, client_id=client))

    def test_a_client_that_describes_itself_is_read_again(self):
        url = "https://app.example.test/client.json"
        document = {"client_id": url, "redirect_uris": [REDIRECT], "client_name": "app"}
        with mock.patch.object(ControlPlane, "_fetch_cimd_document", side_effect=lambda _url, _source: dict(document)) as fetch:
            self.pending(url)
            self.pending(url)
            self.assertEqual(fetch.call_count, 1)
            document["redirect_uris"] = ["https://app.example.test/new"]
            self.later(cp.CIMD_REFRESH_SECONDS + 5)
            with self.assertRaisesRegex(ControlPlaneError, "redirect_uri is not registered"):
                self.pending(url)
            self.assertEqual(fetch.call_count, 2)
        self.assertEqual(self.count("ai_oauth_dcr_clients"), 1)

    def test_a_known_application_signs_in_while_its_page_does_not_answer(self):
        url = "https://app.example.test/client.json"
        document = {"client_id": url, "redirect_uris": [REDIRECT], "client_name": "app"}
        with mock.patch.object(ControlPlane, "_fetch_cimd_document") as fetch:
            fetch.side_effect = cp.CimdUnavailableError("busy")
            with self.assertRaises(cp.CimdUnavailableError):
                self.pending(url)  # nothing is known yet
            fetch.side_effect = lambda _url, _source: dict(document)
            self.pending(url)
            self.later(cp.CIMD_REFRESH_SECONDS + 5)
            fetch.side_effect = cp.CimdUnavailableError("busy")
            self.pending(url)
            fetch.side_effect = ControlPlaneError("CIMD metadata fetch failed")  # for example a 404: withdrawn
            with self.assertRaises(ControlPlaneError):
                self.pending(url)
            fetch.side_effect = cp.CimdUnavailableError("busy")
            self.later(2 * cp.CIMD_REFRESH_SECONDS + 5)
            with self.assertRaises(cp.CimdUnavailableError):
                self.pending(url)

    def test_all_addresses_share_one_time_limit(self):
        clock = [100.0]
        given = []

        def slow(_parsed, _peer, seconds):
            given.append(seconds)
            clock[0] += seconds
            raise TimeoutError

        with mock.patch.object(self.plane, "_cimd_resolve_validated_ips", return_value=["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]), \
                mock.patch.object(self.plane, "_cimd_https_get_pinned", side_effect=slow), \
                mock.patch.object(cp.time, "monotonic", side_effect=lambda: clock[0]):
            with self.assertRaises(cp.CimdUnavailableError):
                self.plane._read_cimd_document("https://app.example.test/client.json")
        self.assertEqual(len(given), 3)
        self.assertLessEqual(sum(given), cp.CIMD_FETCH_TIMEOUT + .01)

    def test_a_slow_answer_ends(self):
        reads = []

        class Slow:
            status = 200

            def read1(self, _size):
                reads.append(1)
                return b"x"

            def getheaders(self):
                return []
        clock = iter(range(0, 1000, 3))
        with mock.patch.object(ControlPlane, "_cimd_ssl_context"), mock.patch("socket.create_connection"), \
                mock.patch("http.client.HTTPSConnection") as connection, \
                mock.patch.object(cp.time, "monotonic", side_effect=lambda: next(clock)):
            connection.return_value.getresponse.return_value = Slow()
            with self.assertRaisesRegex(ControlPlaneError, "too long"):
                self.plane._cimd_https_get_pinned(mock.Mock(hostname="a.test", port=443, path="/c", query=""), "93.184.216.34")
        self.assertLess(len(reads), 5)


class CodeAndTokenTests(Base):
    def test_no_usable_code_is_stored(self):
        client = self.register()["client_id"]
        request = self.pending(client)
        self.plane.approve_oauth_pending(request["id"], "ops")
        self.assertEqual(self.count("ai_oauth_codes"), 0)
        code = self.plane.complete_oauth_pending_browser(request["completion_token"])["code"]
        dump = "\n".join(self.plane.conn.iterdump())
        self.assertNotIn(code, dump)
        self.assertIn(hashlib.sha256(code.encode()).hexdigest(), dump)
        with self.assertRaises(ControlPlaneError):
            self.plane.complete_oauth_pending_browser(request["completion_token"])

    def test_a_first_identity_is_proven_by_its_last_approval_only(self):
        self.plane.set_ai_principal("new", enabled=True)
        target = self.plane.get_principal("new")["id"]
        self.plane.conn.execute("UPDATE ai_principals SET credential_status='pending', auth_mode='oauth' WHERE id=?", (target,))
        self.plane.conn.execute("INSERT INTO system_meta(key,value) VALUES (?, 'first')", ("oauth_operator_bootstrap:" + target,))
        client = self.register()["client_id"]
        older, newer = self.pending(client), self.pending(client, state="2")
        self.plane.approve_oauth_pending(older["id"], "new")
        self.plane.approve_oauth_pending(newer["id"], "new")
        self.assertEqual(self.plane.complete_oauth_pending_browser(older["completion_token"])["status"], "denied")
        code = self.plane.complete_oauth_pending_browser(newer["completion_token"])["code"]
        self.assertTrue(self.plane.exchange_authorization_code(
            code=code, verifier=VERIFIER, redirect_uri=REDIRECT, resource=RESOURCE, client_id=client))
        self.assertEqual(self.plane.get_principal("new")["credential_status"], "verified")

    def test_a_copied_refresh_token_ends_the_sign_in(self):
        client = self.register()["client_id"]
        first, elsewhere = self.sign_in(client), self.sign_in(client)
        second = self.refresh(client, first["refresh_token"])
        self.assertFalse(self.works(first))
        self.assertTrue(self.works(second))
        # The answer has arrived, so nobody has a reason to repeat the request; it harms nothing ...
        self.assertIsNone(self.refresh(client, first["refresh_token"]))
        self.assertTrue(self.works(second))
        # ... the same token long after it was exchanged is a copy.
        self.later(cp.OAUTH_REFRESH_RETRY_SECONDS + 5)
        self.assertIsNone(self.refresh("another-client", first["refresh_token"]))
        self.assertTrue(self.works(second))
        self.assertIsNone(self.refresh(client, first["refresh_token"]))
        self.assertFalse(self.works(second))
        self.assertIsNone(self.refresh(client, second["refresh_token"]))
        self.assertTrue(self.works(elsewhere), "another sign-in of the same application goes on")

    def test_a_lost_answer_does_not_end_the_sign_in(self):
        client = self.register()["client_id"]
        first = self.sign_in(client)
        lost = self.refresh(client, first["refresh_token"])
        self.assertIsNone(self.refresh("another-client", first["refresh_token"]))
        again = self.refresh(client, first["refresh_token"])
        self.assertTrue(self.works(again))
        self.assertFalse(self.works(lost), "the tokens nobody received end")
        self.assertIsNone(self.refresh(client, lost["refresh_token"]))
        self.assertTrue(self.works(again))
        self.assertTrue(self.works(self.refresh(client, again["refresh_token"])))

    def test_a_lost_answer_counts_for_a_moment_only(self):
        client = self.register()["client_id"]
        for end in ("later", "signed out"):
            with self.subTest(end=end):
                first = self.sign_in(client)
                lost = self.refresh(client, first["refresh_token"])
                if end == "later":
                    self.later(cp.OAUTH_REFRESH_RETRY_SECONDS + 5)
                else:
                    self.plane.revoke_oauth_credential(lost["refresh_token"])
                self.assertIsNone(self.refresh(client, first["refresh_token"]))
                self.assertFalse(self.works(lost))

    def test_a_failure_while_issuing_leaves_the_old_token(self):
        client = self.register()["client_id"]
        first = self.sign_in(client)
        with mock.patch.object(self.plane, "issue_oauth_access_token", side_effect=sqlite3.OperationalError("disk full")):
            with self.assertRaises(sqlite3.OperationalError):
                self.refresh(client, first["refresh_token"])
        self.assertTrue(self.works(first))
        self.assertTrue(self.works(self.refresh(client, first["refresh_token"])))

    def test_another_sign_in_leaves_running_jobs_of_the_identity_alone(self):
        self.sign_in(self.register()["client_id"])
        version = self.plane.get_principal("ops")["row_version"]
        self.sign_in(self.register()["client_id"])
        self.assertEqual(self.plane.get_principal("ops")["row_version"], version)

    def test_slow_descriptions_of_applications_take_few_places_and_end(self):
        release = threading.Event()
        self.addCleanup(release.set)
        outcomes = []

        def ask(number):
            try:
                self.plane._fetch_cimd_document("https://app%d.example.test/app" % number)
            except cp.ControlPlaneError as exc:
                outcomes.append(str(exc))

        with mock.patch.object(self.plane, "_read_cimd_document", side_effect=lambda _url: release.wait(10)), \
                mock.patch.object(cp, "CIMD_FETCH_TIMEOUT", -1.5):
            callers = [threading.Thread(target=ask, args=(i,)) for i in range(6)]
            for caller in callers:
                caller.start()
            for caller in callers:
                caller.join(5)
            self.assertEqual(sorted(text.split(";")[0] for text in outcomes),
                             ["CIMD metadata fetch took too long"] * 4 + ["too many applications are being looked up"] * 2)
            release.set()
            end = time.monotonic() + 5
            while cp._CIMD_FETCHES._value < 4 and time.monotonic() < end:
                time.sleep(.01)
        self.assertEqual(cp._CIMD_FETCHES._value, 4)

    def test_one_source_gets_one_place(self):
        release = threading.Event()
        self.addCleanup(release.set)
        with mock.patch.object(self.plane, "_read_cimd_document", side_effect=lambda _url: release.wait(10)):
            first = threading.Thread(target=self.plane._fetch_cimd_document, args=("https://a.example.test/app", "2001:db8::1"))
            first.start()
            end = time.monotonic() + 5
            while not cp._CIMD_SOURCES and time.monotonic() < end:
                time.sleep(.01)
            with self.assertRaises(cp.CimdUnavailableError):
                self.plane._fetch_cimd_document("https://b.example.test/app", "2001:db8::2")
            release.set()
            self.plane._fetch_cimd_document("https://c.example.test/app", "203.0.113.7")
            first.join(5)
        self.assertEqual((cp._CIMD_FETCHES._value, cp._CIMD_SOURCES), (4, set()))

    def test_no_lookup_for_a_request_that_could_not_wait(self):
        with mock.patch.object(self.plane, "_fetch_cimd_document") as fetch, \
                mock.patch.object(self.plane, "_oauth_pending_full", return_value="source"):
            with self.assertRaises(cp.OAuthPendingCapacityError):
                self.pending("https://app.example.test/app", source="203.0.113.9")
        fetch.assert_not_called()

    def test_two_sign_ins_of_one_application_do_not_end_each_other(self):
        client = self.register()["client_id"]
        laptop, phone = self.sign_in(client), self.sign_in(client)
        laptop = self.refresh(client, laptop["refresh_token"])
        phone = self.refresh(client, phone["refresh_token"])
        self.assertTrue(self.works(laptop) and self.works(phone))
        self.assertTrue(self.plane.revoke_oauth_credential(phone["refresh_token"]))
        self.assertEqual((self.works(laptop), self.works(phone)), (True, False))

    def test_tokens_of_an_older_release_still_rotate(self):
        client = self.register()["client_id"]
        old = self.sign_in(client)
        self.plane.conn.execute("UPDATE ai_oauth_tokens SET family = NULL")
        new = self.refresh(client, old["refresh_token"])
        self.assertTrue(self.works(new))
        self.assertFalse(self.works(old))
        self.assertTrue(self.refresh(client, new["refresh_token"]))

    def test_expired_rows_go(self):
        client = self.register()["client_id"]
        self.sign_in(client)
        self.later(cp.OAUTH_REFRESH_TTL + 2 * 86400)
        self.sign_in(client)
        self.assertEqual((self.count("ai_oauth_tokens"), self.count("ai_oauth_codes")), (2, 1))

    def test_the_database_of_an_older_release_keeps_its_used_applications(self):
        used, unused = self.register()["client_id"], self.register()["client_id"]
        self.sign_in(used)
        path = Path(self.root) / "var/lib/drlink/drlink.db"
        self.plane.close()
        import sqlite3
        conn = sqlite3.connect(path)
        for table, column in (("ai_oauth_dcr_clients", "used_at"), ("ai_oauth_tokens", "family")):
            keep = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table) if r[1] != column]
            conn.executescript("CREATE TABLE copy AS SELECT %s FROM %s; DROP TABLE %s; ALTER TABLE copy RENAME TO %s;"
                               % (",".join(keep), table, table, table))
        conn.close()
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        rows = dict(self.plane.conn.execute("SELECT client_id, used_at != '' FROM ai_oauth_dcr_clients").fetchall())
        self.assertEqual(rows, {used: 1, unused: 0})
        self.assertTrue(json.dumps(rows))


if __name__ == "__main__":
    unittest.main()
