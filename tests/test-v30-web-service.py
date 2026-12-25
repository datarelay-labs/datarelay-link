#!/usr/bin/env python3
from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_db import ControlPlaneError
import drlink_v24 as v24
import frp_pki
from drlink_control_plane import ControlPlane
from drlink_web_auth import WebAuthService, totp_code
from drlink_web_service import create_server, validate_web_bind


class V30WebServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-v30-web-service-")
        os.environ["DRLINK_WEB_QUIET"] = "1"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        Path(self.tmp, "etc/drlink/version").write_text(
            "PROJECT_VERSION=3.0.0\n", encoding="utf-8"
        )
        plane = ControlPlane(self.tmp)
        try:
            now = "2026-10-04T01:00:00Z"
            plane.conn.execute(
                "INSERT INTO clients("
                "id,label,hostname,status,trust_status,connected,agent_heartbeat_at,"
                "agent_lifecycle_state,agent_platform,agent_version,created_at,updated_at"
                ") VALUES ('host-a','alpha','alpha.example','active','trusted',1,?,"
                "'connected','linux','2.4.0',?,?)",
                (now, now, now),
            )
            plane.set_client_description("host-a", "web test host")
        finally:
            plane.close()

        self.auth = WebAuthService(self.tmp)
        material = self.auth.prepare_mfa_material("admin")
        now_dt = datetime.now(timezone.utc)
        code, _ = totp_code(material["totp_secret"], at=now_dt)
        self.auth.create_first_admin(
            username="admin",
            password="ValidPass1",
            totp_secret=material["totp_secret"],
            recovery_codes=material["recovery_codes"],
            totp_value=code,
            now=now_dt,
        )
        self.recovery_code = material["recovery_codes"][0]
        self.auth.close()

        self.server = create_server(
            root=self.tmp,
            listen="127.0.0.1",
            port=0,
            static_root=str(ROOT / "web/dist"),
        )
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cookie = ""
        self.csrf = ""

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()
        os.environ.pop("DRLINK_WEB_QUIET", None)
        os.environ.pop("DRLINK_SKIP_ACTIVATION", None)
        os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        data = None
        actual_headers = {"Accept": "application/json"}
        if headers:
            actual_headers.update(headers)
        if self.cookie:
            actual_headers["Cookie"] = self.cookie
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            actual_headers["Content-Type"] = "application/json"
            actual_headers["Content-Length"] = str(len(data))
        conn.request(method, path, body=data, headers=actual_headers)
        response = conn.getresponse()
        raw = response.read()
        result_headers = {key.lower(): value for key, value in response.getheaders()}
        conn.close()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = raw.decode("utf-8", errors="replace")
        return response.status, result_headers, payload

    def login(self):
        status, headers, payload = self.request(
            "POST",
            "/api/v1/auth/login",
            {
                "username": "admin",
                "password": "ValidPass1",
                "recovery_code": self.recovery_code,
            },
        )
        self.assertEqual(status, 200, payload)
        cookie = headers.get("set-cookie") or ""
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn("Secure", cookie)
        self.cookie = cookie.split(";", 1)[0]
        self.csrf = payload["csrf_token"]
        self.assertNotIn("session_token", json.dumps(payload))
        return payload

    def test_pf11b_connectivity_queries_are_singleflight_and_30s_cached(self):
        # A valid admin session must not turn each page reload into a
        # proliferation of DNS resolver children / OS status commands.
        self.login()
        target = "/api/v1/system/connectivity"
        report = {
            "status": "unknown", "read_only": True,
            "findings": [], "authoritative_mutation": False,
        }
        calls = []
        def fake_collection(root):
            calls.append(root)
            time.sleep(.12)
            return dict(report)
        results = []
        with mock.patch(
            "drlink_web_service.collect_link_connectivity",
            side_effect=fake_collection,
        ) as collection:
            threads = [
                threading.Thread(
                    target=lambda: results.append(self.request("GET", target)[0]),
                    daemon=True,
                )
                for _ in range(4)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=8)
            self.assertEqual(sorted(results), [200] * 4, results)
            collection.assert_called_once_with(self.tmp)
            self.assertEqual(calls, [self.tmp])
            # Expired snapshots are not promoted to a current PASS report.
            self.server.app._connectivity_snapshot = (
                time.monotonic() - 31, dict(report)
            )
            self.assertEqual(self.request("GET", target)[0], 200)
            self.assertEqual(collection.call_count, 2)

    def test_pf11b_admin_only_connectivity_is_redacted_and_no_fixture_host_probe(self):
        endpoint = "/api/v1/system/connectivity"
        self.assertEqual(self.request("GET", endpoint)[0], 401)
        self.login()
        import drlink_mcp_tls as native_tls
        from unittest import mock
        plane = ControlPlane(self.tmp)
        try:
            state = native_tls.default_state()
            state["hostname"] = "mcp.example.test"
            state["mode"] = native_tls.MODE_PRIVATE_CA
            native_tls.save_state(plane, state)
        finally:
            plane.close()
        with mock.patch(
            "drlink_web_connectivity._probe_dns",
            side_effect=AssertionError("synthetic Web must not probe real DNS"),
        ) as dns, mock.patch(
            "drlink_web_connectivity._probe_ntp",
            side_effect=AssertionError("synthetic Web must not run host commands"),
        ) as ntp:
            code, _, report = self.request("GET", endpoint)
            self.assertEqual(code, 200, report)
            self.assertEqual(report["status"], "unknown")
            self.assertEqual(
                [row["area"] for row in report["findings"]],
                ["dns", "ntp", "proxy", "trusted_ca", "certificate"],
            )
            self.assertFalse(report["all_required_checks_verified"])
            self.assertTrue(report["read_only"])
            self.assertFalse(report["authoritative_mutation"])
            self.assertFalse(report["proxy_and_ca_trust_verified"])
            encoded = json.dumps(report)
            self.assertNotIn("mcp.example.test", encoded)
            self.assertNotIn("http://", encoded)
            self.assertNotIn("private_key", encoded)
            dns.assert_not_called()
            ntp.assert_not_called()
        with WebAuthService(self.tmp) as auth:
            auth.create_operator_local(
                username="viewer", role="Read Only", password="ReaderPass1",
            )
        response, headers, _ = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "viewer", "password": "ReaderPass1"},
        )
        self.assertEqual(response, 200)
        self.cookie = headers["set-cookie"].split(";", 1)[0]
        with mock.patch(
            "drlink_web_service.collect_link_connectivity",
            side_effect=AssertionError("non-admin must not run probes"),
        ) as forbidden:
            self.assertEqual(self.request("GET", endpoint)[0], 403)
            forbidden.assert_not_called()

    def test_pf12a_admin_only_config_history_is_count_only_and_never_rolls_back(self):
        endpoint = "/api/v1/system/configuration/history?from_revision=201&to_revision=202"
        self.assertEqual(self.request("GET", endpoint)[0], 401)
        self.login()

        def fake_bundle(revision, network_objects):
            return json.dumps({"configurationBundle": {
                "context": "server", "sourceRevision": revision,
                "networkObjects": [
                    {"name": "api-key-secret-%d" % i,
                     "value": "192.0.2.%d" % (i + 15), "type": "ip"}
                    for i in range(network_objects)
                ],
                "remoteAccess": {
                    "mode": "whitelist",
                    "rules": [{"enabled": True, "name": "SECRET.JWT.TOKEN"}],
                },
            }})
        plane = ControlPlane(self.tmp)
        try:
            for revision, quantity in ((201, 1), (202, 2)):
                plane.conn.execute(
                    "INSERT INTO config_revisions("
                    "revision,actor,command,created_at,summary) VALUES (?,?,?,?,?)",
                    (revision, "secret.operator@example.test", "api-key", "2026-10-10T00:00:00Z",
                     "token=TOPSECRET"),
                )
                plane.conn.execute(
                    "INSERT INTO revision_snapshots(revision,snapshot_json) VALUES (?,?)",
                    (revision, json.dumps({
                        "snapshot_format": "drlink-revision-configuration-v1",
                        "configuration_bundle": fake_bundle(revision, quantity),
                    })),
                )
            plane.conn.commit()
        finally:
            plane.close()

        code, headers, report = self.request("GET", endpoint)
        self.assertEqual(code, 200, report)
        self.assertNotIn("set-cookie", headers)
        self.assertEqual(report["from_revision"], 201)
        self.assertEqual(report["to_revision"], 202)
        self.assertEqual(report["counts"]["from"]["network_objects"], 1)
        self.assertEqual(report["counts"]["to"]["network_objects"], 2)
        self.assertFalse(report["semantic_equivalence_proven"])
        self.assertFalse(report["rollback_preview"]["may_submit_to_product_authority"])
        self.assertFalse(report["authoritative_mutation"])
        for forbidden in (
            "192.0.2.", "TOPSECRET", "JWT.TOKEN", "secret.operator",
            "configurationBundle", "api-key-secret", "token=",
        ):
            self.assertNotIn(forbidden, json.dumps(report))
        for invalid in (
            "/api/v1/system/configuration/history?from_revision=0&to_revision=201",
            "/api/v1/system/configuration/history?from_revision=201&to_revision=201",
            "/api/v1/system/configuration/history?from_revision=201%3BDROP&to_revision=202",
            "/api/v1/system/configuration/history?from_revision=201&from_revision=200&to_revision=202",
            "/api/v1/system/configuration/history?from_revision=201&to_revision=202&raw=1",
        ):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.request("GET", invalid)[0], 400)
        with WebAuthService(self.tmp) as auth:
            auth.create_operator_local(
                username="history-reader", role="Read Only", password="ReaderPass1",
            )
        code, h, _ = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "history-reader", "password": "ReaderPass1"},
        )
        self.assertEqual(code, 200)
        self.cookie = h["set-cookie"].split(";", 1)[0]
        with mock.patch(
            "drlink_web_service.compare_product_revisions",
            side_effect=AssertionError("no non-admin history read"),
        ) as guarded:
            self.assertEqual(self.request("GET", endpoint)[0], 403)
            guarded.assert_not_called()

    def test_admin_management_ingress_status_is_read_only_and_role_guarded(self):
        # The shared Web ACL must be inspectable by a genuine current Admin
        # session, but not by anonymous or lower-privilege Web operators.
        status, _, _ = self.request("GET", "/api/v1/admin/management-ingress/status")
        self.assertEqual(status, 401)
        self.login()
        status, _, report = self.request(
            "GET", "/api/v1/admin/management-ingress/status"
        )
        self.assertEqual(status, 200, report)
        self.assertEqual(report["web"]["status"], "DISABLED")
        self.assertEqual(report["web"]["source_count"], 0)
        self.assertIsNone(report["web"]["policy_revision"])
        self.assertEqual(report["ssh_host"]["status"], "UNAVAILABLE")
        self.assertFalse(report["apply_available"])
        self.assertNotIn("password", json.dumps(report).lower())
        self.assertNotIn("secret", json.dumps(report).lower())

        # MFA-OFF read-only user still receives a normal user session, but
        # cannot inspect the Administrator-only ingress configuration.
        with WebAuthService(self.tmp) as auth:
            auth.create_operator_local(
                username="reader", role="Read Only", password="ReaderPass1",
            )
        code, hdr, _ = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "reader", "password": "ReaderPass1"},
        )
        self.assertEqual(code, 200)
        self.assertIn("set-cookie", hdr)
        self.cookie = hdr["set-cookie"].split(";", 1)[0]
        status, _, _ = self.request(
            "GET", "/api/v1/admin/management-ingress/status"
        )
        self.assertEqual(status, 403)

    def test_staged_login_http_requires_otp_before_cookie(self):
        status, headers, pending = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "admin", "password": "ValidPass1"},
        )
        self.assertEqual(status, 200, pending)
        self.assertTrue(pending.get("mfa_challenge_required"))
        self.assertNotIn("set-cookie", headers)
        self.assertNotIn("csrf_token", pending)
        self.assertNotIn("session_id", pending)
        with WebAuthService(self.tmp) as auth:
            self.assertEqual(auth.conn.execute(
                "SELECT COUNT(*) FROM web_sessions"
            ).fetchone()[0], 0)

        # A challenge alone has no authenticated privileges; bad factor
        # consumes it without ever producing an HTTP session cookie.
        bad, bad_headers, _ = self.request(
            "POST", "/api/v1/auth/login/complete",
            {"challenge_token": pending["challenge_token"], "totp": "invalid"},
        )
        self.assertEqual(bad, 401)
        self.assertNotIn("set-cookie", bad_headers)

        status, headers, again = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "admin", "password": "ValidPass1"},
        )
        self.assertEqual(status, 200, again)
        done, final_headers, full = self.request(
            "POST", "/api/v1/auth/login/complete",
            {
                "challenge_token": again["challenge_token"],
                "recovery_code": self.recovery_code,
            },
        )
        self.assertEqual(done, 200, full)
        self.assertIn("csrf_token", full)
        self.assertIn("set-cookie", final_headers)
        self.assertIn("HttpOnly", final_headers["set-cookie"])
        self.assertNotIn("session_token", full)

        reuse, reuse_headers, _ = self.request(
            "POST", "/api/v1/auth/login/complete",
            {
                "challenge_token": again["challenge_token"],
                "recovery_code": self.recovery_code,
            },
        )
        self.assertEqual(reuse, 401)
        self.assertNotIn("set-cookie", reuse_headers)

    def test_staged_login_cancel_and_bad_password_are_unprivileged(self):
        bad, hdr, _ = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "admin", "password": "wrong"},
        )
        self.assertEqual(bad, 401)
        self.assertNotIn("set-cookie", hdr)
        st, hdr, challenge = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "admin", "password": "ValidPass1"},
        )
        self.assertEqual(st, 200, challenge)
        self.assertNotIn("set-cookie", hdr)
        cancel, _, cancelled = self.request(
            "POST", "/api/v1/auth/login/cancel",
            {"challenge_token": challenge["challenge_token"]},
        )
        self.assertEqual(cancel, 200)
        self.assertTrue(cancelled["cancelled"])
        verify, vh, _ = self.request(
            "POST", "/api/v1/auth/login/complete",
            {
                "challenge_token": challenge["challenge_token"],
                "recovery_code": self.recovery_code,
            },
        )
        self.assertEqual(verify, 401)
        self.assertNotIn("set-cookie", vh)

    def test_staged_login_source_agent_binding_and_default_off_session(self):
        status, headers, pending = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "admin", "password": "ValidPass1"},
            headers={"User-Agent": "fixture-browser-one"},
        )
        self.assertEqual(status, 200, pending)
        self.assertNotIn("set-cookie", headers)
        denied, denied_headers, _ = self.request(
            "POST", "/api/v1/auth/login/complete",
            {"challenge_token": pending["challenge_token"], "recovery_code": self.recovery_code},
            headers={"User-Agent": "fixture-browser-two"},
        )
        self.assertEqual(denied, 401)
        self.assertNotIn("set-cookie", denied_headers)

        # A user without an MFA requirement still gets an authenticated
        # session on the password stage; no dummy OTP challenge is created.
        with WebAuthService(self.tmp) as auth:
            auth.create_operator_local(
                username="operator", role="Operator", password="OperatorPass1",
            )
        succeeded, cookie_headers, data = self.request(
            "POST", "/api/v1/auth/login/start",
            {"username": "operator", "password": "OperatorPass1"},
        )
        self.assertEqual(succeeded, 200, data)
        self.assertIn("set-cookie", cookie_headers)
        self.assertIn("csrf_token", data)
        self.assertFalse(data.get("mfa_challenge_required", False))

    def test_loopback_health_static_and_security_headers(self):
        status, headers, payload = self.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(payload["service"], "drlink-web")
        self.assertEqual(payload["status"], "ok")
        self.assertIn("content-security-policy", headers)
        self.assertEqual(headers["x-frame-options"], "DENY")

        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Data Relay Link", body)
        self.assertIn("content-security-policy", headers)

        status, app_headers, body = self.request("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertEqual(app_headers.get("cache-control"), "no-cache")
        status, css_headers, _ = self.request("GET", "/styles.css")
        self.assertEqual(status, 200)
        self.assertEqual(css_headers.get("cache-control"), "no-cache")
        status, favicon_headers, icon = self.request("GET", "/favicon.svg")
        self.assertEqual(status, 200)
        self.assertEqual(favicon_headers.get("content-type"), "image/svg+xml")
        self.assertIn('viewBox="0 0 64 64"', icon)
        self.assertIn("<path ", icon)
        # DR Control parity persists only non-security UX preferences locally.
        # Session/authentication material remains cookie/Core-owned.
        source = (ROOT / "web/src/main.tsx").read_text(encoding="utf-8")
        storage_lines = [
            line.strip() for line in source.splitlines()
            if "localStorage." in line and not line.lstrip().startswith("//")
        ]
        self.assertEqual(len(storage_lines), 4, storage_lines)
        self.assertTrue(all(
            "drlink_web_theme" in line or "drlink_web_sidebar_collapsed" in line
            for line in storage_lines
        ))
        self.assertNotIn("sessionStorage", source)
        for forbidden in (
            "drlink_session", "session_token", "csrf_token", "password",
            "totp_secret", "recovery_codes", "enrollment_token",
        ):
            self.assertFalse(
                any(forbidden in line for line in storage_lines),
                "security material must not be persisted in localStorage: %s" % forbidden,
            )
        index = (ROOT / "web/dist/index.html").read_text(encoding="utf-8")
        self.assertNotIn('src="http://', index)
        self.assertNotIn('src="https://', index)
        self.assertNotIn('href="http://', index)
        self.assertNotIn('href="https://', index)

    def test_mfa_enrollment_cancel_route_is_pre_session_and_idempotent(self):
        status, _, payload = self.request(
            "POST",
            "/api/v1/auth/mfa/enroll/cancel",
            {"enrollment_token": "not-a-live-challenge"},
        )
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["cancelled"])

    def test_remote_bind_requires_tls(self):
        with self.assertRaises(ControlPlaneError):
            validate_web_bind("0.0.0.0")
        with self.assertRaises(ControlPlaneError):
            validate_web_bind("192.0.2.10")
        validate_web_bind("127.0.0.1")
        validate_web_bind("::1")

    def test_admin_webhook_test_delivery_is_csrf_guarded_and_audited(self):
        from drlink_webhooks import WebhookStore
        self.login()
        status, _, created = self.request(
            "POST", "/api/v1/webhooks",
            {"name": "test-sink", "url": "https://hooks.example.org/events",
             "event_classes": ["security.lifecycle"]},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, created)
        self.assertTrue(created["secret"])
        identifier = created["id"]
        status, _, _ = self.request(
            "POST", "/api/v1/webhooks/test", {"webhook_id": identifier},
        )
        self.assertEqual(status, 403)
        status, _, queued = self.request(
            "POST", "/api/v1/webhooks/test", {"webhook_id": identifier},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, queued)
        self.assertEqual(queued["status"], "QUEUED")
        self.assertNotIn(created["secret"], json.dumps(queued))
        with WebhookStore(self.tmp) as store:
            row = store.conn.execute(
                "SELECT status FROM management_webhook_outbox WHERE event_id=?",
                (queued["event_id"],),
            ).fetchone()
            self.assertEqual(row["status"], "PENDING")
            audit = store.conn.execute(
                "SELECT actor_id FROM audit_events WHERE "
                "event_type='management_webhook.test_requested' AND entity_id=?",
                (identifier,),
            ).fetchone()
            self.assertTrue(audit["actor_id"].startswith("web:wop_"))
            self.assertNotIn(created["secret"], audit["actor_id"])
        status, _, result = self.request(
            "POST", "/api/v1/webhooks/disable", {"webhook_id": identifier},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, result)
        self.assertFalse(result["enabled"])
        status, _, _ = self.request(
            "POST", "/api/v1/webhooks/enable", {"webhook_id": identifier},
        )
        self.assertEqual(status, 403)
        status, _, result = self.request(
            "POST", "/api/v1/webhooks/enable", {"webhook_id": identifier},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["enabled"])
        with WebhookStore(self.tmp) as store:
            audit = store.conn.execute(
                "SELECT actor_id FROM audit_events WHERE "
                "event_type='management_webhook.enabled' AND entity_id=?",
                (identifier,),
            ).fetchone()
            self.assertTrue(audit["actor_id"].startswith("web:wop_"))

    def test_agent_rollout_preview_is_admin_csrf_guarded_and_does_not_enqueue(self):
        self.login()
        from drlink_v30_jobs import ManagementJobEngine
        artifact = {
            "version": "3.0.0-rc.1",
            "source_ref": "a" * 40,
            "sha256": "b" * 64,
        }
        request = {
            "targets": ["host-a"], "artifact": artifact, "wave_size": 1,
        }
        with ManagementJobEngine(self.tmp) as engine:
            before = engine.conn.execute(
                "SELECT COUNT(*) FROM management_jobs"
            ).fetchone()[0]
        path = "/api/v1/jobs/agent-update-rollout/preview"
        status, _, _ = self.request("POST", path, request)
        self.assertEqual(status, 403)
        status, _, preview = self.request(
            "POST", path, request, headers={"X-CSRF-Token": self.csrf}
        )
        self.assertEqual(status, 200, preview)
        self.assertTrue(preview["read_only"])
        self.assertTrue(preview["eligible"])
        self.assertFalse(preview["ready_to_apply"])
        self.assertEqual(preview["artifact_qualification"], "NOT_VERIFIED")
        self.assertFalse(preview["creates_job"])
        self.assertEqual(preview["canary_targets"], ["host-a"])
        self.assertEqual(preview["failure_threshold_percent"], 0)
        self.assertEqual(preview["planned_batches"], [
            {"phase": "CANARY", "batch": 1, "targets": ["host-a"]},
        ])
        self.assertTrue(preview["requires_fresh_validation_on_apply"])
        with ManagementJobEngine(self.tmp) as engine:
            after = engine.conn.execute(
                "SELECT COUNT(*) FROM management_jobs"
            ).fetchone()[0]
        self.assertEqual(after, before)
        # Preview is advisory. Until the canonical signed-Agent updater and
        # rollback have been qualified, a direct POST must not enqueue work.
        status, _, refused = self.request(
            "POST", "/api/v1/jobs/agent-update-rollout", request,
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertNotEqual(status, 200, refused)
        self.assertIn("error", refused)
        with ManagementJobEngine(self.tmp) as engine:
            self.assertEqual(
                engine.conn.execute("SELECT COUNT(*) FROM management_jobs").fetchone()[0],
                before,
            )

    def test_rollout_job_detail_reports_recovery_without_claiming_live_update(self):
        self.login()
        from drlink_v30_jobs import ManagementJobEngine, FAILED
        artifact = {
            "version": "3.0.0-rc.1",
            "source_ref": "a" * 40,
            "sha256": "b" * 64,
        }
        with ManagementJobEngine(self.tmp) as engine:
            job = engine.enqueue_rollout(
                targets=("host-a",), canary_targets=("host-a",),
                artifact=artifact, requested_by="local-fixture",
                wave_size=1,
            )
            claims = engine.claim_targets(worker_id="fixture-only", limit=1)
            self.assertEqual(len(claims), 1)
            engine.complete_target(
                job_id=job["id"], target_id="host-a",
                claim_token=claims[0]["claim_token"], status=FAILED,
                error="SIMULATED_CANARY_FAILURE",
            )
        status, _, detail = self.request("GET", "/api/v1/jobs/" + job["id"])
        self.assertEqual(status, 200, detail)
        self.assertEqual(detail["job_type"], "agent-update-rollout")
        progress = detail["rollout_progress"]
        self.assertEqual(progress["phase"], "HALTED")
        self.assertEqual(progress["halt_reason"], "CANARY_FAILED")
        self.assertEqual(progress["update_outcome_qualification"], "NOT_VERIFIED")
        self.assertFalse(progress["signed_agent_update_verified"])
        self.assertFalse(progress["post_update_health_verified"])
        self.assertFalse(progress["rollback_verified"])
        self.assertTrue(progress["operator_reconciliation_required"])
        self.assertIn("rollback", progress["recovery_guidance"])
        self.assertNotIn("artifact", progress)
        self.assertNotIn("source_ref", progress)
        self.assertIn("SIMULATED_CANARY_FAILURE", detail["targets"][0]["error"])
        # A deliberately simulated Job status is never proof of a signed
        # Agent install and must not enable Web/public rollout Apply.
        with ManagementJobEngine(self.tmp) as engine:
            self.assertEqual(engine.claim_targets(
                worker_id="following-wave", limit=1,
            ), [])

    def test_auth_required_on_loopback_and_read_views(self):
        status, _, _ = self.request("GET", "/api/v1/overview")
        self.assertEqual(status, 401)
        self.login()

        for path in (
            "/api/v1/session",
            "/api/v1/overview",
            "/api/v1/inventory?resource_type=managed-host&limit=10",
            "/api/v1/search?q=alpha&limit=10",
            "/api/v1/policies?limit=10",
            "/api/v1/versions",
            "/api/v1/system",
            "/api/v1/audit?limit=10",
            "/api/v1/revisions?limit=10",
            "/api/v1/health",
            "/api/v1/jobs?limit=10",
            "/api/v1/saved-views",
            "/api/v1/sessions",
        ):
            status, _, payload = self.request("GET", path)
            self.assertEqual(status, 200, (path, payload))

        # Per-plane bounded reads support real opaque Core pagination while
        # preserving the old unscoped, combined Policy API for existing clients.
        for plane in ("remote", "internet", "ai"):
            path = "/api/v1/policies?plane=%s&limit=1" % plane
            status, _, scoped = self.request("GET", path)
            self.assertEqual(status, 200, (plane, scoped))
            self.assertEqual(scoped["plane"], plane)
            self.assertEqual(scoped["limit"], 1)
            self.assertIn("next_cursor", scoped)
            self.assertLessEqual(len(scoped["items"]), 1)
            status, _, invalid = self.request("GET", path + "&cursor=invalid")
            self.assertEqual(status, 400, (plane, invalid))

        status, _, versions = self.request("GET", "/api/v1/versions")
        self.assertEqual(status, 200)
        self.assertEqual(versions["server_version"], "3.0.0")
        self.assertEqual(versions["drift_count"], 1)

        status, _, system = self.request("GET", "/api/v1/system")
        self.assertEqual(status, 200, system)
        self.assertTrue(system["read_only"])
        self.assertTrue(system["side_effect_free"])
        self.assertEqual(system["identity"]["project_version"], "3.0.0")
        self.assertEqual(system["backup"]["directory"], "/var/lib/drlink/backups")

    def test_core_selector_search_uses_authenticated_read_only_inventory(self):
        """UXB-07: bounded exact Core names, never a fabricated/authoritative UI cache."""
        status, _, unauthenticated = self.request(
            "GET", "/api/v1/inventory?resource_type=network-object&q=office&limit=50"
        )
        self.assertEqual(status, 401, unauthenticated)

        plane = ControlPlane(self.tmp)
        try:
            v24.set_network_object(
                plane, "office-edge-07", type="ip",
                value="198.51.100.47", oneshot=True,
            )
            v24.set_service_object(
                plane, "ssh-admin-07", type="tcp", port=22, oneshot=True,
            )
            revision = plane.current_revision()
        finally:
            plane.close()

        self.login()
        status, _, snapshot = self.request("GET", "/api/v1/objects-groups?limit=50")
        self.assertEqual(status, 200, snapshot)
        self.assertIn("network-object", snapshot.get("resources", {}))
        self.assertIn("network-group", snapshot["resources"])
        self.assertIn("service-object", snapshot["resources"])
        self.assertIn("permission-group", snapshot["resources"])
        self.assertIn("ai-identity", snapshot["resources"])
        self.assertTrue(any(
            item["name"] == "office-edge-07"
            for item in snapshot["resources"]["network-object"]["items"]
        ), snapshot)

        for resource, needle, expected in (
            ("network-object", "office", "office-edge-07"),
            ("service-object", "ssh-admin", "ssh-admin-07"),
        ):
            status, _, result = self.request(
                "GET", "/api/v1/inventory?resource_type=%s&q=%s&limit=50"
                % (resource, needle)
            )
            self.assertEqual(status, 200, result)
            self.assertIn(expected, [item["name"] for item in result["items"]])
            self.assertIn("next_cursor", result)

        status, _, absent = self.request(
            "GET", "/api/v1/inventory?resource_type=network-object&q=no-such-07&limit=50"
        )
        self.assertEqual(status, 200, absent)
        self.assertEqual(absent["items"], [])

        readonly = ControlPlane(self.tmp, read_only=True)
        try:
            self.assertEqual(readonly.current_revision(), revision)
        finally:
            readonly.close()

    def test_system_validation_routes_are_csrf_protected_and_non_mutating(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            revision = plane.current_revision()
        finally:
            plane.close()

        status, _, _ = self.request(
            "POST", "/api/v1/system/certificate/preflight", {}
        )
        self.assertEqual(status, 403)

        status, _, preflight = self.request(
            "POST",
            "/api/v1/system/certificate/preflight",
            {},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, preflight)
        self.assertIn("hostname", preflight["error"].lower())

        status, _, outside = self.request(
            "POST",
            "/api/v1/system/backup/validate",
            {"path": "/etc/passwd"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, outside)
        self.assertIn("/var/lib/drlink/backups/", outside["error"])

        status, _, missing = self.request(
            "POST",
            "/api/v1/system/backup/validate",
            {"path": "/var/lib/drlink/backups/missing.tar.gz"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, missing)
        self.assertFalse(missing["valid"])
        self.assertFalse(missing["authoritative_mutation"])
        self.assertEqual(
            missing["path"], "/var/lib/drlink/backups/missing.tar.gz"
        )

        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), revision)
        finally:
            plane.close()

    def test_certificate_renew_route_requires_csrf_and_explicit_confirmation(self):
        login = self.login()
        operator_id = login["operator"]["id"]

        status, _, _ = self.request(
            "POST",
            "/api/v1/system/certificate/renew",
            {"confirmation": "RENEW"},
        )
        self.assertEqual(status, 403)

        status, _, denied = self.request(
            "POST",
            "/api/v1/system/certificate/renew",
            {"confirmation": ""},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied)
        self.assertIn("confirmation", denied["error"].lower())

        from unittest import mock
        with mock.patch(
            "drlink_management_core.ManagementSystemService.certificate_renew",
            return_value={
                "renewed": False,
                "reason": "not_due",
                "failure_class": "",
                "certificate": {"hostname": "mcp.example.test"},
                "authoritative_mutation": False,
            },
        ) as renew:
            status, _, result = self.request(
                "POST",
                "/api/v1/system/certificate/renew",
                {"confirmation": "RENEW"},
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, result)
        self.assertFalse(result["renewed"])
        renew.assert_called_once_with(actor_id="web:%s" % operator_id)

    def test_certificate_lifecycle_and_update_routes_use_core_guards(self):
        login = self.login()
        operator_id = login["operator"]["id"]

        status, _, denied = self.request(
            "POST",
            "/api/v1/system/certificate/configure",
            {"mode": "private-ca", "hostname": "mcp.example.test"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied)
        self.assertIn("confirmation", denied["error"].lower())

        from unittest import mock
        with mock.patch(
            "drlink_management_core.ManagementSystemService.certificate_configure",
            return_value={
                "status": "CONFIGURED",
                "certificate": {"hostname": "mcp.example.test"},
                "authoritative_mutation": True,
            },
        ) as configure:
            status, _, configured = self.request(
                "POST",
                "/api/v1/system/certificate/configure",
                {
                    "mode": "private-ca",
                    "hostname": "mcp.example.test",
                    "contact_email": "ops@example.test",
                    "acme_environment": "staging",
                    "confirmation": "APPLY",
                },
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, configured)
        configure.assert_called_once_with(
            {
                "mode": "private-ca",
                "hostname": "mcp.example.test",
                "contact_email": "ops@example.test",
                "acme_environment": "staging",
            },
            actor_id="web:%s" % operator_id,
        )

        with mock.patch(
            "drlink_management_core.ManagementSystemService.certificate_issue",
            return_value={
                "status": "ISSUED",
                "certificate": {"hostname": "mcp.example.test"},
                "authoritative_mutation": True,
            },
        ) as issue:
            status, _, issued = self.request(
                "POST",
                "/api/v1/system/certificate/issue",
                {"confirmation": "ISSUE"},
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, issued)
        issue.assert_called_once_with(actor_id="web:%s" % operator_id)

        with mock.patch(
            "drlink_management_core.ManagementSystemService.certificate_import",
            return_value={
                "status": "IMPORTED",
                "certificate": {"hostname": "mcp.example.test"},
                "authoritative_mutation": True,
            },
        ) as imported:
            status, _, imported_result = self.request(
                "POST",
                "/api/v1/system/certificate/import",
                {
                    "cert_pem": "CERTIFICATE-PEM",
                    "key_pem": "PRIVATE-KEY-PEM",
                    "chain_pem": "CHAIN-PEM",
                    "confirmation": "IMPORT",
                },
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, imported_result)
        self.assertNotIn("PRIVATE-KEY-PEM", json.dumps(imported_result))
        imported.assert_called_once_with(
            cert_pem="CERTIFICATE-PEM",
            key_pem="PRIVATE-KEY-PEM",
            chain_pem="CHAIN-PEM",
            actor_id="web:%s" % operator_id,
        )

        with mock.patch(
            "drlink_management_core.ManagementSystemService.update_check",
            return_value={
                "target": "product",
                "status": "CHECKED",
                "availability": "AVAILABLE",
                "authoritative_mutation": False,
            },
        ) as check:
            status, _, checked = self.request(
                "POST",
                "/api/v1/system/update/check",
                {"target": "product"},
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, checked)
        self.assertEqual(checked["availability"], "AVAILABLE")
        check.assert_called_once_with("product")

        status, _, denied_product = self.request(
            "POST",
            "/api/v1/system/update/product",
            {"confirmation": ""},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied_product)
        with mock.patch(
            "drlink_management_core.ManagementSystemService.update_product_apply",
            return_value={
                "target": "product",
                "status": "UPDATED",
                "authoritative_mutation": True,
            },
        ) as product_update:
            status, _, product_updated = self.request(
                "POST",
                "/api/v1/system/update/product",
                {"confirmation": "UPDATE PRODUCT"},
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, product_updated)
        product_update.assert_called_once_with(actor_id="web:%s" % operator_id)

        status, _, denied = self.request(
            "POST",
            "/api/v1/system/update/engine",
            {"confirmation": ""},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied)
        with mock.patch(
            "drlink_management_core.ManagementSystemService.update_engine_apply",
            return_value={
                "target": "engine",
                "status": "UPDATED",
                "authoritative_mutation": True,
            },
        ) as update:
            status, _, updated = self.request(
                "POST",
                "/api/v1/system/update/engine",
                {"confirmation": "UPDATE ENGINE"},
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, updated)
        update.assert_called_once_with(actor_id="web:%s" % operator_id)

    def test_restore_requires_admin_confirmation_revokes_sessions_and_clears_cookie(self):
        login = self.login()
        operator_id = login["operator"]["id"]

        status, _, _ = self.request(
            "POST",
            "/api/v1/system/restore",
            {
                "path": "/var/lib/drlink/backups/test.tar.gz",
                "confirmation": "RESTORE",
            },
        )
        self.assertEqual(status, 403)

        status, _, denied = self.request(
            "POST",
            "/api/v1/system/restore",
            {
                "path": "/var/lib/drlink/backups/test.tar.gz",
                "confirmation": "",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied)
        self.assertIn("confirmation", denied["error"].lower())

        status, _, session = self.request("GET", "/api/v1/session")
        self.assertEqual(status, 200, session)

        from unittest import mock
        with mock.patch(
            "drlink_management_core.ManagementSystemService.restore_apply",
            return_value={
                "status": "RESTORED",
                "path": "/var/lib/drlink/backups/test.tar.gz",
                "web_reauth_required": True,
                "sessions_must_be_revoked": True,
                "recovery_authority": True,
                "authoritative_mutation": True,
            },
        ) as restore:
            status, headers, result = self.request(
                "POST",
                "/api/v1/system/restore",
                {
                    "path": "/var/lib/drlink/backups/test.tar.gz",
                    "confirmation": "RESTORE",
                },
                headers={"X-CSRF-Token": self.csrf},
            )
        self.assertEqual(status, 200, result)
        self.assertEqual(result["status"], "RESTORED")
        self.assertTrue(result["web_reauth_required"])
        self.assertGreaterEqual(result["web_sessions_revoked"], 1)
        self.assertIn("Max-Age=0", headers.get("set-cookie", ""))
        restore.assert_called_once_with(
            "/var/lib/drlink/backups/test.tar.gz",
            actor_id="web:%s" % operator_id,
            confirmation="RESTORE",
        )

        status, _, _ = self.request("GET", "/api/v1/session")
        self.assertEqual(status, 401)

    def test_system_artifact_routes_are_csrf_protected_and_bounded(self):
        self.login()

        def fake_run(command, **kwargs):
            output = Path(command[-1])
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(b"web-artifact")
            return __import__("subprocess").CompletedProcess(
                args=command, returncode=0, stdout="created\n", stderr=""
            )

        for path in (
            "/api/v1/system/backup/create",
            "/api/v1/system/support-bundle",
        ):
            status, _, _ = self.request("POST", path, {})
            self.assertEqual(status, 403, path)

        from unittest import mock
        with mock.patch(
            "drlink_management_system.subprocess.run", side_effect=fake_run
        ):
            status, _, backup = self.request(
                "POST",
                "/api/v1/system/backup/create",
                {},
                headers={"X-CSRF-Token": self.csrf},
            )
            self.assertEqual(status, 200, backup)
            self.assertEqual(backup["status"], "CREATED")
            self.assertTrue(backup["protected_artifact"])
            self.assertFalse(backup["download_exposed"])
            self.assertTrue(
                backup["path"].startswith("/var/lib/drlink/backups/")
            )

            status, _, support = self.request(
                "POST",
                "/api/v1/system/support-bundle",
                {},
                headers={"X-CSRF-Token": self.csrf},
            )
            self.assertEqual(status, 200, support)
            self.assertEqual(support["status"], "CREATED")
            self.assertTrue(support["sanitized"])
            self.assertFalse(support["download_exposed"])
            self.assertTrue(
                support["path"].startswith("/var/lib/drlink/support-bundles/")
            )

        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(
                plane.conn.execute(
                    "SELECT COUNT(*) FROM config_revisions"
                ).fetchone()[0],
                plane.current_revision(),
            )
        finally:
            plane.close()

    def test_session_reload_recovers_csrf_without_weaker_post_authorization(self):
        # A real browser refresh restores the HttpOnly session cookie but
        # clears the JS-held CSRF token. The same authenticated Web session
        # must recover a usable, stable CSRF value without relogin, cookie
        # disclosure, extra grants or persistent browser secret storage.
        original = self.login()
        status, _, denied = self.request(
            "POST", "/api/v1/policy-tests/run", {"required_only": True}
        )
        self.assertEqual(status, 403, denied)

        status, headers, session = self.request("GET", "/api/v1/session")
        self.assertEqual(status, 200, session)
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(session["csrf_token"], original["csrf_token"])
        self.assertNotIn("session_token", session)
        self.assertNotIn("_session_token", session)
        status, _, second = self.request("GET", "/api/v1/session")
        self.assertEqual(status, 200, second)
        self.assertEqual(second["csrf_token"], session["csrf_token"])

        status, _, blocked = self.request(
            "POST", "/api/v1/policy-tests/run", {"required_only": True},
            headers={"X-CSRF-Token": "invalid"},
        )
        self.assertEqual(status, 403, blocked)
        status, _, result = self.request(
            "POST", "/api/v1/policy-tests/run", {"required_only": True},
            headers={"X-CSRF-Token": session["csrf_token"]},
        )
        self.assertEqual(status, 200, result)
        self.assertTrue(result["ok"])
        status, _, _ = self.request(
            "POST", "/api/v1/auth/logout", {},
            headers={"X-CSRF-Token": session["csrf_token"]},
        )
        self.assertEqual(status, 200)
        status, _, _ = self.request("GET", "/api/v1/session")
        self.assertEqual(status, 401)

    def test_session_reload_keeps_pre_upgrade_tabs_and_csrf_fail_closed(self):
        # Upgrade-compatible: an existing Web session stored a random CSRF
        # digest. Its already-open tab and the reloaded/new tab must BOTH work
        # without exposing the HttpOnly bearer session token.
        import hashlib

        issued = self.login()
        legacy = "legacy-session-csrf-issued-before-upgrade"
        with WebAuthService(self.tmp) as auth:
            auth.conn.execute(
                "UPDATE web_sessions SET csrf_hash=? WHERE id=?",
                (hashlib.sha256(legacy.encode("utf-8")).hexdigest(),
                 issued["session_id"]),
            )
        status, _, session = self.request("GET", "/api/v1/session")
        self.assertEqual(status, 200, session)
        self.assertEqual(session["csrf_token"], issued["csrf_token"])
        for token in (legacy, session["csrf_token"]):
            status, _, result = self.request(
                "POST", "/api/v1/policy-tests/run", {"required_only": True},
                headers={"X-CSRF-Token": token},
            )
            self.assertEqual(status, 200, (token == legacy, result))
            self.assertTrue(result["ok"])
        status, _, _ = self.request(
            "POST", "/api/v1/policy-tests/run", {"required_only": True},
            headers={"X-CSRF-Token": "forged"},
        )
        self.assertEqual(status, 403)

    def test_csrf_protects_web_preferences_and_logout(self):
        self.login()
        status, _, _ = self.request(
            "POST", "/api/v1/saved-views", {"name": "Offline", "payload": {}}
        )
        self.assertEqual(status, 403)

        status, _, saved = self.request(
            "POST",
            "/api/v1/saved-views",
            {"name": "Offline", "payload": {"filter": "offline"}},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, saved)
        status, _, views = self.request("GET", "/api/v1/saved-views")
        self.assertEqual(status, 200)
        self.assertEqual(views["items"][0]["name"], "Offline")

        status, headers, payload = self.request(
            "POST",
            "/api/v1/auth/logout",
            {},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "logged_out")
        self.assertIn("Max-Age=0", headers.get("set-cookie", ""))

    def test_policy_trace_and_saved_regression_test_routes(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            v24.set_network_object(
                plane, "trace-src", type="ip", value="198.51.100.10",
                oneshot=True, confirm=True,
            )
            v24.set_network_object(
                plane, "trace-dst", type="ip", value="198.51.100.20",
                oneshot=True, confirm=True,
            )
            v24.set_service_object(
                plane, "trace-ssh", type="tcp", port=22,
                oneshot=True, confirm=True,
            )
            v24.set_access_rule(
                plane,
                "remote",
                "trace-allow",
                mode="whitelist",
                source="trace-src",
                destination="trace-dst",
                service="trace-ssh",
                enabled=True,
                oneshot=True,
                confirm=True,
            )
            revision = plane.current_revision()
        finally:
            plane.close()

        flow = {
            "plane": "remote",
            "source": "trace-src",
            "destination": "trace-dst",
            "service": "trace-ssh",
        }
        status, _, _ = self.request(
            "POST", "/api/v1/policy/trace", flow
        )
        self.assertEqual(status, 403)

        status, _, trace = self.request(
            "POST",
            "/api/v1/policy/trace",
            flow,
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, trace)
        self.assertEqual(trace["final"]["result"], "ALLOW")
        self.assertIn("trace-allow", trace["policy"]["matched_rules"])

        status, _, graph = self.request(
            "GET", "/api/v1/policy/graph?plane=remote"
        )
        self.assertEqual(status, 200, graph)
        graph_flow = next(
            item
            for item in graph["paths"]
            if item["input"].get("source") == "trace-src"
            and item["input"].get("destination") == "trace-dst"
            and item["input"].get("service") == "trace-ssh"
        )
        self.assertEqual(graph_flow["decision"], "ALLOW")
        self.assertIn("trace-allow", graph_flow["rules"])
        self.assertFalse(graph["network_topology"])

        status, _, guided = self.request(
            "POST",
            "/api/v1/guided/preview",
            {
                "change_type": "remote-access-rule",
                "payload": {
                    "operation": "set",
                    "name": "trace-allow",
                    "enabled": False,
                },
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, guided)
        self.assertTrue(guided["blast_radius"]["access_narrowed"])
        self.assertTrue(guided["blast_radius"]["newly_blocked"])
        self.assertIsNotNone(guided["graph_overlay"])
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), revision)
            self.assertTrue(bool(plane._get_rule("remote", "trace-allow")["enabled"]))
        finally:
            plane.close()

        status, _, listed = self.request("GET", "/api/v1/policy-tests")
        self.assertEqual(status, 200, listed)
        self.assertEqual(listed["count"], 0)

        definition = {
            "name": "web-critical-ssh",
            **flow,
            "expected": "ALLOW",
            "required": True,
            "enabled": True,
        }
        status, _, preview = self.request(
            "POST",
            "/api/v1/policy-tests/preview",
            {"operation": "set", "definition": definition},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        self.assertEqual(preview["confirmation_class"], "APPLY")
        self.assertTrue(preview["preview"]["assertion_ok"])

        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), revision)
            self.assertEqual(
                plane.conn.execute(
                    "SELECT COUNT(*) FROM management_policy_tests"
                ).fetchone()[0],
                0,
            )
        finally:
            plane.close()

        status, _, denied = self.request(
            "POST",
            "/api/v1/policy-tests/apply",
            {
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "SAVE",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied)

        status, _, applied = self.request(
            "POST",
            "/api/v1/policy-tests/apply",
            {
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "APPLY",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        self.assertEqual(applied["status"], "APPLIED")

        status, _, run = self.request(
            "POST",
            "/api/v1/policy-tests/run",
            {"required_only": True},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, run)
        self.assertTrue(run["ok"])
        self.assertEqual(run["passed"], 1)
        self.assertEqual(run["required_failed"], 0)

        status, _, listed = self.request("GET", "/api/v1/policy-tests")
        self.assertEqual(status, 200, listed)
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["items"][0]["name"], "web-critical-ssh")

    def test_host_admission_change_plan_web_csrf_and_typed_confirmation(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            before = plane.current_revision()
            self.assertEqual(plane.require_client("host-a")["admission_state"], "APPROVED")
        finally:
            plane.close()
        preview_path = "/api/v1/managed-hosts/admission/preview"
        apply_path = "/api/v1/managed-hosts/admission/apply"

        status, _, _ = self.request(
            "POST", preview_path, {"host": "host-a", "operation": "quarantine"},
        )
        self.assertEqual(status, 403)  # CSRF is mandatory.
        status, _, preview = self.request(
            "POST", preview_path, {"host": "host-a", "operation": "quarantine"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        self.assertEqual(preview["confirmation_class"], "QUARANTINE")
        self.assertFalse(preview["impact"]["access_broadened"])
        self.assertIn("port reservations", preview["impact"]["kept"])
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before)
        finally:
            plane.close()

        status, _, denied = self.request(
            "POST", apply_path,
            {"change_plan_id": preview["change_plan_id"], "confirmation": "APPROVE"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied)
        status, _, applied = self.request(
            "POST", apply_path,
            {"change_plan_id": preview["change_plan_id"], "confirmation": "QUARANTINE"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        self.assertEqual(applied["revision"], before + 1)
        plane = ControlPlane(self.tmp)
        try:
            row = plane.require_client("host-a")
            self.assertEqual(row["admission_state"], "QUARANTINED")
            self.assertEqual(row["trust_status"], "trusted")
            self.assertEqual(int(row["connected"]), 1)
        finally:
            plane.close()

        status, _, restore = self.request(
            "POST", preview_path, {"host": "host-a", "operation": "approve"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, restore)
        self.assertTrue(restore["impact"]["access_broadened"])
        status, _, restored = self.request(
            "POST", apply_path,
            {"change_plan_id": restore["change_plan_id"], "confirmation": "APPROVE"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, restored)
        self.assertEqual(restored["revision"], before + 2)
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(
                plane.require_client("host-a")["admission_state"], "APPROVED"
            )
        finally:
            plane.close()

    def test_managed_host_lifecycle_requires_admin_csrf_and_typed_confirmation(self):
        login = self.login()
        operator_id = login["operator"]["id"]

        status, _, _ = self.request(
            "POST",
            "/api/v1/managed-hosts/lifecycle/preview",
            {"host": "host-a", "operation": "revoke-trust"},
        )
        self.assertEqual(status, 403)

        plane = ControlPlane(self.tmp)
        try:
            before = plane.current_revision()
            trust_before = str(plane.require_client("host-a")["trust_status"])
        finally:
            plane.close()

        status, _, preview = self.request(
            "POST",
            "/api/v1/managed-hosts/lifecycle/preview",
            {"host": "host-a", "operation": "revoke-trust"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        self.assertEqual(preview["confirmation_class"], "REVOKE")
        self.assertIn("published services", preview["impact"]["kept"])

        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before)
            self.assertEqual(
                str(plane.require_client("host-a")["trust_status"]),
                trust_before,
            )
        finally:
            plane.close()

        status, _, denied = self.request(
            "POST",
            "/api/v1/managed-hosts/lifecycle/apply",
            {
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "APPLY",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, denied)
        self.assertIn("REVOKE", denied["error"])

        status, _, applied = self.request(
            "POST",
            "/api/v1/managed-hosts/lifecycle/apply",
            {
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "REVOKE",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        self.assertEqual(applied["status"], "APPLIED")

        plane = ControlPlane(self.tmp)
        try:
            row = plane.require_client("host-a")
            self.assertEqual(str(row["trust_status"]), "revoked")
            self.assertEqual(plane.current_revision(), before + 1)
            revision = plane.conn.execute(
                "SELECT actor FROM config_revisions WHERE revision=?",
                (before + 1,),
            ).fetchone()
            self.assertEqual(revision["actor"], "web:%s" % operator_id)
            audit = plane.conn.execute(
                "SELECT actor_id,interface FROM audit_events "
                "WHERE revision=? ORDER BY id DESC LIMIT 1",
                (before + 1,),
            ).fetchone()
            self.assertEqual(audit["actor_id"], "web:%s" % operator_id)
            self.assertEqual(audit["interface"], "WEB")
        finally:
            plane.close()

    def test_guided_change_preview_and_apply_use_csrf_and_core_plan(self):
        self.login()
        status, _, payload = self.request(
            "POST",
            "/api/v1/guided/preview",
            {
                "change_type": "network-object",
                "payload": {
                    "name": "web-office",
                    "type": "ip",
                    "value": "198.51.100.44",
                },
            },
        )
        self.assertEqual(status, 403)

        status, _, preview = self.request(
            "POST",
            "/api/v1/guided/preview",
            {
                "change_type": "network-object",
                "payload": {
                    "name": "web-office",
                    "type": "ip",
                    "value": "198.51.100.44",
                },
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        plane = ControlPlane(self.tmp)
        try:
            self.assertIsNone(plane.get_object("web-office"))
            before = plane.current_revision()
        finally:
            plane.close()

        status, _, applied = self.request(
            "POST",
            "/api/v1/guided/apply",
            {
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "APPLY",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        self.assertEqual(applied["revision"], before + 1)
        plane = ControlPlane(self.tmp)
        try:
            self.assertIsNotNone(plane.get_object("web-office"))
        finally:
            plane.close()

    def test_remote_service_preview_apply_queues_agent_job_without_false_success(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            v24.set_service_object(plane, "web-rs-ssh", type="tcp", port=22, oneshot=True)
            plane.refresh_agent_lifecycle("host-a", "connected")
            before = plane.current_revision()
        finally:
            plane.close()
        body = {
            "owner": "host-a",
            "name": "web-rs",
            "operation": "set",
            "destination": "this-host",
            "service": "web-rs-ssh",
            "enabled": True,
        }
        status, _, _ = self.request("POST", "/api/v1/remote-services/preview", body)
        self.assertEqual(status, 403)
        status, _, preview = self.request(
            "POST", "/api/v1/remote-services/preview", body,
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        self.assertEqual(preview["owner"]["connectivity"], "connected")
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before)
            self.assertIsNone(
                plane.conn.execute("SELECT id FROM published_services WHERE name='web-rs'").fetchone()
            )
        finally:
            plane.close()
        status, _, queued = self.request(
            "POST",
            "/api/v1/remote-services/apply",
            {"change_plan_id": preview["change_plan_id"], "confirmation": "APPLY"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, queued)
        self.assertEqual(queued["status"], "QUEUED")
        status, _, job = self.request("GET", "/api/v1/jobs/" + queued["job_id"])
        self.assertEqual(status, 200, job)
        self.assertEqual(job["status"], "QUEUED")
        self.assertEqual(job["targets"][0]["target_id"], "host-a")
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before)
        finally:
            plane.close()

    def test_zero_touch_enrollment_is_admin_csrf_protected_and_redacted_in_history(self):
        self.login()
        material = frp_pki.ensure_pki(Path(self.tmp, "etc/drlink/pki"), "127.0.0.1")
        Path(self.tmp, "etc/drlink/config.json").write_text(
            json.dumps({
                "role": "server",
                "allocator_public_url": "https://127.0.0.1:9443/enroll",
                "tls_ca_cert": "/etc/drlink/pki/ca.crt",
                "enrollments_dir": "/var/lib/drlink/enrollments",
                "bootstrap_dir": "/var/lib/drlink/bootstrap",
                "registry_file": "/var/lib/drlink/registry.json",
                "enrollment_retention_days": 30,
            }) + "\n", encoding="utf-8"
        )
        self.assertTrue(Path(material["ca_crt"]).is_file())
        body = {"platform": "linux", "ttl_seconds": 600, "label": "web-agent"}
        status, _, _ = self.request("POST", "/api/v1/enrollments/zero-touch", body)
        self.assertEqual(status, 403)
        status, _, issued = self.request(
            "POST",
            "/api/v1/enrollments/zero-touch",
            body,
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, issued)
        self.assertTrue(issued["display_once"])
        self.assertTrue(issued["command"])
        self.assertIs(issued["pre_approved"], False)
        status, _, approved = self.request(
            "POST", "/api/v1/enrollments/zero-touch",
            {**body, "label": "preapproved-web-agent", "pre_approved": True},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, approved)
        self.assertIs(approved["pre_approved"], True)
        status, _, bad_type = self.request(
            "POST", "/api/v1/enrollments/zero-touch",
            {**body, "pre_approved": "true"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, bad_type)
        status, _, listing = self.request("GET", "/api/v1/enrollments?limit=10")
        self.assertEqual(status, 200, listing)
        self.assertEqual(listing["total"], 2)
        serialized = json.dumps(listing)
        self.assertNotIn(approved["command"], serialized)
        self.assertNotIn(issued["command"], serialized)
        self.assertNotIn("command", serialized.lower())
        self.assertNotIn("secret", serialized.lower())

        status, _, manual = self.request(
            "POST",
            "/api/v1/enrollments/manual",
            {"platform": "linux", "ttl_seconds": 600, "label": "manual-web-agent"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, manual)
        self.assertTrue(manual["enrollment_code"])
        self.assertNotIn(manual["enrollment_code"], manual["command"])
        status, _, listing = self.request("GET", "/api/v1/enrollments?limit=10")
        self.assertEqual(status, 200, listing)
        self.assertEqual(listing["total"], 3)
        serialized = json.dumps(listing)
        self.assertNotIn(manual["enrollment_code"], serialized)

    def test_guided_remote_access_rule_web_parity(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            v24.set_network_object(plane, "web-src", type="ip", value="198.51.100.10", oneshot=True)
            v24.set_network_object(plane, "web-dst", type="ip", value="198.51.100.20", oneshot=True)
            v24.set_service_object(plane, "web-ssh", type="tcp", port=22, oneshot=True)
            before = plane.current_revision()
        finally:
            plane.close()
        status, _, preview = self.request(
            "POST",
            "/api/v1/guided/preview",
            {
                "change_type": "remote-access-rule",
                "payload": {
                    "name": "web-allow-ssh",
                    "mode": "whitelist",
                    "source": "web-src",
                    "destination": "web-dst",
                    "service": "web-ssh",
                    "enabled": True,
                },
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before)
            self.assertIsNone(plane._get_rule("remote", "web-allow-ssh"))
        finally:
            plane.close()
        status, _, applied = self.request(
            "POST",
            "/api/v1/guided/apply",
            {"change_plan_id": preview["change_plan_id"], "confirmation": "APPLY"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        plane = ControlPlane(self.tmp)
        try:
            self.assertIsNotNone(plane._get_rule("remote", "web-allow-ssh"))
        finally:
            plane.close()

    def test_temporary_access_preview_apply_uses_core_change_plan(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            v24.set_network_object(plane, "temp-src", type="ip", value="198.51.100.10", oneshot=True)
            v24.set_network_object(plane, "temp-dst", type="ip", value="198.51.100.20", oneshot=True)
            v24.set_service_object(plane, "temp-ssh", type="tcp", port=22, oneshot=True)
            v24.set_access_rule(
                plane,
                "remote",
                "temp-rule",
                mode="whitelist",
                source="temp-src",
                destination="temp-dst",
                service="temp-ssh",
                enabled=True,
                oneshot=True,
                confirm=True,
            )
            before = plane.current_revision()
        finally:
            plane.close()

        status, _, _ = self.request(
            "POST",
            "/api/v1/temporary-access/preview",
            {"plane": "remote", "rule": "temp-rule", "operation": "set", "expires_at": "2099-01-01T00:00:00Z"},
        )
        self.assertEqual(status, 403)

        status, _, preview = self.request(
            "POST",
            "/api/v1/temporary-access/preview",
            {"plane": "remote", "rule": "temp-rule", "operation": "set", "expires_at": "2099-01-01T00:00:00Z"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        self.assertTrue(preview["change_plan_id"].startswith("cp_"))
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before)
            self.assertIsNone(plane._get_rule("remote", "temp-rule")["expires_at"])
        finally:
            plane.close()

        status, _, applied = self.request(
            "POST",
            "/api/v1/temporary-access/apply",
            {"change_plan_id": preview["change_plan_id"], "confirmation": "APPLY"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before + 1)
            self.assertEqual(
                plane._get_rule("remote", "temp-rule")["expires_at"],
                "2099-01-01T00:00:00Z",
            )
        finally:
            plane.close()

    def test_ui06_two_person_temporary_access_request_review_and_revoke(self):
        # Seed one eligible WHITELIST rule without granting Temporary Access.
        plane = ControlPlane(self.tmp)
        try:
            v24.set_network_object(plane, "ui06-src", type="ip", value="198.51.100.40", oneshot=True)
            v24.set_network_object(plane, "ui06-dst", type="ip", value="198.51.100.41", oneshot=True)
            v24.set_service_object(plane, "ui06-ssh", type="tcp", port=22, oneshot=True)
            v24.set_access_rule(
                plane, "remote", "ui06-rule", mode="whitelist",
                source="ui06-src", destination="ui06-dst", service="ui06-ssh",
                enabled=True, oneshot=True, confirm=True,
            )
            before = plane.current_revision()
        finally:
            plane.close()

        # Create a distinct Operator requester using the already-established local Admin root.
        auth = WebAuthService(self.tmp)
        try:
            auth.create_operator_local(
                username="requester", role="Operator", password="RequesterPass1"
            )
        finally:
            auth.close()

        status, headers, payload = self.request(
            "POST", "/api/v1/auth/login",
            {"username":"requester","password":"RequesterPass1"},
        )
        self.assertEqual(status, 200, payload)
        requester_cookie = (headers.get("set-cookie") or "").split(";",1)[0]
        requester_csrf = payload["csrf_token"]
        self.cookie = requester_cookie
        self.csrf = requester_csrf

        status, _, denied = self.request(
            "POST", "/api/v1/temporary-access-requests",
            {"plane":"remote","rule":"ui06-rule","purpose":"incident work","duration_seconds":900},
        )
        self.assertEqual(status, 403, denied)

        status, _, request_row = self.request(
            "POST", "/api/v1/temporary-access-requests",
            {"plane":"remote","rule":"ui06-rule","purpose":"incident work","duration_seconds":900},
            headers={"X-CSRF-Token": requester_csrf},
        )
        self.assertEqual(status, 200, request_row)
        self.assertEqual(request_row["status"], "PENDING")
        request_id = request_row["id"]
        plane = ControlPlane(self.tmp)
        try:
            self.assertEqual(plane.current_revision(), before)
            self.assertIsNone(plane._get_rule("remote", "ui06-rule")["expires_at"])
        finally:
            plane.close()

        status, _, own = self.request("GET", "/api/v1/temporary-access-requests")
        self.assertEqual(status, 200, own)
        self.assertEqual([item["id"] for item in own["items"]], [request_id])

        # Operator cannot review, even if they own the request.
        status, _, blocked = self.request(
            "POST", f"/api/v1/temporary-access-requests/{request_id}/review",
            {"decision":"approve","approved_duration_seconds":600,"reason":"self","row_version":request_row["row_version"]},
            headers={"X-CSRF-Token": requester_csrf},
        )
        self.assertEqual(status, 403, blocked)

        # Login as the independent Admin reviewer.
        self.cookie = ""; self.csrf = ""; self.login()
        status, _, approved = self.request(
            "POST", f"/api/v1/temporary-access-requests/{request_id}/review",
            {"decision":"approve","approved_duration_seconds":600,"reason":"approved","row_version":request_row["row_version"]},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, approved)
        self.assertEqual(approved["status"], "APPROVED")
        self.assertEqual(approved["approved_duration_seconds"], 600)
        self.assertEqual(approved["applied_revision"], before + 1)

        # Original requester can revoke early; the canonical rule becomes expired/narrowed.
        self.cookie = requester_cookie; self.csrf = requester_csrf
        status, _, revoked = self.request(
            "POST", f"/api/v1/temporary-access-requests/{request_id}/revoke",
            {"row_version": approved["row_version"]},
            headers={"X-CSRF-Token": requester_csrf},
        )
        self.assertEqual(status, 200, revoked)
        self.assertEqual(revoked["status"], "REVOKED")

    def test_audit_export_and_retention_web_routes_are_csrf_and_role_guarded(self):
        self.login()

        status, _, retention = self.request("GET", "/api/v1/audit/retention")
        self.assertEqual(status, 200, retention)
        self.assertEqual(retention["config"]["control_days"], 365)
        self.assertEqual(retention["config"]["access_days"], 90)

        status, _, denied = self.request(
            "POST",
            "/api/v1/audit/retention/configure",
            {
                "control_days": 180,
                "access_days": 30,
                "max_events": 100000,
            },
        )
        self.assertEqual(status, 403, denied)

        status, _, configured = self.request(
            "POST",
            "/api/v1/audit/retention/configure",
            {
                "control_days": 180,
                "access_days": 30,
                "max_events": 100000,
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, configured)
        self.assertEqual(configured["config"]["control_days"], 180)
        self.assertEqual(configured["config"]["access_days"], 30)
        self.assertEqual(configured["config"]["max_events"], 100000)

        status, _, denied_export = self.request(
            "POST",
            "/api/v1/audit/export",
            {"filters": {"category": "CONTROL"}},
        )
        self.assertEqual(status, 403, denied_export)

        status, _, exported = self.request(
            "POST",
            "/api/v1/audit/export",
            {"filters": {"category": "CONTROL"}},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, exported)
        self.assertTrue(
            exported["path"].startswith("/var/lib/drlink/audit-exports/")
        )
        self.assertEqual(exported["schema_version"], 1)
        self.assertFalse(exported["download_exposed"])
        path = Path(self.tmp, exported["path"].lstrip("/"))
        self.assertTrue(path.is_file())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

        status, _, retained = self.request(
            "POST",
            "/api/v1/audit/retention/run",
            {},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, retained)
        self.assertIn(retained["status"], ("COMPLETE", "ATTENTION_REQUIRED"))

        plane = ControlPlane(self.tmp, read_only=True)
        try:
            rows = plane.conn.execute(
                "SELECT operation,actor_id,interface FROM audit_events "
                "WHERE operation IN ("
                "'audit.retention.configure','audit.export','audit.retention.run'"
                ") ORDER BY id"
            ).fetchall()
            self.assertEqual(len(rows), 3)
            self.assertTrue(all(row["interface"] == "WEB" for row in rows))
            self.assertTrue(
                all(str(row["actor_id"]).startswith("web:") for row in rows)
            )
        finally:
            plane.close()

    def test_fleet_artifact_and_metadata_web_paths_are_bounded_and_atomic(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            plane.upsert_client(
                "host-b",
                label="beta",
                hostname="beta.example",
                connected=True,
            )
            before = plane.current_revision()
        finally:
            plane.close()

        status, _, denied_export = self.request(
            "POST", "/api/v1/inventory/export", {}
        )
        self.assertEqual(status, 403, denied_export)

        status, _, exported = self.request(
            "POST",
            "/api/v1/inventory/export",
            {},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, exported)
        self.assertTrue(exported["path"].startswith("/var/lib/drlink/exports/"))
        self.assertFalse(exported["download_exposed"])
        self.assertTrue(exported["sanitized"])
        self.assertEqual(exported["counts"]["managed_hosts"], 2)
        export_path = Path(self.tmp) / exported["path"].lstrip("/")
        self.assertTrue(export_path.is_file())
        lines = [
            json.loads(line)
            for line in export_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(lines[0]["record_type"], "inventory-export-meta")
        self.assertEqual(
            sum(1 for item in lines if item.get("resource_type") == "managed-host"),
            2,
        )
        self.assertNotIn("password", export_path.read_text(encoding="utf-8").lower())

        status, _, support_job = self.request(
            "POST",
            "/api/v1/jobs/diagnostic",
            {
                "job_type": "support-bundle",
                "resource_type": "managed-host",
                "resource": "host-a",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, support_job)
        self.assertEqual(support_job["job"]["job_type"], "support-bundle")
        self.assertEqual(support_job["job"]["target_count"], 1)
        self.request(
            "POST",
            "/api/v1/jobs/cancel",
            {"job_id": support_job["job"]["id"]},
            headers={"X-CSRF-Token": self.csrf},
        )

        changes = {
            "description": "fleet-web",
            "tags": {"site": "lab"},
            "add_groups": ["web-fleet"],
        }
        status, _, denied_preview = self.request(
            "POST",
            "/api/v1/fleet/metadata/preview",
            {
                "resource_type": "managed-host",
                "resource": "",
                "changes": changes,
            },
        )
        self.assertEqual(status, 403, denied_preview)

        status, _, preview = self.request(
            "POST",
            "/api/v1/fleet/metadata/preview",
            {
                "resource_type": "managed-host",
                "resource": "",
                "changes": changes,
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        self.assertEqual(preview["selection"]["target_count"], 2)
        plane = ControlPlane(self.tmp, read_only=True)
        try:
            self.assertEqual(plane.current_revision(), before)
            self.assertIsNone(
                plane.conn.execute(
                    "SELECT 1 FROM client_groups WHERE name='web-fleet'"
                ).fetchone()
            )
        finally:
            plane.close()

        status, _, wrong = self.request(
            "POST",
            "/api/v1/fleet/metadata/apply",
            {
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "CONFIRM",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, wrong)

        status, _, applied = self.request(
            "POST",
            "/api/v1/fleet/metadata/apply",
            {
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "APPLY",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        self.assertEqual(applied["revision"], before + 1)
        self.assertEqual(applied["result"]["target_count"], 2)

        plane = ControlPlane(self.tmp, read_only=True)
        try:
            group = plane.conn.execute(
                "SELECT id FROM client_groups WHERE name='web-fleet'"
            ).fetchone()
            self.assertIsNotNone(group)
            for host in ("host-a", "host-b"):
                row = plane.require_client(host)
                self.assertEqual(row["description"], "fleet-web")
                self.assertEqual(
                    plane.conn.execute(
                        "SELECT value FROM client_tags "
                        "WHERE client_id=? AND key='site'",
                        (row["id"],),
                    ).fetchone()["value"],
                    "lab",
                )
                self.assertIsNotNone(
                    plane.conn.execute(
                        "SELECT 1 FROM client_group_members "
                        "WHERE group_id=? AND client_id=?",
                        (group["id"], row["id"]),
                    ).fetchone()
                )
        finally:
            plane.close()

    def test_bounded_management_job_web_start_list_detail_and_cancel(self):
        self.login()

        status, _, denied = self.request(
            "POST",
            "/api/v1/jobs/diagnostic",
            {
                "job_type": "doctor",
                "resource_type": "managed-host",
                "resource": "host-a",
            },
        )
        self.assertEqual(status, 403, denied)

        status, _, started = self.request(
            "POST",
            "/api/v1/jobs/diagnostic",
            {
                "job_type": "doctor",
                "resource_type": "managed-host",
                "resource": "host-a",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, started)
        job = started["job"]
        self.assertEqual(job["job_type"], "doctor")
        self.assertEqual(job["status"], "QUEUED")
        self.assertEqual(job["target_count"], 1)
        self.assertEqual(started["selection"]["target_count"], 1)
        self.assertEqual(job["targets"][0]["target_id"], "host-a")

        status, _, jobs = self.request("GET", "/api/v1/jobs?limit=10")
        self.assertEqual(status, 200, jobs)
        self.assertIn(job["id"], {item["id"] for item in jobs["items"]})

        status, _, detail = self.request(
            "GET", "/api/v1/jobs/" + job["id"]
        )
        self.assertEqual(status, 200, detail)
        self.assertEqual(detail["id"], job["id"])
        self.assertEqual(detail["targets"][0]["status"], "QUEUED")

        status, _, denied_cancel = self.request(
            "POST",
            "/api/v1/jobs/cancel",
            {"job_id": job["id"]},
        )
        self.assertEqual(status, 403, denied_cancel)

        status, _, cancelled = self.request(
            "POST",
            "/api/v1/jobs/cancel",
            {"job_id": job["id"]},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, cancelled)
        self.assertEqual(cancelled["id"], job["id"])
        self.assertEqual(cancelled["status"], "CANCELLED")
        self.assertTrue(cancelled["cancel_requested"])
        self.assertEqual(cancelled["targets"][0]["status"], "CANCELLED")
        self.assertEqual(
            cancelled["targets"][0]["error"], "CANCELLED_BY_OPERATOR"
        )

        status, _, version_started = self.request(
            "POST",
            "/api/v1/jobs/diagnostic",
            {
                "job_type": "version-check",
                "resource_type": "managed-host",
                "resource": "host-a",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, version_started)
        version_job = version_started["job"]
        self.assertEqual(
            version_job["payload"]["target_project_version"], "3.0.0"
        )
        self.assertIn("target_relay_engine_version", version_job["payload"])
        status, _, _ = self.request(
            "POST",
            "/api/v1/jobs/cancel",
            {"job_id": version_job["id"]},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200)

        status, _, invalid = self.request(
            "POST",
            "/api/v1/jobs/diagnostic",
            {
                "job_type": "remote-service-delete",
                "resource_type": "managed-host",
                "resource": "host-a",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, invalid)
        self.assertIn("doctor, refresh, version-check, or support-bundle", invalid["error"])

    def test_access_operations_diagnosis_live_and_cutoff_web_paths(self):
        self.login()
        plane = ControlPlane(self.tmp)
        try:
            plane.upsert_client(
                "diag-host-id",
                label="diag-host",
                hostname="diag-host.example",
                connected=True,
                addresses=[{"address": "10.20.30.40", "active": True}],
            )
            plane.set_published_service(
                "diag-host-id",
                "diag-ssh-admin",
                service_type="ssh",
                target_mode="self",
                target_port=22,
                public_port=6101,
                enabled=True,
            )
            published = plane.conn.execute(
                "SELECT id FROM published_services WHERE client_id='diag-host-id' "
                "AND name='diag-ssh-admin'"
            ).fetchone()
            plane.conn.execute(
                "INSERT OR REPLACE INTO remote_service_meta("
                "service_id,status,pool_class,pending_allocation,delete_pending,"
                "reason,runtime_verified"
                ") VALUES (?,'HEALTHY','normal',0,0,'',1)",
                (published["id"],),
            )
            v24.set_network_object(
                plane,
                "diag-src",
                type="ip",
                value="198.51.100.44",
                oneshot=True,
            )
            v24.set_service_object(
                plane,
                "diag-ssh",
                type="tcp",
                port=22,
                oneshot=True,
            )
            v24.set_access_rule(
                plane,
                "remote",
                "diag-allow",
                mode="whitelist",
                source="diag-src",
                destination="diag-host",
                service="diag-ssh",
                enabled=True,
                oneshot=True,
            )
            revision = plane.current_revision()
        finally:
            plane.close()

        status, _, denied = self.request(
            "POST",
            "/api/v1/diagnose",
            {
                "plane": "remote",
                "source": "diag-src",
                "destination": "diag-host",
                "service": "diag-ssh",
            },
        )
        self.assertEqual(status, 403, denied)

        status, _, diagnosis = self.request(
            "POST",
            "/api/v1/diagnose",
            {
                "plane": "remote",
                "source": "diag-src",
                "destination": "diag-host",
                "service": "diag-ssh",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, diagnosis)
        layers = {item["layer"]: item for item in diagnosis["layers"]}
        self.assertEqual(layers["policy"]["status"], "HEALTHY")
        self.assertEqual(layers["managed_host"]["status"], "HEALTHY")
        self.assertEqual(layers["remote_service"]["status"], "HEALTHY")
        self.assertEqual(layers["target_reachability"]["status"], "HEALTHY")
        self.assertFalse(diagnosis["network_probe_performed"])
        self.assertTrue(diagnosis["side_effect_free"])
        check = ControlPlane(self.tmp, read_only=True)
        try:
            self.assertEqual(check.current_revision(), revision)
        finally:
            check.close()

        status, _, live = self.request(
            "GET", "/api/v1/live-access?plane=remote&limit=10"
        )
        self.assertEqual(status, 200, live)
        self.assertEqual(live["fidelity"], "UNKNOWN")
        self.assertIsNone(live["active_count"])
        self.assertIn("official FRP", live["reason"])

        cutoff_body = {
            "plane": "remote",
            "scope_kind": "plane",
            "operation": "apply",
            "reason": "web-test",
        }
        status, _, _ = self.request(
            "POST", "/api/v1/emergency-cutoff/preview", cutoff_body
        )
        self.assertEqual(status, 403)

        status, _, preview = self.request(
            "POST",
            "/api/v1/emergency-cutoff/preview",
            cutoff_body,
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, preview)
        self.assertFalse(preview["currently_active"])
        self.assertTrue(preview["desired_active"])
        self.assertFalse(preview["active_sessions_terminated"])

        status, _, wrong = self.request(
            "POST",
            "/api/v1/emergency-cutoff/apply",
            {
                "operation": "apply",
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "APPLY",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, wrong)

        status, _, applied = self.request(
            "POST",
            "/api/v1/emergency-cutoff/apply",
            {
                "operation": "apply",
                "change_plan_id": preview["change_plan_id"],
                "confirmation": "CONFIRM CUTOFF",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, applied)
        self.assertTrue(applied["active"])
        self.assertFalse(applied["active_sessions_terminated"])

        status, _, active_cutoffs = self.request(
            "GET", "/api/v1/emergency-cutoffs?plane=remote"
        )
        self.assertEqual(status, 200, active_cutoffs)
        self.assertEqual(active_cutoffs["count"], 1)
        self.assertEqual(active_cutoffs["returned"], 1)
        self.assertEqual(active_cutoffs["items"][0]["scope_kind"], "plane")

        status, _, overview = self.request("GET", "/api/v1/overview")
        self.assertEqual(status, 200, overview)
        cutoff_attention = next(
            item
            for item in overview["attention"]["items"]
            if item["kind"] == "emergency-cutoff"
        )
        self.assertEqual(cutoff_attention["severity"], "critical")

        status, _, blocked = self.request(
            "POST",
            "/api/v1/diagnose",
            {
                "plane": "remote",
                "source": "diag-src",
                "destination": "diag-host",
                "service": "diag-ssh",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, blocked)
        cutoff_layer = next(
            item for item in blocked["layers"] if item["layer"] == "emergency_cutoff"
        )
        self.assertEqual(cutoff_layer["status"], "FAILED")

        status, _, clear_preview = self.request(
            "POST",
            "/api/v1/emergency-cutoff/preview",
            {
                "plane": "remote",
                "scope_kind": "plane",
                "operation": "clear",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, clear_preview)
        status, _, cleared = self.request(
            "POST",
            "/api/v1/emergency-cutoff/apply",
            {
                "operation": "clear",
                "change_plan_id": clear_preview["change_plan_id"],
                "confirmation": "CONFIRM CUTOFF",
            },
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, cleared)
        self.assertFalse(cleared["active"])
        status, _, recovered = self.request(
            "GET", "/api/v1/emergency-cutoffs?plane=remote"
        )
        self.assertEqual(status, 200, recovered)
        self.assertEqual(recovered["count"], 0)
        self.assertEqual(recovered["items"], [])

    def test_system_status_certificate_preflight_and_backup_validate(self):
        self.login()

        status, _, system = self.request("GET", "/api/v1/system")
        self.assertEqual(status, 200, system)
        self.assertTrue(system["read_only"])
        self.assertEqual(system["identity"]["project_version"], "3.0.0")
        self.assertNotIn("raw", system["certificate"])
        self.assertNotIn("active_key_path", system["certificate"])

        status, _, _ = self.request(
            "POST", "/api/v1/system/certificate/preflight", {}
        )
        self.assertEqual(status, 403)

        status, _, preflight = self.request(
            "POST",
            "/api/v1/system/certificate/preflight",
            {},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, preflight)
        self.assertIn("hostname", preflight["error"].lower())

        status, _, validation = self.request(
            "POST",
            "/api/v1/system/backup/validate",
            {"path": "/var/lib/drlink/backups/not-present.tar.gz"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 200, validation)
        self.assertFalse(validation["valid"])
        self.assertFalse(validation["authoritative_mutation"])

    def test_no_generic_management_mutation_endpoint(self):
        self.login()
        status, _, _ = self.request(
            "POST",
            "/api/v1/drlink_temporary_access_apply",
            {"change_plan_id": "cp_x", "confirmation": "APPLY"},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400)

    def test_web_health_does_not_call_core_health(self):
        # Healthz is listener/process health and must remain distinct from Core health.
        original = self.server.app.adapter.invoke
        self.server.app.adapter.invoke = lambda **kwargs: (_ for _ in ()).throw(
            RuntimeError("core unavailable")
        )
        try:
            status, _, payload = self.request("GET", "/healthz")
            self.assertEqual(status, 200)
            self.assertEqual(payload["status"], "ok")
        finally:
            self.server.app.adapter.invoke = original


    def test_request_body_over_64k_is_rejected_before_core_dispatch(self):
        self.login()
        status, _, payload = self.request(
            "POST",
            "/api/v1/system/update/check",
            {"target": "product", "padding": "x" * (70 * 1024)},
            headers={"X-CSRF-Token": self.csrf},
        )
        self.assertEqual(status, 400, payload)
        self.assertIn("too large", str(payload).lower())


if __name__ == "__main__":
    unittest.main()
