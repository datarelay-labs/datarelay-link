#!/usr/bin/env python3
"""The certificate for all published names, through a DNS provider's API.

The provider is a small HTTP server that behaves like Cloudflare's API; the
certificate authority looks into the provider's records before it signs.
"""
import contextlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_control_cli as cli  # noqa: E402
import drlink_dns01 as dns01  # noqa: E402
import drlink_mcp_tls as tls  # noqa: E402
from web_publishing_fixture import Publications  # noqa: E402

try:
    import acme.challenges as challenges
    import acme.messages as messages
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
except ImportError:
    challenges = None

DOMAIN, TOKEN = "remote.example.com", "fixture_token_0123456789abcdefghijklmnop"
CHALLENGE = "_acme-challenge." + DOMAIN


class Cloudflare:
    """The parts of the API that DRLink uses, with switches for what can go wrong."""

    def __init__(self):
        self.lock, self.records, self.serial, self.calls, self.fail = threading.RLock(), {}, 0, [], None
        self.zones = [{"id": "z1", "name": "example.com", "status": "active", "name_servers": ["ns.example.net"]}]
        cloud = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                url, size = urlsplit(self.path), int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size)) if size else None
                with cloud.lock:
                    cloud.calls.append((self.command, url.path))
                    code, reply, headers = cloud.handle(self.command, url.path, parse_qs(url.query), body,
                                                        self.headers.get("Authorization"))
                raw = json.dumps(reply).encode()
                self.send_response(code)
                for key, value in {"Content-Length": str(len(raw)), **headers}.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(raw)
            do_GET = do_POST = do_DELETE = answer

            def log_message(self, *_):
                pass
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add(self, name, content, kind="TXT"):
        self.serial += 1
        self.records["r%d" % self.serial] = {"id": "r%d" % self.serial, "name": name, "type": kind, "content": content}
        return "r%d" % self.serial

    def handle(self, method, path, query, body, authorization):
        def no(code, number, message, **headers):
            return code, {"success": False, "errors": [{"code": number, "message": message}]}, headers

        def yes(result):
            return 200, {"success": True, "errors": [], "result": result, "result_info": {"total_count": len(result)}}, {}
        if self.fail:
            failed = self.fail(method, path, no)
            if failed:
                return failed
        if authorization != "Bearer " + TOKEN:
            return no(403, 9109, "Invalid access token")
        if path == "/zones":
            wanted = query.get("name")
            return yes([z for z in self.zones if not wanted or z["name"] == wanted[0]])
        match = re.fullmatch(r"/zones/z1/dns_records(?:/(\w+))?", path)
        if method == "GET":
            return yes([r for r in self.records.values() if r["type"] == query["type"][0] and r["name"] == query["name"][0]])
        if method == "POST":
            return yes(self.records[self.add(body["name"], body["content"], body["type"])])
        if match.group(1) not in self.records:
            return no(404, 81044, "Record does not exist.")
        return yes(self.records.pop(match.group(1)))

    def values(self, name=CHALLENGE):
        return [r["content"].strip('"') for r in self.records.values() if r["name"] == name and r["type"] == "TXT"]


class Authority:
    """Signs only what it finds in DNS, like a real one."""

    def __init__(self, cloud, days=90):
        self.cloud, self.days, self.orders, self.before = cloud, days, 0, lambda: None
        self.proved = False     # an authorization stays valid for a while; a new order then comes with it
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def new_order(self, csr):
        self.orders += 1
        challenge = challenges.DNS01(token=os.urandom(32))
        self.shown = None

        def respond(key):
            self.shown = challenge.validation(key)
            return object(), self.shown
        entries = [SimpleNamespace(chall=kind, response_and_validation=respond)
                   for kind in (challenge, challenges.HTTP01(token=os.urandom(32)))]
        status = messages.STATUS_VALID if self.proved else messages.STATUS_PENDING
        return SimpleNamespace(csr=csr, authorizations=[SimpleNamespace(body=SimpleNamespace(status=status, challenges=entries))])

    def answer_challenge(self, *_):
        if self.proved:
            raise messages.Error(typ="urn:ietf:params:acme:error:malformed",
                                 detail="Cannot update challenge with status valid, only status pending")

    def poll_and_finalize(self, order, deadline=None):
        self.before()
        if not self.proved and self.shown not in self.cloud.values():
            from acme import errors
            raise errors.ValidationError([])
        request, now = x509.load_pem_x509_csr(order.csr), datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fixture CA")])
        leaf = (x509.CertificateBuilder().subject_name(request.subject).issuer_name(subject).public_key(request.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=self.days))
                .add_extension(request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value, critical=False)
                .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(self.key, hashes.SHA256()))
        ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(self.key.public_key())
              .serial_number(1).not_valid_before(now - timedelta(days=2)).not_valid_after(now + timedelta(days=900))
              .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(self.key, hashes.SHA256()))
        return SimpleNamespace(fullchain_pem="".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in (leaf, ca)))


@unittest.skipIf(challenges is None, "python3-acme is not installed")
class Wildcard(Publications, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.populate()
        self.config.write_text(json.dumps({"role": "server", "control_plane_root": str(self.root), "public_ip": "192.0.2.8",
                                           "publication_domain": DOMAIN, "web_publishing": True}))
        (self.root / "etc/drlink/version").write_text("role=server\n")
        self.cloud = Cloudflare()
        self.addCleanup(self.cloud.server.server_close)
        self.addCleanup(self.cloud.server.shutdown)
        self.authority = Authority(self.cloud)
        for patch in (mock.patch.dict(os.environ, {"DRLINK_CLOUDFLARE_API": self.cloud.url}),
                      mock.patch.object(tls, "_acme_client", side_effect=lambda *_: self.authority),
                      mock.patch.object(tls, "_ensure_acme_account"),
                      mock.patch.object(dns01, "wait_until_visible", self.visible),
                      mock.patch.object(dns01, "challenge_name", lambda domain, **_: "_acme-challenge." + domain),
                      mock.patch.object(dns01.Solver.__init__, "__kwdefaults__", {
                          "service": None, "wait": self.visible, "locate": lambda domain: "_acme-challenge." + domain}),
                      mock.patch.object(dns01.check, "__kwdefaults__", {
                          "service": None, "locate": lambda domain: "_acme-challenge." + domain}),
                      mock.patch.object(dns01.time, "sleep"),
                      mock.patch("drlink_v24_cli._sync_web", lambda *_: None),
                      mock.patch("drlink_v24.detect_cli_role", return_value="server")):
            patch.start()
            self.addCleanup(patch.stop)
        self.appear = True

    def visible(self, zone, name, value, **_):
        if not self.appear or value not in self.cloud.values(name):
            raise dns01.Dns01Error("the TXT record is not visible at 192.0.2.53 after 180 seconds", "DNS_NOT_VISIBLE")

    def cli(self, *words, typed=TOKEN):
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch("sys.stdin", io.StringIO(typed + "\n")):
                code = cli._remote_service_certificate(self.plane, ["wildcard", *words])
        except SystemExit as exc:
            code, _ = 1, out.write(str(exc))
        return code, out.getvalue()

    def serves(self, name):
        return tls._select_remote_service_certificate_from_records(name, tls.remote_service_certificate_status(self.root))

    def state(self):
        return tls.wildcard_status(self.root)

    def test_one_setup_then_everything_by_itself(self):
        self.cloud.add(CHALLENGE, '"of-another-program"')
        self.cloud.add("www." + DOMAIN, "198.51.100.7", "A")
        before = dict(self.cloud.records)
        code, text = self.cli("set", "cloudflare")
        self.assertEqual(code, 0, text)
        self.assertIn("ACTIVE", text)
        self.assertNotIn(TOKEN, text)
        self.assertEqual(self.cloud.records, before, "only its own TXT records were made, and they are gone")
        self.assertFalse(dns01.records_left(self.root))
        self.assertEqual(self.serves("linux-web." + DOMAIN)["sans"], ["*." + DOMAIN])
        self.assertIsNone(self.serves("a.b." + DOMAIN))
        self.assertIsNone(self.serves(DOMAIN))
        self.assertFalse(tls.wildcard_missing(self.root))
        self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane)["renewed"], 0)

    def test_renewal(self):
        self.authority.days = 20
        self.cli("set", "cloudflare")
        first, self.authority.days = self.state()["certificate"], 90
        self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane)["renewed"], 1)
        last = self.state()["certificate"]
        self.assertGreater(last["days_remaining"], 80)
        self.assertEqual(last["scope_id"], first["scope_id"])
        self.assertEqual(self.cloud.values(), [])

    def test_a_name_that_is_still_proved_is_not_proved_again(self):
        self.authority.days = 20
        self.cli("set", "cloudflare")
        self.authority.days, self.authority.proved = 90, True
        del self.cloud.calls[:]
        self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane), {"renewed": 1, "failed": 0, "deferred": 0})
        self.assertNotIn("POST", [method for method, _ in self.cloud.calls], "no record is made for nothing")
        code, text = self.cli("renew")
        self.assertEqual((code, self.state()["state"]), (0, "ACTIVE"), text)
        with mock.patch.object(tls, "_write_http01_challenge") as written:
            made = tls.issue_acme_certificate(self.root, hostname="mcp.example.com", directory_url="https://ca.example/dir")
        written.assert_not_called()
        self.assertIn(b"BEGIN CERTIFICATE", made["fullchain_pem"])

    def test_an_answer_that_the_authority_refuses_is_a_failure_like_any_other(self):
        self.authority.days = 20
        self.cli("set", "cloudflare")
        good, now = self.state()["certificate"]["revision"], int(time.time())
        refusal = messages.Error(typ="urn:ietf:params:acme:error:serverInternal", detail="try later")
        with mock.patch.object(self.authority, "answer_challenge", side_effect=refusal):
            self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane, now=now)["failed"], 1)
            self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane, now=now + 1)["deferred"], 1)
            code, text = self.cli("renew")
        self.assertEqual((code, self.state()["state"]), (1, "RENEWAL_FAILED"), text)
        self.assertEqual(self.state()["certificate"]["revision"], good)
        self.assertEqual(self.cloud.values(), [])

    def test_the_token_is_nowhere_but_in_its_file(self):
        self.cli("set", "cloudflare")
        path = self.root / dns01.SETTINGS
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        holders = [str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file() and TOKEN.encode() in p.read_bytes()]
        self.assertEqual(holders, [dns01.SETTINGS])
        for words in (("status",), ("check",), ("renew",)):
            self.assertNotIn(TOKEN, self.cli(*words)[1])
        self.assertNotIn(TOKEN, json.dumps(self.state()))
        self.assertNotIn(TOKEN, self.cli("set", TOKEN)[1], "a token on the command line is refused, not repeated")
        os.chmod(path, 0o644)
        self.assertEqual(self.state()["state"], "PROVIDER_FAILED")

    def test_a_backup_holds_the_setting_and_a_support_bundle_does_not(self):
        import frp_state_paths as paths
        tree = next(s for s in paths.STATE_PATHS if dns01.SETTINGS.startswith(s.path + "/"))
        self.assertTrue(dns01.PENDING.startswith(tree.path + "/"))
        self.assertEqual((tree.backup_policy, tree.restore_policy, tree.support_bundle_policy, tree.sensitivity),
                         ("tree", "tree", "exclude", "secret"))

    def test_what_is_wrong_is_named_before_anything_is_stored(self):
        cases = {
            "DNS_TOKEN_INVALID": lambda m, p, no: no(403, 9109, "Invalid access token"),
            "DNS_TOKEN_NOT_ALLOWED": lambda m, p, no: no(403, 10000, "Authentication error") if m == "POST" else None,
            "DNS_RATE_LIMITED": lambda m, p, no: no(429, 10000, "slow down", **{"Retry-After": "77"}),
            "DNS_PROVIDER_FAILED": lambda m, p, no: no(500, 1, "broken")}
        for want, fail in cases.items():
            self.cloud.fail = fail
            code, text = self.cli("set", "cloudflare")
            self.assertEqual((code, dns01.load_settings(self.root)), (1, None), want)
            self.assertIn(want, text)
            self.assertIn("Nothing was changed", text)
        self.cloud.fail = None
        self.assertIn("not a Cloudflare API token", self.cli("set", "cloudflare", typed="short")[1])
        self.cloud.zones[0]["name"] = "other.org"
        self.assertIn("DNS_ZONE_NOT_FOUND", self.cli("set", "cloudflare")[1])
        self.cloud.zones[0].update(name="example.com", status="pending")
        self.assertIn("DNS_ZONE_INACTIVE", self.cli("set", "cloudflare")[1])
        self.cloud.zones[0]["status"] = "active"
        self.cloud.add(DOMAIN, "ns1.elsewhere.net", "NS")
        self.assertIn("is delegated to other name servers", self.cli("set", "cloudflare")[1])
        with mock.patch.dict(os.environ, {"DRLINK_CLOUDFLARE_API": "http://127.0.0.1:9"}):
            self.assertIn("DNS_PROVIDER_UNREACHABLE", self.cli("set", "cloudflare")[1])
        self.assertEqual(self.authority.orders, 0)

    def test_failures_keep_the_certificate_and_wait_longer_each_time(self):
        self.authority.days = 20
        self.cli("set", "cloudflare")
        good, self.appear, now = self.state()["certificate"]["revision"], False, int(time.time())
        waits = []
        for _ in range(3):
            self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane, now=now)["failed"], 1)
            self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane, now=now + 1)["deferred"], 1)
            waits.append(dns01.load_settings(self.root)["retry_after"] - now)
            now += waits[-1] + 1
        self.assertEqual(waits, sorted(set(waits)))
        view = tls.wildcard_status(self.root, now=now)
        self.assertEqual((view["state"], view["certificate"]["revision"]), ("RENEWAL_FAILED", good))
        self.assertIn("DNS_NOT_VISIBLE", view["detail"])
        self.assertIsNotNone(self.serves("x." + DOMAIN))
        self.assertEqual(self.cloud.values(), [])
        self.cloud.fail, self.appear = lambda m, p, no: no(429, 1, "slow down", **{"Retry-After": "100000"}), True
        tls.renew_remote_service_acme_if_due(self.plane, now=now)
        self.assertEqual(dns01.load_settings(self.root)["retry_after"], now + 100000, "the provider's own limit counts")
        self.cloud.fail = None
        self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane, now=now + 100001)["renewed"], 1)
        self.assertEqual(self.state()["state"], "ACTIVE")
        self.assertNotIn("last_error", dns01.load_settings(self.root))

    def test_a_first_certificate_that_failed_is_tried_again(self):
        self.appear = False
        with mock.patch.object(dns01, "check", return_value={"zone": "example.com", "challenge": CHALLENGE, "zones_visible": 1}):
            code, text = self.cli("set", "cloudflare")
        self.assertEqual((code, self.state()["state"]), (1, "FAILED"), text)
        self.assertFalse(tls.wildcard_missing(self.root))
        later = dns01.load_settings(self.root)["retry_after"] + 1
        self.assertTrue(tls.wildcard_missing(self.root, now=later))
        self.appear = True
        tls.obtain_wildcard(self.plane)
        self.assertEqual(self.state()["state"], "ACTIVE")

    def test_a_stopped_process_leaves_nothing_behind(self):
        self.cloud.add(CHALLENGE, '"of-another-program"')
        self.cli("set", "cloudflare")

        class Killed(BaseException):
            pass

        def die():
            raise Killed
        self.authority.before = die
        with mock.patch.object(tls, "_clear_dns01_records"), self.assertRaises(Killed):
            tls.obtain_wildcard(self.plane)
        self.assertEqual(len(self.cloud.values()), 2)
        self.assertTrue(dns01.records_left(self.root))
        self.assertIsNotNone(self.serves("x." + DOMAIN), "the present certificate still serves")
        self.assertEqual(tls.clear_left_dns_records(self.root), 1)
        self.assertEqual(self.cloud.values(), ["of-another-program"])
        # The record was written down, but the process stopped before it was made.
        zone = {"id": "z1", "name": "example.com", "nameservers": []}
        dns01._write(self.root / dns01.PENDING, [{"zone": zone, "name": CHALLENGE, "value": "v" * 40}])
        self.assertEqual(tls.clear_left_dns_records(self.root), 0)
        self.assertFalse(dns01.records_left(self.root))

    def test_a_record_left_in_a_zone_out_of_reach_does_not_stop_the_new_certificate(self):
        old = {"id": "z9", "name": "earlier.example", "nameservers": []}
        dns01._write(self.root / dns01.PENDING, [{"zone": old, "name": "_acme-challenge.earlier.example", "value": "v" * 40}])
        self.cloud.fail = lambda _method, path, no: no(403, 9109, "Invalid access token") if "/z9/" in path else None
        code, text = self.cli("set", "cloudflare")
        self.assertEqual(code, 0, text)
        self.assertIsNotNone(self.serves("x." + DOMAIN), text)
        self.assertEqual(self.cloud.values(), [])
        self.assertEqual(tls.clear_left_dns_records(self.root), 0)
        self.assertTrue(dns01.records_left(self.root), "the record that is left stays on the list")

    def test_two_at_the_same_time(self):
        self.cli("set", "cloudflare")
        inside, most, lock = [0], [0], threading.Lock()

        def before():
            with lock:
                inside[0] += 1
                most[0] = max(most[0], inside[0])
            threading.Event().wait(0.3)
            with lock:
                inside[0] -= 1
        self.authority.before = before
        from drlink_control_plane import ControlPlane
        results = []

        def one():
            plane = ControlPlane(self.root)
            try:
                results.append(tls.obtain_wildcard(plane)["state"])
            except tls.McpTlsError as exc:
                results.append(exc.failure_class)
            finally:
                plane.close()
        threads = [threading.Thread(target=one) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(most[0], 1)
        self.assertIn("STAGED", results)
        self.assertLessEqual(set(results), {"STAGED", "TLS_LOCK_TIMEOUT"})
        self.assertEqual(self.cloud.values(), [])
        self.assertNotIn("last_error", dns01.load_settings(self.root))
        self.assertIsNotNone(self.serves("x." + DOMAIN))

    def test_a_run_that_finds_another_one_working_is_no_failure(self):
        from frp_control_locks import acquire_tls_issuance_lock
        self.authority.days = 20
        self.cli("set", "cloudflare")
        before = tls.wildcard_status(self.root)
        with acquire_tls_issuance_lock(self.root):
            with self.assertRaises(tls.McpTlsError) as caught:
                tls.obtain_wildcard(self.plane)
            self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane), {"renewed": 0, "failed": 0, "deferred": 1})
        self.assertEqual(caught.exception.failure_class, "TLS_LOCK_TIMEOUT")
        self.assertEqual(tls.wildcard_status(self.root), before)
        self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane)["renewed"], 1)

    def test_removing_the_provider(self):
        self.cli("set", "cloudflare")
        self.assertIn("Cancelled", self.cli("remove", typed="n")[1])
        self.assertIsNotNone(dns01.load_settings(self.root))
        code, text = self.cli("remove", typed="y")
        self.assertEqual((code, dns01.load_settings(self.root)), (0, None), text)
        self.assertEqual(self.state()["state"], "NOT_SET")
        self.assertIn("not renewed automatically", self.state()["detail"])
        self.assertIsNotNone(self.serves("x." + DOMAIN))
        self.assertFalse(tls.wildcard_missing(self.root))

    def test_a_new_token_and_leaving_staging(self):
        self.assertIn("STAGING", self.cli("set", "cloudflare", "staging")[1])
        self.assertIn("browsers do not trust", self.state()["detail"])
        self.assertEqual(self.authority.orders, 1)
        self.cli("set", "cloudflare")
        self.assertEqual((self.authority.orders, self.state()["state"]), (2, "ACTIVE"))
        self.assertIn("present certificate stays", self.cli("set", "cloudflare")[1])
        self.assertEqual(self.authority.orders, 2)
        self.cloud.fail = lambda m, p, no: no(403, 9109, "Invalid access token")
        code, text = self.cli("check")
        self.assertEqual(code, 1)
        self.assertIn("wrong, expired or was withdrawn", text)

    def test_a_withdrawn_certificate_does_not_come_back_by_itself(self):
        self.cli("set", "cloudflare")
        current = self.state()["certificate"]
        tls.change_remote_service_certificate(self.root, scope=current["scope_id"], revision=current["revision"], operation="revoke")
        self.assertEqual(self.state()["state"], "WITHDRAWN")
        self.assertFalse(tls.wildcard_missing(self.root))
        with self.assertRaises(tls.McpTlsError):
            self.serves("x." + DOMAIN)

    def test_another_domain_is_not_renewed_under_the_old_name(self):
        self.authority.days = 20
        self.cli("set", "cloudflare")
        config = json.loads(self.config.read_text())
        self.config.write_text(json.dumps({**config, "publication_domain": "new.example.com"}))
        self.assertEqual(tls.renew_remote_service_acme_if_due(self.plane)["renewed"], 0)
        self.assertTrue(tls.wildcard_missing(self.root))


class TokenStaysHere(unittest.TestCase):
    """The API token goes to the address that is set, over TLS, and nowhere else."""

    def test_an_address_without_tls_is_refused(self):
        with mock.patch.dict(os.environ, {"DRLINK_CLOUDFLARE_API": "http://api.example.net/client/v4"}):
            with self.assertRaises(dns01.Dns01Error) as refused:
                dns01.Cloudflare(TOKEN)
        self.assertEqual(refused.exception.code, "DNS_PROVIDER_ADDRESS")

    def test_a_redirect_does_not_take_the_token_along(self):
        seen = []

        class Other(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"success": true, "result": []}')

            def log_message(self, *_):
                pass
        other = ThreadingHTTPServer(("127.0.0.1", 0), Other)

        class First(Other):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:%d/" % other.server_port)
                self.end_headers()
        first = ThreadingHTTPServer(("127.0.0.1", 0), First)
        for server in (first, other):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        with self.assertRaises(dns01.Dns01Error):
            dns01.Cloudflare(TOKEN, api="http://127.0.0.1:%d" % first.server_port).find({"id": "z1"}, CHALLENGE)
        self.assertEqual(seen, [])


class Waiting(unittest.TestCase):
    ZONE = {"name": "example.com", "nameservers": []}

    def test_every_name_server_must_show_it(self):
        clock, seen = [0], {"a": [[], ["v"]], "b": [["v"]]}

        def ask(server):
            answers = seen[server]
            return answers.pop(0) if len(answers) > 1 else answers[0]
        dns01.wait_until_visible(self.ZONE, "n", "v", ask=ask, servers=["a", "b"], sleep=lambda s: clock.__setitem__(0, clock[0] + s),
                                 clock=lambda: clock[0])
        self.assertEqual(clock[0], 3)
        with self.assertRaises(dns01.Dns01Error) as caught:
            dns01.wait_until_visible(self.ZONE, "n", "other", ask=ask, servers=["a", "b"], seconds=9,
                                     sleep=lambda s: clock.__setitem__(0, clock[0] + s), clock=lambda: clock[0])
        self.assertEqual(caught.exception.code, "DNS_NOT_VISIBLE")
        with self.assertRaises(dns01.Dns01Error):
            dns01.wait_until_visible(self.ZONE, "n", "v", servers=[])

    def test_an_alias_of_the_challenge_name(self):
        self.assertEqual(dns01.challenge_name("a.org", lambda n: {"aliases": ["_acme-challenge.b.org"]}), "_acme-challenge.b.org")
        service = mock.Mock()
        service.zone.return_value, service.delegated.return_value = self.ZONE, ""
        solver = dns01.Solver("/x", {}, service=service, locate=lambda d: "secret.b.org")
        with self.assertRaisesRegex(dns01.Dns01Error, "only writes names that begin with"):
            solver.place("a.org")
        # *.a.org CNAME secret.b.org answers for every name without records of its own, also for this one.
        service.aliased.return_value = False
        self.assertEqual(solver.place("a.org"), (self.ZONE, "_acme-challenge.a.org"))
        service.aliased.assert_called_with(self.ZONE, "_acme-challenge.a.org")


if __name__ == "__main__":
    unittest.main()
