#!/usr/bin/env python3
"""Focused MCP public TLS / ACME lifecycle tests (no production CA issuance)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from drlink_control_cli import dispatch  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from drlink_configuration_bundle import prepare_plan, BundleError  # noqa: E402
import drlink_mcp_tls as mcp_tls  # noqa: E402
import frp_pki  # noqa: E402


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _make_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DRLink Test ACME CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


class LocalAcmeServer:
    """Minimal RFC8555-ish ACME directory for protocol integration tests.

    Not a product ACME implementation — test harness only.
    """

    def __init__(self, challenge_fetch_host="127.0.0.1"):
        self.ca_key, self.ca_cert = _make_ca()
        self.challenge_fetch_host = challenge_fetch_host
        self.nonces = set()
        self.accounts = {}
        self.orders = {}
        self.authzs = {}
        self.challenges = {}
        self.certs = {}
        self.port = _free_port()
        self.base = "http://127.0.0.1:%s" % self.port
        self._httpd = None
        self._thread = None
        self.fail_finalize = False
        self.rate_limit = False
        self.conflict_on_reregister = False

    def directory(self):
        return {
            "newNonce": self.base + "/acme/new-nonce",
            "newAccount": self.base + "/acme/new-account",
            "newOrder": self.base + "/acme/new-order",
            "revokeCert": self.base + "/acme/revoke-cert",
            "keyChange": self.base + "/acme/key-change",
            "meta": {"termsOfService": self.base + "/terms"},
        }

    def start(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def _json(self, code, obj, extra_headers=None):
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Replay-Nonce", server._nonce())
                self.send_header("Cache-Control", "no-store")
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _raw(self, code, body: bytes, content_type="application/pem-certificate-chain"):
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Replay-Nonce", server._nonce())
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self):
                if self.path == "/acme/new-nonce":
                    self.send_response(200)
                    self.send_header("Replay-Nonce", server._nonce())
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self):
                if self.path in ("/directory", "/"):
                    return self._json(200, server.directory())
                if self.path == "/acme/new-nonce":
                    self.send_response(204)
                    self.send_header("Replay-Nonce", server._nonce())
                    self.end_headers()
                    return
                if self.path.startswith("/acme/authz/"):
                    authz = server.authzs.get(self.path) or server.authzs.get(server.base + self.path)
                    return self._json(200, authz) if authz else self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "unknown authz"})
                if self.path.startswith("/acme/chall/"):
                    chall = server.challenges.get(self.path) or server.challenges.get(server.base + self.path)
                    return self._json(200, chall) if chall else self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "unknown chall"})
                if self.path.startswith("/acme/order/"):
                    if self.path.endswith("/finalize"):
                        return self._json(405, {"type": "urn:ietf:params:acme:error:malformed"})
                    order = server.orders.get(self.path) or server.orders.get(server.base + self.path)
                    return self._json(200, order) if order else self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "unknown order"})
                if self.path.startswith("/acme/cert/"):
                    pem = server.certs.get(self.path) or server.certs.get(server.base + self.path)
                    return self._raw(200, pem) if pem else self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "unknown cert"})
                self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "get %s" % self.path})

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    msg = json.loads(raw.decode("utf-8"))
                except Exception:
                    return self._json(400, {"type": "urn:ietf:params:acme:error:malformed", "detail": "bad jose"})
                payload_b64 = msg.get("payload")
                if payload_b64 is None:
                    payload_b64 = ""
                # RFC 8555 POST-as-GET uses an empty payload string.
                if payload_b64 == "":
                    return self.do_GET()
                try:
                    pad = "=" * (-len(payload_b64) % 4)
                    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8"))
                except Exception:
                    payload = {}

                if server.rate_limit:
                    return self._json(429, {"type": "urn:ietf:params:acme:error:rateLimited", "detail": "slow down"})

                if self.path == "/acme/new-account":
                    # Key fingerprint from JWS protected header is unavailable here;
                    # use contact+only_return_existing / in-memory single-account map.
                    only_existing = bool(payload.get("onlyReturnExisting"))
                    if server.accounts and (only_existing or server.conflict_on_reregister):
                        kid = next(iter(server.accounts.keys()))
                        return self._json(
                            200,
                            {"status": "valid", "orders": server.base + "/acme/orders"},
                            {"Location": kid},
                        )
                    kid = server.base + "/acme/acct/%s" % (len(server.accounts) + 1)
                    server.accounts[kid] = payload
                    return self._json(201, {"status": "valid", "orders": server.base + "/acme/orders"}, {"Location": kid})

                if self.path.startswith("/acme/acct/"):
                    abs_kid = server.base + self.path
                    kid = abs_kid if abs_kid in server.accounts else None
                    if kid is None:
                        for existing in server.accounts:
                            if existing.endswith(self.path):
                                kid = existing
                                break
                    if kid is None:
                        return self._json(
                            404,
                            {"type": "urn:ietf:params:acme:error:accountDoesNotExist", "detail": "unknown"},
                        )
                    return self._json(
                        200,
                        {"status": "valid", "orders": server.base + "/acme/orders"},
                        {"Location": kid},
                    )

                if self.path == "/acme/new-order":
                    identifiers = payload.get("identifiers") or []
                    order_id = str(len(server.orders) + 1)
                    order_url = server.base + "/acme/order/%s" % order_id
                    authz_urls = []
                    for ident in identifiers:
                        value = ident.get("value")
                        authz_id = "%s-%s" % (order_id, value)
                        authz_url = server.base + "/acme/authz/%s" % authz_id
                        token = base64.urlsafe_b64encode(os.urandom(16)).decode("ascii").rstrip("=")
                        chall_url = server.base + "/acme/chall/%s" % authz_id
                        chall = {
                            "type": "http-01",
                            "url": chall_url,
                            "status": "pending",
                            "token": token,
                        }
                        server.challenges[chall_url] = chall
                        server.authzs[authz_url] = {
                            "status": "pending",
                            "identifier": ident,
                            "challenges": [chall],
                            "expires": (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        }
                        authz_urls.append(authz_url)
                    order = {
                        "status": "pending",
                        "identifiers": identifiers,
                        "authorizations": authz_urls,
                        "finalize": order_url + "/finalize",
                        "expires": (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                    server.orders[order_url] = order
                    return self._json(201, order, {"Location": order_url})

                if self.path.startswith("/acme/chall/"):
                    chall = server.challenges.get(self.path) or server.challenges.get(server.base + self.path)
                    if not chall:
                        return self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "unknown challenge"})
                    chall["status"] = "valid"
                    up_url = None
                    for authz_url, authz in server.authzs.items():
                        if any(c.get("url") == chall.get("url") for c in authz.get("challenges") or []):
                            authz["status"] = "valid"
                            for c in authz["challenges"]:
                                c["status"] = "valid"
                            up_url = authz_url if authz_url.startswith("http") else server.base + authz_url
                    for order in server.orders.values():
                        if all(server.authzs.get(u, {}).get("status") == "valid" for u in order.get("authorizations") or []):
                            order["status"] = "ready"
                    headers = {}
                    if up_url:
                        headers["Link"] = '<%s>;rel="up"' % up_url
                    return self._json(200, chall, headers)

                if self.path.endswith("/finalize"):
                    order = server.orders.get(self.path[: -len("/finalize")]) or server.orders.get(server.base + self.path[: -len("/finalize")])
                    if not order:
                        return self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "unknown order"})
                    if server.fail_finalize:
                        return self._json(400, {"type": "urn:ietf:params:acme:error:unauthorized", "detail": "challenge failed"})
                    csr_b64 = payload.get("csr") or ""
                    pad = "=" * (-len(csr_b64) % 4)
                    csr_der = base64.urlsafe_b64decode(csr_b64 + pad)
                    csr = x509.load_der_x509_csr(csr_der)
                    host = order["identifiers"][0]["value"]
                    now = datetime.now(timezone.utc)
                    cert = (
                        x509.CertificateBuilder()
                        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
                        .issuer_name(server.ca_cert.subject)
                        .public_key(csr.public_key())
                        .serial_number(x509.random_serial_number())
                        .not_valid_before(now - timedelta(minutes=1))
                        .not_valid_after(now + timedelta(days=90))
                        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
                        .add_extension(
                            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                            critical=False,
                        )
                        .sign(server.ca_key, hashes.SHA256())
                    )
                    leaf = cert.public_bytes(serialization.Encoding.PEM)
                    chain = leaf + server.ca_cert.public_bytes(serialization.Encoding.PEM)
                    cert_path = "/acme/cert/%s" % (order.get("finalize", "").rstrip("/finalize").rsplit("/", 1)[-1] or "1")
                    cert_url = server.base + cert_path
                    server.certs[cert_path] = chain
                    server.certs[cert_url] = chain
                    order["status"] = "valid"
                    order["certificate"] = cert_url
                    return self._json(200, order)

                # Resource POST-as-GET fallback for non-empty but unused payloads.
                if self.path.startswith("/acme/"):
                    return self.do_GET()
                return self._json(404, {"type": "urn:ietf:params:acme:error:malformed", "detail": "path %s" % self.path})

        self._httpd = HTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.base + "/directory"

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()

    def _nonce(self):
        n = base64.urlsafe_b64encode(os.urandom(16)).decode("ascii").rstrip("=")
        self.nonces.add(n)
        return n


def _synth_leaf(hostname, *, days=90, san=None, key=None, ca_key=None, ca_cert=None, expired=False):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    if ca_key is None:
        ca_key = key
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
        ca_cert = None
        self_signed = True
    else:
        issuer = ca_cert.subject
        self_signed = False
    names = [x509.DNSName(hostname)]
    for extra in san or []:
        names.append(x509.DNSName(extra))
    if expired:
        not_before = now - timedelta(days=40)
        not_after = now - timedelta(days=2)
    else:
        not_before = now - timedelta(minutes=1)
        not_after = now + timedelta(days=days)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
    )
    cert = builder.sign(ca_key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    if not self_signed and ca_cert is not None:
        cert_pem = cert_pem + ca_cert.public_bytes(serialization.Encoding.PEM)
    return cert_pem, key_pem


class McpTlsLifecycleTests(unittest.TestCase):
    def test_public_import_and_purge_converge_live_frontend_sni(self):
        import frp_frontend as fe
        nginx = shutil.which('nginx')
        self.assertIsNotNone(nginx, 'nginx is required for real frontend activation evidence')
        base = Path(self.tmp)
        port = _free_port()
        cfg = {'deployment_mode': 'single443', 'public_host': '203.0.113.10',
               'frp_control_public_port': port, 'frp_control_listen_port': _free_port(),
               'allocator_listen_port': _free_port()}
        (base / 'etc/drlink/config.json').write_text(json.dumps(cfg))
        for folder in ('run/drlink/frontend', 'var/lib/drlink/nginx/body',
                       'var/lib/drlink/nginx/proxy', 'var/lib/drlink/nginx/fastcgi',
                       'var/lib/drlink/nginx/uwsgi', 'var/lib/drlink/nginx/scgi'):
            (base / folder).mkdir(parents=True, exist_ok=True)
        conf = base / 'etc/drlink/frontend.conf'
        fe.write_nginx_conf(str(conf), public_host=cfg['public_host'], frontend_port=port,
                           allocator_listen_port=cfg['allocator_listen_port'],
                           control_listen_port=cfg['frp_control_listen_port'],
                           ca_cert=str(base / 'etc/drlink/pki/ca.crt'),
                           server_cert=str(base / 'etc/drlink/pki/server.crt'),
                           server_key=str(base / 'etc/drlink/pki/server.key'),
                           pid_path=str(base / 'run/drlink/frontend/nginx.pid'),
                           temp_root=str(base / 'var/lib/drlink/nginx'))
        proc = subprocess.Popen([nginx, '-c', str(conf)], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 5
            pid = base / 'run/drlink/frontend/nginx.pid'
            while not pid.exists() and time.monotonic() < deadline:
                self.assertIsNone(proc.poll(), 'test nginx exited before readiness')
                time.sleep(0.05)
            self.assertTrue(pid.exists())
            host = 'mcp.example.test'
            dispatch(['set', 'mcp-server', 'hostname', host], root=self.tmp)
            cert, key = _synth_leaf(host)
            cert_path, key_path = base / 'import.crt', base / 'import.key'
            cert_path.write_bytes(cert)
            key_path.write_bytes(key)
            key_path.chmod(0o600)
            dispatch(['system', 'certificate', 'import', str(cert_path), str(key_path)], root=self.tmp)
            context = ssl.create_default_context(cafile=str(cert_path))
            last = None
            while time.monotonic() < deadline + 5:
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=1) as raw:
                        with context.wrap_socket(raw, server_hostname=host) as tls:
                            actual = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                    break
                except (ssl.SSLError, OSError) as exc:
                    last = exc
                    time.sleep(0.05)
            else:
                self.fail('imported certificate was not served on SNI: %s' % last)
            self.assertEqual(actual, mcp_tls.status_view(self.plane, self.tmp)['fingerprint_sha256'])
            self.assertIn('server_name mcp.example.test;', conf.read_text())
            self.assertIn('ssl_certificate ' + str(base / 'etc/drlink/pki/server.crt'), conf.read_text())
            before_conf = conf.read_bytes()
            before_cert = (mcp_tls.active_dir(self.tmp) / 'fullchain.pem').read_bytes()
            other_cert, other_key = _synth_leaf(host)
            cert_path.write_bytes(other_cert)
            key_path.write_bytes(other_key)
            with mock.patch.object(mcp_tls, 'verify_active_frontend_certificate',
                                   side_effect=mcp_tls.McpTlsError('injected peer mismatch', failure_class='HTTPS_CERT_VERIFY_FAILED')):
                with self.assertRaises(SystemExit):
                    dispatch(['system', 'certificate', 'import', str(cert_path), str(key_path)], root=self.tmp)
            self.assertEqual(conf.read_bytes(), before_conf)
            self.assertEqual((mcp_tls.active_dir(self.tmp) / 'fullchain.pem').read_bytes(), before_cert)
            lock_inode = mcp_tls.lock_path(self.tmp).stat().st_ino
            mcp_tls.clear_tls(self.plane, self.tmp)
            self.assertEqual(mcp_tls.frontend_tls_material(self.tmp), {})
            self.assertTrue(mcp_tls.active_dir(self.tmp).exists())
            with mock.patch('drlink_control_cli._stdin_is_interactive', return_value=True), \
                    mock.patch('drlink_control_cli._confirm_from_stdin', return_value=True):
                dispatch(['unset', 'mcp-server', 'purge'], root=self.tmp)
            self.assertNotIn('server_name mcp.example.test;', conf.read_text())
            self.assertFalse(mcp_tls.active_dir(self.tmp).exists())
            self.assertEqual(mcp_tls.lock_path(self.tmp).stat().st_ino, lock_inode)
        finally:
            proc.terminate()
            proc.wait(timeout=10)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-mcp-tls-")
        os.environ["DRLINK_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.plane = ControlPlane(self.tmp)
        # Private CA for PRIVATE_CA mode
        self.pki = frp_pki.ensure_pki(str(Path(self.tmp) / "etc/drlink/pki"), "203.0.113.10")

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_external_vhost_mcp_intent_conflict(self):
        base = Path(self.tmp)
        for directory in (base, base / "etc", base / "etc/drlink"):
            directory.chmod(0o755 if directory != base else 0o700)
        manifest = base / "etc/drlink/frontend-external-vhosts.json"
        manifest.write_text(json.dumps({"schema_version": 1, "vhosts": [{
            "hostname": "external.example.test", "certificate": "/etc/external/cert.pem",
            "private_key": "/etc/external/key.pem", "backend_port": 18544}]}))
        manifest.chmod(0o600)
        before = mcp_tls.load_state(self.plane)
        with self.assertRaises(mcp_tls.McpTlsError) as caught:
            mcp_tls.configure_intent(self.plane, hostname="external.example.test")
        self.assertEqual(caught.exception.failure_class, "ENDPOINT_TLS_ROLE_CONFLICT")
        self.assertEqual(mcp_tls.load_state(self.plane), before)
        mcp_tls.configure_intent(self.plane, hostname="mcp.example.test")
        self.assertEqual(mcp_tls.load_state(self.plane)["hostname"], "mcp.example.test")

    def test_unreadable_tls_intent_is_not_reported_as_unconfigured(self):
        with mock.patch.object(mcp_tls, "load_state", side_effect=OSError("injected read error")):
            self.assertEqual(
                self.plane.mcp_public_url(),
                "Unable to determine (TLS state unavailable)",
            )

    def test_unreadable_deployment_config_does_not_assume_public_frontend(self):
        config = Path(self.tmp) / "etc/drlink/config.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text('{"deployment_mode":"single443"}', encoding="utf-8")
        original_read_text = Path.read_text

        def fail_for_config(path, *args, **kwargs):
            if path == config:
                raise PermissionError("injected config read denial")
            return original_read_text(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", fail_for_config):
            self.assertIsNone(mcp_tls.explicit_deployment_mode(self.tmp))
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.require_public_frontend(self.tmp)
            self.assertEqual(ctx.exception.failure_class, "MCP_DEPLOYMENT_MODE_UNKNOWN")

        with mock.patch.object(mcp_tls, "explicit_deployment_mode", return_value=None):
            view = mcp_tls.status_view(self.plane, self.tmp)
            self.assertFalse(view["frontend_available"])
            self.assertEqual(view["url"], "Unable to determine (deployment mode unavailable)")
            renewal = mcp_tls.renew_if_due(self.plane, self.tmp, force=True, reload=False)
            self.assertFalse(renewal["renewed"])
            self.assertEqual(renewal["reason"], "deployment_mode_unavailable")

    def test_mcp_tls_audit_uses_control_plane_audit_schema_and_redacts_secrets(self):
        mcp_tls._audit(
            self.plane,
            "tls-test",
            hostname="mcp.example.test",
            extra={"token": "must-not-persist", "operation_id": "op-1"},
        )
        row = self.plane.conn.execute(
            "SELECT action, entity_type, entity_id, operation, impact_summary "
            "FROM audit_events WHERE entity_type='mcp_tls' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["action"], "tls-test")
        self.assertEqual(row["entity_id"], "mcp.example.test")
        details = json.loads(row["impact_summary"])
        self.assertEqual(details["operation_id"], "op-1")
        self.assertNotIn("token", details)
        self.assertNotIn("must-not-persist", row["impact_summary"])

    def test_stopped_frontend_does_not_block_private_ca_or_import_recovery(self):
        host = "mcp.example.test"
        mcp_tls.configure_intent(self.plane, hostname=host)
        mcp_tls.configure_intent(self.plane, mode="private-ca")
        unavailable = mcp_tls.McpTlsError(
            "frontend stopped", failure_class="ACME_WORKER_IDENTITY_UNAVAILABLE")
        with mock.patch.object(mcp_tls, "ensure_http01_publish_permissions",
                               side_effect=unavailable) as publish:
            state = mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
            self.assertEqual(state["mode"], mcp_tls.MODE_PRIVATE_CA)
            cert, key = _synth_leaf(host, days=60)
            cert_path, key_path = Path(self.tmp) / "recovery.crt", Path(self.tmp) / "recovery.key"
            cert_path.write_bytes(cert)
            key_path.write_bytes(key)
            key_path.chmod(0o600)
            state = mcp_tls.import_user_certificate(
                self.plane, self.tmp, cert_path=str(cert_path),
                key_path=str(key_path), reload=False)
            self.assertEqual(state["mode"], mcp_tls.MODE_USER_CERTIFICATE)
            self.assertEqual(Path(mcp_tls.read_active_material(self.tmp)["cert_path"]).read_bytes(), cert)
            publish.assert_not_called()
        for directory in (mcp_tls.active_dir(self.tmp), mcp_tls.account_dir(self.tmp)):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)

    def test_http01_publication_still_denies_unavailable_frontend_worker(self):
        unavailable = mcp_tls.McpTlsError(
            "frontend stopped", failure_class="ACME_WORKER_IDENTITY_UNAVAILABLE")
        with mock.patch.object(mcp_tls, "ensure_http01_publish_permissions",
                               side_effect=unavailable):
            with self.assertRaises(mcp_tls.McpTlsError) as denied:
                mcp_tls._write_http01_challenge(self.tmp, "fixture-token", "fixture-response")
        self.assertEqual(denied.exception.failure_class, "ACME_WORKER_IDENTITY_UNAVAILABLE")
        self.assertFalse((mcp_tls.challenges_dir(self.tmp) / "fixture-token").exists())

    def test_hostname_validation(self):
        self.assertTrue(mcp_tls._is_ip_address("127.0.0.1"))
        self.assertTrue(mcp_tls._is_ip_address("2001:db8::1"))
        self.assertFalse(mcp_tls._is_ip_address("mcp.example.com"))
        self.assertEqual(mcp_tls.canonicalize_hostname("MCP.Example.COM."), "mcp.example.com")
        with self.assertRaises(mcp_tls.McpTlsError):
            mcp_tls.canonicalize_hostname("127.0.0.1")
        with self.assertRaises(mcp_tls.McpTlsError):
            mcp_tls.canonicalize_hostname("localhost")
        with self.assertRaises(mcp_tls.McpTlsError):
            mcp_tls.canonicalize_hostname("*.example.com")
        with self.assertRaises(mcp_tls.McpTlsError):
            mcp_tls.canonicalize_hostname("not a host")
        self.assertTrue(mcp_tls.is_private_only_hostname("app.local"))

    def test_default_public_cloud_mode_is_auto_acme(self):
        self.assertEqual(mcp_tls.DEFAULT_PUBLIC_CLOUD_TLS_MODE, mcp_tls.MODE_AUTO_ACME)
        self.assertTrue(mcp_tls.cloud_compatible_for_mode(mcp_tls.MODE_AUTO_ACME))
        self.assertTrue(mcp_tls.cloud_compatible_for_mode(mcp_tls.MODE_USER_CERTIFICATE))
        self.assertFalse(mcp_tls.cloud_compatible_for_mode(mcp_tls.MODE_PRIVATE_CA))

    def test_direct_mode_refuses_public_mcp_and_hides_stale_tls_url(self):
        cfg_dir = Path(self.tmp) / "etc/drlink"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "config.json").write_text(
            json.dumps({
                "deployment_mode": "direct",
                "public_host": "203.0.113.10",
                "frp_control_public_port": 443,
            }),
            encoding="utf-8",
        )

        # Simulate stale intent created before the deployment-mode guard.
        mcp_tls.configure_intent(self.plane, hostname="mcp.example.test")
        mcp_tls.configure_intent(self.plane, mode="private-ca")
        view = mcp_tls.status_view(self.plane, self.tmp)
        self.assertEqual(view["url"], "Not available (requires single443)")
        self.assertFalse(view["frontend_available"])
        self.assertEqual(self.plane.mcp_public_url(), "Not configured")

        import io
        from contextlib import redirect_stdout
        shown = io.StringIO()
        with redirect_stdout(shown):
            dispatch(["system", "certificate", "status"], root=self.tmp)
        shown_text = shown.getvalue()
        self.assertIn("Not available (requires single443)", shown_text)
        self.assertIn("unavailable in Direct deployment mode", shown_text)
        self.assertIn("FRP_DEPLOYMENT_MODE=single443", shown_text)
        self.assertIn("FRP_CONFIRM_MODE_SWITCH=yes", shown_text)
        self.assertNotIn("https://mcp.example.test/mcp", shown_text)

        diag = self.plane.diagnostics_mcp()
        self.assertIn("MCP Public Endpoint : Warning", diag)
        self.assertIn("Direct mode has no public HTTPS MCP frontend", diag)
        self.assertIn("FRP_DEPLOYMENT_MODE=single443", diag)
        self.assertIn("FRP_CONFIRM_MODE_SWITCH=yes", diag)
        self.assertIn("Public URL          : Not configured", diag)
        self.assertIn("Native Server MCP (running Bridge)", diag)
        self.assertIn("Server-self         : Unknown (not verified)", diag)
        self.assertIn("AI Access           : independently evaluated for every call", diag)


        os.environ["DRLINK_MCP_PUBLIC_URL"] = "https://override.example.test/mcp"
        try:
            # Direct mode must not advertise an MCP URL even with a stale
            # explicit override; canonical v2.4 requires single443.
            self.assertEqual(self.plane.mcp_public_url(), "Not configured")
        finally:
            os.environ.pop("DRLINK_MCP_PUBLIC_URL", None)

        with self.assertRaises(SystemExit) as ctx:
            dispatch(["set", "mcp-server", "hostname", "new.example.test"], root=self.tmp)
        self.assertIn("single-443 HTTPS frontend", str(ctx.exception))
        self.assertIn("FRP_DEPLOYMENT_MODE=single443", str(ctx.exception))
        self.assertIn("FRP_CONFIRM_MODE_SWITCH=yes", str(ctx.exception))

        with self.assertRaises(SystemExit) as ctx:
            dispatch(["system", "certificate", "preflight"], root=self.tmp)
        self.assertIn("MCP_FRONTEND_REQUIRED", str(ctx.exception))

        renewal = mcp_tls.renew_if_due(self.plane, self.tmp, force=True, reload=False)
        self.assertFalse(renewal["renewed"])
        self.assertEqual(renewal["reason"], "frontend_required")
        self.assertEqual(renewal["failure_class"], "MCP_FRONTEND_REQUIRED")

    def test_user_certificate_import_match_and_rejects(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "user-certificate"], root=self.tmp)
        cert_pem, key_pem = _synth_leaf(host)
        cert_path = Path(self.tmp) / "import.crt"
        key_path = Path(self.tmp) / "import.key"
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)
        os.chmod(key_path, 0o600)

        mcp_tls.import_user_certificate(
            self.plane, self.tmp, cert_path=str(cert_path), key_path=str(key_path), reload=False
        )
        view = mcp_tls.status_view(self.plane, self.tmp)
        self.assertEqual(view["mode"], mcp_tls.MODE_USER_CERTIFICATE)
        self.assertEqual(view["certificate"], mcp_tls.STATUS_VALID)
        self.assertTrue((mcp_tls.active_dir(self.tmp) / "privkey.pem").is_file())
        mode = stat.S_IMODE((mcp_tls.active_dir(self.tmp) / "privkey.pem").stat().st_mode)
        self.assertEqual(mode & 0o077, 0)

        # mismatch key
        other_cert, other_key = _synth_leaf(host)
        bad_key = Path(self.tmp) / "bad.key"
        bad_key.write_bytes(other_key)
        os.chmod(bad_key, 0o600)
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.import_user_certificate(
                self.plane, self.tmp, cert_path=str(cert_path), key_path=str(bad_key), reload=False
            )
        self.assertEqual(ctx.exception.failure_class, "CERT_KEY_MISMATCH")

        # wrong hostname
        wrong_cert, wrong_key = _synth_leaf("other.example.test")
        wc = Path(self.tmp) / "wrong.crt"
        wk = Path(self.tmp) / "wrong.key"
        wc.write_bytes(wrong_cert)
        wk.write_bytes(wrong_key)
        os.chmod(wk, 0o600)
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.import_user_certificate(
                self.plane, self.tmp, cert_path=str(wc), key_path=str(wk), reload=False
            )
        self.assertEqual(ctx.exception.failure_class, "HOSTNAME_MISMATCH")

        wildcard_cert, wildcard_key = _synth_leaf("*.example.test")
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.validate_cert_key_pair(
                wildcard_cert, wildcard_key, hostname=host, require_chain=False
            )
        self.assertEqual(ctx.exception.failure_class, "HOSTNAME_MISMATCH")

        # expired
        exp_cert, exp_key = _synth_leaf(host, expired=True)
        ec = Path(self.tmp) / "exp.crt"
        ek = Path(self.tmp) / "exp.key"
        ec.write_bytes(exp_cert)
        ek.write_bytes(exp_key)
        os.chmod(ek, 0o600)
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.import_user_certificate(
                self.plane, self.tmp, cert_path=str(ec), key_path=str(ek), reload=False
            )
        self.assertEqual(ctx.exception.failure_class, "CERT_EXPIRED")

        # unsafe permissions
        os.chmod(key_path, 0o644)
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.import_user_certificate(
                self.plane, self.tmp, cert_path=str(cert_path), key_path=str(key_path), reload=False
            )
        self.assertEqual(ctx.exception.failure_class, "UNSAFE_KEY_PERMISSIONS")

    def test_public_mcp_cannot_replace_pinned_allocator_authority(self):
        host = "mcp.example.test"
        base = Path(self.tmp)
        config = base / "etc/drlink/config.json"
        config.write_text(json.dumps({
            "deployment_mode": "single443", "public_host": "203.0.113.10",
            "frp_control_public_port": 443,
            "allocator_public_url": "https://" + host + "/enroll",
        }))
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "auto-acme"], root=self.tmp)
        before = mcp_tls.load_state(self.plane)
        with mock.patch.object(mcp_tls, "issue_acme_certificate") as issue:
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
            self.assertEqual(ctx.exception.failure_class, "ENDPOINT_TLS_ROLE_CONFLICT")
            issue.assert_not_called()
        self.assertEqual(mcp_tls.load_state(self.plane), before)
        self.assertFalse((mcp_tls.active_dir(self.tmp) / "meta.json").exists())
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.activate_material(self.plane, self.tmp, {
                "hostname": host, "mode": mcp_tls.MODE_USER_CERTIFICATE,
            }, reload=False)
        self.assertEqual(ctx.exception.failure_class, "ENDPOINT_TLS_ROLE_CONFLICT")
        self.assertFalse((mcp_tls.active_dir(self.tmp) / "meta.json").exists())

    def test_private_ca_issue_and_warning(self):
        host = "mcp-internal.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        rc = dispatch(["set", "mcp-server", "mode", "private-ca"], root=self.tmp)
        self.assertEqual(rc, 0)
        state = mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
        self.assertEqual(state["mode"], mcp_tls.MODE_PRIVATE_CA)
        view = mcp_tls.status_view(self.plane, self.tmp)
        self.assertTrue(view["private_ca_warning"])
        self.assertFalse(view["cloud_compatible"])
        # Trust path: verifying with DRLink CA succeeds; stock trust fails.
        ca = str(Path(self.tmp) / "etc/drlink/pki/ca.crt")
        # No skip-verify helper exists in product module.
        self.assertFalse(hasattr(mcp_tls, "skip_verify"))
        text = (ROOT / "lib/drlink_mcp_tls.py").read_text(encoding="utf-8")
        self.assertNotIn("VERIFY_NONE", text)

    def test_failed_activation_preserves_previous(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "user-certificate"], root=self.tmp)
        cert1, key1 = _synth_leaf(host, days=60)
        c1 = Path(self.tmp) / "c1.crt"
        k1 = Path(self.tmp) / "c1.key"
        c1.write_bytes(cert1)
        k1.write_bytes(key1)
        os.chmod(k1, 0o600)
        mcp_tls.import_user_certificate(self.plane, self.tmp, cert_path=str(c1), key_path=str(k1), reload=False)
        fp1 = mcp_tls.status_view(self.plane, self.tmp)["fingerprint_sha256"]

        cert2, key2 = _synth_leaf(host, days=90)
        meta = mcp_tls.validate_cert_key_pair(cert2, key2, hostname=host)
        meta["mode"] = mcp_tls.MODE_USER_CERTIFICATE
        meta["hostname"] = host
        meta["fullchain_pem"] = cert2
        meta["key_pem"] = key2

        def bad_proxy():
            return False, "simulated invalid proxy config"

        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.activate_material(
                self.plane, self.tmp, meta, reload=False, validate_proxy_cfg=bad_proxy
            )
        self.assertEqual(ctx.exception.failure_class, "PROXY_CONFIG_INVALID")
        self.assertEqual(mcp_tls.status_view(self.plane, self.tmp)["fingerprint_sha256"], fp1)

    def test_renewal_backoff_preserves_cert(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "auto-acme"], root=self.tmp)
        dispatch(["set", "mcp-server", "acme-environment", "staging"], root=self.tmp)
        # Seed a valid active cert as if previously issued.
        cert, key = _synth_leaf(host, days=10)
        meta = mcp_tls.validate_cert_key_pair(cert, key, hostname=host)
        meta.update({"mode": mcp_tls.MODE_AUTO_ACME, "hostname": host, "fullchain_pem": cert, "key_pem": key})
        mcp_tls.activate_material(self.plane, self.tmp, meta, reload=False)
        fp = mcp_tls.status_view(self.plane, self.tmp)["fingerprint_sha256"]

        def boom(*a, **k):
            raise mcp_tls.McpTlsError("simulated ACME down", failure_class="ACME_UNAVAILABLE")

        orig = mcp_tls.issue_acme_certificate
        orig_pre = mcp_tls.preflight_hostname
        mcp_tls.issue_acme_certificate = boom
        mcp_tls.preflight_hostname = lambda *a, **k: {
            "hostname": host,
            "resolves": True,
            "addresses": ["127.0.0.1"],
            "private_only": False,
            "challenge_port_80_open": True,
            "ok": True,
            "warnings": [],
            "errors": [],
        }
        try:
            result = mcp_tls.renew_if_due(self.plane, self.tmp, force=True, reload=False)
        finally:
            mcp_tls.issue_acme_certificate = orig
            mcp_tls.preflight_hostname = orig_pre
        self.assertFalse(result["renewed"])
        self.assertEqual(result.get("failure_class"), "ACME_UNAVAILABLE")
        state = mcp_tls.load_state(self.plane)
        self.assertEqual(state["status"], mcp_tls.STATUS_RENEWAL_FAILED)
        self.assertTrue(state.get("next_renewal_after"))
        self.assertEqual(mcp_tls.status_view(self.plane, self.tmp)["fingerprint_sha256"], fp)

        # Backoff blocks immediate retry
        result2 = mcp_tls.renew_if_due(self.plane, self.tmp, force=False, reload=False)
        self.assertEqual(result2.get("reason"), "backoff")

    def test_concurrency_lock(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        held = threading.Event()
        release = threading.Event()

        def holder():
            with mcp_tls.ExclusiveFileLock(mcp_tls.lock_path(self.tmp), timeout=5):
                held.set()
                release.wait(10)

        t = threading.Thread(target=holder)
        t.start()
        self.assertTrue(held.wait(5))

        def attempt():
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                def _fn():
                    return True

                mcp_tls._with_tls_lock(self.tmp, _fn)
            self.assertEqual(ctx.exception.failure_class, "TLS_LOCK_TIMEOUT")

        # Temporary short timeout
        from frp_control_locks import ExclusiveFileLock as EFL

        orig = mcp_tls.ExclusiveFileLock

        class ShortLock(EFL):
            def __init__(self, path, timeout=30):
                super().__init__(path, timeout=0.2)

        mcp_tls.ExclusiveFileLock = ShortLock
        try:
            attempt()
        finally:
            mcp_tls.ExclusiveFileLock = orig
            release.set()
            t.join(5)

    def test_bundle_secret_rejection_and_intent(self):
        yaml_bad = """
apiVersion: drlink.datarelay.run/v1alpha1
kind: ConfigurationBundle
metadata:
  name: bad-tls
spec:
  mcpTls:
    - state: present
      mode: AUTO_ACME
      hostname: mcp.example.test
      privateKey: |
        -----BEGIN """ + """PRIVATE KEY-----
        aaaaa
        -----END PRIVATE KEY-----
"""
        with self.assertRaises(BundleError):
            prepare_plan(self.plane, yaml_bad, run_tests=False)

        yaml_ok = """
apiVersion: drlink.datarelay.run/v1alpha1
kind: ConfigurationBundle
metadata:
  name: tls-intent
spec:
  mcpTls:
    - state: present
      mode: AUTO_ACME
      hostname: mcp.example.test
      acmeEnvironment: STAGING
      contactEmail: ops@example.test
"""
        plan = prepare_plan(self.plane, yaml_ok, run_tests=False)
        self.assertTrue(any(c.family == "mcpTls" for c in plan.mutating_changes))
        # Apply intent only — no ACME side effect in transaction.
        for ch in plan.mutating_changes:
            ch.apply_fn(self.plane)
        state = mcp_tls.load_state(self.plane)
        self.assertEqual(state["mode"], mcp_tls.MODE_AUTO_ACME)
        self.assertEqual(state["hostname"], "mcp.example.test")
        self.assertEqual(state["acme_environment"], mcp_tls.ACME_ENV_STAGING)
        self.assertFalse(mcp_tls.read_active_material(self.tmp))  # no cert yet

    def test_cli_status_and_doctor(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "auto-acme"], root=self.tmp)
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            dispatch(["system", "certificate", "status"], root=self.tmp)
        text = buf.getvalue()
        self.assertIn("AUTO_ACME", text)
        self.assertIn("https://mcp.example.test/mcp", text)

        checks = mcp_tls.doctor_checks(self.plane, self.tmp)
        self.assertTrue(any(c["id"] == "mcp_tls_mode" for c in checks))

    def test_local_acme_protocol_issuance(self):
        """Protocol-realistic issuance against local ACME harness (not production CA)."""
        host = "mcp.example.test"
        # Make hostname resolve via /etc/hosts is not possible; preflight DNS may fail.
        # Bypass preflight by patching for this protocol test after configuring intent.
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "auto-acme"], root=self.tmp)
        dispatch(["set", "mcp-server", "acme-environment", "staging"], root=self.tmp)
        dispatch(["set", "mcp-server", "contact-email", "ops@example.test"], root=self.tmp)

        acme = LocalAcmeServer()
        directory = acme.start()
        try:
            # Patch preflight to succeed (DNS ownership still proven by challenge).
            orig_pre = mcp_tls.preflight_hostname
            mcp_tls.preflight_hostname = lambda *a, **k: {
                "hostname": host,
                "resolves": True,
                "addresses": ["127.0.0.1"],
                "private_only": False,
                "challenge_port_80_open": True,
                "ok": True,
                "warnings": [],
                "errors": [],
            }
            # Challenge validation in harness marks challenges valid without HTTP fetch;
            # still exercise write of challenge files by the client.
            try:
                state = mcp_tls.issue_and_activate(
                    self.plane,
                    self.tmp,
                    reload=False,
                    directory_url_override=directory,
                )
            finally:
                mcp_tls.preflight_hostname = orig_pre
            self.assertEqual(state["mode"], mcp_tls.MODE_AUTO_ACME)
            self.assertTrue(state.get("fingerprint_sha256"))
            active = mcp_tls.read_active_material(self.tmp)
            self.assertIsNotNone(active)
            self.assertIn(host, active.get("sans") or [active.get("subject_cn")])
            # Account key persisted securely
            acct = mcp_tls._account_key_path(self.tmp)
            self.assertTrue(acct.is_file())
            self.assertEqual(stat.S_IMODE(acct.stat().st_mode) & 0o077, 0)
            # Ensure we did not hit production LE
            self.assertNotIn("letsencrypt.org", directory)
        finally:
            acme.stop()

    def test_acme_dependency_missing_fail_closed(self):
        status = mcp_tls.acme_runtime_status()
        self.assertTrue(status.get("ok"), status)
        orig = mcp_tls.acme_runtime_status
        mcp_tls.acme_runtime_status = lambda: {
            "ok": False,
            "implementation": mcp_tls.ACME_IMPLEMENTATION,
            "package": mcp_tls.ACME_DISTRO_PACKAGE,
            "min_version": "%d.%d" % mcp_tls.ACME_MIN_VERSION,
            "version": "",
            "detail": "missing python3-acme",
        }
        try:
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls._require_acme()
            self.assertEqual(ctx.exception.failure_class, "DEPENDENCY_MISSING")
            with self.assertRaises(mcp_tls.McpTlsError) as ctx2:
                mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME)
            self.assertEqual(ctx2.exception.failure_class, "DEPENDENCY_MISSING")
            with self.assertRaises(SystemExit):
                dispatch(["set", "mcp-server", "mode", "auto-acme"], root=self.tmp)
        finally:
            mcp_tls.acme_runtime_status = orig

    def test_http01_publish_permissions_keep_secrets_closed(self):
        # Reproduces root operator's restrictive umask: mkdir(parents=True)
        # creates .well-known as 0700 unless the intermediate is chmod'd.
        parent = Path(self.tmp) / "var" / "lib" / "drlink"
        parent.mkdir(parents=True, exist_ok=True)
        parent.chmod(0o700)
        previous_umask = os.umask(0o077)
        try:
            mcp_tls.ensure_tree(self.tmp)
        finally:
            os.umask(previous_umask)
        tree = mcp_tls.tls_tree(self.tmp)
        self.assertEqual(stat.S_IMODE(tree.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(mcp_tls.acme_webroot(self.tmp).stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((mcp_tls.acme_webroot(self.tmp) / ".well-known").stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(mcp_tls.challenges_dir(self.tmp).stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(mcp_tls.account_dir(self.tmp).stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(mcp_tls.active_dir(self.tmp).stat().st_mode), 0o700)
        # Storage setup alone must not grant extra traversal permissions;
        # publication is a separate operation and verifies frontend identity.
        self.assertTrue(parent.is_dir())
        self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
        mcp_tls.ensure_http01_publish_permissions(self.tmp)
        self.assertTrue(stat.S_IMODE(parent.stat().st_mode) & 0o001)
        self.assertEqual(stat.S_IMODE(mcp_tls.account_dir(self.tmp).stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(mcp_tls.active_dir(self.tmp).stat().st_mode), 0o700)

    def test_http01_publish_fails_if_tls_tree_traversal_cannot_be_set(self):
        real_chmod = os.chmod
        tls_tree = mcp_tls.tls_tree(self.tmp)

        def fail_tls_tree(path, mode, *args, **kwargs):
            if Path(path) == tls_tree:
                raise PermissionError("injected TLS tree chmod failure")
            return real_chmod(path, mode, *args, **kwargs)

        with mock.patch.object(mcp_tls.os, "chmod", side_effect=fail_tls_tree):
            with self.assertRaises(mcp_tls.McpTlsError) as denied:
                mcp_tls.ensure_http01_publish_permissions(self.tmp)
        self.assertEqual(denied.exception.failure_class, "ACME_WEBROOT_PERMISSIONS")

    def test_http01_publish_fails_if_test_ancestor_traversal_cannot_be_set(self):
        real_chmod = os.chmod
        ancestor = Path(self.tmp) / "var" / "lib" / "drlink"

        def fail_ancestor(path, mode, *args, **kwargs):
            if Path(path) == ancestor:
                raise PermissionError("injected ancestor chmod failure")
            return real_chmod(path, mode, *args, **kwargs)

        with mock.patch.object(mcp_tls.os, "chmod", side_effect=fail_ancestor):
            with self.assertRaises(mcp_tls.McpTlsError) as denied:
                mcp_tls.ensure_http01_publish_permissions(self.tmp)
        self.assertEqual(denied.exception.failure_class, "ACME_WEBROOT_PERMISSIONS")

    def test_http01_challenge_cleanup_failure_is_reported_without_masking_primary(self):
        challenge = mcp_tls._write_http01_challenge(self.tmp, "cleanup-fixture", "response")
        real_unlink = Path.unlink

        def fail_challenge(path, *args, **kwargs):
            if path == challenge:
                raise PermissionError("injected challenge cleanup denial")
            return real_unlink(path, *args, **kwargs)

        try:
            with mock.patch.object(Path, "unlink", autospec=True, side_effect=fail_challenge):
                with self.assertRaises(mcp_tls.McpTlsError) as denied:
                    mcp_tls._clear_http01_challenges(self.tmp)
                self.assertEqual(denied.exception.failure_class, "ACME_WEBROOT_CLEANUP")
                with self.assertLogs("drlink_mcp_tls", level="WARNING") as logs:
                    mcp_tls._clear_http01_challenges(self.tmp, primary_error=RuntimeError("ACME failed"))
            self.assertTrue(any("cleanup incomplete" in line for line in logs.output))
            self.assertTrue(challenge.exists())
        finally:
            real_unlink(challenge)

    def test_http01_acl_uses_actual_frontend_worker_not_distro_nginx_user(self):
        # Real incident: distro nginx.conf uses 'www-data', but the DRLink
        # frontend configured without a user directive ran as 'nobody'.
        master = subprocess.CompletedProcess([], 0, stdout="2412264\\n".replace("\\n", "\n"))
        worker = subprocess.CompletedProcess([], 0, stdout="65534\\n".replace("\\n", "\n"))
        with (mock.patch.object(mcp_tls.sys, "platform", "legacy-test"),
              mock.patch.object(mcp_tls.subprocess, "run", side_effect=[master, worker]) as runner,
              mock.patch("pwd.getpwuid", return_value=type("User", (), {"pw_name": "nobody"})())):
            self.assertEqual(mcp_tls._frontend_http_user(), "nobody")
            self.assertEqual(runner.call_count, 2)
            self.assertEqual(runner.call_args_list[0].args[0], [
                "systemctl", "show", "drlink-frontend.service", "--property=MainPID", "--value",
            ])
            self.assertEqual(runner.call_args_list[1].args[0], [
                "ps", "-o", "uid=", "--ppid", "2412264",
            ])

    def test_http01_unknown_worker_does_not_guess_www_data(self):
        with mock.patch.object(mcp_tls.sys,"platform","legacy-test"), mock.patch.object(
            mcp_tls.subprocess, "run",
            return_value=subprocess.CompletedProcess([], 0, stdout="0\\n".replace("\\n", "\n")),
        ):
            self.assertEqual(mcp_tls._frontend_http_user(), "")

    def test_http01_modern_owner_failure_never_falls_back_to_ps(self):
        with mock.patch.object(mcp_tls.sys,'platform','linux'), \
                mock.patch.object(mcp_tls.os,'pidfd_open',create=True), \
                mock.patch.object(mcp_tls,'NativeSystemdFrontendIdentity',side_effect=ValueError('unit changed')), \
                mock.patch.object(mcp_tls.subprocess,'run') as legacy:
            self.assertEqual(mcp_tls._frontend_http_user(),'')
            legacy.assert_not_called()

    def test_http01_modern_owner_uses_verified_worker_and_closes_receipt(self):
        with mock.patch.object(mcp_tls.sys,'platform','linux'), \
                mock.patch.object(mcp_tls.os,'pidfd_open',create=True), \
                mock.patch.object(mcp_tls,'NativeSystemdFrontendIdentity') as identity, \
                mock.patch('pwd.getpwuid',return_value=type('User',(),{'pw_name':'nobody'})()) as lookup:
            owner=identity.return_value
            owner.worker_uid.return_value=65534
            self.assertEqual(mcp_tls._frontend_http_user(),'nobody')
            lookup.assert_called_once_with(65534)
            owner.close.assert_called_once_with()

    def test_lifecycle_lock_reuse_with_restore_and_reject_reverse_order(self):
        from frp_control_locks import (acquire_control_locks,acquire_lifecycle_lock,
            acquire_control_state_lock,ExclusiveFileLock,lifecycle_lock_path,LockTimeout)
        base=Path(self.tmp)
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(b'prior')
        with acquire_control_locks(base,timeout=0.2) as (life,ctrl,reg):
            with acquire_lifecycle_lock(base,timeout=0.2) as nested:
                self.assertIs(life,nested)
            with mock.patch.object(mcp_tls,'_render_current_frontend_config',
                                   return_value=('candidate',443)), \
                    mock.patch.object(mcp_tls,'_validate_frontend_candidate'):
                snapshot=mcp_tls.refresh_frontend_config(base)
                self.assertEqual(snapshot['candidate'],b'candidate')
            with self.assertRaises(LockTimeout):
                with ExclusiveFileLock(lifecycle_lock_path(base),timeout=0.01):
                    self.fail('independent fd acquired held lifecycle')
        with acquire_control_state_lock(base,timeout=0.2):
            with self.assertRaisesRegex(LockTimeout,'must precede'):
                with acquire_lifecycle_lock(base,timeout=0.01):
                    self.fail('reverse order accepted')

    def test_refresh_retained_material_cannot_revive_cleared_tls(self):
        base=Path(self.tmp)
        host='mcp.example.test'
        (base/'etc/drlink/config.json').write_text(json.dumps({
            'deployment_mode':'single443','public_host':'203.0.113.10'}))
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(b'prior')
        cert,key=_synth_leaf(host)
        meta=mcp_tls.validate_cert_key_pair(cert,key,hostname=host)
        meta.update(mode=mcp_tls.MODE_USER_CERTIFICATE,hostname=host,fullchain_pem=cert,key_pem=key)
        with mock.patch.object(mcp_tls,'_validate_frontend_candidate'), \
                mock.patch.object(mcp_tls,'reload_frontend'):
            mcp_tls.activate_material(self.plane,base,meta,reload=False)
            self.assertIn('server_name '+host+';',path.read_text())
            mcp_tls.clear_tls(self.plane,base)
            self.assertTrue((mcp_tls.active_dir(base)/'fullchain.pem').is_file())
            mcp_tls.refresh_frontend_config(base)
            self.assertNotIn('server_name '+host+';',path.read_text())
            self.assertEqual(mcp_tls.load_state(self.plane),mcp_tls.default_state())

    def test_sni_prestart_rebuilds_committed_authority_without_reload(self):
        import frp_frontend as fe
        base=Path(self.tmp)
        cfg=base/'etc/drlink/config.json'
        cfg.write_text(json.dumps({'deployment_mode':'single443','remote_service_sni_enabled':True}))
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(b'old')
        with mock.patch.object(mcp_tls,'_render_current_frontend_config',return_value=('candidate',443)), \
                mock.patch.object(mcp_tls,'_validate_frontend_candidate'), \
                mock.patch.object(mcp_tls,'reload_frontend') as reload:
            self.assertEqual(mcp_tls._reconcile_ordinary_sni_prestart(base)['state'],'PREPARED_SNI')
            self.assertEqual(path.read_bytes(),b'candidate')
            self.assertEqual(mcp_tls._reconcile_ordinary_sni_prestart(base)['state'],'NO_JOURNAL')
            reload.assert_not_called()
        path.write_bytes(b'old')
        with mock.patch.object(mcp_tls,'_render_current_frontend_config',return_value=('candidate',443)), \
                mock.patch.object(mcp_tls,'_validate_frontend_candidate'), \
                mock.patch.object(fe,'service_sni_routes_from_db',side_effect=[{}, {'new.example.com':6000}]):
            with self.assertRaisesRegex(mcp_tls.McpTlsError,'authority changed'):
                mcp_tls._reconcile_ordinary_sni_prestart(base)
        self.assertEqual(path.read_bytes(),b'old')

    def test_sni_convergence_reloads_even_equal_bytes_and_restores_on_failure(self):
        base=Path(self.tmp)
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(b'prior')
        with mock.patch.object(mcp_tls,'_render_current_frontend_config',return_value=('prior',443)), \
                mock.patch.object(mcp_tls,'_validate_frontend_candidate'), \
                mock.patch.object(mcp_tls,'reload_frontend') as reload:
            mcp_tls.converge_service_sni_frontend(base)
            reload.assert_called_once_with(base)
        with mock.patch.object(mcp_tls,'_render_current_frontend_config',return_value=('candidate',443)), \
                mock.patch.object(mcp_tls,'_validate_frontend_candidate'), \
                mock.patch.object(mcp_tls,'reload_frontend',side_effect=[mcp_tls.McpTlsError('injected reload failure'),None]) as reload:
            with self.assertRaisesRegex(mcp_tls.McpTlsError,'injected reload failure'):
                mcp_tls.converge_service_sni_frontend(base)
            self.assertEqual(path.read_bytes(),b'prior')
            self.assertEqual(reload.call_count,2)

    def test_sni_convergence_retains_issuance_and_foreign_frontend_ownership(self):
        base=Path(self.tmp)
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(b'prior')
        receipt=mcp_tls._issuance_receipt_path(base)
        receipt.parent.mkdir(parents=True,exist_ok=True)
        receipt.write_bytes(b'interrupted')
        with mock.patch.object(mcp_tls,'refresh_frontend_config') as refresh, \
                mock.patch.object(mcp_tls,'reload_frontend') as reload:
            with self.assertRaisesRegex(mcp_tls.McpTlsError,'issuance recovery required'):
                mcp_tls.converge_service_sni_frontend(base)
            refresh.assert_not_called()
            reload.assert_not_called()
        self.assertEqual(receipt.read_bytes(),b'interrupted')
        self.assertEqual(path.read_bytes(),b'prior')
        receipt.unlink()
        def foreign(_root):
            path.write_bytes(b'foreign')
        with mock.patch.object(mcp_tls,'_render_current_frontend_config',return_value=('candidate',443)), \
                mock.patch.object(mcp_tls,'_validate_frontend_candidate'), \
                mock.patch.object(mcp_tls,'reload_frontend',side_effect=foreign) as reload:
            with self.assertRaises(mcp_tls.McpTlsError) as error:
                mcp_tls.converge_service_sni_frontend(base)
            self.assertEqual(error.exception.failure_class,'PROXY_ROLLBACK_FAILED')
            self.assertEqual(path.read_bytes(),b'foreign')
            reload.assert_called_once()

    def test_ordinary_frontend_rollback_never_overwrites_foreign_generation(self):
        base=Path(self.tmp)
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(b'prior')
        with mock.patch.object(mcp_tls,'_render_current_frontend_config',return_value=('candidate',443)), \
                mock.patch.object(mcp_tls,'_validate_frontend_candidate'):
            snapshot=mcp_tls.refresh_frontend_config(base)
        self.assertEqual(snapshot['candidate'],b'candidate')
        path.write_bytes(b'foreign')
        with mock.patch.object(mcp_tls,'reload_frontend') as reload:
            with self.assertRaises(mcp_tls.McpTlsError) as error:
                mcp_tls.restore_acme_http01_frontend(base,snapshot)
            self.assertEqual(error.exception.failure_class,'PROXY_ROLLBACK_FAILED')
            reload.assert_not_called()
        self.assertEqual(path.read_bytes(),b'foreign')

    def test_activation_refuses_relay_owner_before_material_staging(self):
        host='mcp.example.test'
        base=Path(self.tmp)
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(mcp_tls._PRIVATE_RELAY_FRONTEND_MARKER+b'a'*64+b'\n')
        with mock.patch.object(mcp_tls,'_validate_agent_tls_roles'), \
                mock.patch.object(mcp_tls,'_stage_material') as stage, \
                mock.patch.object(mcp_tls,'reload_frontend') as reload:
            with self.assertRaisesRegex(mcp_tls.McpTlsError,'owns this mapping'):
                mcp_tls.activate_material(self.plane,base,{'hostname':host,'mode':mcp_tls.MODE_PRIVATE_CA})
            stage.assert_not_called()
            reload.assert_not_called()
        self.assertEqual(path.read_bytes(),mcp_tls._PRIVATE_RELAY_FRONTEND_MARKER+b'a'*64+b'\n')

    def test_activation_failed_refresh_does_not_restore_unowned_config(self):
        host='mcp.example.test'
        base=Path(self.tmp)
        path=base/'etc/drlink/frontend.conf'
        path.write_bytes(b'prior')
        cert,key=_synth_leaf(host)
        meta=mcp_tls.validate_cert_key_pair(cert,key,hostname=host)
        meta.update(mode=mcp_tls.MODE_USER_CERTIFICATE,hostname=host,fullchain_pem=cert,key_pem=key)
        def failed_refresh(*args,**kwargs):
            path.write_bytes(b'foreign')
            raise mcp_tls.McpTlsError('injected changed frontend',failure_class='PROXY_CONFIG_INVALID')
        with mock.patch.object(mcp_tls,'_validate_agent_tls_roles'), \
                mock.patch.object(mcp_tls,'refresh_frontend_config',side_effect=failed_refresh), \
                mock.patch.object(mcp_tls,'reload_frontend') as reload:
            with self.assertRaises(mcp_tls.McpTlsError) as error:
                mcp_tls.activate_material(self.plane,base,meta)
            self.assertEqual(error.exception.failure_class,'PROXY_CONFIG_INVALID')
            reload.assert_not_called()
        self.assertEqual(path.read_bytes(),b'foreign')
        self.assertIsNone(mcp_tls.read_active_material(base))

    def test_acme_account_conflict_reuses_existing_registration(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "auto-acme"], root=self.tmp)
        dispatch(["set", "mcp-server", "acme-environment", "staging"], root=self.tmp)
        acme = LocalAcmeServer()
        acme.conflict_on_reregister = True
        directory = acme.start()
        try:
            # First registration succeeds and persists URI.
            key = mcp_tls._load_or_create_account_key(self.tmp)
            client = mcp_tls._acme_client(self.tmp, directory, key)
            regr1 = mcp_tls._ensure_acme_account(client, self.tmp, "")
            self.assertTrue(regr1.uri)
            self.assertTrue(mcp_tls._account_regr_path(self.tmp).is_file())
            # Second call must tolerate ConflictError (same key / existing account).
            client2 = mcp_tls._acme_client(self.tmp, directory, key)
            # Force conflict path by clearing persisted URI then re-registering.
            mcp_tls._account_regr_path(self.tmp).unlink()
            regr2 = mcp_tls._ensure_acme_account(client2, self.tmp, "")
            self.assertEqual(regr1.uri, regr2.uri)
            # Full issuance still works after conflict recovery.
            orig_pre = mcp_tls.preflight_hostname
            mcp_tls.preflight_hostname = lambda *a, **k: {
                "hostname": host,
                "resolves": True,
                "addresses": ["127.0.0.1"],
                "private_only": False,
                "challenge_port_80_open": True,
                "ok": True,
                "warnings": [],
                "errors": [],
            }
            try:
                state = mcp_tls.issue_and_activate(
                    self.plane,
                    self.tmp,
                    reload=False,
                    directory_url_override=directory,
                )
            finally:
                mcp_tls.preflight_hostname = orig_pre
            self.assertEqual(state["mode"], mcp_tls.MODE_AUTO_ACME)
            self.assertTrue(state.get("fingerprint_sha256"))
        finally:
            acme.stop()

    def test_acme_directory_unavailable_classification(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.issue_acme_certificate(
                self.tmp,
                hostname=host,
                directory_url="https://127.0.0.1:1/directory",
                contact_email="",
                timeout_sec=2,
            )
        self.assertEqual(ctx.exception.failure_class, "ACME_UNAVAILABLE")

    def test_issuance_cannot_resurrect_cleared_intent(self):
        host = "mcp.example.test"
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)
        cert, key = _synth_leaf(host)
        meta = mcp_tls.validate_cert_key_pair(cert, key, hostname=host)
        meta.update(mode=mcp_tls.MODE_AUTO_ACME, hostname=host, fullchain_pem=cert, key_pem=key)

        def late_issue(*args, **kwargs):
            self.assertFalse(self.plane.conn.in_transaction)
            mcp_tls.clear_tls(self.plane, self.tmp)
            return meta

        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=late_issue)):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
        self.assertEqual(ctx.exception.failure_class, "TLS_ISSUANCE_SUPERSEDED")
        self.assertEqual(mcp_tls.load_state(self.plane), mcp_tls.default_state())
        self.assertFalse((mcp_tls.active_dir(self.tmp) / "meta.json").exists())

    def test_failed_renewal_cannot_overwrite_replaced_intent(self):
        host = "mcp.example.test"
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)
        replacement = {}

        def late_failure(*args, **kwargs):
            replacement.update(mcp_tls.configure_intent(
                self.plane, hostname="replacement.example.test"))
            raise mcp_tls.McpTlsError("late failure", failure_class="ACME_UNAVAILABLE")

        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=late_failure)):
            result = mcp_tls.renew_if_due(self.plane, self.tmp, force=True, reload=False)
        self.assertFalse(result["renewed"])
        self.assertEqual(result["failure_class"], "TLS_ISSUANCE_SUPERSEDED")
        self.assertEqual(mcp_tls.load_state(self.plane), replacement)
        self.assertIsNone(replacement["pending_intent"])

    def test_committed_issuance_cleanup_failure_does_not_reclassify_or_restore(self):
        host='mcp.example.test'
        mcp_tls.configure_intent(self.plane,mode=mcp_tls.MODE_AUTO_ACME,hostname=host)
        cert,key=_synth_leaf(host)
        meta=mcp_tls.validate_cert_key_pair(cert,key,hostname=host)
        meta.update(mode=mcp_tls.MODE_AUTO_ACME,hostname=host,fullchain_pem=cert,key_pem=key)
        with (mock.patch.object(mcp_tls,'preflight_hostname',return_value={'ok':True}),
              mock.patch.object(mcp_tls,'issue_acme_certificate',return_value=meta),
              mock.patch.object(mcp_tls,'_clear_issuance_receipt',side_effect=mcp_tls.McpTlsError(
                  'TLS issuance receipt deletion durability unconfirmed',failure_class='TLS_ISSUANCE_RECOVERY_REQUIRED')) as clear,
              mock.patch.object(mcp_tls,'_converge_superseded_acme_frontend') as converge):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane,self.tmp,reload=False)
            self.assertEqual(ctx.exception.failure_class,'TLS_ISSUANCE_RECOVERY_REQUIRED')
            clear.assert_called_once()
            converge.assert_not_called()
        committed=mcp_tls.load_state(self.plane)
        self.assertEqual(committed['fingerprint_sha256'],meta['fingerprint_sha256'])
        self.assertIsNone(committed['pending_intent'])
        self.assertTrue(mcp_tls._issuance_receipt_path(self.tmp).is_file())
        with mock.patch.object(mcp_tls,'issue_acme_certificate') as issue:
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane,self.tmp,reload=False)
            self.assertEqual(ctx.exception.failure_class,'TLS_ISSUANCE_RECOVERY_REQUIRED')
            issue.assert_not_called()
        self.assertEqual(mcp_tls.load_state(self.plane),committed)

    def test_issuance_rejects_concurrent_attempt_and_purge(self):
        host = "mcp.example.test"
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)
        cert, key = _synth_leaf(host)
        meta = mcp_tls.validate_cert_key_pair(cert, key, hostname=host)
        meta.update(mode=mcp_tls.MODE_AUTO_ACME, hostname=host, fullchain_pem=cert, key_pem=key)

        def first_issue(*args, **kwargs):
            pending = mcp_tls.load_state(self.plane)
            self.assertTrue(pending["pending_intent"]["attempt_id"])
            self.assertFalse(self.plane.conn.in_transaction)
            other = ControlPlane(self.tmp)
            try:
                with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                    mcp_tls.issue_and_activate(other, self.tmp, reload=False)
                self.assertEqual(ctx.exception.failure_class, "TLS_LOCK_TIMEOUT")
                with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                    mcp_tls.clear_tls(other, self.tmp, purge_secrets=True)
                self.assertEqual(ctx.exception.failure_class, "TLS_LOCK_TIMEOUT")
                self.assertEqual(mcp_tls.load_state(other), pending)
            finally:
                other.close()
            return meta

        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=first_issue) as issue):
            result = mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
        self.assertEqual(issue.call_count, 1)
        self.assertIsNone(result["pending_intent"])
        self.assertEqual(result["fingerprint_sha256"], meta["fingerprint_sha256"])
        self.assertEqual(result["status"], mcp_tls.compute_status(result, meta))
        self.assertNotEqual(result["status"], mcp_tls.STATUS_PENDING)

    def test_issuance_intent_aba_does_not_restore_stale_frontend(self):
        host = "mcp.example.test"
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)
        path = Path(self.tmp) / "etc/drlink/frontend.conf"
        path.write_bytes(b"foreign-current")
        snapshot = {"path": path, "candidate": b"temporary", "previous": b"prior", "port": 443}
        def late_failure(*args, **kwargs):
            mcp_tls.configure_intent(self.plane, hostname="replacement.example.test")
            mcp_tls.configure_intent(self.plane, hostname=host)
            raise mcp_tls.McpTlsError("late failure", failure_class="ACME_UNAVAILABLE")
        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "prepare_acme_http01_frontend", return_value=snapshot),
              mock.patch.object(mcp_tls, "restore_acme_http01_frontend") as restore,
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=late_failure)):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
        self.assertEqual(ctx.exception.failure_class, "TLS_ISSUANCE_SUPERSEDED")
        restore.assert_not_called()
        state = mcp_tls.load_state(self.plane)
        self.assertEqual(state["hostname"], host)
        self.assertIsNone(state["pending_intent"])
        self.assertEqual(state["last_failure_class"], "")

    def test_superseded_acme_converges_current_owned_frontend(self):
        root = Path(self.tmp)
        host = "mcp.example.test"
        path = root / "etc/drlink/frontend.conf"
        path.write_bytes(b"prior")
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)

        def render(base, *, enabled=None, acme_challenge_hostname=None):
            current = mcp_tls.load_state(self.plane)
            return ("challenge:" + acme_challenge_hostname if acme_challenge_hostname
                    else "current:" + current["hostname"], 443)

        def prepare(base, hostname, *, reload, _before_write=None):
            return mcp_tls.refresh_frontend_config(base, acme_challenge_hostname=hostname)

        def late_failure(*args, **kwargs):
            mcp_tls.configure_intent(self.plane, hostname="replacement.example.test")
            raise mcp_tls.McpTlsError("late failure", failure_class="ACME_UNAVAILABLE")

        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "_render_current_frontend_config", side_effect=render),
              mock.patch.object(mcp_tls, "_validate_frontend_candidate"),
              mock.patch.object(mcp_tls, "prepare_acme_http01_frontend", side_effect=prepare),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=late_failure),
              mock.patch.object(mcp_tls, "restore_acme_http01_frontend") as restore,
              mock.patch.object(mcp_tls, "reload_frontend") as reload_frontend):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, root, reload=True)
        self.assertEqual(ctx.exception.failure_class, "TLS_ISSUANCE_SUPERSEDED")
        self.assertEqual(path.read_bytes(), b"current:replacement.example.test")
        restore.assert_not_called()
        reload_frontend.assert_called_once_with(root)
        self.assertEqual(mcp_tls.load_state(self.plane)["hostname"], "replacement.example.test")

    def test_superseded_acme_does_not_overwrite_foreign_frontend(self):
        root = Path(self.tmp)
        host = "mcp.example.test"
        path = root / "etc/drlink/frontend.conf"
        path.write_bytes(b"prior")
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)

        def prepare(base, hostname, *, reload, _before_write=None):
            path.write_bytes(b"challenge")
            return {"path": path, "candidate": b"challenge", "previous": b"prior", "port": 443}

        def late_failure(*args, **kwargs):
            mcp_tls.configure_intent(self.plane, hostname="replacement.example.test")
            path.write_bytes(b"foreign-current")
            raise mcp_tls.McpTlsError("late failure", failure_class="ACME_UNAVAILABLE")

        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "prepare_acme_http01_frontend", side_effect=prepare),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=late_failure),
              mock.patch.object(mcp_tls, "refresh_frontend_config") as refresh,
              mock.patch.object(mcp_tls, "restore_acme_http01_frontend") as restore,
              mock.patch.object(mcp_tls, "reload_frontend") as reload_frontend):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, root, reload=True)
        self.assertEqual(ctx.exception.failure_class, "TLS_ISSUANCE_SUPERSEDED")
        self.assertEqual(path.read_bytes(), b"foreign-current")
        refresh.assert_not_called()
        restore.assert_not_called()
        reload_frontend.assert_not_called()

    def test_superseded_acme_reload_failure_preserves_current_intent(self):
        root = Path(self.tmp)
        host = "mcp.example.test"
        path = root / "etc/drlink/frontend.conf"
        path.write_bytes(b"prior")
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)

        def prepare(base, hostname, *, reload, _before_write=None):
            path.write_bytes(b"challenge")
            return {"path": path, "candidate": b"challenge", "previous": b"prior", "port": 443}

        def late_failure(*args, **kwargs):
            mcp_tls.configure_intent(self.plane, hostname="replacement.example.test")
            raise mcp_tls.McpTlsError("late failure", failure_class="ACME_UNAVAILABLE")

        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "prepare_acme_http01_frontend", side_effect=prepare),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=late_failure),
              mock.patch.object(mcp_tls, "_render_current_frontend_config", return_value=("current", 443)),
              mock.patch.object(mcp_tls, "_validate_frontend_candidate"),
              mock.patch.object(mcp_tls, "restore_acme_http01_frontend") as restore,
              mock.patch.object(mcp_tls, "reload_frontend", side_effect=RuntimeError("reload failed"))):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, root, reload=True)
        self.assertEqual(ctx.exception.failure_class, "TLS_ISSUANCE_RECOVERY_REQUIRED")
        self.assertEqual(path.read_bytes(), b"current")
        restore.assert_not_called()
        state = mcp_tls.load_state(self.plane)
        self.assertEqual(state["hostname"], "replacement.example.test")
        self.assertIsNone(state["pending_intent"])
        self.assertEqual(state["last_failure_class"], "")

    def test_abandoned_http01_recovery_uses_current_intent_before_retry(self):
        root = Path(self.tmp)
        host = "mcp.example.test"
        path = root / "etc/drlink/frontend.conf"
        path.write_bytes(b"prior")
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname=host)
        def render(base, *, enabled=None, acme_challenge_hostname=None):
            state = mcp_tls.load_state(self.plane)
            return ("challenge:" + acme_challenge_hostname if acme_challenge_hostname
                    else "current:" + state["hostname"], 443)
        # BaseException bypasses the ordinary exception/compensation path,
        # like a killed issuer. The OS lock is released, not the journal.
        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "ensure_http01_publish_permissions"),
              mock.patch.object(mcp_tls, "_render_current_frontend_config", side_effect=render),
              mock.patch.object(mcp_tls, "_validate_frontend_candidate"),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=SystemExit(137))):
            with self.assertRaises(SystemExit):
                mcp_tls.issue_and_activate(self.plane, root, reload=False)
        self.assertEqual(path.read_bytes(), b"challenge:mcp.example.test")
        # Even if the pending DB owner was invalidated, the previous
        # temporary frontend receipt must survive and be reconciled.
        mcp_tls.configure_intent(self.plane, hostname="replacement.example.test")
        self.assertIsNone(mcp_tls.load_state(self.plane)["pending_intent"])
        with (mock.patch.object(mcp_tls, "_render_current_frontend_config", side_effect=render),
              mock.patch.object(mcp_tls, "_validate_frontend_candidate"),
              mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": False, "errors": ["DNS unavailable"]})):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, root, reload=False)
        self.assertEqual(ctx.exception.failure_class, "ACME_PREFLIGHT_FAILED")
        self.assertEqual(path.read_bytes(), b"current:replacement.example.test")

    def test_abandoned_activation_refuses_unknown_material(self):
        root = Path(self.tmp)
        host = "mcp.example.test"
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_PRIVATE_CA, hostname=host)
        def interrupted_activate(*args, **kwargs):
            mcp_tls.ensure_tree(root)
            (mcp_tls.active_dir(root) / "fullchain.pem").write_bytes(b"partial")
            raise SystemExit(137)
        with mock.patch.object(mcp_tls, "activate_material", side_effect=interrupted_activate):
            with self.assertRaises(SystemExit):
                mcp_tls.issue_and_activate(self.plane, root, reload=False)
        pending = mcp_tls.load_state(self.plane)
        with mock.patch.object(mcp_tls, "issue_private_ca_certificate") as issue:
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, root, reload=False)
        self.assertEqual(ctx.exception.failure_class, "TLS_ISSUANCE_RECOVERY_REQUIRED")
        issue.assert_not_called()
        self.assertEqual(mcp_tls.load_state(self.plane), pending)
        self.assertEqual((mcp_tls.active_dir(root) / "fullchain.pem").read_bytes(), b"partial")

    def test_renewal_recovers_abandoned_issue_even_when_disabled(self):
        root = Path(self.tmp)
        path = root / "etc/drlink/frontend.conf"
        path.write_bytes(b"prior")
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname="mcp.example.test")
        def render(base, *, enabled=None, acme_challenge_hostname=None):
            return ("challenge" if acme_challenge_hostname else "current", 443)
        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "ensure_http01_publish_permissions"),
              mock.patch.object(mcp_tls, "_render_current_frontend_config", side_effect=render),
              mock.patch.object(mcp_tls, "_validate_frontend_candidate"),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=SystemExit(137))):
            with self.assertRaises(SystemExit):
                mcp_tls.issue_and_activate(self.plane, root, reload=False)
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_USER_CERTIFICATE)
        with (mock.patch.object(mcp_tls, "_render_current_frontend_config", side_effect=render),
              mock.patch.object(mcp_tls, "_validate_frontend_candidate"),
              mock.patch.object(mcp_tls, "issue_acme_certificate") as issue):
            result = mcp_tls.renew_if_due(self.plane, root, reload=False)
        self.assertEqual(result["reason"], "renewal_not_applicable")
        self.assertEqual(path.read_bytes(), b"current")
        issue.assert_not_called()
        self.assertFalse(mcp_tls._issuance_receipt_path(root).exists())

    def test_abandoned_issuance_refuses_foreign_frontend(self):
        root = Path(self.tmp)
        path = root / "etc/drlink/frontend.conf"
        path.write_bytes(b"prior")
        mcp_tls.configure_intent(self.plane, mode=mcp_tls.MODE_AUTO_ACME, hostname="mcp.example.test")
        def render(base, *, enabled=None, acme_challenge_hostname=None):
            return ("challenge" if acme_challenge_hostname else "current", 443)
        with (mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}),
              mock.patch.object(mcp_tls, "ensure_http01_publish_permissions"),
              mock.patch.object(mcp_tls, "_render_current_frontend_config", side_effect=render),
              mock.patch.object(mcp_tls, "_validate_frontend_candidate"),
              mock.patch.object(mcp_tls, "issue_acme_certificate", side_effect=SystemExit(137))):
            with self.assertRaises(SystemExit):
                mcp_tls.issue_and_activate(self.plane, root, reload=False)
        path.write_bytes(b"foreign")
        receipt = mcp_tls._issuance_receipt_path(root)
        evidence = receipt.read_bytes()
        with (mock.patch.object(mcp_tls, "_render_current_frontend_config", side_effect=render),
              mock.patch.object(mcp_tls, "issue_acme_certificate") as issue):
            result = mcp_tls.renew_if_due(self.plane, root, reload=False)
        self.assertEqual(result["failure_class"], "TLS_ISSUANCE_RECOVERY_REQUIRED")
        self.assertEqual(path.read_bytes(), b"foreign")
        self.assertEqual(receipt.read_bytes(), evidence)
        issue.assert_not_called()

    def test_renewal_uses_same_acme_runtime_path(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "auto-acme"], root=self.tmp)
        dispatch(["set", "mcp-server", "acme-environment", "staging"], root=self.tmp)
        called = {"n": 0}

        def fake_issue(*a, **k):
            called["n"] += 1
            cert, key = _synth_leaf(host, days=90)
            meta = mcp_tls.validate_cert_key_pair(cert, key, hostname=host)
            meta.update({"mode": mcp_tls.MODE_AUTO_ACME, "hostname": host, "fullchain_pem": cert, "key_pem": key})
            return meta

        # Seed near-expiry cert
        cert, key = _synth_leaf(host, days=5)
        meta = mcp_tls.validate_cert_key_pair(cert, key, hostname=host)
        meta.update({"mode": mcp_tls.MODE_AUTO_ACME, "hostname": host, "fullchain_pem": cert, "key_pem": key})
        mcp_tls.activate_material(self.plane, self.tmp, meta, reload=False)
        orig = mcp_tls.issue_acme_certificate
        orig_pre = mcp_tls.preflight_hostname
        mcp_tls.issue_acme_certificate = fake_issue
        mcp_tls.preflight_hostname = lambda *a, **k: {
            "hostname": host,
            "resolves": True,
            "addresses": ["127.0.0.1"],
            "private_only": False,
            "challenge_port_80_open": True,
            "ok": True,
            "warnings": [],
            "errors": [],
        }
        try:
            result = mcp_tls.renew_if_due(self.plane, self.tmp, force=True, reload=False)
        finally:
            mcp_tls.issue_acme_certificate = orig
            mcp_tls.preflight_hostname = orig_pre
        self.assertTrue(result.get("renewed"))
        self.assertEqual(called["n"], 1)

    def test_user_certificate_and_private_ca_unaffected_by_acme_dep_gate(self):
        host = "mcp.example.test"
        # USER_CERTIFICATE must not require python3-acme at configure time.
        orig = mcp_tls.acme_runtime_status
        mcp_tls.acme_runtime_status = lambda: {
            "ok": False,
            "implementation": mcp_tls.ACME_IMPLEMENTATION,
            "package": mcp_tls.ACME_DISTRO_PACKAGE,
            "min_version": "%d.%d" % mcp_tls.ACME_MIN_VERSION,
            "version": "",
            "detail": "missing python3-acme",
        }
        try:
            dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
            dispatch(["set", "mcp-server", "mode", "user-certificate"], root=self.tmp)
            cert, key = _synth_leaf(host, days=60)
            c1 = Path(self.tmp) / "u.crt"
            k1 = Path(self.tmp) / "u.key"
            c1.write_bytes(cert)
            k1.write_bytes(key)
            os.chmod(k1, 0o600)
            mcp_tls.import_user_certificate(
                self.plane, self.tmp, cert_path=str(c1), key_path=str(k1), reload=False
            )
            self.assertEqual(mcp_tls.load_state(self.plane)["mode"], mcp_tls.MODE_USER_CERTIFICATE)
            dispatch(["set", "mcp-server", "mode", "private-ca"], root=self.tmp)
            mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
            self.assertEqual(mcp_tls.load_state(self.plane)["mode"], mcp_tls.MODE_PRIVATE_CA)
        finally:
            mcp_tls.acme_runtime_status = orig

    def test_secret_scan_no_private_keys_in_status_export(self):
        host = "mcp.example.test"
        dispatch(["set", "mcp-server", "hostname", host], root=self.tmp)
        dispatch(["set", "mcp-server", "mode", "private-ca"], root=self.tmp)
        mcp_tls.issue_and_activate(self.plane, self.tmp, reload=False)
        view = mcp_tls.status_view(self.plane, self.tmp)
        blob = json.dumps(view)
        self.assertNotIn("BEGIN " + "PRIVATE KEY", blob)
        self.assertNotIn("BEGIN RSA " + "PRIVATE KEY", blob)
        meta = mcp_tls.support_bundle_public_meta(self.plane, self.tmp)
        self.assertNotIn("private", json.dumps(meta).lower().split("private_ca")[0] if False else json.dumps(meta))
        # Explicit: support meta has no key material fields
        for banned in ("private_key", "account_key", "key_pem", "privkey"):
            self.assertNotIn(banned, meta)

    def test_auto_acme_first_issue_publishes_http01_before_any_public_cert(self):
        """First public ACME issuance must expose challenge with no active leaf."""
        import frp_frontend as frontend
        base = Path(self.tmp)
        hostname = 'mcp.example.test'
        config = {'deployment_mode': 'single443', 'public_host': '203.0.113.10',
                  'frp_control_public_port': 443,
                  'frp_control_listen_port': 7000, 'allocator_listen_port': 6099}
        (base / 'etc/drlink/config.json').write_text(json.dumps(config))
        conf = base / 'etc/drlink/frontend.conf'
        before = frontend.render_nginx_conf(
            public_host='203.0.113.10', frontend_port=443,
            allocator_listen_port=6099, control_listen_port=7000,
            ca_cert=str(base / 'etc/drlink/pki/ca.crt'),
            server_cert=str(base / 'etc/drlink/pki/server.crt'),
            server_key=str(base / 'etc/drlink/pki/server.key'),
        )
        conf.write_text(before)
        dispatch(['set', 'mcp-server', 'hostname', hostname], root=self.tmp)
        dispatch(['set', 'mcp-server', 'mode', 'auto-acme'], root=self.tmp)
        self.assertFalse((mcp_tls.active_dir(self.tmp) / 'meta.json').exists())
        observed = []

        def inspect_pending_challenge(*_args, **_kwargs):
            config_text = conf.read_text()
            observed.append(config_text)
            self.assertIn('listen 80;', config_text)
            self.assertIn('server_name ' + hostname + ';', config_text)
            self.assertIn('/.well-known/acme-challenge/', config_text)
            self.assertIn('location = "/~!frp"', config_text)
            self.assertNotIn('ssl_certificate /var/lib/drlink/tls/mcp/active/fullchain.pem;', config_text)
            raise mcp_tls.McpTlsError('mock ACME unavailable', failure_class='ACME_UNAVAILABLE')

        good_dns = {'hostname': hostname, 'resolves': True, 'addresses': ['192.0.2.1'],
                    'challenge_port_80_open': False, 'ok': True,
                    'warnings': ['challenge not yet served'], 'errors': []}
        with (mock.patch.object(mcp_tls, 'preflight_hostname', return_value=good_dns),
              mock.patch.object(mcp_tls, 'issue_acme_certificate', side_effect=inspect_pending_challenge),
              mock.patch.object(mcp_tls, 'reload_frontend') as reload_mock,
              mock.patch.object(mcp_tls.shutil, 'which', return_value='/usr/sbin/nginx'),
              mock.patch.object(mcp_tls.subprocess, 'run',
                                return_value=subprocess.CompletedProcess([], 0, '', ''))):
            with self.assertRaises(mcp_tls.McpTlsError) as ctx:
                mcp_tls.issue_and_activate(self.plane, self.tmp, reload=True)
        self.assertEqual(ctx.exception.failure_class, 'ACME_UNAVAILABLE')
        self.assertEqual(len(observed), 1)
        self.assertEqual(conf.read_text(), before)
        self.assertGreaterEqual(reload_mock.call_count, 2)
        self.assertFalse((mcp_tls.active_dir(self.tmp) / 'meta.json').exists())

    def test_pre_acme_renewal_preserves_existing_sni_and_rollback(self):
        """Challenge-only port 80 must not replace a working HTTPS identity."""
        import frp_frontend as frontend
        base = Path(self.tmp)
        existing_host = 'mcp.old.example.test'
        upcoming_host = 'mcp.renewed.example.test'
        (base / 'etc/drlink/config.json').write_text(json.dumps({
            'deployment_mode': 'single443', 'public_host': '203.0.113.10',
            'frp_control_public_port': 443, 'frp_control_listen_port': 7000,
            'allocator_listen_port': 6099}))
        conf = base / 'etc/drlink/frontend.conf'
        conf.write_text(frontend.render_nginx_conf(
            public_host='203.0.113.10', frontend_port=443,
            allocator_listen_port=6099, control_listen_port=7000,
            ca_cert=str(base / 'etc/drlink/pki/ca.crt'),
            server_cert=str(base / 'etc/drlink/pki/server.crt'),
            server_key=str(base / 'etc/drlink/pki/server.key')))
        dispatch(['set', 'mcp-server', 'hostname', existing_host], root=self.tmp)
        dispatch(['set', 'mcp-server', 'mode', 'auto-acme'], root=self.tmp)
        cert, key = _synth_leaf(existing_host, days=90)
        meta = mcp_tls.validate_cert_key_pair(cert, key, hostname=existing_host)
        meta.update({'mode': mcp_tls.MODE_AUTO_ACME, 'hostname': existing_host,
                     'fullchain_pem': cert, 'key_pem': key})
        with (mock.patch.object(mcp_tls.shutil, 'which', return_value='/usr/sbin/nginx'),
              mock.patch.object(mcp_tls.subprocess, 'run',
                                return_value=subprocess.CompletedProcess([], 0, '', ''))):
            mcp_tls.activate_material(self.plane, self.tmp, meta, reload=False)
            old = conf.read_bytes()
            snapshot = mcp_tls.prepare_acme_http01_frontend(
                self.tmp, upcoming_host, reload=False)
            during = conf.read_text()
            self.assertIn('server_name ' + existing_host + ';', during)
            self.assertIn('server_name ' + upcoming_host + ' ' + existing_host + ';', during)
            self.assertIn('listen 80;', during)
            self.assertIn('location = "/~!frp"', during)
            self.assertIn('ssl_certificate ' +
                          str(mcp_tls.active_dir(self.tmp) / 'fullchain.pem'), during)
            mcp_tls.restore_acme_http01_frontend(self.tmp, snapshot, reload=False)
        self.assertEqual(old, conf.read_bytes())
        self.assertEqual(mcp_tls.status_view(self.plane, self.tmp)['certificate'],
                         mcp_tls.STATUS_VALID)

    def test_pre_acme_rejects_orphaned_active_tls_material(self):
        """Missing active metadata must fail closed, never drop an old SNI."""
        base = Path(self.tmp)
        config = base / 'etc/drlink/config.json'
        config.write_text(json.dumps({'deployment_mode': 'single443', 'public_host': '203.0.113.10'}))
        frontend = base / 'etc/drlink/frontend.conf'
        frontend.write_text('PROTECTED_PRIOR_NGINX_CONF')
        active = mcp_tls.active_dir(self.tmp)
        active.mkdir(parents=True, exist_ok=True)
        (active / 'fullchain.pem').write_text('ORPHANED_CERT_METADATA_MISSING')
        with self.assertRaises(mcp_tls.McpTlsError) as ctx:
            mcp_tls.prepare_acme_http01_frontend(
                self.tmp, 'mcp.example.test', reload=False)
        self.assertEqual(ctx.exception.failure_class, 'PROXY_CONFIG_INVALID')
        self.assertEqual(frontend.read_text(), 'PROTECTED_PRIOR_NGINX_CONF')

    def test_pre_acme_frontend_reload_error_restores_configuration(self):
        """HTTP/80 route setup failure must not leave a half-active listener."""
        import frp_frontend as frontend
        base = Path(self.tmp)
        (base / 'etc/drlink/config.json').write_text(json.dumps({
            'deployment_mode': 'single443', 'public_host': '203.0.113.10',
            'frp_control_public_port': 443, 'frp_control_listen_port': 7000,
            'allocator_listen_port': 6099}))
        conf = base / 'etc/drlink/frontend.conf'
        initial = frontend.render_nginx_conf(
            public_host='203.0.113.10', frontend_port=443,
            allocator_listen_port=6099, control_listen_port=7000,
            ca_cert=str(base / 'etc/drlink/pki/ca.crt'),
            server_cert=str(base / 'etc/drlink/pki/server.crt'),
            server_key=str(base / 'etc/drlink/pki/server.key'))
        conf.write_text(initial)
        with (mock.patch.object(mcp_tls.shutil, 'which', return_value='/usr/sbin/nginx'),
              mock.patch.object(mcp_tls.subprocess, 'run',
                                return_value=subprocess.CompletedProcess([], 0, '', '')),
              mock.patch.object(mcp_tls, 'reload_frontend',
                                side_effect=[mcp_tls.McpTlsError('reload refused',
                                               failure_class='PROXY_RELOAD_FAILED'), None]) as do_reload):
            with self.assertRaises(mcp_tls.McpTlsError):
                mcp_tls.prepare_acme_http01_frontend(
                    self.tmp, 'mcp.example.test', reload=True)
        self.assertEqual(conf.read_text(), initial)
        self.assertEqual(do_reload.call_count, 2)

    def test_frontend_sni_keeps_private_ca_for_frp(self):
        import frp_frontend as fe

        conf = fe.render_nginx_conf(
            public_host="203.0.113.10",
            frontend_port=443,
            allocator_listen_port=6099,
            control_listen_port=7000,
            ca_cert="/etc/drlink/pki/ca.crt",
            server_cert="/etc/drlink/pki/server.crt",
            server_key="/etc/drlink/pki/server.key",
            mcp_tls_hostname="mcp.example.com",
            mcp_tls_cert="/var/lib/drlink/tls/mcp/active/fullchain.pem",
            mcp_tls_key="/var/lib/drlink/tls/mcp/active/privkey.pem",
            acme_webroot="/var/lib/drlink/tls/mcp/acme-www",
        )
        self.assertIn("server_name 203.0.113.10;", conf)
        self.assertIn("ssl_certificate /etc/drlink/pki/server.crt;", conf)
        self.assertIn("server_name mcp.example.com;", conf)
        self.assertIn("ssl_certificate /var/lib/drlink/tls/mcp/active/fullchain.pem;", conf)
        self.assertIn("acme-challenge", conf)
        # The public MCP hostname may also be the advertised enrollment /
        # management hostname. Keep allocator public routes on both TLS SNI
        # blocks while FRP WSS remains private-CA/control-host only.
        self.assertEqual(conf.count("enroll(?:/preflight)?"), 2)
        self.assertEqual(conf.count("bootstrap/redeem"), 2)
        self.assertEqual(conf.count('location = "/~!frp"'), 1)
        self.assertIn("return 404;", conf)

    def test_guided_mcp_setup_review_and_cancel(self):
        with mock.patch("drlink_control_cli._stdin_is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=["mcp.example.test", "1", "ops@example.test"]), \
                mock.patch("drlink_control_cli._confirm_from_stdin", return_value=False), \
                mock.patch.object(mcp_tls, "configure_intent") as config, \
                mock.patch.object(mcp_tls, "issue_and_activate") as issue:
            from drlink_control_cli import _guide_mcp_server
            rc = _guide_mcp_server(self.plane)
            self.assertEqual(rc, 0)
            config.assert_not_called()
            issue.assert_not_called()

    def test_guided_mcp_setup_reuses_ready_certificate(self):
        view = {"frontend_available": True, "cloud_compatible": True,
                "certificate": mcp_tls.STATUS_VALID, "url": "https://mcp.example.test/mcp"}
        with mock.patch("drlink_control_cli._stdin_is_interactive", return_value=True), \
                mock.patch.object(mcp_tls, "status_view", return_value=view), \
                mock.patch("builtins.input") as prompt, \
                mock.patch.object(mcp_tls, "configure_intent") as config, \
                mock.patch.object(mcp_tls, "issue_and_activate") as issue:
            from drlink_control_cli import _guide_mcp_server
            rc = _guide_mcp_server(self.plane)
            self.assertEqual(rc, 0)
            prompt.assert_not_called()
            config.assert_not_called()
            issue.assert_not_called()

    def test_guided_mcp_setup_approved_preflight_and_activation(self):
        with mock.patch("drlink_control_cli._stdin_is_interactive", return_value=True), \
                mock.patch("builtins.input", side_effect=["mcp.example.test", "1", "ops@example.test"]), \
                mock.patch("drlink_control_cli._confirm_from_stdin", return_value=True), \
                mock.patch.object(mcp_tls, "preflight_hostname", return_value={"ok": True}) as preflight, \
                mock.patch.object(mcp_tls, "configure_intent") as config, \
                mock.patch.object(mcp_tls, "issue_and_activate") as issue:
            from drlink_control_cli import _guide_mcp_server
            rc = _guide_mcp_server(self.plane)
            self.assertEqual(rc, 0)
            preflight.assert_called_once_with("mcp.example.test", require_public_dns=True)
            config.assert_called_once()
            self.assertEqual(config.call_args.kwargs["acme_environment"], "production")
            issue.assert_called_once()

    def test_retired_mcp_tls_dispatch_is_not_an_alias(self):
        for command in (["set", "mcp-tls", "hostname", "mcp.example.test"],
                        ["unset", "mcp-tls"], ["show", "mcp-tls"]):
            with self.subTest(command=command):
                with self.assertRaises(SystemExit):
                    dispatch(command, root=self.tmp, plane=self.plane)

    def test_grammar_discovers_mcp_tls(self):
        import frp_cli_catalog as catalog
        import frp_ctl_grammar as grammar

        self.assertIsNone(catalog.find(["show", "mcp-tls"], role="server"))
        self.assertIsNotNone(catalog.find(["set", "mcp-server"], role="server"))
        self.assertIsNotNone(catalog.find(["system", "certificate"], role="server"))
        m = grammar.match(["show", "mcp-tls"], role="server")
        self.assertEqual(m.get("status"), "error")
        self.assertIn("system certificate status", m.get("message") or "")
        m2 = grammar.match(["system", "certificate", "status"], role="server")
        self.assertEqual(m2.get("action"), "control_plane")

    def test_mcp_tls_purge_requires_interactive_confirmation(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        import frp_cli_catalog as catalog

        base_cmd = catalog.find(["unset", "mcp-server"], role="server")
        purge_cmd = catalog.find(["unset", "mcp-server", "purge"], role="server")
        self.assertIsNotNone(base_cmd)
        self.assertIsNotNone(purge_cmd)
        self.assertTrue(base_cmd["destructive"])
        self.assertEqual(base_cmd["risk"], "outage")
        self.assertEqual(base_cmd["confirmation"], "none")
        base_help = catalog.command_help(base_cmd)
        self.assertIn("Active MCP/OAuth connections may be interrupted", base_help)
        self.assertIn("Risk: outage", base_help)
        self.assertIn("explicit command is sufficient approval", base_help)
        self.assertTrue(purge_cmd["destructive"])
        self.assertEqual(purge_cmd["risk"], "irreversible")
        self.assertEqual(purge_cmd["confirmation"], "y_n")

        tree = mcp_tls.tls_tree(self.tmp)
        tree.mkdir(parents=True, exist_ok=True)
        marker_file = tree / "audit-marker"
        marker_file.write_text("keep-until-confirmed", encoding="utf-8")
        mcp_tls.configure_intent(self.plane, hostname="mcp.example.test")

        # Non-destructive unset clears intent but preserves certificate/account material.
        out = io.StringIO()
        with redirect_stdout(out):
            rc = dispatch(["unset", "mcp-server"], root=self.tmp, plane=self.plane)
        self.assertEqual(rc, 0)
        self.assertTrue(marker_file.exists())
        self.assertIn("Certificate files retained", out.getvalue())

        # Compatibility spelling is not accepted on the greenfield v2.4 surface.
        with self.assertRaises(SystemExit):
            dispatch(["unset", "mcp-server", "--purge"], root=self.tmp, plane=self.plane)
        self.assertTrue(marker_file.exists())

        # Non-TTY automation fails closed and does not delete secrets.
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO("")
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = dispatch(["unset", "mcp-server", "purge"], root=self.tmp, plane=self.plane)
        finally:
            sys.stdin = old_stdin
        self.assertEqual(rc, 1)
        self.assertTrue(marker_file.exists())
        self.assertIn("requires interactive confirmation", err.getvalue())
        self.assertIn("No changes were applied", err.getvalue())

        class FakeTty(io.StringIO):
            def isatty(self):
                return True

        # Explicit No is cancellation, not success, and preserves material.
        old_stdin = sys.stdin
        try:
            sys.stdin = FakeTty("n\n")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = dispatch(["unset", "mcp-server", "purge"], root=self.tmp, plane=self.plane)
        finally:
            sys.stdin = old_stdin
        self.assertEqual(rc, 1)
        self.assertTrue(marker_file.exists())
        self.assertIn("Cancelled.", out.getvalue())
        self.assertIn("No changes were applied.", out.getvalue())

        # Explicit Yes is the only public path that removes the TLS tree.
        old_stdin = sys.stdin
        try:
            sys.stdin = FakeTty("y\n")
            out = io.StringIO()
            with redirect_stdout(out):
                rc = dispatch(["unset", "mcp-server", "purge"], root=self.tmp, plane=self.plane)
        finally:
            sys.stdin = old_stdin
        self.assertEqual(rc, 0)
        self.assertFalse(tree.exists())
        self.assertIn("ACME account material removed", out.getvalue())


class TestInstalledManagementContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ca_key,ca_cert=_make_ca()
        cls.ca=ca_cert.public_bytes(serialization.Encoding.PEM)
        cls.control,_=_synth_leaf('control.example.com',ca_key=ca_key,ca_cert=ca_cert)
        cls.mcp,_=_synth_leaf('mcp.example.com',ca_key=ca_key,ca_cert=ca_cert)
        cls.replacement,_=_synth_leaf('control.example.com',ca_key=ca_key,ca_cert=ca_cert)
        cls.expired,_=_synth_leaf('mcp.example.com',ca_key=ca_key,ca_cert=ca_cert,expired=True)

    def setUp(self):
        self.plane=mock.Mock()
        self.plane.mcp_public_url.return_value='https://mcp.example.com/mcp'
        self.cfg={'deployment_mode':'single443','public_host':'control.example.com',
                  'frp_control_public_port':443}
        self.state={'mode':mcp_tls.MODE_PRIVATE_CA,'hostname':'mcp.example.com',
                    'fingerprint_sha256':mcp_tls.fingerprint_pem(self.mcp)}
        self.files={Path('/etc/drlink/pki/ca.crt'):self.ca,
                    Path('/etc/drlink/pki/server.crt'):self.control,
                    mcp_tls.active_dir('/')/'fullchain.pem':self.mcp}

    def specs(self):
        with mock.patch.object(mcp_tls,'load_state',return_value=self.state), \
                mock.patch.object(mcp_tls,'_read_installed_public_certificate',
                                  side_effect=lambda p:self.files[Path(p)]) as read:
            result=mcp_tls._installed_management_peer_specs(self.plane,self.cfg)
            self.assertTrue(all('key' not in str(c.args[0]) for c in read.call_args_list))
            return result

    def test_canonical_control_and_distinct_committed_mcp_leaf(self):
        port,control,mcp=self.specs()
        self.assertEqual(port,443)
        self.assertEqual(control,{'hostname':'control.example.com','ca_pem':self.ca.decode(),
                                 'fingerprint':mcp_tls.fingerprint_pem(self.control)})
        self.assertEqual(mcp,{'hostname':'mcp.example.com','ca_pem':self.ca.decode(),
                             'fingerprint':mcp_tls.fingerprint_pem(self.mcp)})

    def test_refuses_uncommitted_expired_or_conflicting_leaf(self):
        self.state['fingerprint_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'committed TLS state'):
            self.specs()
        self.files[mcp_tls.active_dir('/')/'fullchain.pem']=self.expired
        self.state['fingerprint_sha256']=mcp_tls.fingerprint_pem(self.expired)
        with self.assertRaisesRegex(ValueError,'validity mismatch'):
            self.specs()
        self.files[mcp_tls.active_dir('/')/'fullchain.pem']=self.replacement
        self.state.update(hostname='control.example.com',
                          fingerprint_sha256=mcp_tls.fingerprint_pem(self.replacement))
        self.plane.mcp_public_url.return_value='https://control.example.com/mcp'
        with self.assertRaisesRegex(ValueError,'replace existing FRP trust identity'):
            self.specs()

    def test_refuses_direct_port_mismatch_pending_and_unbound_mcp(self):
        self.cfg['deployment_mode']='direct'
        with self.assertRaisesRegex(ValueError,'single443'):
            self.specs()
        self.cfg['deployment_mode']='single443'
        self.plane.mcp_public_url.return_value='https://mcp.example.com:8443/mcp'
        with self.assertRaisesRegex(ValueError,'frontend port'):
            self.specs()
        self.plane.mcp_public_url.return_value='https://mcp.example.com/mcp'
        self.state['pending_intent']={'attempt_id':'a'*32}
        with self.assertRaisesRegex(ValueError,'issuance pending'):
            self.specs()
        self.state={}
        with self.assertRaisesRegex(ValueError,'committed TLS material'):
            self.specs()
        self.plane.mcp_public_url.return_value='https://control.example.com/mcp'
        _,control,mcp=self.specs()
        self.assertEqual(control,mcp)

    def test_assigned_source_is_deterministic_and_rejects_loopback_only(self):
        with mock.patch.object(mcp_tls,'_native_assigned_addresses',return_value={
            '127.0.0.1','169.254.1.2','192.168.10.2','10.0.0.5','10.0.0.1','::1','8.8.8.8'}):
            self.assertEqual(mcp_tls._installed_management_source(),'10.0.0.1')
        # A Server that holds only a public address is still provable.
        with mock.patch.object(mcp_tls,'_native_assigned_addresses',return_value={
            '127.0.0.1','169.254.1.2','::1','8.8.8.8','192.0.2.77'}):
            self.assertEqual(mcp_tls._installed_management_source(),'8.8.8.8')
        with mock.patch.object(mcp_tls,'_native_assigned_addresses',return_value={
            '127.0.0.1','169.254.1.2','::1','192.0.2.77'}):
            with self.assertRaisesRegex(ValueError,'assigned non-loopback IPv4'):
                mcp_tls._installed_management_source()

    def test_installed_builder_binds_both_observers_without_network_probe(self):
        observer=object.__new__(mcp_tls.NativeManagementSourceObserver)
        observer.root=Path('/')
        observer.installed_service='drlink-allocator.service'
        mcp_observer=object.__new__(mcp_tls.NativeMcpSourceObserverClient)
        mcp_observer.root=Path('/')
        mcp_observer.installed=True
        specs=self.specs()
        with mock.patch.object(mcp_tls,'_require_installed_source_service'), \
                mock.patch('frp_server_config.load_config',return_value=self.cfg), \
                mock.patch('drlink_control_plane.ControlPlane',return_value=self.plane), \
                mock.patch.object(mcp_tls,'_installed_management_peer_specs',return_value=specs), \
                mock.patch.object(mcp_tls,'_installed_management_source',return_value='10.0.0.1'), \
                mock.patch.object(mcp_tls.NativeMcpSourceObserverClient,'__new__',
                                  return_value=mcp_observer), \
                mock.patch.object(mcp_tls.NativeMcpSourceObserverClient,'__init__',return_value=None), \
                mock.patch.object(mcp_tls.socket,'create_connection') as connect:
            contract=mcp_tls.installed_relay_management_contract(observer)
        self.assertIs(contract.source_observer.allocator,observer)
        self.assertIs(contract.source_observer.mcp,mcp_observer)
        self.assertEqual(contract.control,specs[1])
        self.assertEqual(contract.source_address,'10.0.0.1')
        self.plane.close.assert_called_once_with()
        connect.assert_not_called()


class TestInstalledFrontendReloadAuthority(unittest.TestCase):
    def test_installed_reload_uses_service_even_if_pid_file_exists(self):
        import frp_frontend
        with mock.patch.object(frp_frontend,'reload_frontend_generation') as reload, mock.patch.object(mcp_tls.os,'kill') as kill:
            mcp_tls.reload_frontend('/')
        reload.assert_called_once_with(Path('/'))
        kill.assert_not_called()

    def test_installed_service_failure_does_not_fall_back_to_raw_pid(self):
        import frp_frontend
        with mock.patch.object(frp_frontend,'reload_frontend_generation',side_effect=OSError('unavailable')), mock.patch.object(mcp_tls.os,'kill') as kill:
            with self.assertRaises(mcp_tls.McpTlsError) as error:
                mcp_tls.reload_frontend('/')
        self.assertEqual(error.exception.failure_class,'PROXY_RELOAD_FAILED')
        kill.assert_not_called()


class TestNativeSystemdFrontendIdentity(unittest.TestCase):
    def setUp(self):
        self.owner=mcp_tls.NativeSystemdFrontendIdentity
        self.fields={
            'Id':self.owner.UNIT,'ActiveState':'active','SubState':'running',
            'Type':'simple','MainPID':'123','InvocationID':'a'*32,
            'ControlGroup':'/system.slice/'+self.owner.UNIT,
        }

    def unit_output(self,**overrides):
        return '\n'.join(f'{key}={value}' for key,value in
            {**self.fields,**overrides}.items())

    def test_exact_unit_identity_and_reject_ambiguous_response(self):
        self.assertEqual(self.owner._parse_unit(self.unit_output()),
            (123,'a'*32,self.fields['ControlGroup']))
        for overrides in ({'MainPID':'0'},{'MainPID':'0123'},{'InvocationID':'0'*32},
                {'ActiveState':'inactive'},{'Type':'forking'},
                {'ControlGroup':'/system.slice/nginx.service'},{'Id':'nginx.service'}):
            with self.subTest(overrides=overrides),self.assertRaises(ValueError):
                self.owner._parse_unit(self.unit_output(**overrides))
        with self.assertRaises(ValueError):
            self.owner._parse_unit(self.unit_output()+'\nMainPID=456')
        with self.assertRaises(ValueError):
            self.owner._parse_unit(self.unit_output()+'\nUnexpected=1')

    def test_current_rejects_restart_between_observations(self):
        owner=object.__new__(self.owner)
        owner.pidfd=42
        owner.pid=123
        owner.start='234'
        owner.binary_identity=(1,2)
        owner.unit=self.owner._parse_unit(self.unit_output())
        changed=(123,'b'*32,owner.unit[2])
        with mock.patch.object(owner,'_pidfd_live',return_value=True), \
                mock.patch.object(owner,'_unit',side_effect=[owner.unit,changed]), \
                mock.patch.object(owner,'_cgroup_matches',return_value=True), \
                mock.patch.object(owner,'_installed_files',return_value=owner.binary_identity), \
                mock.patch.object(owner,'_root_master',return_value=True), \
                mock.patch.object(mcp_tls,'_native_frontend_process_matches',return_value=True):
            self.assertFalse(owner.current())

    def test_current_requires_pidfd_cgroup_and_process(self):
        owner=object.__new__(self.owner)
        owner.pidfd=42
        owner.pid=123
        owner.start='234'
        owner.binary_identity=(1,2)
        owner.unit=self.owner._parse_unit(self.unit_output())
        for live,group,process,expected in (
                (True,True,True,True),(False,True,True,False),
                (True,False,True,False),(True,True,False,False)):
            with self.subTest(live=live,group=group,process=process), \
                    mock.patch.object(owner,'_pidfd_live',return_value=live), \
                    mock.patch.object(owner,'_unit',return_value=owner.unit), \
                    mock.patch.object(owner,'_cgroup_matches',return_value=group), \
                    mock.patch.object(owner,'_installed_files',return_value=owner.binary_identity), \
                    mock.patch.object(owner,'_root_master',return_value=True), \
                    mock.patch.object(mcp_tls,'_native_frontend_process_matches',return_value=process):
                self.assertIs(owner.current(),expected)


class TestInstalledRelayFrontendGeneration(unittest.TestCase):
    def setUp(self):
        import frp_frontend as fe
        self.fe=fe
        self.topology=object.__new__(fe.InstalledNativeSourceTopology)
        self.topology.identity=(1234,1234,1,2)
        self.topology.temp_identity=tuple((1,n) for n in range(10,16))
        self.generation=object.__new__(mcp_tls.NativeInstalledRelayFrontendGeneration)
        self.generation.base=Path('/')
        self.generation.path=mcp_tls.NativeSystemdFrontendIdentity.CONFIG
        self.generation.owner=mock.Mock(spec=mcp_tls.NativeSystemdFrontendIdentity)
        self.generation.owner.pidfd=42
        self.generation.owner.current.return_value=True
        self.generation.owner.workers.return_value={(123,'456')}
        self.generation.pidfd=42
        self.generation.topology=self.topology
        self.generation._initialize_generation_state(mock.Mock(),15)

    @unittest.skipUnless(sys.platform=='linux','native Linux preparation only')
    def test_runtime_provision_does_not_repair_existing_directory(self):
        cls=self.fe.InstalledNativeSourceTopology
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'runtime'
            uid,gid=os.geteuid(),os.getegid()
            cls._provision_directory(path,uid,gid,0o700)
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode),0o700)
            cls._provision_directory(path,uid,gid,0o700)
            path.chmod(0o755)
            with self.assertRaisesRegex(ValueError,'ownership mismatch'):
                cls._provision_directory(path,uid,gid,0o700)
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode),0o755)
            alias=Path(temp)/'alias'
            alias.symlink_to(path)
            with self.assertRaisesRegex(ValueError,'ownership mismatch'):
                cls._provision_directory(alias,uid,gid,0o700)
            self.assertTrue(alias.is_symlink())

    @unittest.skipUnless(sys.platform=='linux','native Linux preparation only')
    def test_source_account_provision_is_explicit_and_scope_checked(self):
        from types import SimpleNamespace
        import grp
        import pwd
        import frp_infrastructure_ports as ports
        cls=self.fe.InstalledNativeSourceTopology
        cfg=Path('/etc/drlink/config.json')
        account=SimpleNamespace(pw_name=cls.ACCOUNT,pw_uid=1234,pw_gid=1234,
                                pw_shell='/sbin/nologin')
        group=SimpleNamespace(gr_name=cls.ACCOUNT,gr_mem=[])
        def info(path):
            return SimpleNamespace(st_mode=(stat.S_IFREG|0o600 if path==cfg
                else stat.S_IFDIR|0o755),st_uid=0)
        with mock.patch.object(self.fe.os,'geteuid',return_value=0), \
                mock.patch.object(Path,'lstat',autospec=True,side_effect=info), \
                mock.patch.object(Path,'resolve',autospec=True,side_effect=lambda p,**kw:p), \
                mock.patch.object(Path,'read_text',return_value='{"deployment_mode":"single443"}') as read, \
                mock.patch.object(ports,'web_relay_port_pool',return_value={6500,6501,6502,6503}), \
                mock.patch.object(pwd,'getpwnam',side_effect=KeyError('missing')) as lookup, \
                mock.patch.object(pwd,'getpwall',return_value=[account]), \
                mock.patch.object(grp,'getgrnam',side_effect=KeyError('missing')), \
                mock.patch.object(grp,'getgrgid',return_value=group), \
                mock.patch.object(subprocess,'run') as create, \
                mock.patch.object(cls,'_provision_directory') as provision, \
                mock.patch.object(cls,'_observe',return_value=(1234,1234,1,2)), \
                mock.patch.object(cls,'_observe_temp',return_value=()):
            with self.assertRaisesRegex(ValueError,'not provisioned'):
                cls.provision()
            create.assert_not_called()
            provision.assert_not_called()
            read.return_value='{"deployment_mode":"direct"}'
            with self.assertRaisesRegex(ValueError,'explicit single443'):
                cls.provision(create_account=True)
            create.assert_not_called()
            read.return_value='{"deployment_mode":"single443"}'
            lookup.side_effect=[KeyError('missing'),account]
            cls.provision(create_account=True)
            create.assert_called_once()
            self.assertEqual(create.call_args.args[0][-1],cls.ACCOUNT)
            self.assertEqual(provision.call_count,7)
            self.assertEqual(provision.call_args_list[:2],[
                mock.call(cls.DIRECTORY,1234,1234,0o700),
                mock.call(cls.TEMP_DIRECTORY,0,1234,0o750)])
            provision.reset_mock()
            create.reset_mock()
            lookup.side_effect=None
            lookup.return_value=account
            account.pw_shell='/bin/bash'
            with self.assertRaisesRegex(ValueError,'non-login'):
                cls.provision()
            create.assert_not_called()
            provision.assert_not_called()

    def test_explicit_source_preparation_is_not_default_service_activation(self):
        cls=self.fe.InstalledNativeSourceTopology
        with mock.patch.object(cls,'provision') as provision:
            self.fe.main(['--provision-installed-source-topology'])
            provision.assert_called_once_with(create_account=False)
            self.fe.main(['--provision-installed-source-topology','--create-source-account'])
            self.assertEqual(provision.call_args, mock.call(create_account=True))
            with self.assertRaises(SystemExit):
                self.fe.main(['--create-source-account'])
        source=ROOT/'server/drlink-native-relay-prepare.service'
        unit=source.read_text()
        self.assertIn('Before=drlink-allocator.service drlink-frontend.service',unit)
        self.assertIn('--prepare-selected-installed-source-topology',unit)
        self.assertNotIn('--create-source-account',unit)
        install=(ROOT/'install-server.sh').read_text()
        enable=install.split('frp_server_enable_units() {',1)[1].split('\n}',1)[0]
        self.assertNotIn('drlink-native-relay-prepare',enable)

    def test_canonical_qualification_selection_requires_explicit_valid_high_port(self):
        fe=self.fe
        self.assertIsNone(fe.relay_qualification_port({}))
        cfg={'deployment_mode':'single443','web_relay_port_start':18000,
             'web_relay_port_end':18099,'web_relay_qualification_http_port':18480}
        self.assertEqual(fe.relay_qualification_port(cfg),18480)
        for bad in (80,443,6103,18000,6001,6201,True,'18480'):
            with self.subTest(port=bad),self.assertRaises(ValueError):
                fe.relay_qualification_port(dict(cfg,web_relay_qualification_http_port=bad))
        with self.assertRaises(ValueError):
            fe.relay_qualification_port(dict(cfg,deployment_mode='direct'))
        with mock.patch.object(fe,'installed_relay_selection',return_value=None) as selection, \
                mock.patch.object(fe.InstalledNativeSourceTopology,'provision') as provision:
            fe.main(['--prepare-selected-installed-source-topology'])
            provision.assert_not_called()
            selection.return_value=18480
            fe.main(['--prepare-selected-installed-source-topology'])
            provision.assert_called_once_with(create_account=False)

    def test_public_http_selection_is_distinct_and_never_default(self):
        fe=self.fe
        base={'deployment_mode':'single443','web_relay_port_start':18000,
              'web_relay_port_end':18099}
        self.assertIsNone(fe.relay_installed_http_port(base))
        selected=dict(base,web_relay_public_ingress=True)
        self.assertEqual(fe.relay_installed_http_port(selected),80)
        self.assertEqual(fe.relay_installed_http_port(dict(selected,remote_service_sni_enabled=True)),80)
        for override in ({'deployment_mode':'direct'},{'frp_control_public_port':8443},
                         {'web_relay_qualification_http_port':18480},
                         {'port_start':80,'port_end':99},{'web_relay_public_ingress':'true'}):
            with self.subTest(override=override),self.assertRaises(ValueError):
                fe.relay_installed_http_port(dict(selected,**override))

    def test_public_http_retirement_probe_accepts_only_owned_rejection(self):
        generation=self.generation
        for response,expected in ((b'HTTP/1.1 404 Not Found\r\n',True),
                                  (b'HTTP/1.1 421 Misdirected Request\r\n',True),
                                  (b'HTTP/1.1 200 OK\r\n',False),
                                  (b'HTTP/1.1 502 Bad Gateway\r\n',False)):
            connection=mock.MagicMock()
            connection.__enter__.return_value=connection
            connection.recv.side_effect=[bytes([byte]) for byte in response]
            with mock.patch.object(mcp_tls,'_installed_http_listener_owned',return_value=True), \
                    mock.patch.object(mcp_tls.socket,'create_connection',return_value=connection):
                self.assertEqual(mcp_tls._retired_public_http_route_absent(
                    generation,'portal.example.com','127.0.0.1'),expected)
                self.assertIn(b'Host: portal.example.com',connection.sendall.call_args.args[0])
        with mock.patch.object(mcp_tls,'_installed_http_listener_owned',return_value=False), \
                mock.patch.object(mcp_tls.socket,'create_connection') as connect:
            self.assertFalse(mcp_tls._retired_public_http_route_absent(
                generation,'portal.example.com','127.0.0.1'))
            connect.assert_not_called()

    def test_topology_identity_replacement_is_not_current(self):
        with mock.patch.object(self.topology,'_observe',return_value=self.topology.identity), \
                mock.patch.object(self.topology,'_observe_temp',return_value=self.topology.temp_identity):
            self.assertTrue(self.topology.current())
        with mock.patch.object(self.topology,'_observe',return_value=self.topology.identity), \
                mock.patch.object(self.topology,'_observe_temp',return_value=((1,999),)):
            self.assertFalse(self.topology.current())
        with mock.patch.object(self.topology,'_observe',return_value=(1234,1234,1,3)):
            self.assertFalse(self.topology.current())
        with mock.patch.object(self.topology,'_observe',side_effect=KeyError('account absent')):
            self.assertFalse(self.topology.current())

    def test_scratch_topology_refuses_wrong_owner_mode_or_replaced_directory(self):
        # Pure observation of a synthetic stat inventory; no installed
        # permission changes or filesystem access to the actual /run paths.
        from types import SimpleNamespace
        cls=self.fe.InstalledNativeSourceTopology
        paths={p:SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0,st_gid=0,
                                st_dev=1,st_ino=n)
               for n,p in enumerate(cls.TEMP_DIRECTORY.parents,1)}
        paths[cls.TEMP_DIRECTORY]=SimpleNamespace(st_mode=stat.S_IFDIR|0o750,
            st_uid=0,st_gid=1234,st_dev=1,st_ino=10)
        for n,name in enumerate(cls.TEMP_SUBDIRS,11):
            paths[cls.TEMP_DIRECTORY/name]=SimpleNamespace(st_mode=stat.S_IFDIR|0o700,
                st_uid=1234,st_gid=1234,st_dev=1,st_ino=n)
        with mock.patch.object(Path,'lstat',autospec=True,side_effect=lambda p:paths[p]), \
                mock.patch.object(Path,'resolve',autospec=True,side_effect=lambda p,**kw:p):
            self.assertEqual(cls._observe_temp(1234,1234),self.topology.temp_identity)
            item=paths[cls.TEMP_DIRECTORY/'body']
            for field,bad in (('st_uid',0),('st_gid',0),('st_mode',stat.S_IFDIR|0o777),
                              ('st_mode',stat.S_IFLNK|0o700)):
                old=getattr(item,field)
                setattr(item,field,bad)
                with self.subTest(field=field,bad=bad), self.assertRaises(ValueError):
                    cls._observe_temp(1234,1234)
                setattr(item,field,old)
            item.st_ino=100
            self.assertNotEqual(cls._observe_temp(1234,1234),self.topology.temp_identity)

    def test_owner_proof_is_reused_only_within_its_bound(self):
        clock=[100.0]
        with mock.patch.object(mcp_tls,'installed_native_source_peer_current',return_value=True) as source, \
                mock.patch.object(self.topology,'current',return_value=True), \
                mock.patch.object(mcp_tls.time,'monotonic',side_effect=lambda:clock[0]):
            self.assertTrue(self.generation._master_current())
            calls=source.call_count
            clock[0]+=self.generation.MASTER_PROOF_SECONDS/2
            self.assertTrue(self.generation._master_current())
            self.assertEqual(source.call_count,calls)
            source.return_value=False
            clock[0]+=self.generation.MASTER_PROOF_SECONDS
            self.assertFalse(self.generation._master_current())
            # A refusal is never reused.
            source.return_value=True
            self.assertTrue(self.generation._master_current())

    def test_owner_and_source_topology_are_required_at_every_observation(self):
        self.generation.MASTER_PROOF_SECONDS=0  # each observation on its own
        with mock.patch.object(mcp_tls,'installed_native_source_peer_current',return_value=True), \
                mock.patch.object(self.topology,'current',return_value=True):
            self.assertEqual(self.generation._workers(),{(123,'456')})
            self.assertEqual(self.generation._source_topology(),
                (self.topology.DIRECTORY,1234,(1,2)))
            self.generation.owner.current.return_value=False
            with self.assertRaises(ValueError):
                self.generation._workers()
        self.generation.owner.current.return_value=True
        with mock.patch.object(mcp_tls,'installed_native_source_peer_current',return_value=False), \
                mock.patch.object(self.topology,'current',return_value=True):
            self.assertFalse(self.generation._master_current())
        with mock.patch.object(mcp_tls,'installed_native_source_peer_current',return_value=True), \
                mock.patch.object(self.topology,'current',return_value=False):
            self.assertFalse(self.generation._master_current())

    def test_reload_fences_prior_workers_and_exact_pidfd(self):
        import signal
        with mock.patch.object(mcp_tls,'installed_native_source_peer_current',return_value=True), \
                mock.patch.object(self.topology,'current',return_value=True), \
                mock.patch.object(signal,'pidfd_send_signal',create=True) as send:
            self.generation.reload_exact()
            send.assert_called_once_with(42,signal.SIGHUP)
            self.assertEqual(self.generation.previous_workers,{(123,'456')})
            self.assertTrue(self.generation.reload_pending)
            self.assertIsNone(self.generation.verified_generation)
            self.generation.owner.pidfd=43
            with self.assertRaises(ValueError):
                self.generation.reload_exact()
            self.assertEqual(send.call_count,1)

    def test_render_uses_same_captured_topology_and_refuses_changed_owner(self):
        with mock.patch.object(self.generation,'_master_current',side_effect=[True,True]), \
                mock.patch.object(mcp_tls,'render_reviewed_relay_generation',return_value=(b'candidate',443)) as render:
            self.assertEqual(self.generation.render_candidate([]),(b'candidate',443))
            render.assert_called_once_with(Path('/'),[],installed_source_topology=self.topology)
        with mock.patch.object(self.generation,'_master_current',side_effect=[True,False]), \
                mock.patch.object(mcp_tls,'render_reviewed_relay_generation',return_value=(b'candidate',443)):
            with self.assertRaises(ValueError):
                self.generation.render_candidate([])

    def test_renderer_uses_canonical_unix_boundary_not_public_proxy_protocol(self):
        fe=self.fe
        control=dict(schema_version=1,activation='NOT_ACTIVE',
            deployment_mode='single443',lease_id='a'*32,owner_id='b'*32,
            server_epoch='fixture',scope_digest='c'*64,
            control_host='control.example.com',control_port=443,
            control_tls_name='drlink-relay-'+'a'*32+'.control.example.com',
            private_port=18000)
        control['digest']=fe._web_ingress_digest(control)
        with tempfile.TemporaryDirectory() as tmp:
            module=Path(tmp)/'ngx_stream_module.so'
            module.touch()
            args=dict(public_host=control['control_host'],frontend_port=443,
                allocator_listen_port=6099,control_listen_port=7000,
                ca_cert='/etc/drlink/pki/ca.crt',server_cert='/etc/drlink/pki/server.crt',
                server_key='/etc/drlink/pki/server.key',external_root=Path('/'),
                relay_control_reviews=[control],stream_module_path=str(module),
                installed_source_topology=self.topology)
            with mock.patch.object(fe,'load_external_vhosts',return_value=[]), \
                    mock.patch.object(fe,'installed_relay_selection',return_value=18480), \
                    mock.patch.object(self.topology,'current',return_value=True):
                text=fe.render_nginx_conf(**args)
                self.assertIn('user drlink-frontend-source drlink-frontend-source;',text)
                self.assertIn('client_body_temp_path /run/drlink-frontend-source-tmp/body;',text)
                self.assertIn('proxy_temp_path /run/drlink-frontend-source-tmp/proxy;',text)
                self.assertNotIn('/var/lib/drlink/nginx/',text)
                self.assertIn('listen unix:/run/drlink-frontend-source/management.sock ssl proxy_protocol;',text)
                self.assertIn('listen unix:/run/drlink-frontend-source/relay.sock proxy_protocol;',text)
                self.assertIn('set_real_ip_from unix:;',text)
                self.assertNotIn('listen 443 proxy_protocol;',text)
                self.assertNotIn('listen 18000;',text)
                for overrides in ({'external_root':Path(tmp)},
                                  {'isolated_source_socket_dir':Path(tmp)},
                                  {'service_sni_routes':{'other.example.com':18001}},
                                  {'installed_source_topology':object()}):
                    with self.subTest(overrides=overrides),self.assertRaises(ValueError):
                        fe.render_nginx_conf(**{**args,**overrides})
            with mock.patch.object(fe,'load_external_vhosts',return_value=[]), \
                    mock.patch.object(self.topology,'current',return_value=False):
                with self.assertRaises(ValueError):
                    fe.render_nginx_conf(**args)

    def test_installed_web_render_reuses_owned_stage_and_rejects_unreviewed_paths(self):
        fe=self.fe
        owner=object.__new__(fe.NativeWebIngressResources)
        owner.root=Path('/')
        owner.installed_generation=self.generation
        owner.transferred=False
        owner.material_dir=Path('/run/drlink/allocator/shared-web-'+ 'a'*32)
        owner.files={}
        control=dict(schema_version=1,activation='NOT_ACTIVE',
            deployment_mode='single443',lease_id='a'*32,owner_id='b'*32,
            server_epoch='fixture',scope_digest='c'*64,
            control_host='control.example.com',control_port=443,
            control_tls_name='drlink-relay-'+'a'*32+'.control.example.com',
            private_port=18000)
        control['digest']=fe._web_ingress_digest(control)
        route=dict(id='pub',hostname='portal.example.com',owner_id='b'*32,
            proxy_name='proxy',generation=1,selector_digest='d'*64,
            state='REVIEWED_INTENT',blockers=[],public_scheme='http',
            application='http',tls_mode=None,origin_host='portal.example.com')
        plan=dict(schema_version=1,activation='NOT_ACTIVE',
            transport='LOOPBACK_QUALIFICATION_ONLY',server_epoch='fixture',
            topology={'deployment_mode':'single443','idle_timeout_seconds':3600},
            routes=[route])
        plan['digest']=fe._web_ingress_digest(plan)
        web=dict(plan=plan,relay_bindings={'pub':dict(owner_id='b'*32,generation=1,
            proxy_name='proxy',selector_digest='d'*64,address='127.0.0.1',port=18001)},
            certificate_files={},origin_trust_files={},http_port=18480,ipv6=False,
            socket_generation='a'*32)
        owner._review_owned_resources=mock.Mock(return_value=web)
        with tempfile.TemporaryDirectory() as tmp:
            module=Path(tmp)/'ngx_stream_module.so'
            module.touch()
            args=dict(public_host=control['control_host'],frontend_port=443,
                allocator_listen_port=6099,control_listen_port=7000,
                ca_cert='/etc/drlink/pki/ca.crt',server_cert='/etc/drlink/pki/server.crt',
                server_key='/etc/drlink/pki/server.key',external_root=Path('/'),
                relay_control_reviews=[control],stream_module_path=str(module),
                installed_source_topology=self.topology,reviewed_web_ingress=web,
                installed_web_resources=owner)
            with mock.patch.object(fe,'load_external_vhosts',return_value=[]), \
                    mock.patch.object(self.topology,'current',return_value=True):
                rendered=fe.render_nginx_conf(**args)
                self.assertIn('listen 127.0.0.1:18480 default_server;',rendered)
                self.assertIn('proxy_pass http://unix:'+fe.native_ingress_socket_path(
                    self.topology.DIRECTORY,{'publication_id':'pub'},socket_generation='a'*32),rendered)
                self.assertNotIn(fe.native_ingress_socket_path(self.topology.DIRECTORY,
                    {'publication_id':'pub'}),rendered)
                self.assertIn('listen unix:/run/drlink-frontend-source/management.sock ssl proxy_protocol;',rendered)
                self.assertNotIn('listen 18480;',rendered)
                self.assertNotIn('listen 18000;',rendered)
                self.assertNotIn('listen 18001;',rendered)
                for port in (80,443,6099,7000,18000,18001):
                    candidate=dict(web,http_port=port)
                    owner._review_owned_resources.return_value=candidate
                    with self.subTest(port=port),self.assertRaises(ValueError):
                        fe.render_nginx_conf(**dict(args,reviewed_web_ingress=candidate))
                public_plan=dict(plan,topology=dict(plan['topology'],public_http=True,
                    existing_frontend={'legacy_sni':{},'external_digest':'ABSENT'}))
                public_plan['digest']=fe._web_ingress_digest({k:v for k,v in public_plan.items() if k!='digest'})
                public=dict(web,plan=public_plan,http_port=80,public_http=True)
                owner._review_owned_resources.return_value=public
                public_args=dict(args,reviewed_web_ingress=public,acme_webroot='/var/lib/drlink/acme',
                                 acme_http_hostname='control.example.com')
                with mock.patch.object(fe,'installed_relay_selection',return_value=80):
                    rendered=fe.render_nginx_conf(**public_args)
                    self.assertIn('listen 0.0.0.0:80 default_server;',rendered)
                    self.assertIn('listen 0.0.0.0:80;',rendered)
                    self.assertIn('location ^~ /.well-known/acme-challenge/',rendered)
                    self.assertIn('server_name control.example.com;',rendered)
                    self.assertIn('return 421;',rendered)
                    self.assertIn('listen unix:/run/drlink-frontend-source/management.sock ssl proxy_protocol;',rendered)
                    review=mcp_tls._web_frontend_review(public,[control])
                    self.assertTrue(review['public_http'])
                    self.assertEqual(review['http_port'],80)
                    self.assertEqual(review['socket_generation'],'a'*32)
                    legacy={'old.example.com':16000}
                    external=[{'hostname':'external.example.com','backend_port':19000,
                               'certificate':'/etc/ssl/external.crt','private_key':'/etc/ssl/external.key'}]
                    combined_plan=dict(public_plan,topology=dict(public_plan['topology'],
                        existing_frontend={'legacy_sni':legacy,'external_digest':fe.external_vhost_digest(external)}))
                    combined_plan['digest']=fe._web_ingress_digest({k:v for k,v in combined_plan.items() if k!='digest'})
                    combined=dict(public,plan=combined_plan)
                    owner._review_owned_resources.return_value=combined
                    with mock.patch.object(fe,'load_external_vhosts',return_value=external), \
                            mock.patch.object(fe,'validate_external_vhost_material'), \
                            mock.patch.object(fe,'validate_external_mcp_authority'):
                        mixed=fe.render_nginx_conf(**dict(public_args,reviewed_web_ingress=combined,
                            service_sni_routes=legacy))
                        self.assertIn('old.example.com unix:/run/drlink-frontend-source/relay.sock;',mixed)
                        self.assertIn('old.example.com 127.0.0.1:16000;',mixed)
                        self.assertIn('external.example.com unix:/run/drlink-frontend-source/management.sock;',mixed)
                        self.assertIn('proxy_pass http://127.0.0.1:19000;',mixed)
                        self.assertIn('server_name external.example.com;',mixed)
                        self.assertIn('set_real_ip_from unix:;',mixed)
                        self.assertNotIn('listen 443 ssl;',mixed)
                        with self.assertRaisesRegex(ValueError,'differ from reviewed'):
                            fe.render_nginx_conf(**dict(public_args,reviewed_web_ingress=combined,
                                service_sni_routes={'old.example.com':16001}))
                        with self.assertRaises(ValueError):
                            fe.render_nginx_conf(**dict(public_args,reviewed_web_ingress=combined,
                                service_sni_routes={'external.example.com':16000}))
                    owner._review_owned_resources.return_value=public
                    with self.assertRaises(ValueError):
                        mcp_tls._web_frontend_review_digest(dict(review,public_http=False))
                    with self.assertRaises(ValueError):
                        fe.render_nginx_conf(**dict(public_args,frontend_port=8443))
                with mock.patch.object(fe,'installed_relay_selection',return_value=18480):
                    with self.assertRaises(ValueError):
                        fe.render_nginx_conf(**public_args)
                owner._review_owned_resources.return_value=web
                for overrides in ({'installed_web_resources':None},
                                  {'installed_web_resources':object()},
                                  {'reviewed_web_ingress':dict(web,http_port=18481)}):
                    with self.subTest(overrides=overrides),self.assertRaises(ValueError):
                        fe.render_nginx_conf(**dict(args,**overrides))
                candidate=dict(web,origin_trust_files={'pub':'/etc/drlink/pki/ca.crt'})
                owner._review_owned_resources.return_value=candidate
                with self.assertRaisesRegex(ValueError,'material paths differ'):
                    fe.render_nginx_conf(**dict(args,reviewed_web_ingress=candidate))

    def test_installed_web_generation_renderer_receives_exact_owner(self):
        owner=object.__new__(self.fe.NativeWebIngressResources)
        owner.installed_generation=self.generation
        owner.assert_installed_render_input=mock.Mock()
        web={'plan':{}}
        with mock.patch.object(self.generation,'_master_current',return_value=True), \
                mock.patch.object(mcp_tls,'render_reviewed_relay_generation',
                                  return_value=(b'candidate',443)) as render:
            self.assertEqual(self.generation.render_candidate([],web,web_resources=owner),(b'candidate',443))
            owner.assert_installed_render_input.assert_called_once_with(self.topology,web)
            render.assert_called_once_with(Path('/'),[],installed_source_topology=self.topology,
                installed_web_resources=owner,web_input=web)
            owner.installed_generation=object()
            with self.assertRaisesRegex(ValueError,'exact resource owner'):
                self.generation.render_candidate([],web,web_resources=owner)

    def test_installed_web_and_transition_remain_unavailable(self):
        with self.assertRaises(ValueError):
            self.generation.prepare_web_probe(None)
        self.generation.verified_generation=('prior',frozenset())
        self.assertFalse(self.generation.verify_exact({'web_review':{}}))
        self.assertIsNone(self.generation.verified_generation)
        with self.assertRaises(ValueError):
            mcp_tls.render_reviewed_relay_generation(Path('/'),[],{},installed_source_topology=self.topology)
        with self.assertRaises(mcp_tls.McpTlsError):
            mcp_tls.transition_private_relay_frontend('/',expected_sha256='a'*64,
                previous_reviews=[],current_reviews=[],review_current=lambda:[],
                reload_exact=self.generation.reload_exact,verify_exact=self.generation.verify_exact)

    def test_installed_transaction_requires_exact_bound_current_owner(self):
        # Construct the proof object graph only. No /etc, /run, systemd,
        # listeners, process signals or installed state are accessed.
        generation=self.generation
        observers=object.__new__(mcp_tls.NativeManagementSourceObservers)
        observers.root=Path('/')
        contract=object.__new__(mcp_tls.NativeRelayManagementContract)
        contract.source_observer=observers
        proof=object.__new__(mcp_tls.NativeRelayRouteProof)
        proof.management_contract=contract
        generation.verify_routes=proof
        gate=mcp_tls._installed_control_transaction_owner
        with mock.patch.object(generation,'_master_current',return_value=True):
            self.assertIs(gate(Path('/'),generation.reload_exact,generation.verify_exact),generation)
            with self.assertRaises(mcp_tls.McpTlsError):
                gate(Path('/'),lambda:None,generation.verify_exact)
            with self.assertRaises(mcp_tls.McpTlsError):
                gate(Path('/'),generation.reload_exact,lambda _:True)
            observers.root=Path('/foreign')
            with self.assertRaises(mcp_tls.McpTlsError):
                gate(Path('/'),generation.reload_exact,generation.verify_exact)
        observers.root=Path('/')
        with mock.patch.object(generation,'_master_current',return_value=False):
            with self.assertRaises(mcp_tls.McpTlsError):
                gate(Path('/'),generation.reload_exact,generation.verify_exact)
        self.assertIsNone(gate(Path('/isolated'),lambda:None,lambda _:True))

    def test_installed_web_resource_record_restricts_exact_paths_without_live_topology(self):
        from copy import deepcopy
        directory=self.topology.DIRECTORY
        material=Path('/run/drlink/allocator')/('shared-web-'+'a'*32)
        record=dict(schema_version=1,transaction_id='a'*32,plan_digest='b'*64,
            prior_sha256='c'*64,candidate_sha256='d'*64,phase='STAGED',
            directory=str(directory),directory_identity=[1,2],
            material_dir=str(material),material_identity=[1,3],worker_uid=1234,
            files={str(material/('e'*64+'.crt')):[1,4,'f'*64]},
            sockets={str(directory/('web-'+'1'*24+'.sock')):[1,5]},pending=None)
        def validate(value):
            value=dict(value)
            value.pop('digest',None)
            value['digest']=self.fe._web_ingress_digest(value)
            return mcp_tls._validate_web_resource_record(Path('/'),value)
        self.assertEqual(validate(record)['directory'],str(directory))
        for overrides in ({'directory':'/tmp/other'},
                          {'material_dir':'/etc/drlink'},
                          {'material_dir':str(material)+'-other'},
                          {'files':{str(material/'config.json'):[1,4,'f'*64]}},
                          {'sockets':{str(directory/'management.sock'):[1,5]}},
                          {'phase':'STAGING','pending':{'kind':'socket',
                                    'path':str(directory/'relay.sock')}}):
            with self.subTest(overrides=overrides),self.assertRaises(ValueError):
                validate(dict(record,**overrides))
        # Absence of runtime topology must not hide the retained ledger.
        with mock.patch.object(self.topology,'current',return_value=False):
            self.assertEqual(validate(record)['worker_uid'],1234)
        with mock.patch.object(mcp_tls,'_read_web_resource_record') as read, \
                mock.patch.object(mcp_tls,'_write_private_relay_frontend_file') as write:
            with self.assertRaisesRegex(ValueError,'exact native owner'):
                mcp_tls._store_web_resource_record(Path('/'),record,previous_digest=None)
            read.assert_not_called()
            write.assert_not_called()

    def test_installed_web_receipts_are_monotonic_and_compare_and_swap(self):
        from copy import deepcopy
        directory=self.topology.DIRECTORY
        material=Path('/run/drlink/allocator')/('shared-web-'+'a'*32)
        record=dict(schema_version=1,transaction_id='a'*32,plan_digest='b'*64,
            prior_sha256='c'*64,candidate_sha256=None,phase='STAGING',
            boot_id='11111111-1111-1111-1111-111111111111',
            directory=str(directory),directory_identity=[1,2],material_dir=str(material),
            material_identity=[1,3],worker_uid=1234,
            files={str(material/('e'*64+'.crt')):[1,4,'f'*64]},
            sockets={},pending=None)
        # Use real atomic writes only in an isolated temporary directory.
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(mcp_tls,'_native_boot_id',return_value=record['boot_id']), \
                mock.patch.object(mcp_tls,'_web_resource_record_path',
                                  return_value=Path(tmp)/'ownership.json'), \
                mock.patch.object(mcp_tls,'_installed_control_transaction_owner'), \
                mock.patch.object(self.generation,'_source_topology',
                                  return_value=(directory,1234,(1,2))):
            def store(value,digest):
                return mcp_tls._store_web_resource_record(Path('/'),value,
                    previous_digest=digest,installed_generation=self.generation)
            digest=store(record,None)
            initial=mcp_tls._read_web_resource_record(Path('/'))
            self.assertEqual(initial['digest'],digest)
            for override in ({'plan_digest':'1'*64},{'material_identity':[1,9]},
                             {'files':{}},
                             {'files':{str(material/('e'*64+'.crt')):[1,99,'f'*64]}}):
                with self.subTest(override=override),self.assertRaisesRegex(ValueError,'cannot change ownership'):
                    store(dict(record,**override),digest)
                self.assertEqual(mcp_tls._read_web_resource_record(Path('/')),initial)
            staged=dict(record,phase='STAGED',candidate_sha256='d'*64,
                sockets={str(directory/('web-'+'1'*24+'.sock')):[1,5]})
            sealed=store(staged,digest)
            with self.assertRaisesRegex(ValueError,'changed independently'):
                store(staged,digest)
            with self.assertRaisesRegex(ValueError,'cannot change ownership'):
                store(dict(staged,candidate_sha256='2'*64),sealed)
            self.assertEqual(mcp_tls._read_web_resource_record(Path('/'))['digest'],sealed)

    def test_installed_web_resource_owner_fences_worker_and_directory_generation(self):
        generation=self.generation
        record={'directory':str(self.topology.DIRECTORY),'worker_uid':1234,
                'directory_identity':[1,2]}
        with mock.patch.object(mcp_tls,'_installed_control_transaction_owner') as gate, \
                mock.patch.object(generation,'_source_topology',
                                  return_value=(self.topology.DIRECTORY,1234,(1,2))):
            mcp_tls._installed_web_resource_owner(Path('/'),record,generation)
            gate.assert_called_once_with(Path('/'),generation.reload_exact,generation.verify_exact)
            for override in ({'worker_uid':4321},{'directory_identity':[1,3]},
                             {'directory':'/tmp/foreign'}):
                with self.assertRaisesRegex(ValueError,'directory identity changed'):
                    mcp_tls._installed_web_resource_owner(Path('/'),dict(record,**override),generation)
        with self.assertRaisesRegex(ValueError,'exact native owner'):
            mcp_tls._installed_web_resource_owner(Path('/'),record,object())
        with self.assertRaisesRegex(ValueError,'cannot bind isolated'):
            mcp_tls._installed_web_resource_owner(Path('/tmp/fixture'),record,generation)

    def test_installed_web_stage_constructor_refuses_unqualified_resources(self):
        plane=mock.Mock()
        plane.root='/'
        args=dict(workspace='/run/drlink/allocator',
                  directory=self.topology.DIRECTORY,worker_uid=1234,
                  relay_bindings={},http_port=18080,prior_sha256='a'*64)
        with mock.patch.object(mcp_tls,'_store_web_resource_record') as write:
            with self.assertRaisesRegex(ValueError,'canonical native owner'):
                self.fe.NativeWebIngressResources(plane,{},**args)
            with self.assertRaisesRegex(ValueError,'canonical native owner'):
                self.fe.NativeWebIngressResources(plane,{},**dict(args,workspace='/tmp'),
                    installed_generation=self.generation)
            with mock.patch.object(mcp_tls,'_installed_control_transaction_owner'), \
                    mock.patch.object(self.generation,'_source_topology',
                        return_value=(self.topology.DIRECTORY,4321,(1,2))):
                with self.assertRaisesRegex(ValueError,'exact worker topology'):
                    self.fe.NativeWebIngressResources(plane,{},**args,
                        installed_generation=self.generation)
            write.assert_not_called()

    def _installed_web_peer_fixture(self):
        generation=self.generation
        directory=self.topology.DIRECTORY
        owner=object.__new__(self.fe.NativeWebIngressResources)
        peer=object.__new__(self.fe.NativeWebIngressFrontendPeer)
        listener=mock.Mock()
        path=str(directory/'web-111111111111111111111111.sock')
        owner.root=Path('/')
        owner.installed_generation=generation
        owner.directory=directory
        owner.directory_identity=(1,2)
        owner.uid=1234
        owner.plan={'digest':'b'*64}
        owner.socket_generation='e'*32
        peer.socket_generation=owner.socket_generation
        owner.pending=None
        owner.candidate_sha256='a'*64
        owner.listeners={'pub':listener}
        owner.socket_paths={Path(path):(1,3)}
        owner.peer=peer
        owner.transferred=False
        owner._directory_current=mock.Mock(return_value=True)
        owner.assert_record_current=mock.Mock()
        peer.generation=generation
        peer.installed_resources=owner
        peer.directory=directory
        peer.identity=(1,2)
        peer.uid=1234
        peer.digest='a'*64
        peer.plan_digest='b'*64
        peer.listeners={'pub':(listener,path,(1,3,1,4))}
        return peer,owner

    def test_installed_peer_requires_exact_sealed_receipt(self):
        peer,owner=self._installed_web_peer_fixture()
        self.assertTrue(peer._installed_receipt_current())
        self.assertEqual(owner.assert_record_current.call_count,1)
        for attr,bad in (('candidate_sha256','c'*64),('peer',None),('pending',{}),
                         ('directory_identity',(1,5)),('socket_paths',{}),('socket_generation','f'*32),
                         ('listeners',{'pub':mock.Mock()})):
            prior=getattr(owner,attr)
            setattr(owner,attr,bad)
            with self.subTest(attr=attr):
                self.assertFalse(peer._installed_receipt_current())
            setattr(owner,attr,prior)
        owner.assert_record_current.side_effect=ValueError('record replaced')
        self.assertFalse(peer._installed_receipt_current())
        self.assertFalse(peer.current())

    def test_installed_web_probe_is_bound_to_assigned_management_source(self):
        peer,owner=self._installed_web_peer_fixture()
        generation=self.generation
        proof=object.__new__(mcp_tls.NativeRelayRouteProof)
        contract=object.__new__(mcp_tls.NativeRelayManagementContract)
        contract.source_address='10.0.0.1'
        contract.port=443
        proof.management_contract=contract
        generation.verify_routes=proof
        with mock.patch.object(generation,'_master_current',return_value=True), \
                mock.patch.object(generation,'_source_topology',
                    return_value=(peer.directory,1234,(1,2))), \
                mock.patch('frp_server_config.load_config',return_value={'frp_control_public_port':443}), \
                mock.patch.object(mcp_tls,'_native_assigned_addresses',return_value={'10.0.0.1','fd00::1'}):
            for kwargs in ({'source_address':'10.0.0.2','port':443},
                           {'source_address':'10.0.0.1','port':8443},
                           {'source_address':'10.0.0.1','port':443,'ipv6_source':'fd00::2'}):
                with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                    generation.prepare_web_probe(peer,**kwargs)
                self.assertIsNone(generation.web_probe)
            owner.transferred=True
            with self.assertRaisesRegex(ValueError,'exact staged resource owner'):
                generation.prepare_web_probe(peer,source_address='10.0.0.1',port=443)
            owner.transferred=False
            generation.prepare_web_probe(peer,source_address='10.0.0.1',port=443,
                                          ipv6_source='fd00::1')
            self.assertIs(generation.web_probe.peer,peer)
            self.assertEqual(generation.web_probe.sources,['10.0.0.1','fd00::1'])
            with self.assertRaises(ValueError):
                generation.prepare_web_probe(peer,source_address='10.0.0.1',port=443)
        # Do not claim installed apply or activation from probe preparation.
        self.assertFalse(generation.verify_exact({'web_review':{}}))

    def test_installed_peer_constructor_refuses_foreign_resources_before_io(self):
        generation=self.generation
        peer,owner=self._installed_web_peer_fixture()
        cls=self.fe.NativeWebIngressFrontendPeer
        kwargs=dict(plan=owner.plan,relay_bindings={},config_sha256=peer.digest,
                    worker_uid=owner.uid,route_listeners=owner.listeners)
        with mock.patch.object(Path,'lstat') as stat_call:
            with self.assertRaisesRegex(ValueError,'exact staged Web resource owner'):
                cls(generation,owner.directory,**kwargs)
            owner.bindings={}
            owner.peer=None
            owner.candidate_sha256=None
            with self.assertRaisesRegex(ValueError,'exact staged Web resource owner'):
                cls(generation,owner.directory,**dict(kwargs,route_listeners=dict(owner.listeners)),
                    installed_resources=owner)
            stat_call.assert_not_called()

    def _reboot_web_record_fixture(self):
        import base64
        directory=self.topology.DIRECTORY
        material=Path('/run/drlink/allocator')/('shared-web-'+'a'*32)
        resources=dict(schema_version=1,transaction_id='a'*32,plan_digest='b'*64,
            prior_sha256='c'*64,candidate_sha256='d'*64,phase='STAGED',
            boot_id='11111111-1111-1111-1111-111111111111',
            directory=str(directory),directory_identity=[1,2],material_dir=str(material),
            material_identity=[1,3],worker_uid=1234,files={},
            sockets={self.fe.native_ingress_socket_path(directory,{'publication_id':'pub'}):[1,5]},
            pending=None)
        review={'lease_id':'a'*32,'owner_id':'b'*32,'server_epoch':'epoch'}
        web={'schema_version':1,'plan_digest':resources['plan_digest'],'server_epoch':'epoch',
             'http_port':18480,'ipv6':False,'routes':[{'publication_id':'pub',
                 'hostname':'portal.example.com','owner_id':'b'*32,'proxy_name':'proxy',
                 'generation':1,'selector_digest':'e'*64,'relay_port':18001,
                 'lease_id':'a'*32,'public_scheme':'http','application':'http','tls_mode':None,
                 'certificate':None,'origin_tls_name':None,'origin_trust_sha256':None}]}
        prior=mcp_tls._PRIVATE_RELAY_FRONTEND_MARKER+mcp_tls._relay_frontend_review_digest([review]).encode()+b'\nprior'
        candidate=mcp_tls._PRIVATE_WEB_FRONTEND_MARKER+mcp_tls._web_frontend_review_digest(web).encode()+b'\n'+prior
        resources['prior_sha256']=hashlib.sha256(prior).hexdigest()
        resources['candidate_sha256']=hashlib.sha256(candidate).hexdigest()
        resources['digest']=self.fe._web_ingress_digest(resources)
        record=dict(schema_version=3,previous=prior,candidate=candidate,
            previous_sha256=resources['prior_sha256'],candidate_sha256=resources['candidate_sha256'],
            previous_reviews=[review],current_reviews=[review],previous_web_review=None,
            current_web_review=web,retired_web_reviews=[],resource_record=resources,
            resource_phase='APPLYING',termination_identity=None)
        return record,resources

    def test_reboot_web_absence_requires_boot_change_and_no_recreated_path(self):
        import io
        record,resources=self._reboot_web_record_fixture()
        boot='22222222-2222-2222-2222-222222222222'
        with mock.patch.object(mcp_tls,'_native_boot_id',return_value=boot), \
                mock.patch.object(Path,'resolve',autospec=True,side_effect=lambda p,**kw:p), \
                mock.patch.object(Path,'lstat',side_effect=FileNotFoundError), \
                mock.patch('builtins.open',return_value=io.StringIO('')) as table:
            self.assertTrue(mcp_tls._installed_reboot_resources_absent(resources))
            table.assert_called_once_with('/proc/net/unix',encoding='ascii')
        with mock.patch.object(mcp_tls,'_native_boot_id',return_value=resources['boot_id']), \
                mock.patch.object(Path,'lstat') as lookup:
            self.assertFalse(mcp_tls._installed_reboot_resources_absent(resources))
            lookup.assert_not_called()
            legacy=dict(resources)
            legacy.pop('boot_id'); legacy.pop('digest')
            legacy['digest']=self.fe._web_ingress_digest(legacy)
            self.assertFalse(mcp_tls._installed_reboot_resources_absent(legacy))
        with mock.patch.object(mcp_tls,'_native_boot_id',return_value=boot), \
                mock.patch.object(Path,'resolve',autospec=True,side_effect=lambda p,**kw:p), \
                mock.patch.object(Path,'lstat',return_value=mock.Mock()):
            self.assertFalse(mcp_tls._installed_reboot_resources_absent(resources))
        path=next(iter(resources['sockets']))
        with mock.patch.object(mcp_tls,'_native_boot_id',return_value=boot), \
                mock.patch.object(Path,'resolve',autospec=True,side_effect=lambda p,**kw:p), \
                mock.patch.object(Path,'lstat',side_effect=FileNotFoundError), \
                mock.patch('builtins.open',return_value=io.StringIO('0 0 0 0 0001 0 999 '+path+'\n')):
            self.assertFalse(mcp_tls._installed_reboot_resources_absent(resources))

    def test_reboot_plan_keeps_bound_journal_across_interruption(self):
        import base64
        record,resources=self._reboot_web_record_fixture()
        target=b'canonical ordinary frontend'
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(mcp_tls,'_installed_reboot_resources_absent',return_value=True), \
                mock.patch.object(mcp_tls,'_private_relay_frontend_journal_path',
                                  return_value=Path(tmp)/'journal.json'), \
                mock.patch.object(mcp_tls,'_read_web_resource_record',return_value=resources):
            for observed in (record['previous'],record['candidate']):
                journal=mcp_tls._plan_installed_reboot_web_retirement(observed,target,record,resources)
                mcp_tls._store_private_relay_frontend_journal(Path('/'),journal)
                persisted=mcp_tls._read_private_relay_frontend_journal(Path('/'))
                self.assertEqual(persisted['previous'],observed)
                self.assertEqual(persisted['candidate'],target)
                self.assertEqual(persisted['resource_record'],resources)
                self.assertEqual(persisted['resource_phase'],'RETIRING')
                self.assertEqual(persisted['retired_web_reviews'],[record['current_web_review']])
                again=mcp_tls._plan_installed_reboot_web_retirement(target,target,persisted,resources)
                self.assertEqual(base64.b64decode(again['candidate']),target)
                self.assertEqual(again['resource_record'],resources)
            with self.assertRaisesRegex(ValueError,'changed independently'):
                mcp_tls._plan_installed_reboot_web_retirement(b'foreign',target,record,resources)
            with self.assertRaisesRegex(ValueError,'not clean'):
                mcp_tls._plan_installed_reboot_web_retirement(record['candidate'],record['candidate'],record,resources)
            with self.assertRaisesRegex(ValueError,'exact bound journal'):
                mcp_tls._plan_installed_reboot_web_retirement(record['candidate'],target,record,None)

    def test_reboot_prestart_persists_recovery_before_replace_and_retries(self):
        import base64
        from contextlib import nullcontext
        record,resources=self._reboot_web_record_fixture()
        canonical='canonical ordinary frontend'
        original_write=mcp_tls._write_private_relay_frontend_file
        original_read=Path.read_bytes
        original_resolve=Path.resolve
        config=Path('/etc/drlink/config.json')
        db=Path('/var/lib/drlink/drlink.db')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'frontend.conf'
            journal=Path(tmp)/'journal.json'
            path.write_bytes(record['candidate'])
            disk={**record,'previous':base64.b64encode(record['previous']).decode(),
                  'candidate':base64.b64encode(record['candidate']).decode()}
            original_write(journal,json.dumps(disk).encode())
            def read(p):
                return b'canonical cfg' if p==config else original_read(p)
            def resolve(p,*args,**kwargs):
                return db if p==db else original_resolve(p,*args,**kwargs)
            with mock.patch.object(mcp_tls.NativeSystemdFrontendIdentity,'CONFIG',path), \
                    mock.patch.object(mcp_tls,'_installed_frontend_prestart_identity',return_value=('fixture',)), \
                    mock.patch('frp_control_locks.acquire_maintenance_locks',return_value=nullcontext()), \
                    mock.patch.object(mcp_tls,'_private_relay_frontend_journal_path',return_value=journal), \
                    mock.patch.object(mcp_tls,'_read_web_resource_record',return_value=resources), \
                    mock.patch.object(mcp_tls,'_read_web_resource_inventory',return_value={resources['transaction_id']:resources}), \
                    mock.patch.object(mcp_tls,'_installed_reboot_resources_absent',return_value=True), \
                    mock.patch.object(Path,'read_bytes',autospec=True,side_effect=read), \
                    mock.patch.object(Path,'resolve',autospec=True,side_effect=resolve), \
                    mock.patch('frp_server_config.load_config',return_value={
                        'registry_file':'/var/lib/drlink/runtime/client-inventory.json','deployment_mode':'single443'}), \
                    mock.patch('drlink_control_db.db_path',return_value=db), \
                    mock.patch('drlink_control_plane.ControlPlane') as plane, \
                    mock.patch.object(self.fe,'_recover_web_relay_leases_locked') as quarantine, \
                    mock.patch.object(mcp_tls,'_render_current_frontend_config',return_value=(canonical,443)), \
                    mock.patch.object(mcp_tls,'_validate_frontend_candidate'), \
                    mock.patch.object(mcp_tls,'_clear_private_relay_frontend_journal') as clear:
                def interrupt(p,raw):
                    if p==path:
                        self.assertTrue(quarantine.called)
                        self.assertEqual(mcp_tls._read_private_relay_frontend_journal(Path('/'))['resource_phase'],'RETIRING')
                        raise SystemExit(137)
                    return original_write(p,raw)
                with mock.patch.object(mcp_tls,'_write_private_relay_frontend_file',side_effect=interrupt):
                    with self.assertRaises(SystemExit):
                        mcp_tls.prepare_installed_reboot_web_frontend()
                self.assertEqual(path.read_bytes(),record['candidate'])
                self.assertEqual(mcp_tls._read_private_relay_frontend_journal(Path('/'))['resource_record'],resources)
                self.assertEqual(mcp_tls.prepare_installed_reboot_web_frontend()['state'],'PREPARED_RETIREMENT')
                self.assertEqual(path.read_bytes(),canonical.encode())
                self.assertEqual(mcp_tls.prepare_installed_reboot_web_frontend()['activation'],'NOT_ACTIVE')
                self.assertEqual(quarantine.call_count,3)
                self.assertEqual(plane.return_value.close.call_count,3)
                clear.assert_not_called()
                self.assertTrue(journal.exists())

    def test_prestart_recovers_unpublished_successor_without_adopting_old_inodes(self):
        import base64
        import hashlib
        from contextlib import nullcontext,ExitStack
        from copy import deepcopy
        record,resources=self._reboot_web_record_fixture()
        fe=self.fe
        directory=Path(resources["directory"])
        resources["socket_generation"]=resources["transaction_id"]
        resources["sockets"]={fe.native_ingress_socket_path(directory,{"publication_id":"pub"},
            socket_generation=resources["transaction_id"]):[1,5]}
        record["current_web_review"]["socket_generation"]=resources["transaction_id"]
        record["candidate"]=(mcp_tls._PRIVATE_WEB_FRONTEND_MARKER+
            mcp_tls._web_frontend_review_digest(record["current_web_review"]).encode()+b"\n"+record["previous"])
        resources["candidate_sha256"]=record["candidate_sha256"]=hashlib.sha256(record["candidate"]).hexdigest()
        resources.pop("digest")
        resources["digest"]=fe._web_ingress_digest(resources)
        record["resource_phase"]="ACTIVE"
        successor=deepcopy(resources)
        successor.update(transaction_id="b"*32,socket_generation="b"*32,
            prior_sha256=resources["candidate_sha256"],candidate_sha256="f"*64,
            material_dir="/run/drlink/allocator/shared-web-"+"b"*32,material_identity=[1,8],
            sockets={fe.native_ingress_socket_path(directory,{"publication_id":"pub"},
                socket_generation="b"*32):[1,9]})
        successor.pop("digest")
        successor["digest"]=fe._web_ingress_digest(successor)
        pair={resources["transaction_id"]:resources,successor["transaction_id"]:successor}
        config=Path("/etc/drlink/config.json")
        db=Path("/var/lib/drlink/drlink.db")
        original_read=Path.read_bytes
        original_resolve=Path.resolve
        original_write=mcp_tls._write_private_relay_frontend_file
        for same_boot in (False,True):
            with self.subTest(same_boot=same_boot),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/"frontend.conf"
                journal=Path(tmp)/"journal.json"
                ledger=Path(tmp)/"ownership.json"
                path.write_bytes(record["candidate"])
                disk={**record,"previous":base64.b64encode(record["previous"]).decode(),
                    "candidate":base64.b64encode(record["candidate"]).decode()}
                original_write(journal,json.dumps(disk).encode())
                boot=resources["boot_id"] if same_boot else "22222222-2222-2222-2222-222222222222"
                with ExitStack() as stack:
                    stack.enter_context(mock.patch.object(mcp_tls.NativeSystemdFrontendIdentity,"CONFIG",path))
                    stack.enter_context(mock.patch.object(mcp_tls,"_installed_frontend_prestart_identity",return_value=("fixture",)))
                    stack.enter_context(mock.patch.object(mcp_tls,"_native_boot_id",return_value=boot))
                    stack.enter_context(mock.patch("frp_control_locks.acquire_maintenance_locks",return_value=nullcontext()))
                    stack.enter_context(mock.patch.object(mcp_tls,"_private_relay_frontend_journal_path",return_value=journal))
                    stack.enter_context(mock.patch.object(mcp_tls,"_web_resource_record_path",return_value=ledger))
                    reboot_absence=stack.enter_context(mock.patch.object(mcp_tls,"_installed_reboot_resources_absent",return_value=False))
                    absence=stack.enter_context(mock.patch.object(mcp_tls,"_web_resource_paths_absent",return_value=False))
                    remove=stack.enter_context(mock.patch.object(mcp_tls,"_remove_retired_web_resources"))
                    stack.enter_context(mock.patch.object(Path,"read_bytes",autospec=True,side_effect=lambda p:b"cfg" if p==config else original_read(p)))
                    stack.enter_context(mock.patch.object(Path,"resolve",autospec=True,side_effect=lambda p,*a,**kw:db if p==db else original_resolve(p,*a,**kw)))
                    stack.enter_context(mock.patch("frp_server_config.load_config",return_value={"registry_file":"/var/lib/drlink/runtime/client-inventory.json","deployment_mode":"single443"}))
                    stack.enter_context(mock.patch("drlink_control_db.db_path",return_value=db))
                    stack.enter_context(mock.patch("drlink_control_plane.ControlPlane"))
                    quarantine=stack.enter_context(mock.patch.object(fe,"_recover_web_relay_leases_locked"))
                    stack.enter_context(mock.patch.object(mcp_tls,"_render_current_frontend_config",return_value=("ordinary",443)))
                    stack.enter_context(mock.patch.object(mcp_tls,"_validate_frontend_candidate"))
                    mcp_tls._write_web_resource_inventory(Path("/"),pair)
                    with self.assertRaisesRegex(ValueError,"absence unconfirmed"):
                        mcp_tls.prepare_installed_reboot_web_frontend()
                    self.assertTrue(quarantine.called)
                    self.assertEqual(mcp_tls._read_web_resource_inventory(Path("/")),pair)
                    self.assertEqual(path.read_bytes(),record["candidate"])
                    self.assertEqual(mcp_tls._read_private_relay_frontend_journal(Path("/"))["resource_phase"],"ACTIVE")
                    reboot_absence.return_value=True
                    absence.return_value=True
                    def interrupt(p,raw):
                        if p==journal:
                            raise SystemExit(137)
                        return original_write(p,raw)
                    with mock.patch.object(mcp_tls,"_write_private_relay_frontend_file",side_effect=interrupt):
                        with self.assertRaises(SystemExit):
                            mcp_tls.prepare_installed_reboot_web_frontend()
                    self.assertEqual(mcp_tls._read_web_resource_inventory(Path("/")),{resources["transaction_id"]:resources})
                    self.assertEqual(path.read_bytes(),record["candidate"])
                    self.assertEqual(mcp_tls.prepare_installed_reboot_web_frontend()["state"],"PREPARED_RETIREMENT")
                    self.assertEqual(path.read_bytes(),b"ordinary")
                    self.assertEqual(mcp_tls._read_private_relay_frontend_journal(Path("/"))["resource_phase"],"RETIRING")
                    self.assertEqual(mcp_tls._read_web_resource_record(Path("/")),resources)
                    if same_boot:
                        self.assertEqual(remove.call_count,2)
                        self.assertTrue(all(call.args[1]==successor for call in remove.call_args_list))
                    else:
                        remove.assert_not_called()

    def test_frontend_service_entrypoint_only_recovers_retained_evidence(self):
        fe=self.fe
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'frontend.conf'
            journal=Path(tmp)/'journal.json'
            resources=Path(tmp)/'resources.json'
            path.write_bytes(b'ordinary frontend')
            with mock.patch.object(mcp_tls.NativeSystemdFrontendIdentity,'CONFIG',path), \
                    mock.patch.object(mcp_tls,'_private_relay_frontend_journal_path',return_value=journal), \
                    mock.patch.object(mcp_tls,'_web_resource_record_path',return_value=resources), \
                    mock.patch.object(mcp_tls,'_reconcile_ordinary_sni_prestart',
                        return_value={'state':'NO_JOURNAL','activation':'NOT_ACTIVE'}) as ordinary, \
                    mock.patch.object(mcp_tls,'prepare_installed_reboot_web_frontend',
                        return_value={'state':'PREPARED_RETIREMENT'}) as prepare:
                # No retained evidence: only the ordinary committed-SNI reconciliation runs
                # (its own authority files are covered by its dedicated tests, not /etc here).
                fe.main(['--recover-installed-web-before-start'])
                prepare.assert_not_called()
                ordinary.assert_called_once_with(Path('/'))
                journal.write_bytes(b'fixture')
                fe.main(['--recover-installed-web-before-start'])
                prepare.assert_called_once_with()
                journal.unlink()
                resources.symlink_to(Path(tmp)/'missing')
                fe.main(['--recover-installed-web-before-start'])
                self.assertEqual(prepare.call_count,2)
                resources.unlink()
                path.write_bytes(mcp_tls._PRIVATE_RELAY_FRONTEND_MARKER+b'a'*64+b'\n')
                fe.main(['--recover-installed-web-before-start'])
                self.assertEqual(prepare.call_count,3)
                self.assertEqual(ordinary.call_count,1)    # retained evidence never takes the ordinary path

    def test_same_boot_bound_journal_can_prepare_clean_config_without_reaping(self):
        record,resources=self._reboot_web_record_fixture()
        with mock.patch.object(mcp_tls,'_installed_reboot_resources_absent',return_value=False) as absence, \
                mock.patch.object(mcp_tls,'_remove_retired_web_resources') as remove:
            journal=mcp_tls._plan_installed_reboot_web_retirement(
                record['candidate'],b'ordinary frontend',record,resources)
            self.assertEqual(journal['resource_phase'],'RETIRING')
            self.assertEqual(journal['resource_record'],resources)
            absence.assert_not_called()
            remove.assert_not_called()

    def test_control_prestart_retains_exact_unpublished_stage_across_retry(self):
        import base64
        record,resources=self._reboot_web_record_fixture()
        prior=record['previous']
        target=b'canonical ordinary frontend'
        reviews=record['previous_reviews']
        for stage in (None,resources):
            journal=mcp_tls._plan_installed_control_prestart(prior,target,None,stage,reviews)
            self.assertEqual(journal['schema_version'],1)
            self.assertEqual(journal['previous_reviews'],reviews)
            self.assertEqual(journal['current_reviews'],[])
            parsed={**journal,'previous':base64.b64decode(journal['previous']),
                    'candidate':base64.b64decode(journal['candidate'])}
            retry=mcp_tls._plan_installed_control_prestart(target,target,parsed,stage,[])
            if stage is not None:
                self.assertEqual(retry,journal)
                self.assertTrue(mcp_tls._unapplied_web_journal_matches(parsed,stage))
                with self.assertRaisesRegex(ValueError,'unpublished stage journal changed'):
                    mcp_tls._plan_installed_control_prestart(target,b'foreign target',parsed,stage,[])
            else:
                self.assertEqual(retry['current_reviews'],[])
        with self.assertRaisesRegex(ValueError,'exact durable review'):
            mcp_tls._plan_installed_control_prestart(prior,target,None,None,[])
        with self.assertRaisesRegex(ValueError,'not proven unpublished'):
            mcp_tls._plan_installed_control_prestart(prior,target,None,
                dict(resources,prior_sha256='f'*64),reviews)
        with self.assertRaisesRegex(ValueError,'non-Web generation'):
            mcp_tls._plan_installed_control_prestart(record['candidate'],target,None,None,reviews)

    def test_frontend_prestart_refuses_wrong_process_and_live_master(self):
        cls=mcp_tls.NativeSystemdFrontendIdentity
        values={'Id':cls.UNIT,'ActiveState':'activating','SubState':'start-pre',
            'Type':'simple','MainPID':'0','ControlPID':'123','InvocationID':'a'*32,
            'ControlGroup':'/system.slice/'+cls.UNIT}
        def result():
            return mock.Mock(stdout='\n'.join(k+'='+v for k,v in values.items()))
        with mock.patch.object(mcp_tls.os,'geteuid',return_value=0), \
                mock.patch.object(mcp_tls.os,'getpid',return_value=123), \
                mock.patch('drlink_frpc_supervisor.process_start',return_value='456'), \
                mock.patch.object(cls,'_root_master',return_value=True), \
                mock.patch.object(cls,'_cgroup_matches',return_value=True), \
                mock.patch.object(cls,'_installed_files',return_value=(1,2)), \
                mock.patch.object(mcp_tls,'_native_boot_id',return_value='fixture-boot'), \
                mock.patch.object(mcp_tls.subprocess,'run',side_effect=lambda *a,**kw:result()):
            self.assertEqual(mcp_tls._installed_frontend_prestart_identity(),(123,'456','a'*32,'fixture-boot',(1,2)))
            for name,bad in (('MainPID','124'),('ControlPID','124'),('SubState','running'),
                             ('ActiveState','active'),('ControlGroup','/user.slice')):
                old=values[name]; values[name]=bad
                with self.subTest(name=name),self.assertRaisesRegex(ValueError,'canonical prestart'):
                    mcp_tls._installed_frontend_prestart_identity()
                values[name]=old

    def test_reboot_retiring_owner_never_adopts_prior_inode(self):
        record,resources=self._reboot_web_record_fixture()
        record['resource_phase']='RETIRING'
        with mock.patch.object(mcp_tls,'_installed_reboot_resources_absent',return_value=True), \
                mock.patch.object(mcp_tls,'_installed_control_transaction_owner') as service, \
                mock.patch.object(mcp_tls,'_installed_web_resource_owner') as live:
            mcp_tls._require_installed_web_transaction(self.generation,record,resources)
            live.assert_not_called()
            service.assert_called_once()
            record['resource_phase']='APPLYING'
            mcp_tls._require_installed_web_transaction(self.generation,record,resources)
            live.assert_called_once_with(Path('/'),resources,self.generation)

    def test_installed_web_transaction_binds_exact_journal_and_stage(self):
        peer,stage=self._installed_web_peer_fixture()
        owner=self.generation
        stage.record_digest='e'*64
        resources={'digest':stage.record_digest,'directory':str(peer.directory),
                   'worker_uid':peer.uid,'directory_identity':list(peer.identity)}
        record={'schema_version':3,'resource_record':resources,'resource_phase':'APPLYING'}
        guard=mcp_tls._require_installed_web_transaction
        with mock.patch.object(mcp_tls,'_installed_web_resource_owner') as authority:
            guard(owner,resources=resources,stage=stage)
            authority.assert_called_with(Path('/'),resources,owner)
            guard(owner,record,resources,stage=stage)
            with self.assertRaises(mcp_tls.McpTlsError):
                guard(owner,dict(record,schema_version=2),resources)
            with self.assertRaises(mcp_tls.McpTlsError):
                guard(owner,record,dict(resources,digest='f'*64))
            with self.assertRaises(mcp_tls.McpTlsError):
                guard(owner,record,None)
            guard(owner,dict(record,resource_phase='RETIRING'),None)
            stage.transferred=True
            with self.assertRaises(mcp_tls.McpTlsError):
                guard(owner,record,resources,stage=stage)
            stage.transferred=False
            stage.record_digest='f'*64
            with self.assertRaises(mcp_tls.McpTlsError):
                guard(owner,record,resources,stage=stage)

    def test_installed_web_proof_requires_exact_journal_target_and_owner(self):
        generation=self.generation
        peer,stage=self._installed_web_peer_fixture()
        resources={'digest':'e'*64,'transaction_id':'a'*32}
        web={'plan_digest':peer.plan_digest}
        record=dict(schema_version=3,resource_record=resources,resource_phase='APPLYING',
            candidate=b'candidate',candidate_sha256=peer.digest,current_reviews=[],
            current_web_review=web,retired_web_reviews=[])
        expected={'web_review':web,'config_sha256':peer.digest}
        generation.verified_web_peer=peer
        with mock.patch.object(generation,'_master_current',return_value=True), \
                mock.patch.object(mcp_tls,'_read_private_relay_frontend_journal',return_value=record), \
                mock.patch.object(mcp_tls,'_read_web_resource_record',return_value=resources), \
                mock.patch.object(mcp_tls,'_require_installed_web_transaction') as guard, \
                mock.patch.object(mcp_tls,'_expected_relay_generation',return_value=expected), \
                mock.patch.object(mcp_tls.NativeRelayFrontendGeneration,'verify_exact',return_value=True) as verify:
            self.assertTrue(generation.verify_exact(expected))
            guard.assert_called_with(generation,record=record,resources=resources)
            self.assertEqual(guard.call_count,2)
            verify.assert_called_once_with(expected)
            self.assertFalse(generation.verify_exact(dict(expected,config_sha256='f'*64)))
            verify.assert_called_once_with(expected)
            generation.verified_web_peer=peer
            stage.record_digest='f'*64
            stage.assert_record_current.side_effect=ValueError('record changed')
            self.assertFalse(generation.verify_exact(expected))
            self.assertIsNone(generation.verified_web_peer)

    def test_installed_web_proof_invalidates_receipt_if_journal_changes_during_probe(self):
        generation=self.generation
        generation.verified_generation=('a'*64,frozenset({(1,'2')}))
        generation.verified_web_review={}
        generation.verified_web_peer=mock.Mock()
        expected={'web_review':{}}
        with mock.patch.object(generation,'_web_generation_owned',side_effect=[True,False]) as owned, \
                mock.patch.object(mcp_tls.NativeRelayFrontendGeneration,'verify_exact',return_value=True):
            self.assertFalse(generation.verify_exact(expected))
            self.assertEqual(owned.call_count,2)
        self.assertIsNone(generation.verified_generation)
        self.assertIsNone(generation.verified_web_peer)

    def test_installed_retirement_proof_refuses_unbound_or_wrong_target(self):
        generation=self.generation
        expected={'retired_web_reviews':[{'plan_digest':'a'*64}]}
        with mock.patch('frp_server_config.load_config',return_value={}), \
                mock.patch.object(mcp_tls,'_read_private_relay_frontend_journal',
                                  return_value=None), \
                mock.patch.object(mcp_tls.socket,'create_connection') as connect:
            self.assertFalse(mcp_tls._retired_web_routes_absent(generation,expected,{},443))
            connect.assert_not_called()
        record={'schema_version':3,'resource_phase':'APPLYING'}
        with mock.patch('frp_server_config.load_config',return_value={}), \
                mock.patch.object(mcp_tls,'_read_private_relay_frontend_journal',return_value=record), \
                mock.patch.object(mcp_tls.socket,'create_connection') as connect:
            self.assertFalse(mcp_tls._retired_web_routes_absent(generation,expected,{},443))
            connect.assert_not_called()

    def test_installed_control_transaction_refuses_web_and_lost_owner(self):
        generation=self.generation
        guard=mcp_tls._require_installed_control_only
        with mock.patch.object(generation,'_master_current',return_value=True):
            guard(generation,{'schema_version':1})
            for record,resources in (({'schema_version':2},None),
                                     ({'schema_version':3},None),(None,{})):
                with self.subTest(record=record,resources=resources), self.assertRaises(mcp_tls.McpTlsError):
                    guard(generation,record,resources)
        with mock.patch.object(generation,'_master_current',return_value=False):
            with self.assertRaises(mcp_tls.McpTlsError):
                guard(generation)

    def test_unqualified_installed_generation_does_not_capture_systemd_owner(self):
        with mock.patch.object(mcp_tls,'NativeSystemdFrontendIdentity') as owner:
            with self.assertRaises(ValueError):
                mcp_tls.NativeInstalledRelayFrontendGeneration(verify_routes=lambda _:True)
            owner.assert_not_called()

    def test_close_clears_proof_and_closes_owned_pidfd_once(self):
        self.generation.verified_generation=('hash',frozenset())
        self.generation.close()
        self.assertIsNone(self.generation.pidfd)
        self.assertIsNone(self.generation.verified_generation)
        self.generation.owner.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
