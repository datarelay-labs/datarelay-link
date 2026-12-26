#!/usr/bin/env python3
"""The remaining days of the public MCP certificate come from the certificate, so it is renewed in time."""
from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
import drlink_mcp_tls as tls  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

HOST = "mcp.example.test"


class CertificateAge(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="drlink-age-")
        self.addCleanup(shutil.rmtree, self.root, True)

    def install(self, left: int, *, stored: int) -> None:
        """A certificate of 90 days with ``left`` days to go and ``stored`` recorded when it was issued."""
        now = dt.datetime.now(dt.timezone.utc)
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
        end = now + dt.timedelta(days=left, hours=1)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(end - dt.timedelta(days=90)).not_valid_after(end)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), False).sign(key, hashes.SHA256()))
        pem = cert.public_bytes(serialization.Encoding.PEM)
        tls._stage_material(self.root, pem, key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            {**tls.parse_cert_meta(pem), "mode": tls.MODE_AUTO_ACME, "hostname": HOST})
        tls._activate_staged(self.root)
        meta = tls.active_dir(self.root) / "meta.json"
        meta.write_text(json.dumps({**json.loads(meta.read_text()), "days_remaining": stored, "expired": False}))

    def renew(self) -> tuple[dict, bool]:
        state = {"mode": tls.MODE_AUTO_ACME, "hostname": HOST, "renewal_enabled": True, "days_remaining": 89}
        with mock.patch.object(tls, "load_state", lambda *a, **k: dict(state)), \
                mock.patch.object(tls, "issue_and_activate", return_value=dict(state)) as issue:
            return tls.renew_if_due(None, self.root, reload=False), issue.called

    def test_a_certificate_near_its_end_is_renewed(self):
        for left in (5, 30, -3):
            with self.subTest(left=left):
                self.install(left, stored=89)
                active = tls.read_active_material(self.root)
                self.assertEqual((active["days_remaining"], active["expired"]), (left, left < 0))
                self.assertEqual((active["mode"], active["hostname"]), (tls.MODE_AUTO_ACME, HOST))
                self.assertTrue(self.renew()[1])

    def test_a_fresh_certificate_is_left_alone(self):
        self.install(60, stored=1)
        result, issued = self.renew()
        self.assertEqual((result["reason"], issued), ("not_due", False))

    def test_the_days_are_not_stored(self):
        self.install(60, stored=1)
        stage = tls._stage_material(self.root, b"x", b"y", {"mode": "m", "hostname": HOST, "days_remaining": 3})
        self.assertEqual(json.loads((stage / "meta.json").read_text()), {"mode": "m", "hostname": HOST})


if __name__ == "__main__":
    unittest.main()
