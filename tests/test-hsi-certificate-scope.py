#!/usr/bin/env python3
"""HSI-7 scoped certificate validation; no issuance, install or reload."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import drlink_mcp_tls as tls


def key_bytes(key):
    return key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def issue(key, cn, issuer_key, issuer_name, *, names=(), ca=False, expired=False):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (x509.CertificateBuilder().subject_name(subject)
        .issuer_name(issuer_name or subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=10))
        .not_valid_after(now+timedelta(days=-1 if expired else 90))
        .add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True))
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [x509.DNSName(n) for n in names]),critical=False)
    if not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage(
            [ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
    return builder.sign(issuer_key or key,hashes.SHA256())


class ScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.ca = issue(cls.ca_key,"Fixture CA",None,None,ca=True)
        cls.leaf_key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.other_ca = issue(cls.other_key,"Other CA",None,None,ca=True)

    def material(self,names=(),cn="portal.example.com",expired=False):
        return pem(issue(self.leaf_key,cn,self.ca_key,self.ca.subject,
                         names=names,expired=expired)), key_bytes(self.leaf_key), pem(self.ca)

    def validate(self, host, material=None):
        cert,key,chain = material or self.material(("*.example.com",))
        return tls.validate_remote_service_certificate(cert,key,hostname=host,chain_pem=chain)

    def test_exact_and_single_label_wildcard(self):
        meta = self.validate("portal.example.com")
        self.assertEqual(meta["hostname"],"portal.example.com")
        self.assertEqual(meta["purpose"],"remote-service")
        self.assertEqual(meta["browser_trust"],"NOT_TESTED")
        self.assertIn(b"BEGIN CERTIFICATE",meta["fullchain_pem"])
        self.validate("portal.example.com",self.material(("portal.example.com",)))
        for name in ("example.com","a.b.example.com","other.net"):
            with self.subTest(name=name), self.assertRaises(tls.McpTlsError):
                self.validate(name)

    def test_no_cn_fallback_or_malformed_wildcard(self):
        for names in ((),("p*.example.com",),("*.*.example.com",),("other.example.com",)):
            with self.subTest(names=names), self.assertRaises(tls.McpTlsError):
                self.validate("portal.example.com",self.material(names))

    def test_management_scope_does_not_accept_wildcards(self):
        cert,key,chain = self.material(("*.example.com",),cn="unrelated.example.com")
        with self.assertRaises(tls.McpTlsError):
            tls.validate_cert_key_pair(cert,key,hostname="portal.example.com",chain_pem=chain)

    def test_invalid_key_expiry_and_wrong_chain(self):
        cert,key,chain = self.material(("portal.example.com",))
        for material in ((cert,key_bytes(self.other_key),chain),
                         self.material(("portal.example.com",),expired=True),
                         (cert,key,pem(self.other_ca)),
                         (cert,key,b"garbage"+chain),
                         (cert,key,None),
                         (pem(issue(self.leaf_key,"portal.example.com",None,None,
                                    names=("portal.example.com",),ca=True)),key,None)):
            with self.subTest(), self.assertRaises(tls.McpTlsError):
                self.validate("portal.example.com",material)


if __name__ == "__main__":
    unittest.main()
