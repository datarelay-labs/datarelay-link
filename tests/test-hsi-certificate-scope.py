#!/usr/bin/env python3
"""HSI-7 scoped certificate validation; no issuance, install or reload."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import os
import tempfile
import json
import io
from contextlib import redirect_stdout
import unittest
from unittest.mock import patch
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


    def test_atomic_staging_rotation_and_public_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert, key, chain = self.material(("*.example.com", "api.other.net"))
            cert_path, key_path, chain_path = (root / n for n in ("cert.pem", "key.pem", "chain.pem"))
            for path, data in zip((cert_path,key_path,chain_path),(cert,key,chain)):
                path.write_bytes(data)
                path.chmod(0o600)
            def stage():
                return tls.stage_remote_service_certificate(root, cert_path=cert_path,
                    key_path=key_path, chain_path=chain_path)
            first=stage()
            self.assertEqual(first["state"], "STAGED")
            self.assertEqual(first["activation"], "NOT_ACTIVE")
            self.assertEqual(first["sans"], ["*.example.com", "api.other.net"])
            store=root/"var/lib/drlink/tls/remote-service"
            records=list(store.glob("*.json"))
            self.assertEqual(len(records),1)
            self.assertEqual(records[0].stat().st_mode & 0o777,0o600)
            self.assertEqual(store.stat().st_mode & 0o777,0o700)
            original=records[0].read_bytes()
            self.assertEqual(stage()["fingerprint_sha256"],first["fingerprint_sha256"])
            self.assertEqual(records[0].read_bytes(),original)
            cert_path.write_bytes(self.material(("*.example.com","api.other.net"))[0])
            with patch.object(tls,"durable_replace",side_effect=OSError("fixture failure")):
                with self.assertRaises(tls.McpTlsError):
                    stage()
            self.assertEqual(records[0].read_bytes(),original)
            rotated=stage()
            self.assertNotEqual(rotated["fingerprint_sha256"],first["fingerprint_sha256"])
            self.assertEqual(len(list(store.glob("*.json"))),1)
            status=tls.remote_service_certificate_status(root)
            self.assertEqual(status,[rotated])
            self.assertNotIn("PRIVATE KEY",json.dumps(status))
            self.assertFalse(tls.active_dir(root).exists())
            key_path.chmod(0o644)
            with self.assertRaises(tls.McpTlsError):
                stage()
            self.assertEqual(tls.remote_service_certificate_status(root),status)

    def test_ambiguous_scope_rejected_and_invalid_record_not_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            cert_path,key_path,chain_path=(root/n for n in ("cert.pem","key.pem","chain.pem"))
            def stage(names):
                for path,data in zip((cert_path,key_path,chain_path),self.material(names)):
                    path.write_bytes(data)
                    path.chmod(0o600)
                return tls.stage_remote_service_certificate(root,cert_path=cert_path,
                    key_path=key_path,chain_path=chain_path)
            stage(("*.example.com",))
            with self.assertRaises(tls.McpTlsError):
                stage(("*.example.com","portal.example.net"))
            store=root/"var/lib/drlink/tls/remote-service"
            record=next(store.glob("*.json"))
            record.write_text('{"invalid":true}')
            status=tls.remote_service_certificate_status(root)
            self.assertEqual(status[0]["state"],"INVALID")
            self.assertEqual(status[0]["activation"],"NOT_ACTIVE")



    def test_exact_certificate_precedes_wildcard_and_preflight_is_not_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            cfg=root/"etc/drlink/config.json"
            cfg.write_text('{"role":"server","publication_domain":"example.com","deployment_mode":"direct"}')
            cert_path,key_path,chain_path=(root/n for n in ("cert.pem","key.pem","chain.pem"))
            def stage(names):
                for path,data in zip((cert_path,key_path,chain_path),self.material(names)):
                    path.write_bytes(data)
                    path.chmod(0o600)
                return tls.stage_remote_service_certificate(root,cert_path=cert_path,
                    key_path=key_path,chain_path=chain_path)
            missing=tls.remote_service_certificate_preflight(root)
            self.assertEqual(missing["wildcard_coverage"],"MISSING")
            wild=stage(("*.example.com",))
            exact=stage(("portal.example.com",))
            self.assertEqual(tls.select_remote_service_certificate(root,"portal.example.com")["scope_id"],exact["scope_id"])
            self.assertEqual(tls.select_remote_service_certificate(root,"api.example.com")["scope_id"],wild["scope_id"])
            self.assertIsNone(tls.select_remote_service_certificate(root,"nested.api.example.com"))
            result=tls.remote_service_certificate_preflight(root)
            self.assertEqual(result["wildcard_coverage"],"STAGED")
            self.assertEqual(result["wildcard_scope_id"],wild["scope_id"])
            self.assertEqual(result["state"],"NOT_READY")
            self.assertEqual(result["ingress"],"NOT_QUALIFIED")
            self.assertEqual(result["browser_trust"],"NOT_TESTED")
            self.assertEqual(result["deployment_mode"],"direct")
            self.assertNotIn("PRIVATE KEY",json.dumps(result))
            # Corrupt selected scope cannot silently fall back to a wildcard.
            store=root/"var/lib/drlink/tls/remote-service"
            (store/(exact["scope_id"]+".json")).write_text('{"invalid":true}')
            with self.assertRaises(tls.McpTlsError):
                tls.select_remote_service_certificate(root,"portal.example.com")
            self.assertEqual(tls.remote_service_certificate_preflight(root)["wildcard_coverage"],"INVALID")
            cfg.write_text('{"role":"server"}')
            self.assertEqual(tls.remote_service_certificate_preflight(root)["publication_domain"],"NOT_CONFIGURED")

    def test_public_dispatch_and_read_only_status(self):
        from drlink_control_cli import dispatch, _public_command_is_read_only
        from drlink_control_plane import ControlPlane
        import frp_ctl_grammar as grammar
        from frp_state_paths import REMOTE_SERVICE_TLS_TREE
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text('{"role":"server"}')
            cert_path,key_path,chain_path=(root/n for n in ("cert.pem","key.pem","chain.pem"))
            for path,data in zip((cert_path,key_path,chain_path),self.material(("*.example.com",))):
                path.write_bytes(data)
                path.chmod(0o600)
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    cmd=["system","certificate","remote-service","import",str(cert_path),str(key_path),str(chain_path)]
                    self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
                    self.assertNotEqual(grammar.match(cmd,"agent")["status"],"ok")
                    output=io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(dispatch(cmd,plane=plane),0)
                    self.assertIn("NOT ACTIVE",output.getvalue())
                    self.assertNotIn("PRIVATE KEY",output.getvalue())
                    status_cmd=["system","certificate","remote-service","status"]
                    self.assertTrue(_public_command_is_read_only(status_cmd))
                    output=io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(dispatch(status_cmd,plane=plane),0)
                    view=json.loads(output.getvalue())["certificates"]
                    self.assertEqual(view[0]["state"],"STAGED")
                    self.assertNotIn("PRIVATE KEY",output.getvalue())
                    preflight_cmd=["system","certificate","remote-service","preflight"]
                    self.assertTrue(_public_command_is_read_only(preflight_cmd))
                    output=io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(dispatch(preflight_cmd,plane=plane),1)
                    self.assertEqual(json.loads(output.getvalue())["state"],"NOT_READY")
                    self.assertNotIn("PRIVATE KEY",output.getvalue())
                    self.assertFalse(tls.active_dir(root).exists())
                    self.assertEqual(REMOTE_SERVICE_TLS_TREE.support_bundle_policy,"exclude")
                    self.assertEqual(REMOTE_SERVICE_TLS_TREE.sensitivity,"secret")
                    audit=plane.conn.execute("SELECT entity_type,impact_summary FROM audit_events WHERE action='remote_service_certificate_staged'").fetchone()
                    self.assertEqual(audit[0],"remote_service_tls")
                    self.assertNotIn("PRIVATE KEY",audit[1])
                finally:
                    plane.close()


if __name__ == "__main__":
    unittest.main()
