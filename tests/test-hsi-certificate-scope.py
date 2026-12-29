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


def issue(key, cn, issuer_key, issuer_name, *, names=(), ca=False, expired=False, signs=None):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (x509.CertificateBuilder().subject_name(subject)
        .issuer_name(issuer_name or subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=10))
        .not_valid_after(now+timedelta(days=-1 if expired else 90))
        .add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True))
    if signs is not None:
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,
            key_agreement=False,key_cert_sign=signs,crl_sign=False,encipher_only=False,decipher_only=False),critical=True)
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


    def test_acme_cli_scope_confirmation(self):
        from drlink_control_cli import dispatch
        import frp_ctl_grammar as grammar
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text('{"role":"server"}')
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    for op,args in (("issue",["portal.example.com"]),("renew",["portal.example.com","a"*64]),
                                    ("issue",["portal.example.com","auto-renew"]),
                                    ("renew",["portal.example.com","a"*64,"auto-renew"])):
                        cmd=["system","certificate","remote-service",op,*args]
                        self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
                        self.assertEqual(grammar.match(cmd,"client")["status"],"role")
                        review={"hostname":"portal.example.com"}
                        with patch.object(tls,"review_remote_service_acme",return_value=review) as checked, \
                                patch.object(tls,"issue_reviewed_remote_service_acme",return_value={"activation":"NOT_ACTIVE"}) as issue:
                            with patch("sys.stdin",io.StringIO("n\n")),redirect_stdout(io.StringIO()):
                                self.assertEqual(dispatch(cmd,plane=plane),1)
                            issue.assert_not_called()
                            with patch("sys.stdin",io.StringIO("y\n")),redirect_stdout(io.StringIO()):
                                self.assertEqual(dispatch(cmd,plane=plane),0)
                            issue.assert_called_once_with(plane,review)
                            self.assertEqual(checked.call_args.kwargs["auto_renew"],args[-1]=="auto-renew")
                finally:
                    plane.close()

    def test_acme_renderer_preserves_existing_mcp_challenge_hostname(self):
        import frp_frontend as frontend
        rendered=frontend.render_nginx_conf(public_host="control.example.com",frontend_port=443,
            allocator_listen_port=6099,control_listen_port=7000,ca_cert="/etc/drlink/pki/ca.crt",
            server_cert="/etc/drlink/pki/server.crt",server_key="/etc/drlink/pki/server.key",
            mcp_tls_hostname="mcp.example.com",mcp_tls_cert="/fixture/cert.pem",
            mcp_tls_key="/fixture/key.pem",acme_webroot="/fixture/www",
            acme_http_hostname="portal.example.com",acme_http_preserve_hostname="mcp.example.com")
        self.assertIn("server_name portal.example.com mcp.example.com;",rendered)
        self.assertIn("server_name mcp.example.com;",rendered)
        self.assertIn("location ^~ /.well-known/acme-challenge/",rendered)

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

    def test_certificate_commit_does_not_claim_success_after_directory_sync_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            host="portal.example.com"
            first=tls._stage_remote_service_material(root,*self.material((host,)))
            material=self.material((host,))
            path=tls._remote_service_store(root)/(first["scope_id"]+".json")
            def replace_without_sync(src,dst):
                os.replace(src,dst)
                return False
            with patch.object(tls,"durable_replace",side_effect=replace_without_sync):
                with self.assertRaisesRegex(tls.McpTlsError,"durability unconfirmed"):
                    tls._stage_remote_service_material(root,*material)
            observed=tls.remote_service_certificate_status(root)[0]
            self.assertNotEqual(observed["revision"],first["revision"])
            before=path.read_bytes()
            actual_sync=tls.fsync_dir
            with patch.object(tls,"fsync_dir",side_effect=lambda directory: False if Path(directory)==path.parent else actual_sync(directory)):
                with self.assertRaisesRegex(tls.McpTlsError,"durability unconfirmed"):
                    tls._stage_remote_service_material(root,*material)
            self.assertTrue(path.read_bytes()==before)
            self.assertEqual(tls._stage_remote_service_material(root,*material),observed)
            self.assertTrue(path.read_bytes()==before)

    def test_withdrawal_cli_requires_confirmation_and_server_role(self):
        from drlink_control_cli import dispatch
        from drlink_control_plane import ControlPlane
        import frp_ctl_grammar as grammar
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text('{"role":"server"}')
            cert_path,key_path,chain_path=(root/n for n in ("cert.pem","key.pem","chain.pem"))
            for path,data in zip((cert_path,key_path,chain_path),self.material(("portal.example.com",))):
                path.write_bytes(data)
                path.chmod(0o600)
            first=tls.stage_remote_service_certificate(root,cert_path=cert_path,key_path=key_path,
                                                       chain_path=chain_path)
            cmd=["system","certificate","remote-service","revoke",first["scope_id"],first["revision"]]
            self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
            self.assertEqual(grammar.match(cmd,"client")["status"],"role")
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    with patch("sys.stdin",io.StringIO("n\n")),redirect_stdout(io.StringIO()):
                        self.assertEqual(dispatch(cmd,plane=plane),1)
                    self.assertEqual(tls.remote_service_certificate_status(root),[first])
                    with patch("sys.stdin",io.StringIO("y\n")),redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(dispatch(cmd,plane=plane),0)
                    self.assertNotIn("PRIVATE KEY",output.getvalue())
                    self.assertEqual(tls.remote_service_certificate_status(root)[0]["state"],"REVOKED")
                finally:
                    plane.close()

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

    def test_a_damaged_record_does_not_keep_other_certificates_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            first=tls._stage_remote_service_material(root,*self.material(("portal.example.com",)))
            store=tls._remote_service_store(root)
            record=store/(first["scope_id"]+".json")
            record.write_text('{"invalid":true}')
            other=tls._stage_remote_service_material(root,*self.material(("other.example.net",)))
            self.assertEqual(other["state"],"STAGED")
            # The same names replace the damaged record, which stays for whoever looks into it.
            again=tls._stage_remote_service_material(root,*self.material(("portal.example.com",)))
            self.assertEqual((again["scope_id"],again["state"]),(first["scope_id"],"STAGED"))
            self.assertEqual(record.with_suffix(".damaged").read_text(),'{"invalid":true}')
            self.assertEqual({r["state"] for r in tls.remote_service_certificate_status(root)},{"STAGED"})

    def test_a_certificate_with_other_names_replaces_the_stored_one_after_a_question(self):
        from drlink_control_cli import dispatch
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text('{"role":"server"}')
            files=[root/n for n in ("cert.pem","key.pem","chain.pem")]
            def write(names):
                for path,data in zip(files,self.material(names)):
                    path.write_bytes(data)
                    path.chmod(0o600)
            def stored():
                return [r["sans"] for r in tls.remote_service_certificate_status(root)]
            write(("a.example.com","old.example.com"))
            cmd=["system","certificate","remote-service","import",*map(str,files)]
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    def run(answer):
                        with patch("sys.stdin",io.StringIO(answer)),redirect_stdout(io.StringIO()) as output:
                            return dispatch(cmd,plane=plane),output.getvalue()
                    self.assertEqual(run("")[0],0)
                    write(("a.example.com","new.example.com"))
                    code,text=run("n\n")
                    self.assertEqual(code,1)
                    self.assertIn("already covers: a.example.com",text)
                    self.assertIn("No certificate afterwards: old.example.com",text)
                    self.assertEqual(stored(),[["a.example.com","old.example.com"]])
                    self.assertEqual(run("y\n")[0],0)
                    self.assertEqual(stored(),[["a.example.com","new.example.com"]])
                finally:
                    plane.close()

    def test_an_interrupted_replacement_is_finished_by_the_same_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            tls._stage_remote_service_material(root,*self.material(("a.example.com","old.example.com")))
            new=self.material(("a.example.com","new.example.com"))
            with patch.object(tls,"_remove_replaced_certificates",side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    tls._stage_remote_service_material(root,*new,replace=True)
            self.assertEqual(len(tls.remote_service_certificate_status(root)),2)
            tls._stage_remote_service_material(root,*new,replace=True)
            self.assertEqual([r["sans"] for r in tls.remote_service_certificate_status(root)],
                             [["a.example.com","new.example.com"]])


    def test_a_wildcard_never_stands_in_for_the_name_s_own_certificate(self):
        wild = {"scope_id": "w", "state": "STAGED", "sans": ["*.example.com"], "days_remaining": 60}
        own = {"scope_id": "o", "state": "STAGED", "sans": ["www.example.com"], "days_remaining": 5}
        select = tls._select_remote_service_certificate_from_records
        self.assertEqual(select("www.example.com", [wild, own])["scope_id"], "o")
        self.assertEqual(select("app.example.com", [wild, own])["scope_id"], "w")
        for state, failure in (("REVOKED", "CERT_REVOKED"), ("EXPIRED", "CERT_EXPIRED"), ("INVALID", "INVALID_CERT")):
            records = [wild, {**own, "state": state}]
            with self.assertRaises(tls.McpTlsError) as caught:
                select("www.example.com", records)
            self.assertEqual(caught.exception.failure_class, failure)
            self.assertEqual(select("app.example.com", records)["scope_id"], "w", "other names go on")
            self.assertEqual(tls.remote_service_certificate_names(records), ({"w": ["*.example.com"]}, ["www.example.com"]))
        # A record that cannot even tell its names might be the exact one.
        with self.assertRaises(tls.McpTlsError):
            select("app.example.com", [wild, {"scope_id": "?", "state": "INVALID"}])
        self.assertEqual(select("www.example.com", [own, {"scope_id": "?", "state": "INVALID"}])["scope_id"], "o")

    def test_the_wildcard_that_lasts_longest_serves(self):
        old, new = ({"scope_id": s, "state": "STAGED", "sans": ["*.example.com"], "days_remaining": d}
                    for s, d in (("old", 9), ("new", 80)))
        select = tls._select_remote_service_certificate_from_records
        self.assertEqual(select("a.example.com", [new, old])["scope_id"], "new")
        self.assertEqual(select("a.example.com", [{**new, "state": "REVOKED"}, old])["scope_id"], "old")
        with self.assertRaises(tls.McpTlsError):
            select("a.example.com", [{**new, "state": "REVOKED"}, {**old, "state": "EXPIRED"}])
        self.assertIsNone(select("example.com", [new]))
        self.assertIsNone(select("a.b.example.com", [new]))

    def test_origin_trust_import_accepts_only_a_named_ca(self):
        from drlink_control_cli import dispatch
        from drlink_control_plane import ControlPlane
        import frp_ctl_grammar as grammar
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text('{"role":"server"}')
            ca_path=root/"origin-ca.pem"
            ca_path.write_bytes(pem(self.ca))
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    cmd=["system","certificate","remote-service","import-origin-trust","private-origin",str(ca_path)]
                    self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
                    self.assertEqual(grammar.match(cmd,"client")["status"],"role")
                    output=io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(dispatch(cmd,plane=plane),0)
                    first=tls.remote_service_origin_trust_status(root)[0]
                    self.assertEqual(first["reference"],"private-origin")
                    self.assertEqual(first["state"],"STAGED")
                    self.assertEqual(first["activation"],"NOT_ACTIVE")
                    self.assertEqual(first["ca_count"],1)
                    self.assertNotIn("BEGIN CERTIFICATE",output.getvalue())
                    _,view=tls._read_reviewed_origin_trust(root,"private-origin",expected_sha256=first["sha256"])
                    self.assertEqual(first,view)
                    self.assertEqual(tls.stage_remote_service_origin_trust(root,reference="private-origin",ca_path=ca_path),first)
                    refused=root/"refused.pem"
                    for name,data in (("text",b"not a certificate"),
                                      ("server certificate",self.material(("portal.example.com",))[0]),
                                      ("CA that may not sign certificates",
                                       pem(issue(self.other_key,"No signing",None,None,ca=True,signs=False)))):
                        with self.subTest(refused=name):
                            refused.write_bytes(data)
                            with self.assertRaises(tls.McpTlsError) as error:
                                tls.stage_remote_service_origin_trust(root,reference="other",ca_path=refused)
                            if name!="text":
                                self.assertEqual(error.exception.failure_class,"INVALID_TRUST_CA")
                    self.assertEqual(len(tls.remote_service_origin_trust_status(root)),1)
                finally:
                    plane.close()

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
                    self.assertEqual(grammar.match(cmd,"client")["status"],"role")
                    output=io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(dispatch(cmd,plane=plane),0)
                    # Import only stores the certificate and asks for a sync; it must not claim it is in use.
                    self.assertIn("Stored. Web publishing sync requested; check status to confirm activation.",output.getvalue())
                    self.assertNotIn("from now on",output.getvalue())
                    self.assertIn('"activation": "NOT_ACTIVE"',output.getvalue())
                    self.assertNotIn("PRIVATE KEY",output.getvalue())
                    status_cmd=["system","certificate","remote-service","status"]
                    self.assertTrue(_public_command_is_read_only(status_cmd))
                    output=io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(dispatch(status_cmd,plane=plane),0)
                    view=json.loads(output.getvalue())["certificates"]
                    self.assertEqual(view[0]["state"],"STAGED")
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
