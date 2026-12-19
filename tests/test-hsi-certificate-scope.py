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


    def test_native_http01_exact_vhost_and_generation_proof(self):
        import hashlib
        import frp_frontend as frontend
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'etc/drlink').mkdir(parents=True)
            host='portal.example.com'
            block=frontend.native_web_acme_http_block(root,host)
            self.assertIn('listen 0.0.0.0:80;',block)
            self.assertIn('root '+str(tls.native_web_acme_root(root,host))+';',block)
            self.assertNotIn('proxy_pass',block)
            self.assertNotIn('ssl_certificate',block)
            self.assertNotEqual(tls.native_web_acme_root(root,host),tls.native_web_acme_root(root,'other.example.com'))
            conf=root/'etc/drlink/frontend.conf'
            boot=tls._native_boot_id()
            plan={'digest':'a'*64,'server_epoch':'epoch','topology':{'public_http':True}}
            route={'id':'p','state':'REVIEWED_INTENT','selector_digest':'b'*64,'certificate':{'scope_id':'c'*64}}
            web={'public_http':True,'plan_digest':plan['digest'],'server_epoch':'epoch',
                 'routes':[dict(hostname=host,publication_id=route['id'],tls_mode='server',
                                certificate=route['certificate'],selector_digest=route['selector_digest'])]}
            resource={'boot_id':boot,'digest':'d'*64,'transaction_id':'e'*32}
            journal={'schema_version':3,'resource_phase':'ACTIVE','current_web_review':web,'resource_record':resource}
            def candidate(text):
                raw=('http {'+text+'}').encode()
                conf.write_bytes(raw)
                journal.update(candidate=raw,candidate_sha256=hashlib.sha256(raw).hexdigest())
            candidate(block)
            with patch.object(tls,'_read_private_relay_frontend_journal',return_value=journal), \
                    patch.object(tls,'_read_web_resource_inventory',return_value={resource['transaction_id']:resource}):
                proof=tls._review_native_http01_frontend(root,host,plan,route)
                self.assertEqual(proof['frontend_sha256'],journal['candidate_sha256'])
                self.assertEqual(proof['resource_digest'],resource['digest'])
                for bad in ('',block+block,block.replace('return 404;','proxy_pass http://127.0.0.1:1234;'),
                            block.replace(str(tls.native_web_acme_root(root,host)),str(tls.acme_webroot(root)))):
                    candidate(bad)
                    with self.assertRaisesRegex(ValueError,'challenge-only route unavailable'):
                        tls._review_native_http01_frontend(root,host,plan,route)
                candidate(block)
                conf.write_text('# unowned frontend')
                with self.assertRaisesRegex(ValueError,'bytes changed'):
                    tls._review_native_http01_frontend(root,host,plan,route)
                candidate(block)
                resource['boot_id']='12345678-1234-1234-1234-123456789abc'
                with self.assertRaisesRegex(ValueError,'ownership changed'):
                    tls._review_native_http01_frontend(root,host,plan,route)

    def test_native_http01_nginx_exact_host_isolation(self):
        """Actual isolated native nginx, never the installed service or port 80."""
        import frp_frontend as frontend
        import http.client
        import shutil
        import socket
        import subprocess
        import time
        nginx=shutil.which('nginx') or ('/usr/sbin/nginx' if Path('/usr/sbin/nginx').is_file() else None)
        if not nginx:
            self.skipTest('native nginx unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            first='portal.example.com';second='other.example.com'
            tls._write_http01_challenge(root,'shared-token','first-host',native_hostname=first)
            tls._write_http01_challenge(root,'shared-token','second-host',native_hostname=second)
            tls._write_http01_challenge(root,'mcp-only','mcp')
            with socket.socket() as sock:
                sock.bind(('127.0.0.1',0))
                port=sock.getsockname()[1]
            def block(host):
                return frontend.native_web_acme_http_block(root,host).replace('listen 0.0.0.0:80;',
                    'listen 127.0.0.1:%d;'%port)
            conf=root/'nginx.conf'
            temporary=''.join('    %s_temp_path %s/%s;\n'%(kind,root,kind)
                              for kind in ('client_body','proxy','fastcgi','uwsgi','scgi'))
            conf.write_text('daemon off;\nmaster_process off;\npid %s/nginx.pid;\nerror_log stderr;\n'
                'events { worker_connections 32; }\nhttp {\naccess_log off;\n%s'
                'server { listen 127.0.0.1:%d default_server; server_name _; return 421; }\n%s%s\n}'
                %(root,temporary,port,block(first),block(second)))
            subprocess.run([nginx,'-t','-p',str(root)+'/', '-c',str(conf)],check=True,
                           capture_output=True,timeout=10)
            process=subprocess.Popen([nginx,'-p',str(root)+'/', '-c',str(conf)],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def request(host,path):
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
                try:
                    conn.request('GET',path,headers={'Host':host})
                    response=conn.getresponse()
                    return response.status,response.read()
                finally:
                    conn.close()
            try:
                deadline=time.monotonic()+5
                while True:
                    try:
                        request(first,'/')
                        break
                    except OSError:
                        if process.poll() is not None or time.monotonic()>=deadline:
                            raise
                        time.sleep(.05)
                token='/.well-known/acme-challenge/shared-token'
                self.assertEqual(request(first,token),(200,b'first-host\n'))
                self.assertEqual(request(second,token),(200,b'second-host\n'))
                self.assertEqual(request('unknown.example.com',token)[0],421)
                self.assertEqual(request(first,'/.well-known/acme-challenge/mcp-only')[0],404)
                self.assertEqual(request(first,'/')[0],404)
                self.assertEqual(request(second,token+'-absent')[0],404)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    def test_native_http01_recovery_clears_only_exact_host_without_reload(self):
        from drlink_control_plane import ControlPlane
        from frp_control_locks import acquire_tls_issuance_lock,acquire_lifecycle_lock
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'etc/drlink').mkdir(parents=True)
            (root/'etc/drlink/config.json').write_text('{"role":"server"}')
            conf=root/'etc/drlink/frontend.conf'
            conf.write_text('# changed but independently owned frontend')
            host='portal.example.com'
            other='other.example.com'
            native=tls._write_http01_challenge(root,'same-token','native',native_hostname=host)
            foreign=tls._write_http01_challenge(root,'same-token','foreign',native_hostname=other)
            mcp=tls._write_http01_challenge(root,'same-token','mcp')
            self.assertEqual(native.read_text(),'native\n')
            self.assertEqual(foreign.read_text(),'foreign\n')
            self.assertEqual(mcp.read_text(),'mcp\n')
            with self.assertRaisesRegex(ValueError,'invalid HTTP-01 token'):
                tls._write_http01_challenge(root,'../foreign','invalid',native_hostname=host)
            plane=ControlPlane(tmp)
            try:
                state=tls.load_state(plane)
                live={'hostname':host,'boot_id':tls._native_boot_id(),'resource_digest':'a'*64,
                      'frontend_sha256':'b'*64,'plan_digest':'c'*64}
                receipt={'schema':2,'attempt_id':'d'*32,'active':tls._issuance_active_digests(root),
                         'frontend':[live['frontend_sha256']],'live_frontend':live}
                tls._store_issuance_receipt(root,receipt)
                with acquire_tls_issuance_lock(root),acquire_lifecycle_lock(root), \
                        patch.object(tls,'refresh_frontend_config') as refresh, \
                        patch.object(tls,'reload_frontend') as reload:
                    with patch.object(tls,'fsync_dir',return_value=False):
                        with self.assertRaisesRegex(tls.McpTlsError,'verified recovery'):
                            tls._recover_abandoned_issuance(plane,root,reload=True)
                    self.assertTrue(tls._issuance_receipt_path(root).exists())
                    tls._recover_abandoned_issuance(plane,root,reload=True)
                    refresh.assert_not_called();reload.assert_not_called()
                self.assertFalse(native.exists())
                self.assertFalse(tls._issuance_receipt_path(root).exists())
                self.assertEqual(foreign.read_text(),'foreign\n')
                self.assertEqual(mcp.read_text(),'mcp\n')
                self.assertEqual(conf.read_text(),'# changed but independently owned frontend')
                self.assertEqual(tls.load_state(plane),state)
            finally:
                plane.close()

    def test_reviewed_acme_stages_exact_publication_without_changing_mcp(self):
        from drlink_control_plane import ControlPlane
        import frp_frontend as frontend
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            config={"role":"server","public_ip":"control.example.com","publication_domain":"example.com",
                    "deployment_mode":"single443","frp_control_public_port":443,
                    "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
            (root/"etc/drlink/config.json").write_text(json.dumps(config))
            conf=root/"etc/drlink/frontend.conf"
            conf.write_text("# prior frontend\n")
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    owner="a"*32
                    plane.upsert_client(owner,label="one",hostname="one")
                    plane.reserve_pending_web_publication(owner,"portal",destination="this-host",
                        service="https",enabled=True,tls_mode="server")
                    host="portal.example.com"
                    original=tls.load_state(plane)
                    review=tls.review_remote_service_acme(plane,host)
                    cert,key,chain=self.material((host,))
                    with patch.object(tls,"preflight_hostname",return_value={"ok":True}), \
                            patch.object(tls,"_validate_frontend_candidate"), \
                            patch.object(tls,"issue_acme_certificate",return_value={
                                "fullchain_pem":cert+chain,"key_pem":key}) as issue:
                        view=tls.issue_reviewed_remote_service_acme(plane,review,reload=False)
                        self.assertEqual(view["sans"],[host])
                        self.assertEqual(view["activation"],"NOT_ACTIVE")
                        issue.assert_called_once()
                    self.assertEqual(conf.read_text(),"# prior frontend\n")
                    self.assertEqual(tls.load_state(plane),original)
                    self.assertFalse(tls._issuance_receipt_path(root).exists())
                    with self.assertRaises(tls.McpTlsError):
                        tls.review_remote_service_acme(plane,host)
                    renewal=tls.review_remote_service_acme(plane,host,expected_revision=view["revision"])
                    cert2,key2,chain2=self.material((host,))
                    with patch.object(tls,"preflight_hostname",return_value={"ok":True}), \
                            patch.object(tls,"_validate_frontend_candidate"), \
                            patch.object(tls,"issue_acme_certificate",return_value={
                                "fullchain_pem":cert2+chain2,"key_pem":key2}):
                        rotated=tls.issue_reviewed_remote_service_acme(plane,renewal,reload=False)
                    self.assertNotEqual(rotated["revision"],view["revision"])
                    self.assertEqual(rotated["rollback_candidate"]["fingerprint_sha256"],view["fingerprint_sha256"])
                    with self.assertRaises(tls.McpTlsError):
                        tls.issue_reviewed_remote_service_acme(plane,renewal,reload=False)
                    with self.assertRaises(tls.McpTlsError):
                        tls.review_remote_service_acme(plane,"control.example.com")
                    self.assertEqual(tls.load_state(plane),original)
                finally:
                    plane.close()

    def test_acme_candidate_review_fences_unrelated_publication_and_preserves_old_record(self):
        from drlink_control_plane import ControlPlane
        import frp_frontend as frontend
        from copy import deepcopy
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            config={"role":"server","public_ip":"control.example.com","publication_domain":"example.com",
                    "deployment_mode":"single443","frp_control_public_port":443,
                    "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
            (root/"etc/drlink/config.json").write_text(json.dumps(config))
            conf=root/"etc/drlink/frontend.conf"
            conf.write_text("# prior frontend\n")
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    for owner,name in (("a"*32,"portal"),("b"*32,"other")):
                        plane.upsert_client(owner,label=name,hostname=name)
                        plane.reserve_pending_web_publication(owner,name,destination="this-host",
                            service="https",enabled=True,tls_mode="server")
                    host="portal.example.com"
                    first=tls._stage_remote_service_material(root,*self.material((host,)))
                    other=tls._stage_remote_service_material(root,*self.material(("other.example.com",)))
                    review=tls.review_remote_service_acme(plane,host,expected_revision=first["revision"])
                    cert,key,chain=self.material((host,))
                    original_plan=frontend.plan_pending_web_ingress
                    old_record=(tls._remote_service_store(root)/(first["scope_id"]+".json")).read_bytes()
                    def project(pl,**kwargs):
                        value=original_plan(pl,**kwargs)
                        records=kwargs.get("records",[])
                        if any(r.get("scope_id")==first["scope_id"] and r.get("revision")!=first["revision"] for r in records):
                            value=deepcopy(value)
                            unrelated=next(r for r in value["routes"] if r["hostname"]=="other.example.com")
                            unrelated["origin_host"]="different.example.com"
                            value["digest"]=frontend._web_ingress_digest({k:v for k,v in value.items() if k!="digest"})
                        return value
                    with patch.object(tls,"preflight_hostname",return_value={"ok":True}), \
                            patch.object(tls,"_validate_frontend_candidate"), \
                            patch.object(tls,"issue_acme_certificate",return_value={"fullchain_pem":cert+chain,"key_pem":key}), \
                            patch.object(frontend,"plan_pending_web_ingress",side_effect=project):
                        with self.assertRaises(tls.McpTlsError) as error:
                            tls.issue_reviewed_remote_service_acme(plane,review,reload=False)
                        self.assertEqual(error.exception.failure_class,"CERT_SCOPE_CONFLICT")
                    self.assertEqual((tls._remote_service_store(root)/(first["scope_id"]+".json")).read_bytes(),old_record)
                    self.assertEqual(frontend.plan_pending_web_ingress(plane)["digest"],review["plan_digest"])
                    self.assertFalse(plane.conn.in_transaction)
                    self.assertFalse(tls._issuance_receipt_path(root).exists())
                    self.assertEqual(conf.read_text(),"# prior frontend\n")
                    with patch.object(tls,"preflight_hostname",return_value={"ok":True}), \
                            patch.object(tls,"_validate_frontend_candidate"), \
                            patch.object(tls,"issue_acme_certificate",return_value={"fullchain_pem":cert+chain,"key_pem":key}):
                        rotated=tls.issue_reviewed_remote_service_acme(plane,review,reload=False)
                    self.assertNotEqual(rotated["revision"],first["revision"])
                    self.assertEqual(tls.select_remote_service_certificate(root,"other.example.com")["revision"],other["revision"])
                finally:
                    plane.close()

    def test_automatic_acme_renewal_scope_backoff_and_manual_override(self):
        from drlink_control_plane import ControlPlane
        import frp_frontend as frontend
        import time
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            config={"role":"server","public_ip":"control.example.com","publication_domain":"example.com",
                    "deployment_mode":"single443","frp_control_public_port":443,
                    "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
            (root/"etc/drlink/config.json").write_text(json.dumps(config))
            conf=root/"etc/drlink/frontend.conf"
            conf.write_text("# prior frontend\n")
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    owner="a"*32
                    plane.upsert_client(owner,label="one",hostname="one")
                    plane.reserve_pending_web_publication(owner,"portal",destination="this-host",
                        service="https",enabled=True,tls_mode="server")
                    host="portal.example.com"
                    review=tls.review_remote_service_acme(plane,host,auto_renew=True)
                    cert,key,chain=self.material((host,))
                    with patch.object(tls,"preflight_hostname",return_value={"ok":True}), \
                            patch.object(tls,"_validate_frontend_candidate"), \
                            patch.object(tls,"issue_acme_certificate",return_value={
                                "fullchain_pem":cert+chain,"key_pem":key}) as issue:
                        view=tls.issue_reviewed_remote_service_acme(plane,review,reload=False)
                    self.assertEqual(view["renewal_mode"],"AUTO_ACME")
                    original_revision=view["revision"]
                    now=int(time.time())
                    with patch.object(tls,"RENEWAL_DAYS_BEFORE_EXPIRY",100), \
                            patch.object(tls,"issue_reviewed_remote_service_acme",
                                         side_effect=tls.McpTlsError("fixture failure")) as issue:
                        with patch.object(frontend,"assert_web_relay_quiescent",side_effect=ValueError("retained")):
                            result=tls.renew_remote_service_acme_if_due(plane,reload=False,now=now)
                            self.assertEqual(result["attempted"],0)
                            issue.assert_not_called()
                        result=tls.renew_remote_service_acme_if_due(plane,reload=False,now=now)
                        self.assertEqual(result["failed"],1)
                        issue.assert_called_once()
                        failed=tls.remote_service_certificate_status(root)[0]
                        self.assertEqual(failed["revision"],original_revision)
                        self.assertEqual(failed["fingerprint_sha256"],view["fingerprint_sha256"])
                        self.assertGreater(failed["renewal_retry_after"],now)
                        result=tls.renew_remote_service_acme_if_due(plane,reload=False,now=now)
                        self.assertEqual(result["attempted"],0)
                        issue.assert_called_once()
                    cert2,key2,chain2=self.material((host,))
                    with patch.object(tls,"RENEWAL_DAYS_BEFORE_EXPIRY",100), \
                            patch.object(tls,"preflight_hostname",return_value={"ok":True}), \
                            patch.object(tls,"_validate_frontend_candidate"), \
                            patch.object(tls,"issue_acme_certificate",return_value={
                                "fullchain_pem":cert2+chain2,"key_pem":key2}):
                        result=tls.renew_remote_service_acme_if_due(plane,reload=False,
                            now=failed["renewal_retry_after"])
                    self.assertEqual(result["renewed"],1)
                    renewed=tls.remote_service_certificate_status(root)[0]
                    self.assertNotEqual(renewed["revision"],original_revision)
                    self.assertEqual(renewed["renewal_mode"],"AUTO_ACME")
                    self.assertEqual(renewed["renewal_failures"],0)
                    state=tls.load_state(plane)
                    state["acme_environment"]=tls.ACME_ENV_STAGING
                    tls.save_state(plane,state)
                    with patch.object(tls,"RENEWAL_DAYS_BEFORE_EXPIRY",100), \
                            patch.object(tls,"issue_reviewed_remote_service_acme") as issue:
                        result=tls.renew_remote_service_acme_if_due(plane,reload=False,now=now)
                        self.assertEqual(result["attempted"],0)
                        self.assertEqual(result["deferred"],1)
                        issue.assert_not_called()
                    # Manual import of the same material explicitly removes
                    # scheduled authority without changing the certificate leaf.
                    manual=tls._stage_remote_service_material(root,cert2,key2,chain2)
                    self.assertEqual(manual["renewal_mode"],"MANUAL_IMPORT")
                    self.assertEqual(manual["fingerprint_sha256"],renewed["fingerprint_sha256"])
                    self.assertNotEqual(manual["revision"],renewed["revision"])
                    with patch.object(tls,"RENEWAL_DAYS_BEFORE_EXPIRY",100), \
                            patch.object(tls,"issue_reviewed_remote_service_acme") as issue:
                        self.assertEqual(tls.renew_remote_service_acme_if_due(plane,reload=False,now=now)["attempted"],0)
                        issue.assert_not_called()
                finally:
                    plane.close()

    def test_automatic_acme_failure_does_not_mutate_concurrent_manual_successor(self):
        from drlink_control_plane import ControlPlane
        import time
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text(json.dumps({"role":"server",
                "public_ip":"control.example.com","publication_domain":"example.com",
                "deployment_mode":"single443","frp_control_public_port":443,
                "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}))
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    owner="a"*32
                    host="portal.example.com"
                    plane.upsert_client(owner,label="portal",hostname="portal")
                    plane.reserve_pending_web_publication(owner,"portal",destination="this-host",
                        service="https",enabled=True,tls_mode="server")
                    review=tls.review_remote_service_acme(plane,host,auto_renew=True)
                    first=tls._stage_remote_service_material(root,*self.material((host,)),
                        renewal_policy=tls._remote_acme_policy(review))
                    path=tls._remote_service_store(root)/(first["scope_id"]+".json")
                    saved=[]
                    def concurrent_manual_import(*args,**kwargs):
                        journal=root/"etc/drlink/private-relay-frontend-transition.json"
                        journal.write_text("retained generation evidence")
                        candidate=tls._stage_remote_service_material(root,*self.material((host,)))
                        self.assertEqual(candidate["state"],"PENDING_REPLACEMENT")
                        saved.append(path.read_bytes())
                        raise tls.McpTlsError("issuance interrupted by manual successor")
                    with patch.object(tls,"RENEWAL_DAYS_BEFORE_EXPIRY",100), \
                            patch.object(tls,"issue_reviewed_remote_service_acme",side_effect=concurrent_manual_import) as issue:
                        result=tls.renew_remote_service_acme_if_due(plane,reload=False,now=int(time.time()))
                        self.assertEqual(result["failed"],1)
                        issue.assert_called_once()
                        self.assertEqual(path.read_bytes(),saved[0])
                        (root/"etc/drlink/private-relay-frontend-transition.json").unlink()
                        self.assertEqual(tls.renew_remote_service_acme_if_due(plane,reload=False)["attempted"],0)
                        self.assertEqual(path.read_bytes(),saved[0])
                        issue.assert_called_once()
                finally:
                    plane.close()

    def test_acme_receipt_durability_precedes_any_frontend_or_ca_operation(self):
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'etc/drlink').mkdir(parents=True)
            (root/'etc/drlink/config.json').write_text(json.dumps({
                'role':'server','public_ip':'control.example.com','publication_domain':'example.com',
                'deployment_mode':'single443','frp_control_public_port':443,
                'web_relay_port_start':18000,'web_relay_port_end':18009,'web_relay_public_ingress':True}))
            conf=root/'etc/drlink/frontend.conf'
            conf.write_text('# prior frontend\n')
            with patch.dict(os.environ,{'FRP_DEPLOY_TEST_ROOT':tmp,'DRLINK_SKIP_ACTIVATION':'1'}):
                plane=ControlPlane(tmp)
                try:
                    owner='a'*32
                    plane.upsert_client(owner,label='one',hostname='one')
                    plane.reserve_pending_web_publication(owner,'portal',destination='this-host',
                        service='https',enabled=True,tls_mode='server')
                    review=tls.review_remote_service_acme(plane,'portal.example.com')
                    original=tls.load_state(plane)
                    path=tls._issuance_receipt_path(root)
                    def unsynced(src,dst):
                        os.replace(src,dst)
                        return False
                    cert,key,chain=self.material(('portal.example.com',))
                    with patch.object(tls,'preflight_hostname',return_value={'ok':True}), \
                         patch.object(tls,'durable_replace',side_effect=unsynced), \
                         patch.object(tls,'prepare_acme_http01_frontend') as prepare, \
                         patch.object(tls,'issue_acme_certificate',return_value={'fullchain_pem':cert+chain,'key_pem':key}) as issue:
                        with self.assertRaisesRegex(tls.McpTlsError,'receipt durability'):
                            tls.issue_reviewed_remote_service_acme(plane,review,reload=False)
                        prepare.assert_not_called()
                        issue.assert_not_called()
                    self.assertTrue(path.is_file())
                    self.assertEqual(conf.read_text(),'# prior frontend\n')
                    self.assertEqual(tls.load_state(plane),original)
                    self.assertEqual(tls.remote_service_certificate_status(root),[])
                    with patch.object(tls,'fsync_dir',return_value=False):
                        with self.assertRaisesRegex(tls.McpTlsError,'receipt deletion durability'):
                            tls._clear_issuance_receipt(root)
                finally:
                    plane.close()

    def test_acme_failure_restores_frontend_without_staging(self):
        from drlink_control_plane import ControlPlane
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            config={"role":"server","public_ip":"control.example.com","publication_domain":"example.com",
                    "deployment_mode":"single443","frp_control_public_port":443,
                    "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
            (root/"etc/drlink/config.json").write_text(json.dumps(config))
            conf=root/"etc/drlink/frontend.conf"
            conf.write_text("# prior frontend\n")
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    owner="a"*32
                    plane.upsert_client(owner,label="one",hostname="one")
                    plane.reserve_pending_web_publication(owner,"portal",destination="this-host",
                        service="https",enabled=True,tls_mode="server")
                    review=tls.review_remote_service_acme(plane,"portal.example.com")
                    original=tls.load_state(plane)
                    with patch.object(tls,"preflight_hostname",return_value={"ok":True}), \
                            patch.object(tls,"_validate_frontend_candidate"), \
                            patch.object(tls,"issue_acme_certificate",side_effect=tls.McpTlsError("fixture failure")):
                        with self.assertRaises(tls.McpTlsError):
                            tls.issue_reviewed_remote_service_acme(plane,review,reload=False)
                    self.assertEqual(conf.read_text(),"# prior frontend\n")
                    self.assertEqual(tls.remote_service_certificate_status(root),[])
                    self.assertEqual(tls.load_state(plane),original)
                    self.assertFalse(tls._issuance_receipt_path(root).exists())
                finally:
                    plane.close()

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
                        self.assertNotEqual(grammar.match(cmd,"agent")["status"],"ok")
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

    def test_active_relay_manual_import_preserves_selected_revision_and_retains_candidate(self):
        from drlink_control_plane import ControlPlane
        import frp_frontend as frontend
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            cfg={"role":"server","public_ip":"control.example.com","publication_domain":"example.com",
                 "deployment_mode":"single443","frp_control_public_port":443,
                 "web_relay_port_start":18000,"web_relay_port_end":18009,"web_relay_public_ingress":True}
            (root/"etc/drlink/config.json").write_text(json.dumps(cfg))
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    owner="a"*32
                    plane.upsert_client(owner,label="portal",hostname="portal")
                    plane.reserve_pending_web_publication(owner,"portal",destination="this-host",
                        service="https",enabled=True,tls_mode="server")
                    host="portal.example.com"
                    first=tls._stage_remote_service_material(root,*self.material((host,)))
                    before=frontend.plan_pending_web_ingress(plane)
                    journal=root/"etc/drlink/private-relay-frontend-transition.json"
                    journal.write_text("retained generation evidence")
                    material=self.material((host,))
                    candidate=tls._stage_remote_service_material(root,*material)
                    self.assertEqual(candidate["state"],"PENDING_REPLACEMENT")
                    self.assertEqual(candidate["activation"],"NOT_ACTIVE")
                    self.assertNotEqual(candidate["revision"],first["revision"])
                    self.assertEqual(frontend.plan_pending_web_ingress(plane),before)
                    status=tls.remote_service_certificate_status(root)[0]
                    self.assertEqual(status["revision"],first["revision"])
                    self.assertEqual(status["pending_replacement"]["revision"],candidate["revision"])
                    self.assertNotIn("PRIVATE KEY",json.dumps(status))
                    self.assertEqual(tls._stage_remote_service_material(root,*material),candidate)
                    self.assertEqual(tls.select_remote_service_certificate(root,host)["revision"],first["revision"])
                    expected={k:first[k] for k in ("scope_id","fingerprint_sha256","chain_sha256","not_after","revision")}
                    tls._reviewed_remote_service_material(root,host,expected)
                    with self.assertRaisesRegex(tls.McpTlsError,"manual certificate successor"):
                        tls.review_remote_service_acme(plane,host,expected_revision=first["revision"])
                    plane.close()
                    plane=ControlPlane(tmp)
                    self.assertEqual(frontend.plan_pending_web_ingress(plane),before)
                    self.assertEqual(tls.remote_service_certificate_status(root)[0]["pending_replacement"],candidate)
                    with self.assertRaises(tls.McpTlsError):
                        tls._stage_remote_service_material(root,*self.material(("other.example.com",)))
                    with self.assertRaisesRegex(tls.McpTlsError,"verified Relay retirement"):
                        tls.resolve_remote_service_certificate_candidate(root,scope=first["scope_id"],
                            revision=first["revision"],candidate_revision=candidate["revision"],operation="promote")
                    journal.unlink()
                    self.assertEqual(tls._stage_remote_service_material(root,*material),candidate)
                    self.assertEqual(frontend.plan_pending_web_ingress(plane),before)
                    with self.assertRaisesRegex(tls.McpTlsError,"candidate revision changed"):
                        tls.resolve_remote_service_certificate_candidate(root,scope=first["scope_id"],
                            revision=first["revision"],candidate_revision="f"*64,operation="promote")
                    receipt=tls._issuance_receipt_path(root)
                    receipt.parent.mkdir(parents=True,exist_ok=True)
                    receipt.write_text("retained issuance")
                    with self.assertRaisesRegex(tls.McpTlsError,"issuance recovery required"):
                        tls.resolve_remote_service_certificate_candidate(root,scope=first["scope_id"],
                            revision=first["revision"],candidate_revision=candidate["revision"],operation="promote")
                    receipt.unlink()
                    promoted=tls.resolve_remote_service_certificate_candidate(root,scope=first["scope_id"],
                        revision=first["revision"],candidate_revision=candidate["revision"],operation="promote")
                    self.assertEqual(promoted["revision"],candidate["revision"])
                    self.assertEqual(promoted["rollback_candidate"]["fingerprint_sha256"],first["fingerprint_sha256"])
                    self.assertNotIn("pending_replacement",promoted)
                    self.assertNotEqual(frontend.plan_pending_web_ingress(plane)["digest"],before["digest"])
                finally:
                    plane.close()

    def test_detached_wildcard_successor_material_and_unchanged_exact_scope(self):
        from drlink_control_plane import ControlPlane
        import frp_frontend as frontend
        from copy import deepcopy
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text(json.dumps({"role":"server","public_ip":"control.example.com",
                "publication_domain":"example.com","deployment_mode":"single443"}))
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    for owner,name in (("a"*32,"one"),("b"*32,"two"),("c"*32,"exact")):
                        plane.upsert_client(owner,label=name,hostname=name)
                        plane.reserve_pending_web_publication(owner,name,destination="this-host",service="https",enabled=True,tls_mode="server")
                    first=tls._stage_remote_service_material(root,*self.material(("*.example.com",)))
                    exact=tls._stage_remote_service_material(root,*self.material(("exact.example.com",)))
                    prior=frontend.plan_pending_web_ingress(plane)
                    (root/"etc/drlink/private-relay-frontend-transition.json").write_text("retained")
                    candidate=tls._stage_remote_service_material(root,*self.material(("*.example.com",)))
                    kwargs=dict(scope=first["scope_id"],revision=first["revision"],candidate_revision=candidate["revision"])
                    with self.assertRaises(tls.McpTlsError):
                        tls.review_retained_web_certificate_successor(plane,**kwargs)
                    plane.conn.execute("BEGIN")
                    try:
                        review=tls.review_retained_web_certificate_successor(plane,**kwargs)
                        self.assertEqual(review["prior"],prior)
                        self.assertEqual(len(review["affected_publications"]),2)
                        self.assertNotEqual(review["successor"]["digest"],prior["digest"])
                        self.assertNotIn("PRIVATE KEY",json.dumps(review))
                        plan=review["successor"]
                        self.assertEqual(next(r for r in plan["routes"] if r["hostname"]=="exact.example.com")["certificate_revision"],exact["revision"])
                        self.assertEqual(frontend.plan_pending_web_ingress(plane),prior)
                        bindings={r["id"]:dict(owner_id=r["owner_id"],generation=r["generation"],proxy_name=r["proxy_name"],
                            selector_digest=r["selector_digest"],address="127.0.0.1",port=16001+i) for i,r in enumerate(plan["routes"])}
                        ca=root/"ca.pem";ca.write_bytes(pem(self.ca))
                        module=root/"ngx_stream_module.so";module.write_bytes(b"fixture sentinel")
                        directory,config,manifest=frontend.prepare_web_ingress_candidate(plane,plan,workspace=root,relay_bindings=bindings,
                            origin_trust_files={r["id"]:str(ca) for r in plan["routes"]},http_port=18080,https_port=18443,
                            tls_internal_port=16443,stream_module_path=str(module),certificate_successor=review)
                        try:
                            cert=Path(directory.name)/(first["scope_id"]+".crt")
                            self.assertEqual(tls.parse_cert_meta(tls._pem_first_cert(cert.read_bytes()))["fingerprint_sha256"],candidate["fingerprint_sha256"])
                            self.assertEqual(manifest["state"],"NOT_ACTIVE")
                        finally:
                            directory.cleanup()
                        changed=deepcopy(review);changed["successor"]["topology"]["idle_timeout_seconds"]+=1
                        with self.assertRaises(tls.McpTlsError):
                            tls._reviewed_retained_certificate_material(plane,changed,"one.example.com")
                        with self.assertRaises(tls.McpTlsError):
                            tls._reviewed_retained_certificate_material(plane,review,"exact.example.com")
                    finally:
                        plane.conn.execute("ROLLBACK")
                    tls._stage_remote_service_material(root,*self.material(("*.example.com",)))
                    plane.conn.execute("BEGIN")
                    try:
                        with self.assertRaisesRegex(tls.McpTlsError,"candidate revision changed"):
                            tls._reviewed_retained_certificate_material(plane,review,"one.example.com")
                    finally:
                        plane.conn.execute("ROLLBACK")
                    self.assertEqual(frontend.plan_pending_web_ingress(plane),prior)
                finally:
                    plane.close()

    def test_candidate_discard_and_promotion_cli_confirmation_and_revision_fence(self):
        from drlink_control_cli import dispatch
        from drlink_control_plane import ControlPlane
        import frp_ctl_grammar as grammar
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text('{"role":"server"}')
            host="portal.example.com"
            first=tls._stage_remote_service_material(root,*self.material((host,)))
            journal=root/"etc/drlink/private-relay-frontend-transition.json"
            journal.write_text("retained generation evidence")
            candidate=tls._stage_remote_service_material(root,*self.material((host,)))
            replacement=tls._stage_remote_service_material(root,*self.material((host,)))
            with self.assertRaisesRegex(tls.McpTlsError,"candidate revision changed"):
                tls.resolve_remote_service_certificate_candidate(root,scope=first["scope_id"],revision=first["revision"],
                    candidate_revision=candidate["revision"],operation="discard")
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    def command(op,view):
                        cmd=["system","certificate","remote-service",op,first["scope_id"],first["revision"],view["revision"]]
                        self.assertEqual(grammar.match(cmd,"server")["action"],"control_plane")
                        self.assertNotEqual(grammar.match(cmd,"agent")["status"],"ok")
                        return cmd
                    discard=command("discard",replacement)
                    with patch("sys.stdin",io.StringIO("n\n")),redirect_stdout(io.StringIO()):
                        self.assertEqual(dispatch(discard,plane=plane),1)
                    self.assertEqual(tls.remote_service_certificate_status(root)[0]["pending_replacement"],replacement)
                    with patch("sys.stdin",io.StringIO("y\n")),redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(dispatch(discard,plane=plane),0)
                    self.assertNotIn("PRIVATE KEY",output.getvalue())
                    self.assertEqual(tls.remote_service_certificate_status(root),[first])
                    candidate=tls._stage_remote_service_material(root,*self.material((host,)))
                    promote=command("promote",candidate)
                    journal.unlink()
                    with patch("sys.stdin",io.StringIO("y\n")),redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(dispatch(promote,plane=plane),0)
                    self.assertNotIn("PRIVATE KEY",output.getvalue())
                    self.assertEqual(tls.remote_service_certificate_status(root)[0]["revision"],candidate["revision"])
                finally:
                    plane.close()

    def test_live_certificate_candidate_retry_and_journal_ownership(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text('{"role":"server"}')
            host="portal.example.com"
            tls._stage_remote_service_material(root,*self.material((host,)))
            first=tls._stage_remote_service_material(root,*self.material((host,)))
            raw_journal=root/"etc/drlink/private-relay-frontend-transition.json"
            raw_journal.write_text("retained generation evidence")
            second_material=self.material((host,))
            replacement_material=self.material((host,))
            candidate=tls._stage_remote_service_material(root,*second_material)
            scope=first["scope_id"]
            revisions={"scope":scope,"revision":first["revision"],"candidate_revision":candidate["revision"]}
            native={"schema_version":3,"resource_phase":"ACTIVE","candidate_sha256":"1"*64,
                "resource_record":{"digest":"2"*64},"current_web_review":{"plan_digest":"3"*64}}
            with patch.object(tls,"_read_private_relay_frontend_journal",return_value=native), \
                    patch.object(tls,"_live_certificate_selection_current",side_effect=lambda _, _id, p, **kw:p["live_selection"]):
                promote=lambda:tls.resolve_remote_service_certificate_candidate(root,**revisions,operation="promote")
                selected=promote()
                stored=tls._read_remote_service_record(tls._remote_service_store(root)/(scope+".json"))
                self.assertEqual(promote(),selected)
                self.assertEqual(tls._read_remote_service_record(tls._remote_service_store(root)/(scope+".json")),stored)
                # Before native APPLYING the operator can explicitly cancel
                # without consuming the original selected revision.
                with self.assertRaisesRegex(tls.McpTlsError,"discard the pending live"):
                    tls._stage_remote_service_material(root,*replacement_material)
                transitioned={**native,"resource_phase":"APPLYING","certificate_transition":{
                    "scope_id":scope,"base_revision":first["revision"],"candidate_revision":candidate["revision"]}}
                with patch.object(tls,"_read_private_relay_frontend_journal",return_value=transitioned):
                    with self.assertRaisesRegex(tls.McpTlsError,"owns this candidate"):
                        tls.resolve_remote_service_certificate_candidate(root,**revisions,operation="discard")
                    with self.assertRaisesRegex(tls.McpTlsError,"owns this candidate"):
                        tls._stage_remote_service_material(root,*replacement_material)
                self.assertEqual(tls.resolve_remote_service_certificate_candidate(root,**revisions,operation="discard"),first)
                self.assertEqual(tls.remote_service_certificate_status(root),[first])
                rollback=lambda:tls.change_remote_service_certificate(
                    root,scope=scope,revision=first["revision"],operation="rollback")
                selected=rollback()
                self.assertEqual(rollback(),selected)
                self.assertEqual(tls.remote_service_certificate_status(root)[0]["revision"],first["revision"])
                self.assertEqual(selected["live_selection"]["operation"],"rollback")

    def test_retained_candidate_does_not_grant_rollback_or_revocation_authority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            host="portal.example.com"
            first=tls._stage_remote_service_material(root,*self.material((host,)))
            serving=tls._stage_remote_service_material(root,*self.material((host,)))
            journal=root/"etc/drlink/private-relay-frontend-transition.json"
            journal.parent.mkdir(parents=True)
            journal.write_text("retained generation evidence")
            candidate=tls._stage_remote_service_material(root,*self.material((host,)))
            path=tls._remote_service_store(root)/(serving["scope_id"]+".json")
            retained=path.read_bytes()
            with self.assertRaisesRegex(tls.McpTlsError,"verified Relay retirement"):
                tls.change_remote_service_certificate(root,scope=serving["scope_id"],revision=serving["revision"],operation="rollback")
            with self.assertRaisesRegex(tls.McpTlsError,"revision changed"):
                tls.change_remote_service_certificate(root,scope=serving["scope_id"],revision=candidate["revision"],operation="revoke")
            self.assertEqual(path.read_bytes(),retained)
            self.assertEqual(tls.remote_service_certificate_status(root)[0]["rollback_candidate"]["fingerprint_sha256"],first["fingerprint_sha256"])
            withdrawn=tls.change_remote_service_certificate(root,scope=serving["scope_id"],revision=serving["revision"],operation="revoke")
            self.assertEqual(withdrawn["state"],"REVOKED")
            self.assertNotIn("pending_replacement",withdrawn)
            self.assertNotIn(b"PRIVATE KEY",path.read_bytes())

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

    def test_candidate_promotion_and_rollback_refuse_uncertain_frontend(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            host="portal.example.com"
            first=tls._stage_remote_service_material(root,*self.material((host,)))
            journal=root/"etc/drlink/private-relay-frontend-transition.json"
            journal.write_text("retained generation evidence")
            candidate=tls._stage_remote_service_material(root,*self.material((host,)))
            journal.unlink()
            frontend=root/"etc/drlink/frontend.conf"
            frontend.symlink_to(frontend.with_name("missing.conf"))
            path=tls._remote_service_store(root)/(first["scope_id"]+".json")
            before=path.read_bytes()
            def promote():
                return tls.resolve_remote_service_certificate_candidate(root,scope=first["scope_id"],
                    revision=first["revision"],candidate_revision=candidate["revision"],operation="promote")
            with self.assertRaisesRegex(tls.McpTlsError,"verified Relay retirement"):
                promote()
            self.assertTrue(frontend.is_symlink())
            self.assertTrue(path.read_bytes()==before)
            frontend.unlink()
            promoted=promote()
            self.assertEqual(promoted["revision"],candidate["revision"])
            frontend.symlink_to(frontend.with_name("missing.conf"))
            before=path.read_bytes()
            with self.assertRaisesRegex(tls.McpTlsError,"verified Relay retirement"):
                tls.change_remote_service_certificate(root,scope=first["scope_id"],
                    revision=promoted["revision"],operation="rollback")
            self.assertTrue(path.read_bytes()==before)
            frontend.unlink()
            restored=tls.change_remote_service_certificate(root,scope=first["scope_id"],
                revision=promoted["revision"],operation="rollback")
            self.assertEqual(restored["fingerprint_sha256"],first["fingerprint_sha256"])

    def test_rotation_rollback_and_revoke_compare_and_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            cert_path,key_path,chain_path=(root/n for n in ("cert.pem","key.pem","chain.pem"))
            def stage(names, material=None):
                for path,data in zip((cert_path,key_path,chain_path),material or self.material(names)):
                    path.write_bytes(data)
                    path.chmod(0o600)
                return tls.stage_remote_service_certificate(root,cert_path=cert_path,
                    key_path=key_path,chain_path=chain_path)
            stage(("*.example.com",))
            original=self.material(("portal.example.com",))
            first=stage(("portal.example.com",),original)
            second=stage(("portal.example.com",))
            self.assertEqual(second["rollback_candidate"]["fingerprint_sha256"],first["fingerprint_sha256"])
            scope=first["scope_id"]
            def change(op, revision):
                return tls.change_remote_service_certificate(root,scope=scope,revision=revision,operation=op)
            with self.assertRaisesRegex(tls.McpTlsError,"revision changed"):
                change("rollback",first["revision"])
            restored=change("rollback",second["revision"])
            self.assertEqual(restored["fingerprint_sha256"],first["fingerprint_sha256"])
            self.assertNotEqual(restored["revision"],first["revision"])
            self.assertIsNone(restored["rollback_candidate"])
            with self.assertRaises(tls.McpTlsError):
                change("rollback",restored["revision"])
            revoked=change("revoke",restored["revision"])
            self.assertEqual(revoked["state"],"REVOKED")
            with self.assertRaises(tls.McpTlsError) as error:
                tls.select_remote_service_certificate(root,"portal.example.com")
            self.assertEqual(error.exception.failure_class,"CERT_REVOKED")
            record=tls._remote_service_store(root)/(scope+".json")
            self.assertNotIn("PRIVATE KEY",record.read_text())
            self.assertEqual(tls.select_remote_service_certificate(root,"other.example.com")["state"],"STAGED")
            with self.assertRaises(tls.McpTlsError):
                stage(("portal.example.com",),original)
            replacement=stage(("portal.example.com",))
            self.assertEqual(replacement["state"],"STAGED")
            self.assertIsNone(replacement["rollback_candidate"])

    def test_reviewed_material_rejects_revision_aba_at_final_record_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            host="portal.example.com"
            original=self.material((host,))
            first=tls._stage_remote_service_material(root,*original)
            expected={k:first[k] for k in ("scope_id","fingerprint_sha256","chain_sha256","not_after","revision")}
            tls._reviewed_remote_service_material(root,host,expected)
            second=tls._stage_remote_service_material(root,*self.material((host,)))
            restored=tls.change_remote_service_certificate(root,scope=first["scope_id"],
                revision=second["revision"],operation="rollback")
            self.assertEqual(restored["fingerprint_sha256"],first["fingerprint_sha256"])
            with self.assertRaisesRegex(tls.McpTlsError,"reviewed certificate changed"):
                tls._reviewed_remote_service_material(root,host,expected)
            # Selection observed the old inventory immediately before the atomic
            # rollback replaced the record; the second read must fence that ABA.
            with patch.object(tls,"select_remote_service_certificate",return_value=first):
                with self.assertRaisesRegex(tls.McpTlsError,"reviewed certificate changed"):
                    tls._reviewed_remote_service_material(root,host,expected)
            tls._reviewed_remote_service_material(root,host,{**expected,"revision":restored["revision"]})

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
            self.assertNotEqual(grammar.match(cmd,"agent")["status"],"ok")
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



    def test_exact_certificate_precedes_wildcard_and_preflight_is_not_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            cfg=root/"etc/drlink/config.json"
            cfg.write_text('{"role":"server","publication_domain":"example.com","deployment_mode":"direct","frp_control_listen_port":443}')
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
            self.assertEqual(result["topology_readiness"]["state"],"DIRECT_SHARED_FRONTEND_UNAVAILABLE")
            self.assertEqual(result["topology_readiness"]["conflict"],"FRPS_OWNS_443")
            self.assertNotIn("PRIVATE KEY",json.dumps(result))
            # Corrupt selected scope cannot silently fall back to a wildcard.
            store=root/"var/lib/drlink/tls/remote-service"
            (store/(exact["scope_id"]+".json")).write_text('{"invalid":true}')
            with self.assertRaises(tls.McpTlsError):
                tls.select_remote_service_certificate(root,"portal.example.com")
            self.assertEqual(tls.remote_service_certificate_preflight(root)["wildcard_coverage"],"INVALID")
            cfg.write_text('{"role":"server"}')
            self.assertEqual(tls.remote_service_certificate_preflight(root)["publication_domain"],"NOT_CONFIGURED")

    def test_assigned_scope_coverage_uses_effective_tls_and_exact_san(self):
        from types import SimpleNamespace
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp, sqlite3.connect(":memory:") as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("CREATE TABLE published_services (name, public_hostname, publication_intent_json, publication_mode, released)")
            def add(name, host, scheme, mode, app="http", publication="fqdn", released=0):
                conn.execute("INSERT INTO published_services VALUES (?,?,?,?,?)", (name, host,
                    json.dumps({"application": app, "public_scheme": scheme, "tls_mode": mode}), publication, released))
            add("wild", "api.example.com", "https", "server")
            add("exact", "api.other.net", "https", "server")
            add("missing", "nested.api.example.com", "https", "server")
            add("plain", "plain.example.com", "http", None)
            add("passthrough", "pass.example.com", "https", "passthrough", "https")
            add("invalid", "invalid.example.com", "https", "passthrough")
            add("legacy", "legacy.example.com", "https", "server", publication="port")
            add("released", "released.example.com", "https", "server", released=1)
            inventory = [{"state": "STAGED", "scope_id": "wild", "sans": ["*.example.com"]},
                         {"state": "STAGED", "scope_id": "exact", "sans": ["api.other.net"]}]
            plane = SimpleNamespace(root=tmp, conn=conn)
            with patch.object(tls, "remote_service_certificate_status", return_value=inventory) as status:
                report = tls.remote_service_certificate_scope_coverage(plane)
                status.assert_called_once_with(tmp)
            views = {row["name"]: row for row in report["publications"]}
            self.assertEqual(report["counts"], {"STAGED": 2, "MISSING": 1, "EXPIRED": 0, "REVOKED": 0, "INVALID": 1, "NOT_REQUIRED": 2})
            self.assertEqual(views["wild"]["scope_id"], "wild")
            self.assertEqual(views["exact"]["scope_id"], "exact")
            self.assertNotIn("legacy", views)
            self.assertNotIn("released", views)
            inventory.append({"state": "EXPIRED", "scope_id": "expired", "sans": ["api.example.com"]})
            with patch.object(tls, "remote_service_certificate_status", return_value=inventory):
                report = tls.remote_service_certificate_scope_coverage(plane)
            self.assertEqual(report["counts"]["EXPIRED"], 1)
            self.assertEqual(report["counts"]["STAGED"], 1)
            with patch.object(tls, "remote_service_certificate_status", return_value=[{"state": "INVALID"}]):
                report = tls.remote_service_certificate_scope_coverage(plane)
            self.assertEqual(report["inventory"], "INVALID")
            self.assertEqual(report["counts"]["INVALID"], 4)
            self.assertEqual(report["counts"]["NOT_REQUIRED"], 2)

    def test_ingress_candidate_tls_termination_and_verified_origin(self):
        from drlink_control_plane import ControlPlane
        import frp_frontend as frontend
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"etc/drlink").mkdir(parents=True)
            (root/"etc/drlink/config.json").write_text(json.dumps({"role":"server",
                "public_ip":"control.example.com","publication_domain":"example.com","deployment_mode":"single443"}))
            cert_path,key_path,chain_path=(root/n for n in ("fullchain.pem","key.pem","chain.pem"))
            with patch.dict(os.environ,{"FRP_DEPLOY_TEST_ROOT":tmp,"DRLINK_SKIP_ACTIVATION":"1"}):
                plane=ControlPlane(tmp)
                try:
                    owner="a"*32
                    plane.upsert_client(owner,label="one",hostname="one")
                    receipt=plane.reserve_pending_web_publication(owner,"portal",
                        destination="this-host",service="https",enabled=True,tls_mode="server")
                    missing=frontend.plan_pending_web_ingress(plane)
                    self.assertEqual(missing["routes"][0]["state"],"PENDING_INGRESS")
                    def stage():
                        cert,key,chain=self.material(("portal.example.com",))
                        cert_path.write_bytes(cert+chain)
                        key_path.write_bytes(key)
                        key_path.chmod(0o600)
                        chain_path.write_bytes(chain)
                        return tls.stage_remote_service_certificate(root,cert_path=cert_path,key_path=key_path)
                    staged=stage()
                    plan=frontend.plan_pending_web_ingress(plane)
                    route=plan["routes"][0]
                    self.assertEqual(route["state"],"REVIEWED_INTENT")
                    self.assertEqual(route["certificate"]["fingerprint_sha256"],staged["fingerprint_sha256"])
                    self.assertEqual(route["certificate_revision"],staged["revision"])
                    self.assertNotIn("PRIVATE KEY",json.dumps(plan))
                    module=root/"ngx_stream_module.so"
                    module.write_bytes(b"module path sentinel")
                    args=dict(relay_bindings={receipt["id"]:dict(owner_id=owner,generation=route["generation"],
                            proxy_name=route["proxy_name"],selector_digest=route["selector_digest"],
                            address="127.0.0.1",port=16001)},
                        certificate_files={staged["scope_id"]:dict(certificate=str(cert_path),private_key=str(key_path))},
                        http_port=18080,https_port=18443,tls_internal_port=16443,
                        stream_module_path=str(module),pid_path=str(root/"candidate.pid"),temp_root=str(root/"nginx"))
                    with self.assertRaisesRegex(ValueError,"origin requires explicit"):
                        frontend.render_web_ingress_candidate(plan,**args)
                    args["origin_trust_files"]={receipt["id"]:str(chain_path)}
                    config=frontend.render_web_ingress_candidate(plan,**args)
                    self.assertIn("portal.example.com 127.0.0.1:16443;",config)
                    self.assertIn("proxy_pass https://127.0.0.1:16001;",config)
                    self.assertIn("proxy_ssl_verify on;",config)
                    self.assertIn("proxy_ssl_name portal.example.com;",config)
                    self.assertIn("proxy_ssl_trusted_certificate "+str(chain_path),config)
                    self.assertIn("ssl_server_name",config)
                    self.assertNotIn("proxy_ssl_verify off",config)
                    directory,path,manifest=frontend.prepare_web_ingress_candidate(plane,plan,workspace=root,
                        relay_bindings=args["relay_bindings"],origin_trust_files=args["origin_trust_files"],
                        http_port=18080,https_port=18443,tls_internal_port=16443,stream_module_path=str(module))
                    try:
                        candidate=Path(directory.name)
                        self.assertTrue(Path(path).is_file())
                        self.assertEqual(manifest["state"],"NOT_ACTIVE")
                        self.assertEqual(manifest["plan_digest"],plan["digest"])
                        self.assertEqual((candidate/(staged["scope_id"]+".key")).stat().st_mode & 0o777,0o600)
                        self.assertNotIn("PRIVATE KEY",json.dumps(manifest))
                        self.assertIn(str(candidate),Path(path).read_text())
                    finally:
                        directory.cleanup()
                    self.assertFalse(candidate.exists())
                    report=tls.remote_service_certificate_preflight(root,plane=plane)
                    self.assertEqual(report["ingress"],"NOT_QUALIFIED")
                    self.assertEqual(report["ingress_candidates"]["state"],"NOT_ACTIVE")
                    self.assertEqual(report["ingress_candidates"]["publications"][0]["state"],"REVIEWED_INTENT")
                    new=stage()
                    self.assertNotEqual(new["fingerprint_sha256"],staged["fingerprint_sha256"])
                    with self.assertRaisesRegex(ValueError,"stale"):
                        frontend.assert_pending_web_ingress_plan_current(plane,plan)
                    with self.assertRaisesRegex(ValueError,"fingerprint"):
                        frontend.render_web_ingress_candidate(plan,**args)
                    restored=tls.change_remote_service_certificate(root,scope=staged["scope_id"],
                        revision=new["revision"],operation="rollback")
                    self.assertEqual(restored["fingerprint_sha256"],staged["fingerprint_sha256"])
                    self.assertNotEqual(frontend.plan_pending_web_ingress(plane)["digest"],plan["digest"])
                    with self.assertRaisesRegex(ValueError,"stale"):
                        frontend.assert_pending_web_ingress_plan_current(plane,plan)
                    self.assertFalse(tls.active_dir(root).exists())
                finally:
                    plane.close()

    def test_origin_trust_stage_is_ca_only_named_and_nonactive(self):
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
                    self.assertNotEqual(grammar.match(cmd,"agent")["status"],"ok")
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
                    import frp_frontend as frontend
                    (root/"etc/drlink/config.json").write_text(json.dumps({"role":"server",
                        "publication_domain":"example.com","public_ip":"control.example.com"}))
                    owner="a"*32
                    plane.upsert_client(owner,label="one",hostname="one")
                    receipt=plane.reserve_pending_web_publication(owner,"portal",
                        destination="this-host",service="https",enabled=True,public_scheme="http",
                        origin_contract=True,origin_fields={"origin_host":"backend.internal:8443",
                            "origin_tls_name":"backend.internal","origin_trust_ref":"private-origin"})
                    plan=frontend.plan_pending_web_ingress(plane)
                    route=plan["routes"][0]
                    self.assertEqual(route["state"],"REVIEWED_INTENT")
                    self.assertEqual(route["origin_trust_sha256"],first["sha256"])
                    self.assertEqual(route["origin_tls_name"],"backend.internal")
                    module=root/"ngx_stream_module.so"
                    module.write_bytes(b"fixture module path")
                    bindings={receipt["id"]:dict(owner_id=owner,generation=route["generation"],
                        proxy_name=route["proxy_name"],selector_digest=route["selector_digest"],
                        address="127.0.0.1",port=16001)}
                    directory,config,manifest=frontend.prepare_web_ingress_candidate(plane,plan,workspace=root,
                        relay_bindings=bindings,http_port=18080,https_port=18443,tls_internal_port=16443,
                        stream_module_path=str(module))
                    try:
                        rendered=Path(config).read_text()
                        self.assertIn("proxy_set_header Host backend.internal:8443;",rendered)
                        self.assertIn("proxy_ssl_name backend.internal;",rendered)
                        self.assertIn("proxy_ssl_verify on;",rendered)
                        self.assertEqual(manifest["origin_trust_sha256"][receipt["id"]],first["sha256"])
                        self.assertEqual(manifest["state"],"NOT_ACTIVE")
                        native=frontend.render_web_ingress_candidate(plan,relay_bindings=bindings,
                            origin_trust_files={receipt["id"]:str(Path(directory.name)/(
                                "trust-"+__import__("hashlib").sha256(receipt["id"].encode()).hexdigest()+".pem"))},
                            http_port=18080,https_port=18443,tls_internal_port=16443,
                            stream_module_path=str(module),pid_path=str(root/"candidate.pid"),
                            temp_root=str(root/"nginx"),native_socket_dir=root/"source")
                        self.assertIn("proxy_pass http://unix:",native)
                        self.assertIn("proxy_set_header X-Real-IP $remote_addr;",native)
                        self.assertNotIn("proxy_ssl_verify",native)

                    finally:
                        directory.cleanup()
                    for ref in ("../outside","none","/absolute"):
                        with self.subTest(ref=ref),self.assertRaises(tls.McpTlsError):
                            tls.stage_remote_service_origin_trust(root,reference=ref,ca_path=ca_path)
                    ca_path.write_bytes(self.material(("portal.example.com",))[0])
                    with self.assertRaisesRegex(tls.McpTlsError,"CA certificates only"):
                        tls.stage_remote_service_origin_trust(root,reference="private-origin",ca_path=ca_path)
                    self.assertEqual(tls.remote_service_origin_trust_status(root),[first])
                    ca_path.write_bytes(pem(self.other_ca))
                    replaced=tls.stage_remote_service_origin_trust(root,reference="private-origin",ca_path=ca_path)
                    self.assertNotEqual(replaced["sha256"],first["sha256"])
                    with self.assertRaisesRegex(ValueError,"stale"):
                        frontend.assert_pending_web_ingress_plan_current(plane,plan)
                    with self.assertRaisesRegex(tls.McpTlsError,"changed"):
                        tls._read_reviewed_origin_trust(root,"private-origin",expected_sha256=first["sha256"])
                    self.assertFalse(tls.active_dir(root).exists())
                finally:
                    plane.close()

    def test_native_origin_tls_relay_verified_and_denied(self):
        import socket
        import ssl
        import threading
        import frp_frontend as frontend
        import frp_egress_control as policy
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            cert,key,chain=self.material(("backend.internal",))
            paths=[root/name for name in ("leaf.pem","key.pem","ca.pem")]
            for path,data in zip(paths,(cert,key,chain)):
                path.write_bytes(data)
                path.chmod(0o600)
            trust=tls.stage_remote_service_origin_trust(root,reference="private-origin",ca_path=paths[2])
            route=dict(state="REVIEWED_INTENT",application="https",tls_mode="server",
                origin_tls_name="backend.internal",origin_trust="SERVER_MANAGED",
                origin_trust_ref="private-origin",origin_trust_sha256=trust["sha256"])
            server_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(str(paths[0]),str(paths[1]))
            request=b"GET / HTTP/1.1\r\nHost: backend.internal\r\nConnection: close\r\n\r\n"
            response=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
            for name,allowed,expected in (("backend.internal",True,policy.AUDIT_UPSTREAM_CLOSED),
                    ("wrong.internal",True,policy.AUDIT_RELAY_FAILURE),
                    ("backend.internal",False,policy.AUDIT_POLICY_REVOKED)):
                with self.subTest(name=name,allowed=allowed):
                    context,hostname=frontend.native_origin_tls_context(root,dict(route,origin_tls_name=name))
                    self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
                    self.assertTrue(context.check_hostname)
                    received=[]
                    outcomes=[]
                    client,ingress=socket.socketpair()
                    upstream,origin=socket.socketpair()
                    with client,ingress,upstream,origin:
                        client.settimeout(8)
                        origin.settimeout(8)
                        def serve():
                            try:
                                with server_context.wrap_socket(origin,server_side=True) as secured:
                                    data=b""
                                    while b"\r\n\r\n" not in data:
                                        chunk=secured.recv(4096)
                                        if not chunk:
                                            break
                                        data+=chunk
                                    if data:
                                        received.append(data)
                                        secured.sendall(response)
                                        try:
                                            secured.unwrap().close()
                                        except OSError:
                                            pass
                            except (OSError,ssl.SSLError):
                                pass
                        def relay():
                            outcomes.append(frontend.relay_verified_https_origin(ingress,upstream,
                                context=context,hostname=hostname,authorize_fn=lambda:allowed,idle_timeout=5))
                        server=threading.Thread(target=serve,daemon=True)
                        worker=threading.Thread(target=relay,daemon=True)
                        client.sendall(request)
                        server.start()
                        worker.start()
                        output=b""
                        try:
                            while True:
                                data=client.recv(4096)
                                if not data:
                                    break
                                output+=data
                        except ConnectionResetError:
                            pass
                        worker.join(8)
                        server.join(8)
                        self.assertFalse(worker.is_alive())
                        self.assertFalse(server.is_alive())
                        self.assertEqual(outcomes,[expected])
                        self.assertEqual(received,[request] if expected==policy.AUDIT_UPSTREAM_CLOSED else [])
                        self.assertEqual(output,response if expected==policy.AUDIT_UPSTREAM_CLOSED else b"")
            with self.assertRaises(ValueError):
                frontend.native_origin_tls_context(root,dict(route,origin_trust_sha256="missing"))
            with self.assertRaises(ValueError):
                frontend.native_origin_tls_context(root,dict(route,origin_trust="CANDIDATE_MATERIAL_REQUIRED"))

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
                    report = json.loads(output.getvalue())
                    self.assertEqual(report["state"],"NOT_READY")
                    self.assertEqual(report["assigned_scope_coverage"]["publications"], [])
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
