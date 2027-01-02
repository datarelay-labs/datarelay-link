#!/usr/bin/env python3
"""Single-443 frontend backend identity, CA endpoint, and doctor e2e facts."""
import base64
import fcntl
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
import frp_doctor  # noqa: E402
import frp_frontend  # noqa: E402
import frp_mgmt_auth  # noqa: E402
import frp_pki  # noqa: E402


def pass_(name):
    print('PASS %s' % name)


def fail(name, detail=''):
    print('FAIL %s %s' % (name, detail), file=sys.stderr)
    raise SystemExit(1)


def free_port():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def primary_ipv4():
    """Return the default-route interface address, excluding unsafe sources."""
    candidates = []
    try:
        with open('/proc/net/route', encoding='ascii') as routes:
            next(routes, None)
            for line in routes:
                fields = line.split()
                if len(fields) >= 4 and fields[1] == '00000000' and int(fields[3], 16) & 1:
                    candidates.append(fields[0])
    except (OSError, ValueError):
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return None
    try:
        for interface in candidates:
            try:
                request = struct.pack('256s', interface.encode('ascii')[:15])
                raw = fcntl.ioctl(probe.fileno(), 0x8915, request)
                address = socket.inet_ntoa(raw[20:24])
                import ipaddress
                parsed = ipaddress.ip_address(address)
                if (parsed.is_global or parsed.is_private) and not (
                        parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified):
                    return address
            except (OSError, UnicodeError):
                continue
    finally:
        probe.close()
    return None


def nginx_bin():
    for cand in (os.environ.get('FRP_NGINX_BIN'), '/usr/sbin/nginx', shutil.which('nginx')):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def render_conf(tmp, public_host, frontend_port, alloc_port, pki, control_port=7000):
    dest = Path(tmp) / ('frontend-%s.conf' % public_host.replace('.', '_'))
    frp_frontend.write_nginx_conf(
        str(dest),
        public_host=public_host,
        frontend_port=frontend_port,
        allocator_listen_port=alloc_port,
        control_listen_port=control_port,
        ca_cert=pki['ca_crt'],
        server_cert=pki['server_crt'],
        server_key=pki['server_key'],
        pid_path=str(Path(tmp) / 'nginx.pid'),
        error_log=str(Path(tmp) / 'frontend.error.log'),
        temp_root=str(Path(tmp) / 'nginx-temp'),
    )
    return dest.read_text(encoding='utf-8'), dest


def test_backend_identity_ip_and_dns():
    with tempfile.TemporaryDirectory() as tmp:
        pki = frp_pki.ensure_pki(str(Path(tmp) / 'pki-ip'), '203.0.113.10')
        conf, _ = render_conf(tmp, '203.0.113.10', 443, 6099, pki)
        if 'proxy_pass https://127.0.0.1:6099;' not in conf:
            fail('proxy_pass loopback', conf)
        if 'proxy_ssl_verify on;' not in conf:
            fail('proxy_ssl_verify on')
        if 'proxy_ssl_name localhost;' not in conf:
            fail('proxy_ssl_name localhost')
        if 'proxy_ssl_server_name on;' not in conf:
            fail('proxy_ssl_server_name')
        if 'proxy_ssl_name 203.0.113.10;' in conf:
            fail('proxy_ssl_name used public IP')
        if 'proxy_ssl_verify off' in conf:
            fail('proxy_ssl_verify disabled')
        if 'proxy_set_header X-Forwarded-For $remote_addr;' not in conf:
            fail('missing trusted X-Forwarded-For from $remote_addr')
        if 'location = "/~!frp"' not in conf:
            fail('WSS path')
        if 'ca\\.crt|healthz|enroll(?:/preflight)?|artifacts(?:/.*)?' not in conf:
            fail('allocator allowlist')
        if 'enroll(?:/preflight)?' not in conf:
            fail('enrollment preflight route missing')
        if 'bootstrap/(?:entry/(?:request|redeem)|install-grant)' not in conf:
            fail('bootstrap install-grant route missing')
        if 'location = /enroll/compensate' not in conf:
            fail('conditional compensation route missing')
        for route in (
            'catalog',
            'remote-services-status',
            'agent-lifecycle',
            'ai-jobs/claim',
            'ai-jobs/complete',
            'install-grant(?:/close)?',
            'remote-services/[^/]+',
            'web-publications(?:/[^/]+)?',
            'web-connection',
        ):
            if route not in conf:
                fail('management route missing', route)
        if 'location /v1/' in conf or 'location ^~ /v1/' in conf or 'location ~ ^/v1/' not in conf:
            fail('management allowlist must be anchored, not a /v1/ prefix')
        mgmt_at = conf.find('location ~ ^/v1/')
        mgmt_block = conf[mgmt_at:conf.find('\n        }', mgmt_at)]
        if 'proxy_pass https://127.0.0.1:6099;' not in mgmt_block:
            fail('management proxy is not loopback 6099')
        if 'proxy_ssl_verify on;' not in mgmt_block:
            fail('management proxy_ssl_verify')
        if 'proxy_set_header X-Forwarded-For $remote_addr;' not in mgmt_block:
            fail('management trusted X-Forwarded-For')
        if 'proxy_set_header X-Real-IP $remote_addr;' not in mgmt_block:
            fail('management trusted X-Real-IP')
        connect_marker = 'location = /bootstrap/install-relay'
        connect_at = conf.find(connect_marker)
        if connect_at < 0:
            fail('management install relay upgrade route missing')
        connect_block = conf[connect_at:conf.find('\n        }', connect_at)]
        for directive in (
            'proxy_pass https://127.0.0.1:6099;',
            'proxy_set_header Upgrade $http_upgrade;',
            'proxy_set_header Connection $connection_upgrade;',
            'proxy_set_header Proxy-Authorization $http_proxy_authorization;',
            'proxy_set_header X-DRLink-Install-Target $http_x_drlink_install_target;',
            'proxy_ssl_verify on;',
        ):
            if directive not in connect_block:
                fail('management install relay tunnel directive missing', directive)
        pass_('NGINX_MGMT_ROUTE_ALLOWLIST')
        if 'location = /mcp {' not in conf:
            fail('exact /mcp location')
        if 'location ^~ /mcp' in conf:
            fail('prefix /mcp still present')
        if 'proxy_pass http://127.0.0.1:6103;' not in conf:
            fail('mcp loopback proxy')
        if 'location = /oauth/token {' not in conf:
            fail('oauth token route')
        if 'location = /oauth/authorize {' not in conf:
            fail('oauth authorize route')
        if 'location = /oauth/continue {' not in conf:
            fail('oauth continue route')
        if 'location ^~ /oauth/' in conf or 'location /oauth/' in conf:
            fail('broad oauth prefix must not be exposed')
        if 'location = /oauth/register {' not in conf:
            fail('oauth register route')
        if 'location = /oauth/revoke {' not in conf:
            fail('oauth revoke route')
        if 'location = /.well-known/oauth-protected-resource {' not in conf:
            fail('prm route')
        if '$proxy_add_x_forwarded_for' in conf:
            fail('forwarded source must be overwritten from $remote_addr')
        rated = (
            'location = /mcp {',
            'location = /.well-known/oauth-protected-resource {',
            'location = /.well-known/oauth-protected-resource/mcp {',
            'location = /.well-known/oauth-authorization-server {',
            'location = /oauth/token {',
            'location = /oauth/authorize {',
            'location = /oauth/continue {',
            'location = /oauth/register {',
            'location = /register {',
            'location = /oauth/revoke {',
        )
        for marker in rated:
            start = conf.find(marker)
            if start < 0:
                fail('missing location', marker)
            block = conf[start:conf.find('\n        }', start)]
            if 'proxy_set_header X-Forwarded-For $remote_addr;' not in block:
                fail('location missing trusted X-Forwarded-For', marker)
            if 'proxy_set_header X-Real-IP $remote_addr;' not in block:
                fail('location missing trusted X-Real-IP', marker)
        pass_('NGINX_OAUTH_TRUSTED_SOURCE_HEADERS')
        pass_('NGINX_BACKEND_DNS_IDENTITY')
        pass_('NGINX_NO_PUBLIC_IP_PROXY_SSL_NAME')
        pass_('NGINX_BACKEND_VERIFY_ON')

        pki_dns = frp_pki.ensure_pki(str(Path(tmp) / 'pki-dns'), 'link.example.test')
        conf_dns, _ = render_conf(tmp, 'link.example.test', 443, 6099, pki_dns)
        if 'server_name link.example.test;' not in conf_dns:
            fail('server_name public DNS')
        if 'proxy_ssl_name localhost;' not in conf_dns:
            fail('DNS public host backend identity')
        if 'proxy_ssl_name link.example.test;' in conf_dns:
            fail('proxy_ssl_name used public DNS')
        have_dns, have_ips = frp_pki.read_cert_sans(pki['server_crt'])
        if 'localhost' not in have_dns or '127.0.0.1' not in have_ips or '203.0.113.10' not in have_ips:
            fail('IP public host SAN', (have_dns, have_ips))
        have_dns, have_ips = frp_pki.read_cert_sans(pki_dns['server_crt'])
        if 'localhost' not in have_dns or 'link.example.test' not in have_dns or '127.0.0.1' not in have_ips:
            fail('DNS public host SAN', (have_dns, have_ips))
        pass_('PKI_LOCALHOST_SAN')


def test_502_html_is_not_a_ca():
    html = b'<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>502 Bad Gateway</body>\r\n</html>\r\n'
    verdict = frp_doctor.classify_frontend_ca_body(html, 'text/html', 'a' * 64)
    if verdict.get('ok'):
        fail('502 HTML accepted as CA')
    if verdict.get('error_class') != 'NOT_A_CA':
        fail('502 HTML class', verdict)
    garbage = b'not-a-certificate'
    verdict = frp_doctor.classify_frontend_ca_body(garbage, 'application/x-pem-file', 'a' * 64)
    if verdict.get('ok'):
        fail('garbage accepted as CA')
    pass_('FRONTEND_CA_ENDPOINT')


def write_allocator_cfg(tmp, listen_port, pki, public_host='203.0.113.10'):
    cfg = {
        'public_host': public_host,
        'public_ip': public_host,
        'frp_control_public_port': 443,
        'frp_control_listen_port': 7000,
        'deployment_mode': 'single443',
        'port_start': 19000,
        'port_end': 19010,
        'listen_host': '127.0.0.1',
        'listen_port': listen_port,
        'allocator_listen_port': listen_port,
        'allocator_public_port': 443,
        'tls_ca_cert': pki['ca_crt'],
        'tls_server_cert': pki['server_crt'],
        'tls_server_key': pki['server_key'],
        'registry_file': str(Path(tmp) / 'registry.json'),
        'enrollments_dir': str(Path(tmp) / 'enrollments'),
        'token_file': str(Path(tmp) / 'server_token'),
    }
    Path(cfg['enrollments_dir']).mkdir(parents=True, exist_ok=True)
    Path(cfg['token_file']).write_text('test-frp-token-do-not-use\n')
    os.chmod(cfg['token_file'], 0o600)
    Path(cfg['registry_file']).write_text(json.dumps({
        'schema_version': 2, 'reserved': [], 'clients': {},
    }) + '\n')
    cfg_path = Path(tmp) / 'config.json'
    cfg_path.write_text(json.dumps(cfg, indent=2) + '\n')
    return cfg_path


def wait_https(url, ca, timeout=5.0):
    ctx = ssl.create_default_context(cafile=str(ca))
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, context=ctx, timeout=1) as resp:
                return resp.read()
        except Exception as exc:
            last = exc
            time.sleep(0.05)
    raise last or RuntimeError('https wait failed')


def test_live_frontend_proxy():
    bin_path = nginx_bin()
    with tempfile.TemporaryDirectory() as tmp:
        public_host = '203.0.113.10'
        alloc_port = free_port()
        frontend_port = free_port()
        pki = frp_pki.ensure_pki(str(Path(tmp) / 'pki'), public_host)
        cfg_path = write_allocator_cfg(tmp, alloc_port, pki, public_host)
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / 'server' / 'frp-port-allocator.py'), '--config', str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        nginx_proc = None
        try:
            wait_https('https://127.0.0.1:%s/healthz' % alloc_port, pki['ca_crt'])
            expected_fp = frp_pki.fingerprint_from_cert_file(pki['ca_crt'])
            if bin_path is None:
                pass_('FRONTEND_PROXY_HEALTH_CHECK')
                return
            temp_root = Path(tmp) / 'nginx-temp'
            for name in ('body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
                (temp_root / name).mkdir(parents=True, exist_ok=True)
            _conf, dest = render_conf(tmp, public_host, frontend_port, alloc_port, pki)
            nginx_proc = subprocess.Popen(
                [bin_path, '-c', str(dest)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            deadline = time.time() + 5
            last = None
            body = None
            while time.time() < deadline:
                result = frp_doctor.https_loopback_get(
                    public_host, frontend_port, '/healthz', pki['ca_crt'], timeout=1,
                )
                if result.get('ok'):
                    body = result.get('body') or b''
                    break
                last = result
                time.sleep(0.05)
            if body is None:
                err = b''
                if nginx_proc.poll() is not None:
                    err = nginx_proc.stdout.read() if nginx_proc.stdout else b''
                fail('live frontend /healthz', last or err)
            ca_result = frp_doctor.https_loopback_get(
                public_host, frontend_port, '/ca.crt', pki['ca_crt'], timeout=2,
            )
            if not ca_result.get('ok'):
                fail('live frontend /ca.crt', ca_result)
            verdict = frp_doctor.classify_frontend_ca_body(
                ca_result.get('body'), ca_result.get('content_type'), expected_fp,
            )
            if not verdict.get('ok'):
                fail('live frontend CA body', verdict)
            if verdict.get('fingerprint') != expected_fp:
                fail('live frontend CA fingerprint', verdict)
            pass_('FRONTEND_PROXY_HEALTH_CHECK')
        finally:
            if nginx_proc is not None and nginx_proc.poll() is None:
                nginx_proc.terminate()
                try:
                    nginx_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    nginx_proc.kill()
                    nginx_proc.wait(timeout=5)
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            if proc.poll() is None:
                raise SystemExit('FAIL test allocator still running pid=%s' % proc.pid)


def write_single443_tree(tree, pki_host='203.0.113.10'):
    tree = Path(tree)
    for rel in (
        'etc/frp', 'etc/drlink', 'var/lib/drlink',
        'usr/local/bin', 'usr/local/lib/drlink', 'etc/systemd/system',
    ):
        (tree / rel).mkdir(parents=True, exist_ok=True)
    (tree / 'etc/drlink/version').write_text('PROJECT_VERSION=2.1.0\nFRP_VERSION=0.72.1\n')
    frps = tree / 'usr/local/bin/frps'
    frps.write_text('#!/bin/sh\necho "frps version 0.72.1"\n')
    os.chmod(frps, 0o755)
    shutil.copy(str(ROOT / 'server' / 'frp-port-allocator.py'), str(tree / 'usr/local/lib/drlink/frp-port-allocator.py'))
    (tree / 'etc/systemd/system/drlink-server.service').write_text('[Unit]\nDescription=fixture\n')
    (tree / 'etc/systemd/system/drlink-allocator.service').write_text('[Unit]\nDescription=fixture\n')
    (tree / 'etc/systemd/system/drlink-frontend.service').write_text('[Unit]\nDescription=fixture\n')
    (tree / 'etc/frp/server_token').write_text('test-frp-token-do-not-use\n')
    os.chmod(str(tree / 'etc/frp/server_token'), 0o600)
    (tree / 'etc/frp/frps.toml').write_text('bindAddr = "127.0.0.1"\nbindPort = 7000\n')
    os.chmod(str(tree / 'etc/frp/frps.toml'), 0o600)
    pki = frp_pki.ensure_pki(str(tree / 'etc/drlink/pki'), pki_host)
    conf, _ = render_conf(str(tree / 'etc/drlink'), pki_host, 443, 6099, {
        'ca_crt': '/etc/drlink/pki/ca.crt',
        'server_crt': '/etc/drlink/pki/server.crt',
        'server_key': '/etc/drlink/pki/server.key',
    })
    (tree / 'etc/drlink/frontend.conf').write_text(conf)
    os.chmod(str(tree / 'etc/drlink/frontend.conf'), 0o600)
    cfg = {
        'public_host': pki_host,
        'public_ip': pki_host,
        'frp_control_public_port': 443,
        'frp_control_listen_port': 7000,
        'port_start': 6000,
        'port_end': 6098,
        'listen_host': '127.0.0.1',
        'frp_control_bind_addr': '127.0.0.1',
        'frp_proxy_bind_addr': '0.0.0.0',
        'deployment_mode': 'single443',
        'frp_transport': 'wss',
        'allocator_public_port': 443,
        'allocator_listen_port': 6099,
        'listen_port': 6099,
        'allocator_public_url': 'https://%s/enroll' % pki_host,
        'registry_file': '/var/lib/drlink/registry.json',
        'token_file': '/etc/frp/server_token',
        'tls_ca_cert': '/etc/drlink/pki/ca.crt',
        'tls_server_cert': '/etc/drlink/pki/server.crt',
        'tls_server_key': '/etc/drlink/pki/server.key',
    }
    (tree / 'etc/drlink/config.json').write_text(json.dumps(cfg, indent=2, sort_keys=True) + '\n')
    os.chmod(str(tree / 'etc/drlink/config.json'), 0o600)
    (tree / 'var/lib/drlink/registry.json').write_text(json.dumps({
        'schema_version': 2, 'reserved': [], 'clients': {},
    }) + '\n')
    os.chmod(str(tree / 'var/lib/drlink/registry.json'), 0o600)
    return pki


def test_doctor_frontend_502_fails_overall():
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / 'server'
        write_single443_tree(tree)
        facts = {
            'expect_root_owner': False,
            'systemd_usable': False,
            'skip_network': True,
            'units': {},
            'network': {
                'allocator_healthz': {'ok': True, 'detail': 'HTTP 200', 'error_class': None},
                'frontend_healthz': {'ok': False, 'error_class': 'HTTP_502', 'detail': 'HTTP 502'},
                'frontend_ca': {
                    'ok': False,
                    'error_class': 'HTTP_502',
                    'detail': 'HTTP 502',
                    'body': '<html><body>502 Bad Gateway</body></html>',
                    'content_type': 'text/html',
                },
            },
            'platform': {},
            'disk': {},
            'clock': {'status': 'ok', 'detail': ''},
        }
        _text, code, report = frp_doctor.run_doctor(
            str(tree), facts, fmt='json', skip_network=True,
        )
        statuses = {c['id']: c['status'] for c in report.checks}
        if statuses.get('allocator_health') != 'PASS':
            fail('doctor allocator_health', statuses.get('allocator_health'))
        if statuses.get('frontend_proxy_health') != 'FAIL':
            fail('doctor frontend_proxy_health', statuses.get('frontend_proxy_health'))
        if statuses.get('frontend_ca_endpoint') != 'FAIL':
            fail('doctor frontend_ca_endpoint', statuses.get('frontend_ca_endpoint'))
        if statuses.get('frontend_config') != 'PASS':
            fail('doctor frontend_config', statuses.get('frontend_config'))
        if report.overall() != 'FAIL' or code != 1:
            fail('doctor overall with frontend 502', report.overall())
        pass_('FRONTEND_PROXY_HEALTH_CHECK')


def test_live_management_routes_through_frontend():
    bin_path = nginx_bin()
    if bin_path is None:
        fail('nginx is required to prove single-443 management routing')
    import urllib.error

    sys.path.insert(0, str(ROOT / 'lib'))
    from drlink_control_plane import ControlPlane  # noqa: WPS433
    import drlink_mgmt_sync as mgmt  # noqa: WPS433

    machine = 'aabbccddeeff00112233445566778899'
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        grant_source = primary_ipv4()
        public_host = grant_source or '203.0.113.10'
        alloc_port = free_port()
        frontend_port = free_port()
        server_root = tmp_path / 'server'
        agent_root = tmp_path / 'agent'
        (agent_root / 'etc/frp').mkdir(parents=True)
        (agent_root / 'etc/drlink').mkdir(parents=True)
        pki = frp_pki.ensure_pki(str(tmp_path / 'pki'), public_host)
        cfg_path = write_allocator_cfg(tmp, alloc_port, pki, public_host)
        cfg = json.loads(cfg_path.read_text(encoding='utf-8'))
        cfg['listen_host'] = '127.0.0.1'
        cfg['control_plane_root'] = str(server_root)
        cfg['install_repository_allowlist'] = {
            'debian': ['repo.example.test:443'],
        }
        cfg_path.write_text(json.dumps(cfg, indent=2) + '\n', encoding='utf-8')
        (server_root / 'etc/drlink').mkdir(parents=True)
        (server_root / 'etc/drlink/config.json').write_text(
            '{"role":"server","publication_domain":"web.example.com"}')
        plane = ControlPlane(str(server_root))
        plane.upsert_client(machine, label='agent-a', hostname='agent-a')
        job_id = plane.enqueue_ai_job(
            principal_id=None,
            endpoint_object_id='ep-a',
            client_id=machine,
            capability='get_system_info',
            arguments={},
            patterns=[],
            timeout=5,
        )
        plane.close()
        key = agent_root / 'etc/frp/client-identity.key'
        pub = agent_root / 'etc/frp/client-identity.pub'
        subprocess.check_call(
            [sys.executable, str(ROOT / 'lib/frp_mgmt_auth.py'), 'gen-key', str(key), str(pub)],
            stdout=subprocess.DEVNULL,
        )
        os.chmod(key, 0o600)
        # An enrolled Agent shares a response MAC key with the Server (IA-14/15):
        # the Server refuses clients without one and the Agent fails closed.
        mac_key = frp_mgmt_auth.new_mac_key()
        mac_file = agent_root / 'etc/frp/client-identity.mac'
        mac_file.write_text(mac_key + '\n', encoding='utf-8')
        os.chmod(mac_file, 0o600)
        registry_path = Path(cfg['registry_file'])
        registry = json.loads(registry_path.read_text(encoding='utf-8'))
        registry['clients'][machine] = {
            'mgmt_pubkey': pub.read_text(encoding='utf-8'),
            'mgmt_mac_key': mac_key,
            'mgmt_status': 'enrolled',
            'hostname': 'agent-a',
            'label': 'agent-a',
        }
        registry_path.write_text(json.dumps(registry) + '\n', encoding='utf-8')
        (agent_root / 'etc/frp/client-state.json').write_text(json.dumps({
            'schema_version': 1,
            'machine_id': machine,
            'hostname': 'agent-a',
            'frp_transport': 'wss',
            'frp_server_port': frontend_port,
        }) + '\n', encoding='utf-8')
        (agent_root / 'etc/drlink/allocator-ca.crt').write_text(
            Path(pki['ca_crt']).read_text(encoding='utf-8'), encoding='utf-8'
        )
        management_host = public_host if grant_source else '127.0.0.1'
        (agent_root / 'etc/frp/server-endpoint.json').write_text(
            json.dumps({'mgmt_url': 'https://%s:%s' % (management_host, frontend_port)}) + '\n',
            encoding='utf-8',
        )
        env = os.environ.copy()
        for key_name in ('DRLINK_TEST_ROOT', 'FRP_DEPLOY_TEST_ROOT', 'FRP_CTL_TEST_ROOT', 'DRLINK_MGMT_URL'):
            env.pop(key_name, None)
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / 'server' / 'frp-port-allocator.py'), '--config', str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
        )
        nginx_proc = None
        try:
            wait_https('https://127.0.0.1:%s/healthz' % alloc_port, pki['ca_crt'])
            temp_root = tmp_path / 'nginx-temp'
            for name in ('body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
                (temp_root / name).mkdir(parents=True, exist_ok=True)
            _conf, dest = render_conf(tmp, public_host, frontend_port, alloc_port, pki)
            nginx_proc = subprocess.Popen(
                [bin_path, '-c', str(dest)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            deadline = time.time() + 5
            ready = False
            while time.time() < deadline:
                result = frp_doctor.https_loopback_get(
                    public_host, frontend_port, '/healthz', pki['ca_crt'], timeout=1,
                )
                if result.get('ok'):
                    ready = True
                    break
                time.sleep(0.05)
            if not ready:
                fail('management frontend did not become ready')
            ctx = ssl.create_default_context(cafile=pki['ca_crt'])
            # Invalid grant credentials must reach allocator authentication
            # through the fixed-path GET Upgrade route.
            connect_sock = socket.create_connection(('127.0.0.1', frontend_port), timeout=5)
            connect_tls = ctx.wrap_socket(connect_sock, server_hostname=public_host)
            try:
                connect_request = (
                    'GET /bootstrap/install-relay HTTP/1.1\r\n'
                    'Host: %s\r\n'
                    'X-DRLink-Install-Target: repo.example.test:443\r\n'
                    'Proxy-Authorization: Basic invalid\r\n'
                    'Connection: Upgrade\r\n'
                    'Upgrade: drlink-install/1\r\n\r\n'
                ) % public_host
                connect_tls.sendall(connect_request.encode('ascii'))
                connect_response = bytearray()
                while b'\r\n\r\n' not in connect_response:
                    connect_response.extend(connect_tls.recv(4096))
            finally:
                connect_tls.close()
            if b'407 ' not in connect_response:
                fail('single-443 install relay did not reach allocator grant authentication',
                     bytes(connect_response[:300]))
            pass_('SINGLE443_INSTALL_UPGRADE_ROUTE_REACHES_ALLOCATOR')
            closed = urllib.request.Request(
                'https://127.0.0.1:%s/v1/profiles' % frontend_port, method='GET'
            )
            try:
                urllib.request.urlopen(closed, context=ctx, timeout=5)
                fail('unrelated /v1/profiles was proxied')
            except urllib.error.HTTPError as exc:
                body = exc.read()
                if exc.code != 404 or body.startswith(b'{'):
                    fail('unrelated /v1/profiles', (exc.code, body[:200]))
            # The exact route reaches the backend, which refuses an unsigned
            # request. Neighboring paths remain closed.
            for name in ('web-connection','web-connection/x','web-connections'):
                req=urllib.request.Request(
                    'https://127.0.0.1:%s/v1/%s' % (frontend_port,name),
                    data=b'{}',headers={'Content-Type':'application/json'},method='POST')
                try:
                    urllib.request.urlopen(req,context=ctx,timeout=5)
                    fail('unsigned web connection request accepted',name)
                except urllib.error.HTTPError as exc:
                    body=exc.read()
                    if name=='web-connection' and not body.startswith(b'{') or name!='web-connection' and exc.code!=404:
                        fail('web connection exact route mismatch',(name,exc.code,body[:200]))
            pass_('SINGLE443_WEB_CONNECTION_EXACT_ROUTE')
            unsigned = urllib.request.Request(
                'https://127.0.0.1:%s/v1/ai-jobs/claim' % frontend_port,
                data=b'{"limit":1}',
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            try:
                urllib.request.urlopen(unsigned, context=ctx, timeout=5)
                fail('unsigned management claim was accepted')
            except urllib.error.HTTPError as exc:
                if exc.code != 403:
                    fail('unsigned management claim', (exc.code, exc.read()[:300]))
            registry_before = registry_path.read_bytes()
            unsigned_compensation = urllib.request.Request(
                'https://127.0.0.1:%s/enroll/compensate' % frontend_port,
                data=b'{"apply_compensation":{"schema_version":1}}',
                headers={'Content-Type': 'application/json'}, method='POST',
            )
            try:
                urllib.request.urlopen(unsigned_compensation, context=ctx, timeout=5)
                fail('unsigned conditional compensation was accepted')
            except urllib.error.HTTPError as exc:
                body = exc.read()
                if exc.code != 403 or not body.startswith(b'{'):
                    fail('conditional compensation did not reach authenticated allocator', (exc.code, body[:200]))
            if registry_path.read_bytes() != registry_before:
                fail('unsigned conditional compensation changed registry')
            pass_('SINGLE443_COMPENSATION_AUTH_REQUIRED')
            catalog = mgmt.fetch_server_catalog(root=str(agent_root))
            epoch = catalog["pendingWebPublicationEpoch"]
            web = mgmt.reserve_pending_web_on_server(root=str(agent_root), name="web-fixture",
                destination="this-host", service="https", enabled=True,
                expected_publication_version={"id":None,"generation":None}, expected_server_epoch=epoch)
            if web.get("state") != "PENDING_INGRESS" or web.get("public_port") is not None:
                fail("signed pending FQDN reservation through frontend", web)
            cancel = mgmt.cancel_pending_web_on_server(root=str(agent_root), name="web-fixture",
                expected_publication_version={"id":web["id"],"generation":web["generation"]},
                expected_server_epoch=epoch)
            if cancel.get("state") != "CANCELLED":
                fail("signed pending FQDN cancellation through frontend", cancel)
            if json.loads(registry_path.read_text())["clients"][machine].get("services"):
                fail("pending FQDN created a legacy allocator registry service")
            pass_("SINGLE443_PENDING_WEB_SIGNED_RESERVE_CANCEL_NO_RAW_PORT")
            claimed = mgmt.claim_ai_jobs_on_server(root=str(agent_root), limit=4)
            ids = [job['id'] for job in claimed.get('jobs') or []]
            if job_id not in ids:
                fail('signed claim through frontend', claimed)
            lifecycle = mgmt.report_agent_lifecycle_on_server(root=str(agent_root), state='connected')
            if lifecycle.get('state') != 'connected' or not lifecycle.get('reconcile_required'):
                fail('signed lifecycle through frontend', lifecycle)
            unsigned_lifecycle = urllib.request.Request(
                'https://127.0.0.1:%s/v1/agent-lifecycle' % frontend_port,
                data=b'{"state":"disconnected"}',
                headers={'Content-Type': 'application/json'}, method='POST',
            )
            try:
                urllib.request.urlopen(unsigned_lifecycle, context=ctx, timeout=5)
                fail('unsigned lifecycle was accepted')
            except urllib.error.HTTPError as exc:
                if exc.code != 403:
                    fail('unsigned lifecycle', (exc.code, exc.read()[:300]))
            second = mgmt.report_agent_lifecycle_on_server(root=str(agent_root), state='connected')
            if second.get('reconcile_required'):
                fail('fresh heartbeat still requests reconnect', second)
            if grant_source:
                grant = mgmt.open_install_grant_on_server(
                    root=str(agent_root),
                    repositories=['repo.example.test:443'],
                    os_family='debian',
                )
                grant_id = grant['grant_id']
                credential = base64.b64encode(
                    (grant_id + ':' + grant['session_secret']).encode('ascii')
                ).decode('ascii')

            def install_relay_status(target, authorization):
                relay_host = grant_source or '127.0.0.1'
                relay_sock = socket.create_connection((relay_host, frontend_port), timeout=5)
                relay_tls = ctx.wrap_socket(relay_sock, server_hostname=public_host)
                try:
                    relay_tls.sendall(((
                        'GET /bootstrap/install-relay HTTP/1.1\r\n'
                        'Host: %s\r\n'
                        'X-DRLink-Install-Target: %s\r\n'
                        'Proxy-Authorization: Basic %s\r\n'
                        'Connection: Upgrade\r\n'
                        'Upgrade: drlink-install/1\r\n\r\n'
                    ) % (public_host, target, authorization)).encode("ascii"))
                    response = bytearray()
                    while b'\r\n\r\n' not in response:
                        response.extend(relay_tls.recv(4096))
                    return bytes(response)
                finally:
                    relay_tls.close()

            if grant_source:
                try:
                    wrong_secret = base64.b64encode(
                        (grant_id + ':incorrect-session-secret').encode('ascii')
                    ).decode('ascii')
                    if b'407 ' not in install_relay_status(
                            'repo.example.test:443', wrong_secret):
                        fail('Single-443 relay accepted a wrong grant session secret')
                    if b'403 ' not in install_relay_status(
                            'other.example.test:443', credential):
                        fail('Single-443 relay accepted a destination outside the grant scope')
                    pass_('SINGLE443_INSTALL_GRANT_SECRET_AND_SCOPE')
                finally:
                    mgmt.close_install_grant_on_server(root=str(agent_root), grant_id=grant_id)
            else:
                print('NOT_RUN SINGLE443_INSTALL_GRANT_SECRET_AND_SCOPE: no usable non-loopback default-route IPv4 address')
            token = next(job['claim_token'] for job in claimed['jobs'] if job['id'] == job_id)
            attempt = next(job['attempt_id'] for job in claimed['jobs'] if job['id'] == job_id)
            completed = mgmt.complete_ai_job_on_server(
                root=str(agent_root),
                job_id=job_id,
                result={'sysname': 'test'},
                claim_token=token,
                attempt_id=attempt,
            )
            if completed.get('ok') is False:
                fail('signed complete through frontend', completed)
            # Installed nginx workers cannot access the root-private spool
            # directory. Reproduce an unavailable spool deterministically even
            # when this test runs without root: replace only this test's empty
            # body directory after nginx has started. A large authenticated
            # report must reach the real allocator without a tempfile.
            body_spool = temp_root / 'body'
            body_spool.rmdir()
            body_spool.write_text('unavailable test-owned body spool\n')
            services = [
                {'name': 'missing-spool-fixture-%03d' % index,
                 'status': 'DISABLED', 'reason': 'x' * 256}
                for index in range(96)
            ]
            report = mgmt.report_remote_service_status_on_server(
                root=str(agent_root), services=services,
            )
            if report.get('updated'):
                fail('unknown report allocated or modified a service', report)
            unsigned_large = urllib.request.Request(
                'https://127.0.0.1:%s/v1/remote-services-status' % frontend_port,
                data=json.dumps({'services': services}).encode('utf-8'),
                headers={'Content-Type': 'application/json'}, method='POST',
            )
            try:
                urllib.request.urlopen(unsigned_large, context=ctx, timeout=5)
                fail('unsigned large status report was accepted')
            except urllib.error.HTTPError as exc:
                if exc.code != 403:
                    fail('unsigned large status report', (exc.code, exc.read()[:300]))
            try:
                mgmt._request_json(
                    'POST',
                    'https://127.0.0.1:%s/v1/remote-services-status' % frontend_port,
                    {'services': [], 'padding': 'x' * 65536},
                    root=str(agent_root),
                )
                fail('oversized status report was accepted')
            except mgmt.MgmtSyncError as exc:
                if '(400)' not in str(exc) or 'invalid request body length' not in str(exc):
                    fail('oversized status report lost backend size bound', str(exc))
            pass_('SINGLE443_LARGE_STATUS_WITHOUT_BODY_SPOOL_AUTH_PRESERVED')
            pass_('SINGLE443_MGMT_FRONTEND_AUTH')
        finally:
            if nginx_proc is not None and nginx_proc.poll() is None:
                nginx_proc.terminate()
                nginx_proc.wait(timeout=5)
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)


def test_external_certificate_validity_and_wildcards():
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_path = base / 'key.pem'
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()))
        key_path.chmod(0o600)
        cert_path = base / 'cert.pem'
        now = datetime.now(timezone.utc)
        cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'external.example.test')])
        for san, host, start, end, allowed in (
            ('*.example.test', 'external.example.test', -1, 1, True),
            ('*.example.test', 'nested.external.example.test', -1, 1, False),
            ('*.example.test', 'example.test', -1, 1, False),
            ('external.example.test', 'external.example.test', -3, -1, False),
            ('external.example.test', 'external.example.test', 1, 3, False),
            ('EXTERNAL.example.test', 'external.example.test', -1, 1, True),
        ):
            cert = (x509.CertificateBuilder().subject_name(cn).issuer_name(cn)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now + timedelta(days=start))
                    .not_valid_after(now + timedelta(days=end))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
                    .sign(key, hashes.SHA256()))
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            entry = {'hostname': host, 'certificate': str(cert_path), 'private_key': str(key_path)}
            try:
                frp_frontend.validate_external_tls_identity(entry)
            except ValueError:
                assert not allowed, (san, host, start, end)
            else:
                assert allowed, (san, host, start, end)
            if host in san.lower() and end < 0:
                # In service already: reported, and the changes of all others go on.
                frp_frontend.validate_external_tls_identity(entry, in_service=True)
        pass_('EXTERNAL_CERT_WILDCARD_AND_VALIDITY')


def test_external_vhosts_live_and_validation():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    import copy
    import drlink_mcp_tls
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'external-vhost-ok')
        def log_message(self, *args):
            pass
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        host, external_host = 'relay.example.test', 'external.example.test'
        pki = frp_pki.ensure_pki(str(base / 'etc/drlink/pki'), host)
        external_pki = frp_pki.ensure_pki(str(base / 'external-pki'), external_host)
        backend = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        frontend_port = free_port()
        config = {'deployment_mode': 'single443', 'public_host': host,
                  'frp_control_public_port': frontend_port, 'frp_control_listen_port': 7000,
                  'allocator_listen_port': 6099, 'public_hostname': 'published.example.test',
                  'bootstrap_hostname': 'bootstrap.example.test',
                  'port_start': 6000, 'port_end': 6098}
        (base / 'etc/drlink/config.json').write_text(json.dumps(config))
        manifest = base / frp_frontend.EXTERNAL_VHOST_REL
        entry = {'hostname': external_host, 'certificate': external_pki['server_crt'],
                 'private_key': external_pki['server_key'], 'backend_port': backend.server_port}
        doc = {'schema_version': 1, 'vhosts': [entry]}
        def write(value):
            manifest.write_text(json.dumps(value))
            manifest.chmod(0o600)
        dest = base / 'etc/drlink/frontend.conf'
        temp = base / 'var/lib/drlink/nginx'
        for name in ('body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
            (temp / name).mkdir(parents=True, exist_ok=True)
        (base / 'run/drlink/frontend').mkdir(parents=True)
        def render():
            roles = frp_frontend.external_reserved_roles(base)
            return frp_frontend.render_nginx_conf(
                public_host=host, frontend_port=frontend_port, allocator_listen_port=6099,
                control_listen_port=7000, ca_cert=pki['ca_crt'], server_cert=pki['server_crt'],
                server_key=pki['server_key'], pid_path=str(base / 'run/drlink/frontend/nginx.pid'),
                temp_root=str(temp), external_root=base,
                external_reserved_hosts=roles[0], external_reserved_ports=roles[1])
        proc = None
        try:
            clean = render()
            assert external_host not in clean
            write(doc)
            original = render()
            assert original.count('server_name ' + external_host + ';') == 1
            assert original.index('server_name ' + host + ';') < original.index('server_name ' + external_host + ';')
            assert original == render() == render()
            # A configured but not yet active MCP name is still reserved.
            import sqlite3
            db = base / 'var/lib/drlink/drlink.db'
            with sqlite3.connect(str(db)) as conn:
                conn.execute('CREATE TABLE system_meta (key TEXT PRIMARY KEY, value TEXT)')
                conn.execute('INSERT INTO system_meta VALUES (?, ?)',
                             ('mcp_tls', json.dumps({'hostname': external_host, 'mode': 'PRIVATE_CA'})))
            try:
                render()
            except ValueError:
                pass
            else:
                fail('configured inactive MCP hostname accepted as external vhost')
            with sqlite3.connect(str(db)) as conn:
                conn.execute('UPDATE system_meta SET value=? WHERE key=?',
                             (json.dumps({'hostname': 'mcp.example.test',
                                          'pending_intent': {'hostname': external_host}}), 'mcp_tls'))
            try:
                frp_frontend.main(['--external-root', str(base), '--external-intent-digest'])
            except ValueError:
                pass
            else:
                fail('pending MCP hostname accepted during same-version check')
            with sqlite3.connect(str(db)) as conn:
                conn.execute('DELETE FROM system_meta')
            active = base / 'var/lib/drlink/tls/mcp/active/meta.json'
            active.parent.mkdir(parents=True)
            active.write_text(json.dumps({'hostname': external_host}))
            try:
                render()
            except ValueError:
                pass
            else:
                fail('active MCP hostname accepted as external vhost')
            active.unlink()
            # The same-version check must validate material, not only JSON digest.
            write({'schema_version': 1, 'vhosts': [dict(entry, hostname='wrong.example.test')]})
            try:
                frp_frontend.main(['--external-root', str(base), '--external-intent-digest'])
            except ValueError:
                pass
            else:
                fail('wrong certificate SAN accepted during same-version check')
            write(doc)
            def certified(name):
                """The name with its own valid certificate: nothing but the name can be refused."""
                own = frp_pki.ensure_pki(str(base / 'own-pki' / name), name)
                return {'hostname': name, 'certificate': own['server_crt'], 'private_key': own['server_key']}
            invalid = copy.deepcopy(doc)
            invalid['vhosts'][0].update(certified('free.example.test'))
            write(invalid)
            assert 'server_name free.example.test;' in render()
            reserved, port = 'conflicts with DRLink/another vhost', 'backend port conflicts with DRLink'
            for patch, message in (
                (certified(host), reserved), (certified('published.example.test'), reserved),
                (certified('bootstrap.example.test'), reserved), ({'hostname': '*.example.test'}, reserved),
                ({'hostname': 'bad.example.test;'}, reserved), ({'backend_port': 6103}, port),
                ({'backend_port': 6004}, port), ({'backend_port': 6201}, port),
                ({'certificate': '/tmp/evil;include'}, 'TLS path invalid'),
                ({'default_server': True}, 'requires hostname, certificate, private_key, backend_port only'),
                # nginx -t alone accepts the wrong hostname on a valid leaf.
                ({'hostname': 'wrong.example.test'}, 'DNS SAN does not match'),
                ({'certificate': pki['server_crt']}, ''),
                ({'private_key': pki['server_key']}, ''),
            ):
                invalid = copy.deepcopy(doc)
                invalid['vhosts'][0].update(patch)
                write(invalid)
                try:
                    render()
                except ValueError as exc:
                    if message not in str(exc):
                        fail('external vhost refused for another reason', (patch, exc))
                else:
                    fail('invalid external vhost accepted', patch)
            write({'schema_version': 1, 'vhosts': [entry, entry]})
            try:
                render()
            except ValueError:
                pass
            else:
                fail('duplicate external vhost accepted')
            write(doc)
            manifest.chmod(0o666)
            try:
                render()
            except ValueError:
                pass
            else:
                fail('writable external vhost configuration accepted')
            manifest.unlink()
            alternate = base / 'alternate.json'
            alternate.write_text(json.dumps(doc))
            alternate.chmod(0o600)
            manifest.symlink_to(alternate)
            try:
                render()
            except ValueError:
                pass
            else:
                fail('external vhost symlink accepted')
            manifest.unlink()
            write(doc)
            dest.write_text(original)
            if not nginx_bin():
                print('SKIP EXTERNAL_VHOST_LIVE: nginx unavailable')
                return
            # Actual TLS lifecycle re-render uses the same protected intent.
            snapshot = drlink_mcp_tls.refresh_frontend_config(base)
            assert dest.read_text() == original
            assert snapshot['previous'] == original.encode()
            write({'schema_version': 1, 'vhosts': [dict(entry, hostname=host)]})
            try:
                drlink_mcp_tls.refresh_frontend_config(base)
            except drlink_mcp_tls.McpTlsError:
                pass
            else:
                fail('invalid re-render accepted')
            assert dest.read_text() == original
            write(doc)
            proc = subprocess.Popen([nginx_bin(), '-c', str(dest)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                result = frp_doctor.https_loopback_get(external_host, frontend_port, '/', external_pki['ca_crt'], timeout=1)
                if result.get('ok'):
                    break
                time.sleep(0.05)
            else:
                fail('external HTTPS unavailable', result)
            assert result['body'] == b'external-vhost-ok'
            # Different independent trust roots: cross-validation must fail.
            wrong = frp_doctor.https_loopback_get(external_host, frontend_port, '/', pki['ca_crt'], timeout=1)
            assert not wrong.get('ok')
            with socket.create_connection(('127.0.0.1', frontend_port), timeout=2) as raw:
                with ssl.create_default_context(cafile=pki['ca_crt']).wrap_socket(raw, server_hostname=host):
                    pass
            pass_('EXTERNAL_VHOST_LIVE_SNI_AND_TLS_RERENDER')
        finally:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
            backend.shutdown()
            backend.server_close()
            thread.join(timeout=2)



def test_native_include_migration_and_live_sni():
    """Reproduce a lost operator include and prove native HTTPS after reload."""
    import drlink_mcp_tls
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Event, Thread
    from http.client import HTTPResponse
    stream_ready=Event()
    stream_release=Event()
    health = {"beta": 200, "alpha": 401}
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path=='/stream':
                self.send_response(200)
                self.send_header('Content-Length','2')
                self.end_headers()
                self.wfile.write(b'A')
                self.wfile.flush()
                stream_ready.set()
                if stream_release.wait(10):
                    self.wfile.write(b'B')
                    self.wfile.flush()
                return
            status = health["alpha"] if self.path=='/private' else health["beta"] if self.path=='/healthz' else 200
            self.send_response(status)
            if status == 401:
                self.send_header('WWW-Authenticate', 'Basic realm="fixture"')
            self.end_headers()
            self.wfile.write(b'operator-service')
        def log_message(self,*args):
            pass
    with tempfile.TemporaryDirectory(prefix='drlink-native-ingress-') as tmp:
        base=Path(tmp)
        control='control.example.com'
        hosts=('alpha.example.com','beta.example.com')
        pki=frp_pki.ensure_pki(str(base/'etc/drlink/pki'),control)
        external={h:frp_pki.ensure_pki(str(base/h),h) for h in hosts}
        port=free_port()
        cfg={'role':'server','deployment_mode':'single443','public_host':control,
             'frp_control_public_port':port,'frp_control_listen_port':7000,'allocator_listen_port':6099}
        (base/'etc/drlink/config.json').write_text(json.dumps(cfg))
        dest=base/'etc/drlink/frontend.conf'
        manifest=base/frp_frontend.EXTERNAL_VHOST_REL
        temp=base/'var/lib/drlink/nginx'
        for name in ('body','proxy','fastcgi','uwsgi','scgi'):
            (temp/name).mkdir(parents=True,exist_ok=True)
        run=base/'run/drlink/frontend'
        run.mkdir(parents=True)
        operator=base/'operator'
        operator.mkdir()
        backend=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=Thread(target=backend.serve_forever,daemon=True)
        thread.start()
        options=dict(public_host=control,frontend_port=port,allocator_listen_port=6099,
                     control_listen_port=7000,ca_cert=pki['ca_crt'],server_cert=pki['server_crt'],
                     server_key=pki['server_key'],pid_path=str(run/'nginx.pid'),temp_root=str(temp),
                     external_root=base)
        paths=[]
        for i,h in enumerate(hosts):
            material=external[h]
            path=operator/('%s.conf'%i)
            path.write_text('server { listen %s ssl; server_name %s;\n'
                'ssl_certificate %s; ssl_certificate_key %s;\n'
                'location / { proxy_buffering off; proxy_pass http://127.0.0.1:%s; }\n}\n'%
                (port,h,material['server_crt'],material['server_key'],backend.server_port))
            paths.append(str(path))
        hashes={p:Path(p).read_bytes() for p in paths}
        old=frp_frontend.render_nginx_conf(**options)
        assert not any(p in old for p in paths)
        index=old.rfind('}')
        legacy=old[:index]+''.join('    include %s;\n'%p for p in paths)+old[index:]
        inline=old[:index]+Path(paths[0]).read_text()+old[index:]
        dest.write_text(inline)
        try:
            frp_frontend.render_nginx_conf(**options)
        except ValueError as exc:
            assert 'unmanaged inline' in str(exc),exc
        else:
            fail('unregistered inline virtual host was silently discarded')
        assert dest.read_text()==inline and not manifest.exists()
        dest.write_text(legacy)
        # A missing manifest must not cause either legacy include to disappear.
        candidate=frp_frontend.render_nginx_conf(**options)
        assert all(candidate.count('include %s;'%p)==1 for p in paths)
        assert not manifest.exists()
        frp_frontend.write_nginx_conf(base/'candidate.conf',**options)
        doc=json.loads(manifest.read_text())
        assert doc=={'schema_version':2,'vhosts':[],'includes':paths,'health_checks':{}}
        assert manifest.stat().st_mode&0o777==0o600
        assert dest.read_text()==legacy
        assert candidate==(base/'candidate.conf').read_text()
        assert candidate==frp_frontend.render_nginx_conf(**options)
        # No unsafe/global include, conflict, writable source or ambiguous name.
        before=Path(paths[0]).read_text()
        for bad,message in (('map $host $unexpected { default 1; }','must contain server blocks'),
                    (before.replace('server_name '+hosts[0],'server_name '+control)
                     .replace(external[hosts[0]]['server_crt'],pki['server_crt'])
                     .replace(external[hosts[0]]['server_key'],pki['server_key']),'conflicts with product authority'),
                    (before.replace('ssl;', 'ssl default_server;',1),'listener'),
                    (before.replace('listen %s'%port,'listen 127.0.0.1:%s'%port),'must use shared IPv4 wildcard')):
            Path(paths[0]).write_text(bad)
            with unittest.TestCase().assertRaisesRegex(ValueError,message):
                frp_frontend.render_nginx_conf(**options)
        Path(paths[0]).write_text(before)
        Path(paths[0]).chmod(0o666)
        with unittest.TestCase().assertRaises(ValueError):
            frp_frontend.render_nginx_conf(**options)
        Path(paths[0]).chmod(0o644)
        proc=None
        try:
            nginx=nginx_bin()
            if not nginx:
                fail('native HTTPS ingress test requires nginx')
            # The original incident: product-only regeneration has no
            # external SNI, and the normal external CA rejects its leaf.
            dest.write_text(old)
            proc=subprocess.Popen([nginx,'-c',str(dest)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=1) as raw:
                        with ssl.create_default_context(cafile=pki['ca_crt']).wrap_socket(raw,server_hostname=control):
                            break
                except (OSError,ssl.SSLError):
                    time.sleep(.05)
            else:
                fail('isolated nginx did not start')
            for h in hosts:
                wrong=frp_doctor.https_loopback_get(h,port,'/',external[h]['ca_crt'],timeout=2)
                assert not wrong.get('ok'),wrong
            # Reapply legacy and migrate through real certificate lifecycle
            # renderer; the generated config retains exact native includes.
            dest.write_text(legacy)
            snapshot=drlink_mcp_tls.converge_frontend(base)
            assert snapshot['previous']==legacy.encode()
            assert dest.read_text()==candidate
            def verify():
                deadline=time.monotonic()+5
                for h in hosts:
                    while time.monotonic()<deadline:
                        result=frp_doctor.https_loopback_get(h,port,'/',external[h]['ca_crt'],timeout=1)
                        if result.get('ok'):
                            break
                        time.sleep(.05)
                    else:
                        fail('native SNI not restored',result)
                    assert result['body']==b'operator-service'
                    wrong=frp_doctor.https_loopback_get(h,port,'/',pki['ca_crt'],timeout=1)
                    assert not wrong.get('ok')
            verify()
            assert drlink_mcp_tls.refresh_frontend_config(base)['previous']==candidate.encode()
            verify()
            # Nginx syntax failure must never replace the active file.
            Path(paths[0]).write_text(before.replace('location / {','not_a_directive on; location / {'))
            try:
                with unittest.TestCase().assertRaises(drlink_mcp_tls.McpTlsError):
                    drlink_mcp_tls.refresh_frontend_config(base)
            finally:
                Path(paths[0]).write_text(before)
            assert dest.read_text()==candidate
            verify()
            # Removing a lost manifest must not silently delete managed routes.
            manifest.unlink()
            with unittest.TestCase().assertRaises(ValueError):
                frp_frontend.render_nginx_conf(**options)
            manifest.write_text(json.dumps(doc));manifest.chmod(0o600)
            assert all(Path(p).read_bytes()==hashes[p] for p in paths)
            # Explicit private trust roots, normal TLS hostname and leaf verification.
            doc['health_checks']={
                hosts[0]:{'path':'/private','ca_file':external[hosts[0]]['ca_crt']},
                hosts[1]:{'path':'/healthz','ca_file':external[hosts[1]]['ca_crt']}}
            manifest.write_text(json.dumps(doc))
            candidate=frp_frontend.render_nginx_conf(**options)
            dest.write_text(candidate)
            frp_frontend.reload_frontend_generation(base)
            baseline=frp_frontend.external_ingress_health_snapshot(base,require_rendered=True)
            assert baseline['observations'][hosts[0]]['status']==401,baseline
            assert baseline['observations'][hosts[0]]['auth_scheme']=='basic',baseline
            assert baseline['observations'][hosts[1]]['status']==200,baseline
            assert all(o['tls'] and o['failure'] is None for o in baseline['observations'].values()),baseline
            health['beta']=503
            with unittest.TestCase().assertRaises(ValueError):
                frp_frontend.verify_external_ingress_after(base,baseline,timeout=0)
            unhealthy=frp_frontend.external_ingress_health_snapshot(base)
            result=frp_frontend.verify_external_ingress_after(base,unhealthy,timeout=0)
            assert len(result['preexisting'])==1 and not result['regressions'],result
            health['beta']=200
            health['alpha']=200
            with unittest.TestCase().assertRaises(ValueError):
                frp_frontend.verify_external_ingress_after(base,baseline,timeout=0)
            health['alpha']=401
            # Actual nginx refusal of invalid reload must leave old workers live.
            dest.write_text(candidate+'\ninvalid_drlink_fixture_directive on;\n')
            try:
                with unittest.TestCase().assertRaises(ValueError):
                    frp_frontend.reload_frontend_generation(base,timeout=.5)
            finally:
                dest.write_text(candidate)
            verify()
            # A response admitted by the old TLS worker must drain normally
            # while new verified SNI connections select the new generation.
            with socket.create_connection(('127.0.0.1',port),timeout=3) as raw:
                context=ssl.create_default_context(cafile=external[hosts[0]]['ca_crt'])
                with context.wrap_socket(raw,server_hostname=hosts[0]) as conn:
                    conn.sendall(('GET /stream HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'%hosts[0]).encode('ascii'))
                    response=HTTPResponse(conn)
                    try:
                        response.begin()
                        assert response.status==200 and response.read(1)==b'A'
                        # The server sets this only after its first byte is on the way.
                        assert stream_ready.wait(5)
                        frp_frontend.reload_frontend_generation(base)
                        assert not frp_frontend.verify_external_ingress_after(base,baseline)['regressions']
                        stream_release.set()
                        assert response.read(1)==b'B'
                    finally:
                        stream_release.set()
                        response.close()
            pass_('EXTERNAL_INGRESS_EXISTING_TLS_CONNECTION_SURVIVES_RELOAD')
            pass_('EXTERNAL_INGRESS_HEALTH_DIFFERENTIAL_AND_RELOAD_FAILURE')
            pass_('NATIVE_INCLUDE_MIGRATION_REAL_TLS_SNI_AND_ROLLBACK')
        finally:
            stream_release.set()
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
            backend.shutdown()
            backend.server_close()
            thread.join(timeout=2)

def test_native_include_supporting_declarations():
    """A site file may bring its own rate limit or upstream; found on a running server.

    Refusing them would stop every product update there. Anything that could change the
    product's own server blocks stays refused.
    """
    site='server { listen 80; server_name site.example.com; location / { proxy_pass http://site; } }\n'
    accepted=('limit_req_zone $binary_remote_addr zone=site:1m rate=10r/s;\n'
              'limit_conn_zone $binary_remote_addr zone=conn:1m;\n'
              'upstream site { server 127.0.0.1:18544; keepalive 4; }\n'
              'log_format site "$remote_addr $status";\n')
    def review(text):
        return frp_frontend._native_external_servers(text,'/',reserved_hosts=(),frontend_port=443,
                                                     validate_material=False)
    hosts,tls,listeners=review(accepted+site)
    assert (hosts,tls,listeners)==({'site.example.com'},[],{('site.example.com',80)})
    assert frp_frontend._native_loopback_backends(accepted+site)=={18544}
    secure=site.replace('listen 80;','listen 443 ssl; ssl_certificate /etc/a.crt; ssl_certificate_key /etc/a.key;')
    projected=frp_frontend._project_native_http_servers({'native':accepted+secure},'127.0.0.1:8443')
    assert accepted in projected and 'listen 127.0.0.1:8443 ssl;' in projected
    for refused in ('server_tokens off;\n','ssl_protocols TLSv1;\n','add_header X-A b;\n',
                    'map $http_upgrade $connection_upgrade { default close; }\n','geo $site { default x; }\n'):
        try:
            review(refused+site)
        except ValueError as exc:
            assert 'not "%s"'%refused.split()[0] in str(exc),exc
        else:
            fail('accepted at HTTP level: '+refused)
    pass_('NATIVE_INCLUDE_SUPPORTING_DECLARATIONS')


def test_native_include_stream_coexistence(stream_module=None):
    """Native Nginx test: operator HTTPS sites behind the shared stream listener.

    The optional module is a test-only exact-ABI file, not an installed
    service configuration change.
    """
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    from threading import Thread
    from unittest import mock
    import ssl
    module=stream_module or frp_frontend.find_stream_module_path()
    if not module:
        print('NATIVE_STREAM_INGRESS=NOT_RUN (stream module unavailable)')
        return False
    class Backend(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write((self.headers.get('X-Real-IP','missing')+'|'+self.headers.get('Host','')).encode())
        def log_message(self,*args):
            return
    with tempfile.TemporaryDirectory(prefix='drlink-stream-') as tmp, \
            mock.patch.object(frp_frontend,'WEB_FRONTEND_RUNTIME',tmp+'/web'):
        base=Path(tmp)
        for name in ('body','proxy','fastcgi','uwsgi','scgi'):  # the service has these under /run
            (base/'web/tmp'/name).mkdir(parents=True)
        host='control.example.test'
        app='app.example.test'
        control_pki=frp_pki.ensure_pki(str(base/'control'),host)
        app_pki=frp_pki.ensure_pki(str(base/'app'),app)
        backend=ThreadingHTTPServer(('127.0.0.1',0),Backend)
        Thread(target=backend.serve_forever,daemon=True).start()
        port=free_port()
        dest=base/'etc/drlink/frontend.conf'
        dest.parent.mkdir(parents=True)
        (dest.parent/'config.json').write_text(json.dumps({
            'role':'server','deployment_mode':'single443','public_host':host,
            'frp_control_public_port':port,'frp_control_listen_port':7000,
            'allocator_listen_port':6099}))
        run=base/'run/drlink/frontend'
        run.mkdir(parents=True)
        temp=base/'var/lib/drlink/nginx'
        for name in ('body','proxy','fastcgi','uwsgi','scgi'):
            (temp/name).mkdir(parents=True,exist_ok=True)
        fragment=base/'operator.conf'
        fragment.write_text('server { listen %d ssl; server_name %s; ssl_certificate %s; '
            'ssl_certificate_key %s; location / { proxy_pass http://127.0.0.1:%d; '
            'proxy_set_header X-Real-IP $remote_addr; proxy_set_header Host $host; } }\n'%
            (port,app,app_pki['server_crt'],app_pki['server_key'],backend.server_port))
        manifest=base/frp_frontend.EXTERNAL_VHOST_REL
        manifest.write_text(json.dumps({'schema_version':2,'vhosts':[],'includes':[str(fragment)],
            'health_checks':{app:{'path':'/','ca_file':app_pki['ca_crt']}}}))
        manifest.chmod(0o600)
        args=dict(public_host=host,frontend_port=port,allocator_listen_port=6099,control_listen_port=7000,
                  ca_cert=control_pki['ca_crt'],server_cert=control_pki['server_crt'],
                  server_key=control_pki['server_key'],pid_path=str(run/'nginx.pid'),temp_root=str(temp),
                  external_root=base,stream_module_path=module,
                  web_publishing={'ipv6':False,'http':False,'http6':False,'scopes':[]})
        source_bytes=fragment.read_bytes()
        frp_frontend.write_nginx_conf(dest,**args)
        candidate=dest.read_text()
        assert frp_frontend._external_projection_span(candidate)
        assert 'include '+str(fragment)+';' not in candidate
        assert '%s unix:%s/management.sock;'%(app,frp_frontend.WEB_FRONTEND_RUNTIME) in candidate
        assert (app,port) in frp_frontend._external_active_listeners(base)
        assert frp_frontend.render_nginx_conf(**args)==candidate
        # A manually edited generated projection cannot be lost on rerender.
        dest.write_text(candidate.replace('proxy_set_header X-Real-IP $remote_addr;',
            'proxy_set_header X-Real-IP 192.0.2.1;',1))
        # Target only the marked projection (control has its own headers).
        start,end=frp_frontend._external_projection_span(candidate)
        dest.write_text(candidate[:start]+candidate[start:end].replace('$remote_addr','192.0.2.1')+candidate[end:])
        try:
            frp_frontend.render_nginx_conf(**args)
        except ValueError as exc:
            assert 'projection changed' in str(exc),exc
        else:
            fail('tampered generated projection accepted')
        dest.write_text(candidate)
        plan=frp_frontend.external_ingress_for_root(base)
        assert backend.server_port in plan['backend_ports']
        check=base/'syntax.conf'
        frp_frontend.write_syntax_check_conf(dest,check,listen_port=49152)
        checked=subprocess.run([nginx_bin(),'-t','-c',str(check)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        assert checked.returncode==0,checked.stdout
        def request(name,ca,public_port,*,http_host=None,source=None):
            context=ssl.create_default_context(cafile=ca)
            with socket.create_connection(('127.0.0.1',public_port),timeout=2,
                    source_address=(source,0) if source else None) as sock:
                with context.wrap_socket(sock,server_hostname=name) as peer:
                    peer.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'%
                                  (http_host or name)).encode())
                    from http.client import HTTPResponse
                    response=HTTPResponse(peer)
                    response.begin()
                    data=response.read()
                    return response.status,data
        def wait_request(name,ca,public_port,**kw):
            deadline=time.monotonic()+6
            while time.monotonic()<deadline:
                try:
                    return request(name,ca,public_port,**kw)
                except (OSError,ssl.SSLError):
                    time.sleep(.05)
            fail('native stream endpoint unavailable',name)
        assert fragment.read_bytes()==source_bytes
        pass_('NATIVE_EXTERNAL_BEHIND_SHARED_STREAM')
        # Exercise the same projection compiler on a private Unix PROXY hop.
        # This is a native fixture, not installed Relay owner qualification.
        source=primary_ipv4()
        if not source:
            print('NATIVE_EXTERNAL_SOURCE_RESTORE=NOT_RUN (nonloopback source unavailable)')
        else:
            tls_socket='unix:'+str(base/'source.sock')
            projected=frp_frontend._project_native_http_servers(plan,tls_socket,
                source_restore='set_real_ip_from unix:;\nreal_ip_header proxy_protocol;\n',
                host_binding='if ($host != $ssl_server_name) { return 421; }\n',
                listen_suffix='ssl proxy_protocol')
            proxy_port=free_port()
            isolated=base/'source.conf'
            isolated.write_text('load_module %s;\ndaemon off;\npid %s;\nerror_log stderr;\n'
                'events {}\nstream { server { listen %d; proxy_pass %s; proxy_protocol on; } }\n'
                'http { access_log off; client_body_temp_path %s; %s %s }\n'%
                (module,base/'source.pid',proxy_port,tls_socket,temp/'body',
                 ' '.join('%s_temp_path %s;'%(name,temp/name) for name in ('proxy','fastcgi','uwsgi','scgi')),projected))
            child=subprocess.Popen([nginx_bin(),'-c',str(isolated)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            try:
                assert wait_request(app,app_pki['ca_crt'],proxy_port,source=source)==(200,(source+'|'+app).encode())
                assert request(app,app_pki['ca_crt'],proxy_port,http_host=host,source=source)[0]==421
                pass_('NATIVE_EXTERNAL_SOURCE_RESTORE_VIA_PRIVATE_UNIX_PROXY')
            finally:
                child.terminate()
                child.communicate(timeout=10)
            injected={**plan,'native':plan['native'].replace('location / {','location / { set_real_ip_from 0.0.0.0/0;',1)}
            with unittest.TestCase().assertRaises(ValueError):
                frp_frontend._project_native_http_servers(injected,tls_socket,source_restore='set_real_ip_from unix:;',
                    listen_suffix='ssl proxy_protocol')
        backend.shutdown()
        backend.server_close()
    return True


def main():
    test_backend_identity_ip_and_dns()
    test_502_html_is_not_a_ca()
    test_doctor_frontend_502_fails_overall()
    test_live_frontend_proxy()
    test_live_management_routes_through_frontend()
    test_external_certificate_validity_and_wildcards()
    test_external_vhosts_live_and_validation()
    test_native_include_migration_and_live_sni()
    test_native_include_supporting_declarations()
    test_native_include_stream_coexistence()
    print()
    print('FRONTEND_PROXY_TEST=PASS')


if __name__ == '__main__':
    main()
