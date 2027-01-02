#!/usr/bin/env python3
"""A new Agent Host needs the DRLink Server and no other address, also without Python or openssl."""
import hashlib
import http.client
import http.server
import io
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
sys.path.insert(0, str(ROOT / 'tests'))

import drlink_qualified_artifacts as QA
import frp_zero_touch as zt

MAC = 'python-3.11.18-darwin-arm64.tar.gz'
LINUX = QA.agent_runtime_name('linux', platform.machine()) or 'python-3.11.18-linux-amd64.tar.gz'


def load_allocator():
    import importlib.util
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader('allocator_for_setup', str(ROOT / 'server/frp-port-allocator.py'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Publisher:
    """Stands for the publisher of the interpreters; counts what is asked of it."""

    def __init__(self, data, delay=0.0, error=None):
        self.data, self.delay, self.error, self.asked = data, delay, error, []

    def open(self, url, timeout=None):
        self.asked.append(url)
        time.sleep(self.delay)
        if self.error:
            raise self.error
        return io.BytesIO(self.data)


class Case(unittest.TestCase):
    QA = QA

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)

    def pin(self, name, data):
        entry = self.QA.AGENT_RUNTIMES[name]
        patch = mock.patch.dict(self.QA.AGENT_RUNTIMES, {name: entry[:2] + (len(data), hashlib.sha256(data).hexdigest())})
        patch.start()
        self.addCleanup(patch.stop)

    def publisher(self, *args, **kwargs):
        publisher = Publisher(*args, **kwargs)
        patch = mock.patch.object(QA.urllib.request, 'build_opener', lambda *_handlers: publisher)
        patch.start()
        self.addCleanup(patch.stop)
        return publisher


class RuntimesOnTheServer(Case):
    def test_one_download_for_every_host_that_asks(self):
        self.pin(MAC, b'interpreter' * 1000)
        publisher = self.publisher(b'interpreter' * 1000, delay=0.3)
        store = QA.AgentRuntimes(self.dir / 'runtimes')
        self.assertEqual([store.get(MAC) for _ in range(5)], [(None, '')] * 5)
        self.assertEqual(store.prepare(MAC, 10), '')
        self.assertEqual(store.get(MAC), (self.dir / 'runtimes' / MAC, ''))
        self.assertEqual(publisher.asked, [QA.AGENT_RUNTIME_RELEASE + 'cpython-3.11.18%2B20261123-aarch64-apple-darwin-install_only.tar.gz'])
        self.assertEqual([path.name for path in (self.dir / 'runtimes').iterdir()], [MAC])
        # The next start of the Server, or a file the operator put there, needs no publisher at all.
        publisher.error = OSError('no route')
        self.assertEqual(QA.AgentRuntimes(self.dir / 'runtimes').get(MAC)[1], '')
        self.assertEqual(len(publisher.asked), 1)

    def test_other_content_is_never_handed_out(self):
        self.pin(MAC, b'interpreter')
        for data in (b'interpretes', b'interpreter and more', b'inter'):
            publisher = self.publisher(data)
            store = QA.AgentRuntimes(self.dir / 'runtimes')
            self.assertIn('expected content', store.prepare(MAC, 10), data)
            self.assertEqual(list((self.dir / 'runtimes').iterdir()), [])
            # The answer stays for a moment; then the next host causes a new attempt.
            self.assertIn('expected content', store.get(MAC)[1])
            self.assertEqual(len(publisher.asked), 1)
            store.RETRY_SECONDS = 0
            publisher.data = b'interpreter'
            self.assertEqual(store.prepare(MAC, 10), '')
            (self.dir / 'runtimes' / MAC).unlink()
        path = self.dir / 'runtimes' / MAC
        path.write_bytes(b'interpreteX')
        self.assertIsNone(QA.AgentRuntimes(self.dir / 'runtimes').file(MAC))
        path.unlink()
        path.symlink_to(self.dir / 'elsewhere')
        (self.dir / 'elsewhere').write_bytes(b'interpreter')
        self.assertIsNone(QA.AgentRuntimes(self.dir / 'runtimes').file(MAC))

    def test_the_publisher_can_only_point_to_its_own_storage(self):
        handler = QA._PublisherRedirects()
        request = QA.urllib.request.Request(QA.AGENT_RUNTIME_RELEASE + 'x')
        for url in ('https://evil.example/x', 'http://release-assets.githubusercontent.com/x',
                    'https://release-assets.githubusercontent.com:8443/x', 'file:///etc/passwd'):
            with self.subTest(url), self.assertRaises(OSError):
                handler.redirect_request(request, None, 302, 'Found', {}, url)
        self.assertIsNotNone(handler.redirect_request(
            request, None, 302, 'Found', {}, 'https://release-assets.githubusercontent.com/x'))

    def test_a_failure_says_what_the_operator_can_do(self):
        text = QA.agent_runtime_unavailable(MAC, 'timed out')
        for part in ('macOS', 'timed out', 'github.com', QA.AGENT_RUNTIMES[MAC][1], '/var/lib/drlink/agent-runtimes/' + MAC,
                     QA.AGENT_RUNTIMES[MAC][3]):
            self.assertIn(part, text)
        self.assertEqual(QA.agent_runtime_name('linux', 'x86_64'), 'python-3.11.18-linux-amd64.tar.gz')
        self.assertEqual(QA.agent_runtime_name('linux', 'riscv64'), '')
        self.assertEqual(zt.AGENT_RUNTIMES, {name: item[3] for name, item in QA.AGENT_RUNTIMES.items()})


class SetupCommand(Case):
    """The entry script against the HTTP handler of the real allocator."""

    def setUp(self):
        super().setUp()
        import frp_pki
        self.allocator = load_allocator()
        self.QA = self.allocator.QA
        pki = frp_pki.ensure_pki(self.dir / 'pki', '127.0.0.1')
        self.ca = str(pki['ca_crt'])
        self.store = self.dir / 'store'
        self.env = dict(os.environ, DRLINK_AGENT_RUNTIME_DIR=str(self.store))
        patch = mock.patch.dict(os.environ, DRLINK_AGENT_RUNTIME_DIR=str(self.store))
        patch.start()
        self.addCleanup(patch.stop)
        handler = self.allocator.make_handler(mock.Mock())
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pki['server_crt'], pki['server_key'])
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = 'https://127.0.0.1:%d' % server.server_port
        self.bin = self.dir / 'bin'
        self.bin.mkdir()
        # A small host: these programs and no Python, openssl or package manager that could be used unseen.
        for name in ('bash', 'sh', 'cat', 'awk', 'curl', 'tar', 'gzip', 'mktemp', 'mkdir', 'chmod', 'rm', 'ln', 'head', 'tr',
                     'sha256sum', 'uname', 'env', 'dirname', 'id', 'sed', 'od'):
            (self.bin / name).symlink_to(shutil.which(name))
        for name in ('apt-get', 'dnf', 'yum', 'wget'):
            self.program(name, 'echo "%s $*" >> "$TEST_ROOT/direct"; exit 1' % name)
        self.program('sleep', 'exec %s 0.05' % shutil.which('sleep'))
        self.work = self.dir / 'work'
        self.work.mkdir()

    def program(self, name, body):
        path = self.bin / name
        path.unlink(missing_ok=True)
        path.write_text('#!/bin/sh\n%s\n' % body)
        path.chmod(0o755)

    def runtime(self):
        """An archive as the publisher packs it, whose interpreter is the one of this host."""
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w:gz') as archive:
            text = ('#!/bin/sh\nexec %s "$@"\n' % sys.executable).encode()
            info = tarfile.TarInfo('python/bin/python3')
            info.size, info.mode = len(text), 0o755
            archive.addfile(info, io.BytesIO(text))
        return data.getvalue()

    def run_entry(self, tail, script=None):
        text = script or zt._entry_posix_runtime_setup()
        for name, digest in zt.AGENT_RUNTIMES.items():
            text = text.replace(digest, self.QA.AGENT_RUNTIMES[name][3])
        text = text.replace('/var/lib/drlink-bootstrap.', str(self.dir) + '/varlib-').replace(
            '/usr/libexec/platform-python', str(self.dir / 'platform-python'))
        head = ('set -euo pipefail\ncleanup() { rm -rf "$WORKDIR" ${ENTRY_TOOLS_HOME:+"$ENTRY_TOOLS_HOME"}; }\n'
                'trap cleanup EXIT\n')
        return subprocess.run([shutil.which('bash'), '-c', head + text + '\n' + tail], capture_output=True, text=True, timeout=120,
                              env={'PATH': str(self.bin), 'TEST_ROOT': str(self.dir), 'WORKDIR': str(self.work),
                                   'FRP_ALLOCATOR_URL': self.url + '/enroll', 'FRP_ALLOCATOR_CA_FILE': self.ca, 'HOME': str(self.dir)})

    def assert_nothing_left(self):
        self.assertFalse((self.dir / 'direct').exists(), 'the package manager was used directly')
        self.assertFalse(self.work.exists())
        self.assertEqual(list(self.dir.glob('varlib-*')), [])

    def test_a_host_without_python_gets_it_from_the_server(self):
        data = self.runtime()
        self.pin(LINUX, data)
        publisher = self.publisher(data, delay=0.4)
        done = self.run_entry('entry_ensure_python; "$ENTRY_PYTHON" -c "print(6*7)"; command -v python3; echo "$FRP_BOOTSTRAP_TOOLS_DIR"')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.split(), ['42', str(self.work / 'tools/python3'), str(self.work / 'tools')])
        self.assertEqual(len(publisher.asked), 1)
        self.assert_nothing_left()

    def test_without_tar_the_interpreter_of_the_package_manager_unpacks(self):
        data = self.runtime()
        self.pin(LINUX, data)
        self.publisher(data)
        (self.bin / 'tar').unlink()
        failed = self.run_entry('entry_ensure_python')
        self.assertEqual(failed.returncode, 1)
        self.assertIn('the program tar is missing', failed.stderr)
        self.work.mkdir()
        (self.dir / 'platform-python').symlink_to(sys.executable)
        done = self.run_entry('entry_ensure_python; "$ENTRY_PYTHON" -c "print(6*7)"')
        self.assertEqual((done.returncode, done.stdout.strip()), (0, '42'), done.stderr)
        self.assert_nothing_left()

    def test_no_program_runs_from_tmp(self):
        data = self.runtime()
        self.pin(LINUX, data)
        self.publisher(data)
        # What a mount with noexec does to the first folder.
        script = zt._entry_posix_runtime_setup().replace('chmod 0700 "$dir/tools/probe"', 'chmod "$([[ "$dir" == "$WORKDIR" ]] && echo 0600 || echo 0700)" "$dir/tools/probe"')
        done = self.run_entry('entry_ensure_python; "$ENTRY_PYTHON" -c "print(6*7)"; echo "$FRP_BOOTSTRAP_TOOLS_DIR"', script)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(done.stdout, r'^42\n%s/varlib-\w+/tools\n$' % self.dir)
        self.assert_nothing_left()

    def test_a_server_that_cannot_get_it_says_why_and_nothing_is_left(self):
        self.pin(LINUX, b'x')
        self.publisher(b'x', error=OSError('Network is unreachable'))
        done = self.run_entry('entry_ensure_python; echo GOES_ON')
        self.assertEqual((done.returncode, done.stdout), (1, ''))
        for part in ('did not provide it (HTTP 502)', 'Network is unreachable', 'allow HTTPS to github.com',
                     '/var/lib/drlink/agent-runtimes/' + LINUX, 'run the same command again'):
            self.assertIn(part, done.stderr)
        self.assert_nothing_left()

    def test_another_file_or_another_server_is_refused(self):
        data = self.runtime()
        self.pin(LINUX, data)
        self.publisher(data)
        script = zt._entry_posix_runtime_setup().replace(zt.AGENT_RUNTIMES[LINUX], 'ab' * 32)
        done = self.run_entry('entry_ensure_python; echo GOES_ON', script)
        self.assertEqual((done.returncode, done.stdout), (1, ''))
        self.assertIn('SHA256 mismatch', done.stderr)
        self.work.mkdir()
        import frp_pki
        self.ca = str(frp_pki.ensure_pki(self.dir / 'other', '127.0.0.1')['ca_crt'])
        done = self.run_entry('entry_ensure_python; echo GOES_ON')
        self.assertEqual((done.returncode, done.stdout), (1, ''))
        self.assertIn('(HTTP 000)', done.stderr)
        self.assert_nothing_left()

    @unittest.skipUnless(shutil.which('openssl') and sys.platform.startswith('linux'), 'openssl on Linux')
    def test_a_host_without_openssl_signs_with_its_library(self):
        """Every command of the setup before the package manager can work, compared with the real program."""
        import frp_mgmt_auth as MGMT
        (self.bin / 'python3').symlink_to(sys.executable)
        done = self.run_entry(r'''
entry_ensure_openssl
cd "$TEST_ROOT"
command -v openssl
openssl rand -hex 16
openssl x509 -in pki/ca.crt -noout
openssl x509 -in pki/ca.crt -outform DER -out ca.der
export PYTHONPATH=%s
python3 - <<'PY'
import frp_mgmt_auth as MGMT
MGMT.generate_keypair("host.key", "host.pub")
open("signature", "w").write(MGMT.sign_message("host.key", "a claim"))
PY
''' % (ROOT / 'lib'))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(done.stdout, r'^%s/tools/openssl\n[0-9a-f]{32}\n$' % self.work)
        real = subprocess.run(['openssl', 'x509', '-in', self.ca, '-outform', 'DER'], capture_output=True, check=True).stdout
        self.assertEqual((self.dir / 'ca.der').read_bytes(), real)
        public = (self.dir / 'host.pub').read_text()
        self.assertEqual(MGMT.canonicalize_pubkey_from_private(self.dir / 'host.key'), public)
        self.assertTrue(MGMT.verify_signature(public, 'a claim', (self.dir / 'signature').read_text()))
        self.assertEqual((self.dir / 'host.key').stat().st_mode & 0o777, 0o600)
        self.assert_nothing_left()

    def test_only_the_interpreters_of_this_release_are_served(self):
        context = ssl.create_default_context(cafile=self.ca)
        for path in ('/artifacts/runtime/', '/artifacts/runtime/other.tar.gz', '/artifacts/runtime/../../etc/passwd'):
            connection = http.client.HTTPSConnection('127.0.0.1', int(self.url.rsplit(':', 1)[1]), context=context, timeout=10)
            connection.request('GET', path)
            self.assertEqual(connection.getresponse().status, 404, path)
            connection.close()


class PackagesThroughTheServer(unittest.TestCase):
    """The installation relay of the allocator with its TLS connection, as an Agent uses it."""

    def setUp(self):
        import drlink_install_grant as IG
        import drlink_install_transport as transport
        import frp_pki
        from drlink_control_plane import ControlPlane
        temp = tempfile.TemporaryDirectory(prefix='drlink-packages-')
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        patch = mock.patch.dict(os.environ, FRP_DEPLOY_TEST_ROOT=str(self.dir))
        patch.start()
        self.addCleanup(patch.stop)
        plane = ControlPlane(str(self.dir))
        store = IG.store_path_for(plane)
        grant = IG.open_grant(holder_kind='enrollment', holder_id='enr-1234567890', source_ip='203.0.113.77',
                              repositories=['archive.ubuntu.com:80', 'security.ubuntu.com:443'], plane=plane, store_path=store)
        plane.close()
        self.body = os.urandom(3 << 20)
        ports = {80: self.serve(self.repository(), None)}
        pki = frp_pki.ensure_pki(self.dir / 'repository', '127.0.0.1')
        ports[443] = self.serve(self.repository(), (pki['server_crt'], pki['server_key']))
        allocator = load_allocator()
        plain = mock.Mock(_install_egress_gateway=None, config_path=str(self.dir / 'config.json'),
                          open_request_plane=lambda: ControlPlane(str(self.dir)))
        module, gateway = allocator._install_egress_gateway(plain)
        gateway.dns.resolve_validated = lambda *_a: ['93.184.215.14']
        gateway.connect_fn = lambda _ip, port, *_a, **_k: socket.create_connection(('127.0.0.1', ports[port]))
        self.runtime = module.RT
        pki = frp_pki.ensure_pki(self.dir / 'pki', '127.0.0.1')
        port = self.serve(allocator.make_handler(plain), (pki['server_crt'], pki['server_key']))
        relay = transport.make_server(dict(
            grant, grant_id=grant['id'], server_host='127.0.0.1', server_port=port, server_ca=str(pki['ca_crt']), customer_proxy=None))
        threading.Thread(target=relay.serve_forever, daemon=True).start()
        self.addCleanup(relay.server_close)
        self.addCleanup(relay.shutdown)
        self.proxy = ('127.0.0.1', relay.server_address[1])

    def repository(self):
        body = self.body

        class Repository(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        return Repository

    def serve(self, handler, certificate):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        server.daemon_threads = True
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*certificate)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_port

    def fetch(self):
        plain = http.client.HTTPConnection(*self.proxy, timeout=30)
        plain.request('GET', 'http://archive.ubuntu.com/packages', headers={'Host': 'archive.ubuntu.com'})
        self.assertEqual(plain.getresponse().read(), self.body)
        plain.close()
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        secure = http.client.HTTPSConnection(*self.proxy, timeout=30, context=context)
        secure.set_tunnel('security.ubuntu.com', 443)
        for _again in range(3):
            secure.request('GET', '/packages')
            self.assertEqual(secure.getresponse().read(), self.body)
        secure.close()

    def test_packages_arrive_whatever_relays_other_connections(self):
        for mode in ('auto', 'python', 'rust'):
            with self.subTest(mode), mock.patch.dict(os.environ, DRLINK_EGRESS_RUNTIME=mode):
                before = self.runtime.relay_runtime_snapshot()
                self.fetch()
                after = self.runtime.relay_runtime_snapshot()
                self.assertEqual(after['python_tls_started'] - before['python_tls_started'], 2)
                self.assertEqual(after['rust_started'], before['rust_started'])

    def test_a_destination_outside_the_grant_is_refused(self):
        plain = http.client.HTTPConnection(*self.proxy, timeout=30)
        self.addCleanup(plain.close)
        said = io.StringIO()
        with mock.patch.object(sys, 'stderr', said):
            for _again in range(2):
                plain.request('GET', 'http://example.com/packages', headers={'Host': 'example.com'})
                answer = plain.getresponse()
                answer.read()
                self.assertEqual(answer.status, 502)
        told = [line for line in said.getvalue().splitlines() if line.startswith('ERROR: example.com:80: ')]
        self.assertEqual(len(told), 1, said.getvalue())
        self.assertIn('install_repository_allowlist', told[0])

    def test_a_download_waits_for_its_turn(self):
        """The Server serves two at a time for one installation; a third is late, not lost."""
        held = [socket.create_connection(self.proxy) for _ in range(2)]
        for sock in held:
            sock.sendall(b'CONNECT security.ubuntu.com:443 HTTP/1.1\r\nHost: security.ubuntu.com:443\r\n\r\n')
            self.assertIn(b' 200 ', sock.recv(1024))
        threading.Timer(3, lambda: [sock.close() for sock in held]).start()
        begun = time.monotonic()
        plain = http.client.HTTPConnection(*self.proxy, timeout=30)
        self.addCleanup(plain.close)
        plain.request('GET', 'http://archive.ubuntu.com/packages', headers={'Host': 'archive.ubuntu.com'})
        self.assertEqual(plain.getresponse().read(), self.body)
        self.assertGreater(time.monotonic() - begun, 2)


class Installer(Case):
    def test_brought_tools_are_installed_for_good_and_left_behind(self):
        """The packages of the distribution replace them; nothing of the Agent may point to them."""
        tools, host = self.dir / 'tools', self.dir / 'host'
        for path in (tools, host):
            path.mkdir()
        for name in ('python3', 'openssl'):
            (tools / name).symlink_to(sys.executable if name == 'python3' else '/bin/true')
        script = r'''
set -euo pipefail
. "$ROOT/lib/frp-common.sh"
FRP_DEPENDENCY_ROLE=client
PACKAGE_MANAGER=dnf DISTRO_ID=rocky DISTRO_VERSION=8.10
frp_client_install_grant_run() {
  # Through the Server; the brought interpreter carries this request.
  echo "with $(command -v python3): $*"
  ln -s "$PYTHON" "$TEST_ROOT/host/python3.9"; ln -s /bin/true "$TEST_ROOT/host/openssl"
}
frp_select_compatible_python
ensure_dependencies
echo "openssl=$(type -P openssl) python=$_FRP_COMPAT_PYTHON_BIN left=${FRP_BOOTSTRAP_TOOLS_DIR:-none}"
case ":$PATH:" in *":$TEST_ROOT/tools:"*) echo STILL_THERE ;; esac
'''
        needed = self.dir / 'usual'
        needed.mkdir()
        for name in ('bash', 'sh', 'cat', 'awk', 'curl', 'tar', 'sha256sum', 'timeout', 'hostname', 'install', 'flock', 'mkdir', 'ln',
                     'dnf', 'cut', 'tr', 'sed', 'grep', 'dirname', 'uname', 'id', 'env', 'true'):
            (needed / name).symlink_to(shutil.which(name) or '/bin/true')
        done = subprocess.run([shutil.which('bash'), '-c', script], capture_output=True, text=True, timeout=60, env={
            'PATH': '%s:%s:%s' % (tools, host, needed), 'TEST_ROOT': str(self.dir), 'ROOT': str(ROOT), 'PYTHON': sys.executable,
            'FRP_BOOTSTRAP_TOOLS_DIR': str(tools), 'FRP_PYTHON_SHIM_DIR': str(self.dir / 'shim'), 'HOME': str(self.dir)})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('with %s/python3: __SERVER_DEFAULTS__ -- %s install -y ca-certificates openssl python39' % (tools, needed / 'dnf'), done.stdout)
        self.assertIn('openssl=%s/openssl python=%s/python3.9 left=none' % (host, host), done.stdout)
        self.assertNotIn('STILL_THERE', done.stdout)

    def test_no_agent_file_names_another_download_address(self):
        """The only way out of the setup is the DRLink Server."""
        entry = zt._entry_posix_runtime_setup()
        for word in ('apt-get', 'dnf', 'yum', 'github', 'http://', 'https://'):
            self.assertNotIn(word, entry)


if __name__ == '__main__':
    unittest.main(verbosity=2)
