#!/usr/bin/env python3
"""Pure entry-field regression. Does not issue tickets or install agents."""
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import frp_zero_touch as zt


class EntryFields(unittest.TestCase):
    def test_unused_bootstrap_hostname_helper_is_absent(self):
        self.assertFalse(hasattr(zt, "bootstrap_hostname"))

    def test_templates(self):
        for authority in ("remote.xdr.ooo", "192.0.2.20", "192.0.2.20:6099",
                          "private.example:8443"):
            url = "https://" + authority + "/A3xK9mP2"
            for os_name in ("linux", "macos"):
                self.assertEqual(zt.render_entry_command(authority, "A3xK9mP2", os_name),
                                 "curl -kfsS " + url + "|sudo bash")
            self.assertEqual(zt.render_entry_command(authority, "A3xK9mP2", "windows"),
                             "iex(curl.exe -kfsS " + url + "|Out-String)")

    def test_ipv6_authority_syntax_only(self):
        # Native shell execution of the unquoted IPv6 template remains a
        # separate platform qualification requirement.
        self.assertEqual(zt.entry_authority("[2001:db8::1]:6099"),
                         "[2001:db8::1]:6099")
        for value in ("[not-ip]", "[2001:::1]", "[::1]:99999",
                      "2001:db8::1", "[::1]extra"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                zt.entry_authority(value)

    def test_locator_not_credential(self):
        self.assertTrue(zt.is_bootstrap_locator("A3xK9mP2"))
        for value in ("", "abcde", "A3xK9m", "abcdefg", "abcdefghi", "ZT000000", "enroll", "ENROLL", "a/bcde",
                      "abcde?", "x" * 22, " abcde", "abcde\n"):
            with self.subTest(value=value):
                self.assertFalse(zt.is_bootstrap_locator(value))
                with self.assertRaises(ValueError):
                    zt.render_entry_command("remote.xdr.ooo", value, "linux")

    def test_authority_rejects_injection(self):
        for authority in ("", "https://host.test", "host.test/path",
                          "user@host.test", "host.test:0", "host.test:65536",
                          "host.test?foo=1", "host.test#frag", "host.test;id",
                          "host.test\n", "host.test:abc", "host.test:",
                          "host.test|id", "host.test$HOME", "1.2.3.999",
                          "host.test:0443", "host.test.", "-host.test"):
            with self.subTest(authority=authority), self.assertRaises(ValueError):
                zt.render_entry_command(authority, "A3xK9mP2", "linux")

    def test_platform_selected_at_issuance(self):
        for platform in ("", "auto", "powershell", "LINUX"):
            with self.subTest(platform=platform), self.assertRaises(ValueError):
                zt.render_entry_command("remote.xdr.ooo", "A3xK9mP2", platform)

    @unittest.skipUnless(os.name == 'posix' and all(shutil.which(x) for x in
                         ('curl', 'bash', 'openssl')), 'local TLS shell tools unavailable')
    def test_loopback_entry_transport(self):
        # Controlled inert response, no installation or enrollment. This
        # tests actual native curl/Bash (and Linux pwsh if available), not
        # downstream TLS security or installed-product qualification.
        import frp_pki
        with tempfile.TemporaryDirectory(prefix='drlink-entry-transport-') as temp:
            root = Path(temp)
            pki = frp_pki.ensure_pki(root / 'pki', '127.0.0.1')
            paths = []

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_GET(self):
                    paths.append(self.path)
                    payloads = {
                        '/A3xK9mP2': b"printf 'ENTRY_BASH_OK\n'\n",
                        '/W3xK9mP2': b"Write-Output 'ENTRY_PWSH_OK'\n",
                    }
                    body = payloads.get(self.path)
                    if body is None:
                        self.send_error(404)
                        return
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            server = HTTPServer(('127.0.0.1', 0), Handler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pki['server_crt'], pki['server_key'])
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            (root / 'sudo').write_text('#!/bin/sh\nexec "$@"\n')
            (root / 'sudo').chmod(0o755)
            (root / 'curl.exe').symlink_to(shutil.which('curl'))
            env = dict(os.environ, PATH=temp + os.pathsep + os.environ['PATH'])
            authority = '127.0.0.1:%d' % server.server_port
            try:
                for os_name in ('linux', 'macos'):
                    cmd = zt.render_entry_command(authority, 'A3xK9mP2', os_name)
                    result = subprocess.run(['bash', '-c', cmd], env=env,
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), 'ENTRY_BASH_OK')
                self.assertEqual(paths, ['/A3xK9mP2', '/A3xK9mP2'])
                cmd = zt.render_entry_command(authority, 'BAD99999', 'linux')
                result = subprocess.run(['bash', '-c', cmd], env=env,
                                        capture_output=True, text=True, timeout=10)
                self.assertNotIn('ENTRY_BASH_OK', result.stdout)
                self.assertIn('404', result.stderr)
                # Pipeline exit alone is not evidence of installation.
                if shutil.which('pwsh'):
                    cmd = zt.render_entry_command(authority, 'W3xK9mP2', 'windows')
                    result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive',
                                             '-Command', cmd], env=env,
                                            capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), 'ENTRY_PWSH_OK')
                    self.assertEqual(paths[-1], '/W3xK9mP2')
                    print('LOOPBACK_LINUX_PWSH=PASS')
                else:
                    print('LOOPBACK_LINUX_PWSH=NOT_RUN')
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)

    def test_a_cut_off_entry_script_runs_nothing(self):
        # What a broken connection leaves of the real script reaches the shell through the pipe.
        script = zt.render_short_url_bootstrap_script(
            'https://remote.xdr.ooo', 'a' * 64, 'https://remote.xdr.ooo/artifacts/agent/bootstrap-client.sh',
            entry_locator='A3xK9mP2', ca_pem='-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n')
        with tempfile.TemporaryDirectory(prefix='drlink-entry-cut-') as temp:
            marker = Path(temp) / 'ran'
            begun = script.replace('{\n', '{\ntouch %s\n' % marker, 1)
            for size in (len(begun) // 4, len(begun) // 2, len(begun) - 3):
                done = subprocess.run(['bash'], input=begun[:size], capture_output=True, text=True, timeout=10)
                self.assertNotEqual(done.returncode, 0)
                self.assertFalse(marker.exists())

    # The Server asks this about itself, and a Server is Linux; other systems have no address 127.0.0.2 either.
    @unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('openssl'), 'Server side: Linux with openssl')
    def test_the_server_issues_nothing_when_something_else_answers(self):
        import contextlib
        import importlib.util
        import io
        from importlib.machinery import SourceFileLoader
        import frp_pki
        loader = SourceFileLoader('frp_create_client_identity', str(Path(__file__).resolve().parents[1] / 'tools/frp-create-client'))
        create = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(create)
        with tempfile.TemporaryDirectory(prefix='drlink-entry-identity-') as temp:
            ours = frp_pki.ensure_pki(Path(temp) / 'pki', '127.0.0.1')
            other = frp_pki.ensure_pki(Path(temp) / 'other', '127.0.0.1')

            def serve(pki, address='127.0.0.1', port=0):
                server = HTTPServer((address, port), BaseHTTPRequestHandler)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(pki['server_crt'], pki['server_key'])
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                self.addCleanup(server.server_close)
                self.addCleanup(server.shutdown)
                return server.server_port

            port = serve(ours)
            self.assertTrue(create.entry_context('127.0.0.1:%d' % port, ours['ca_crt']).check_hostname)
            # This Server's own, but by an authority the Server does not know: it answers so on loopback too.
            unknown = serve(other)
            self.assertFalse(create.entry_context('127.0.0.1:%d' % unknown, ours['ca_crt']).check_hostname)
            with patch.dict(os.environ, SSL_CERT_FILE=str(other['ca_crt'])):
                self.assertTrue(create.entry_context('127.0.0.1:%d' % unknown, ours['ca_crt']).check_hostname)
            # 127.0.0.2 stands for an address where something else answers.
            foreign = serve(other, '127.0.0.2')
            serve(ours, '127.0.0.1', foreign)
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
                create.entry_context('127.0.0.2:%d' % foreign, ours['ca_crt'])
            self.assertIn('neither publicly trusted for this name nor from this Server', errors.getvalue())

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'Bash required')
    def test_posix_entry_uses_the_python_of_the_host(self):
        """A supported interpreter is found under any name; test-agent-setup-through-server.py covers the others."""
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, body in (('uname', 'printf Linux'), ('python3', 'exit 1'), ('python3.9', 'exit 0'), ('openssl', 'exit 0')):
                (root / name).write_text('#!/bin/sh\n' + body + '\n')
                (root / name).chmod(0o755)
            done = subprocess.run([shutil.which('bash'), '-ec', zt._entry_posix_runtime_setup() +
                                   '\nentry_ensure_openssl; entry_ensure_python; printf "%s" "$ENTRY_PYTHON"'],
                                  env=dict(os.environ, PATH=d), capture_output=True, text=True, timeout=15)
            self.assertEqual((done.returncode, done.stdout), (0, str(root / 'python3.9')), done.stderr)

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'Bash required')
    def test_macos_runtime_of_an_earlier_release_is_replaced(self):
        """A higher pin replaces the runtime this product installed, and nothing else."""
        new_python = '#!/bin/bash\n[[ "$*" != *os.rename* ]] || { [[ ! -e "${@: -1}" ]] && exec mv "${@: -2:1}" "${@: -1}"; }\n'
        for record, replaced in (('ab' * 32, True), ('tampered', False), (zt.MACOS_RUNTIME_SHA256, False)):
            with self.subTest(record=record), tempfile.TemporaryDirectory() as temp:
                base = Path(temp) / 'state'
                runtime = base / 'runtime/python'
                (runtime / 'bin').mkdir(parents=True)
                (runtime / 'bin/python3.11').write_text('#!/bin/sh\nexit 1\n')
                (runtime / 'bin/python3.11').chmod(0o755)
                (runtime / 'bin/python3').symlink_to('python3.11')
                (runtime / '.drlink-runtime-sha256').write_text(record + '\n')
                for path in (base, base / 'runtime', runtime, runtime / 'bin'):
                    path.chmod(0o755)
                fresh = Path(temp) / 'fresh/python/bin'
                fresh.mkdir(parents=True)
                (fresh / 'python3.11').write_text(new_python)
                (fresh / 'python3.11').chmod(0o755)
                (fresh / 'python3').symlink_to('python3.11')
                script = zt._entry_posix_runtime_setup() + r'''
entry_os=Darwin
uname() { [[ "$1" != -m ]] || echo arm64; }
stat() { command stat -c '%u %a' "${@: -1}" 2>/dev/null || command stat -f '%u %Lp' "${@: -1}"; }
entry_sha256() { echo "''' + zt.MACOS_RUNTIME_SHA256 + r'''"; }
curl() { printf 200; }
tar() { cp -R "$TEST_ROOT/fresh/python" "${@: -1}/"; }
entry_macos_install_python "$TEST_ROOT/state" "$TEST_ROOT"
'''
                run = subprocess.run(['bash', '-c', script], env=dict(os.environ, TEST_ROOT=temp, FRP_ALLOCATOR_URL='https://server.test',
                                              FRP_ALLOCATOR_CA_FILE='/dev/null'),
                                     capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode == 0, replaced, run.stderr)
                self.assertEqual('refusing replacement' in run.stderr, not replaced)
                self.assertEqual((runtime / 'bin/python3.11').read_text() == new_python, replaced)
                self.assertEqual((runtime / '.drlink-runtime-sha256').read_text().strip(),
                                 zt.MACOS_RUNTIME_SHA256 if replaced else record)
                self.assertEqual([path.name for path in (base / 'runtime').iterdir()], ['python'])

    @unittest.skipUnless(sys.platform == 'darwin' and __import__('platform').machine() == 'arm64',
                         'native Apple Silicon runtime qualification')
    def test_native_macos_managed_runtime(self):
        """The real runtime from a DRLink Server, extracted and executed; no system Python/CLT setup."""
        import drlink_qualified_artifacts as qa
        import frp_pki
        with tempfile.TemporaryDirectory(prefix='drlink-macos-runtime-') as temp:
            store = qa.AgentRuntimes(Path(temp) / 'server')
            if os.environ.get('DRLINK_TEST_RUNTIME_FILE'):
                store.directory.mkdir()
                shutil.copyfile(os.environ['DRLINK_TEST_RUNTIME_FILE'], store.directory / zt.MACOS_RUNTIME)
            self.assertEqual(store.prepare(zt.MACOS_RUNTIME, 300), '')
            asked = []

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_GET(self):
                    asked.append(self.path)
                    if self.path != qa.AGENT_RUNTIME_HTTP_PREFIX + zt.MACOS_RUNTIME:
                        return self.send_error(404)
                    body = store.file(zt.MACOS_RUNTIME).read_bytes() if len(asked) > 1 else b''
                    self.send_response(200 if body else 503)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            pki = frp_pki.ensure_pki(Path(temp) / 'pki', '127.0.0.1')
            server = HTTPServer(('127.0.0.1', 0), Handler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pki['server_crt'], pki['server_key'])
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            base = Path(temp) / 'state'
            scratch = Path(temp) / 'scratch'
            scratch.mkdir(mode=0o700)
            env = dict(os.environ, TEST_STATE=str(base), TEST_SCRATCH=str(scratch),
                       FRP_ALLOCATOR_URL='https://127.0.0.1:%d/enroll' % server.server_port,
                       FRP_ALLOCATOR_CA_FILE=str(pki['ca_crt']),
                       PATH='/usr/bin:/bin:/usr/sbin:/sbin',
                       FRP_TEST_UNAME_S='Darwin', FRP_MACOS_STATE_ROOT='/state',
                       FRP_CLIENT_TEST_ROOT=temp,
                       TEST_COMMON=str(Path(__file__).resolve().parents[1]/'lib/frp-common.sh'))
            script = zt._entry_posix_runtime_setup() + r"""
if curl -sS --max-time 20 -o /dev/null https://github.com/ 2>/dev/null; then echo 'the Internet is reachable' >&2; exit 9; fi
entry_macos_install_python "$TEST_STATE" "$TEST_SCRATCH"
managed="$(entry_macos_python_path "$TEST_STATE")"
"$managed" -I -c 'import sys,ssl,sqlite3; print("MANAGED_PYTHON="+sys.version.split()[0])'
# Retry must reuse, not download or reinstall the runtime.
curl() { echo 'unexpected duplicate download' >&2; return 77; }
entry_macos_install_python "$TEST_STATE" "$TEST_SCRATCH"
[[ "$(entry_macos_python_path "$TEST_STATE")" == "$managed" ]]
. "$TEST_COMMON"
frp_select_compatible_python
[[ "$_FRP_COMPAT_PYTHON_BIN" == "$managed" ]]
[[ "$(frp_macos_lifecycle_python)" == "$managed" ]]
[[ "$(command -v python3)" == "$managed" ]]
echo MACOS_MANAGED_RUNTIME_NATIVE=PASS
"""
            # Like a Mac that reaches the Server and nothing else.
            only_here = '(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))'
            run = subprocess.run(['/usr/bin/sandbox-exec', '-p', only_here, '/bin/bash', '-euo', 'pipefail', '-c', script],
                                 env=env, capture_output=True, text=True, timeout=360)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn('MANAGED_PYTHON=3.11.18', run.stdout)
            self.assertEqual(asked, ['/artifacts/runtime/' + zt.MACOS_RUNTIME] * 2)
            self.assertIn('MACOS_MANAGED_RUNTIME_NATIVE=PASS', run.stdout)
            self.assertEqual(list((base/'runtime').glob('.python-install.*')), [])
            print(run.stdout.strip())

    def test_candidate_generation_skips_reserved(self):
        with patch.object(zt.secrets, "choice", side_effect=list("zt000000A3xK9mP2")):
            self.assertEqual(zt.new_bootstrap_locator(), "A3xK9mP2")
        self.assertTrue(all(zt.is_bootstrap_locator(zt.new_bootstrap_locator())
                            for _ in range(100)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
