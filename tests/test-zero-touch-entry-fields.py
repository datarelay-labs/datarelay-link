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
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "lib"))
import entry_command  # noqa: E402


DIGEST = "0" * 64


class EntryFields(unittest.TestCase):
    def test_unused_bootstrap_hostname_helper_is_absent(self):
        self.assertFalse(hasattr(zt, "bootstrap_hostname"))

    def test_templates(self):
        pin = "A" * 42 + "8="
        for authority in ("remote.xdr.ooo", "192.0.2.20", "192.0.2.20:6099", "private.example:8443"):
            for os_name in ("linux", "macos", "windows"):
                for key in ("", pin):
                    command = zt.render_entry_command(authority, "A3xK9mP2", os_name, digest=DIGEST, pin=key)
                    self.assertEqual(entry_command.parse(command), {
                        "authority": authority, "locator": "A3xK9mP2", "platform": os_name, "digest": DIGEST,
                        "pin": key or None, "proxy": None,
                        **({"norevoke": None if key else "--ssl-no-revoke "} if os_name == "windows" else {})})
                    self.assertEqual(" -k " in command, bool(key), "the CA check is off only next to a pinned key")

    def test_an_unverifiable_command_is_never_rendered(self):
        for digest, pin in (("", ""), ("0" * 63, ""), ("g" * 64, ""), (DIGEST, "short"), (DIGEST, "A" * 44), (DIGEST, "$(id)")):
            with self.subTest(digest=digest, pin=pin), self.assertRaises(ValueError):
                zt.render_entry_command("remote.xdr.ooo", "A3xK9mP2", "linux", digest=digest, pin=pin)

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
                    zt.render_entry_command("remote.xdr.ooo", value, "linux", digest=DIGEST)

    def test_authority_rejects_injection(self):
        for authority in ("", "https://host.test", "host.test/path",
                          "user@host.test", "host.test:0", "host.test:65536",
                          "host.test?foo=1", "host.test#frag", "host.test;id",
                          "host.test\n", "host.test:abc", "host.test:",
                          "host.test|id", "host.test$HOME", "1.2.3.999",
                          "host.test:0443", "host.test.", "-host.test"):
            with self.subTest(authority=authority), self.assertRaises(ValueError):
                zt.render_entry_command(authority, "A3xK9mP2", "linux", digest=DIGEST)

    def test_platform_selected_at_issuance(self):
        for platform in ("", "auto", "powershell", "LINUX"):
            with self.subTest(platform=platform), self.assertRaises(ValueError):
                zt.render_entry_command("remote.xdr.ooo", "A3xK9mP2", platform, digest=DIGEST)

    @unittest.skipUnless(os.name == 'posix' and all(shutil.which(x) for x in
                         ('curl', 'bash', 'openssl')), 'local TLS shell tools unavailable')
    def test_loopback_entry_transport(self):
        # Controlled inert response, no installation or enrollment: actual native curl and Bash
        # (and Linux pwsh if available) run the command as it is given to a customer.
        import frp_pki
        with tempfile.TemporaryDirectory(prefix='drlink-entry-transport-') as temp:
            root = Path(temp)
            ours = frp_pki.ensure_pki(root / 'pki', '127.0.0.1')
            other = frp_pki.ensure_pki(root / 'other', '127.0.0.1')
            bash_script = "#!/bin/bash\n{\necho ENTRY_BASH_OK\n: %s\n}\n" % ('x' * 60000)
            pwsh_script = "& {\nWrite-Output 'ENTRY_PWSH_OK'\n}\n"
            scripts = {'/A3xK9mP2': bash_script, '/W3xK9mP2': pwsh_script}

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_GET(self):
                    if self.path not in scripts:
                        self.send_error(404)
                        return
                    body = scripts[self.path].encode()
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def serve(pki):
                server = HTTPServer(('127.0.0.1', 0), Handler)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(pki['server_crt'], pki['server_key'])
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                self.addCleanup(server.server_close)
                self.addCleanup(server.shutdown)
                return '127.0.0.1:%d' % server.server_port

            home, elsewhere = serve(ours), serve(other)
            (root / 'sudo').write_text('#!/bin/sh\nexec "$@"\n')
            (root / 'sudo').chmod(0o755)
            (root / 'curl.exe').write_text('#!/bin/sh\n[ "$1" = --ssl-no-revoke ] && shift\nexec curl "$@"\n')
            (root / 'curl.exe').chmod(0o755)
            env = dict(os.environ, PATH=temp + os.pathsep + os.environ['PATH'])
            pin = entry_command.pin_of(str(ours['server_crt']))

            def run(authority, os_name, script, *, locator=None, pin=pin, **kwargs):
                locator = locator or ('W3xK9mP2' if os_name == 'windows' else 'A3xK9mP2')
                command = zt.render_entry_command(authority, locator, os_name, pin=pin,
                                                  digest=zt.entry_script_digest(script, os_name))
                shell = ['pwsh', '-NoProfile', '-NonInteractive', '-Command'] if os_name == 'windows' else ['bash', '-c']
                return subprocess.run(shell + [command], env=dict(env, **kwargs), capture_output=True, text=True, timeout=20)

            systems = [('linux', bash_script), ('macos', bash_script)]
            if shutil.which('pwsh'):
                systems.append(('windows', pwsh_script))
            print('LOOPBACK_LINUX_PWSH=' + ('PASS' if len(systems) == 3 else 'NOT_RUN'))
            for os_name, script in systems:
                with self.subTest(os_name):
                    done = run(home, os_name, script)
                    self.assertEqual((done.returncode, done.stderr), (0, ''))
                    self.assertRegex(done.stdout, r'^ENTRY_(BASH|PWSH)_OK\s*$')
                    # A certificate the host can verify needs no pin ...
                    done = run(home, os_name, script, pin='', CURL_CA_BUNDLE=str(ours['ca_crt']))
                    self.assertEqual(done.returncode, 0, done.stderr)
                    refusals = {
                        'a certificate nobody vouches for': (run(home, os_name, script, pin=''), 'curl: \\((60|77)\\)'),
                        'another Server with a valid certificate of its own': (run(elsewhere, os_name, script), 'curl: \\(90\\)'),
                        'an expired or used up locator': (run(home, os_name, script, locator='BAD99999'), '404'),
                        'one changed byte': (run(home, os_name, script.replace('OK', 'NO')), 'not the installation script'),
                        'a cut off script': (run(home, os_name, script + '# the rest'), 'not the installation script'),
                    }
                    for name, (refused, reason) in refusals.items():
                        with self.subTest(name):
                            self.assertNotEqual(refused.returncode, 0, refused.stdout)
                            self.assertNotIn('ENTRY_', refused.stdout)
                            self.assertRegex(refused.stderr, reason)

    # The Server asks this about itself, and a Server is Linux; other systems have no address 127.0.0.2 either.
    @unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('openssl'), 'Server side: Linux with openssl')
    def test_the_server_pins_only_its_own_certificate(self):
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
            self.assertEqual(create.entry_identity('127.0.0.1:%d' % port, ours['ca_crt'])[1],
                             entry_command.pin_of(str(ours['server_crt'])))
            with patch.dict(os.environ, SSL_CERT_FILE=str(other['ca_crt'])):
                public = serve(other)
                self.assertEqual(create.entry_identity('127.0.0.1:%d' % public, ours['ca_crt'])[1], '')
            # This Server's own, but by an authority the Server does not know: it answers so on loopback too.
            self.assertEqual(create.entry_identity('127.0.0.1:%d' % public, ours['ca_crt'])[1],
                             entry_command.pin_of(str(other['server_crt'])))
            # 127.0.0.2 stands for an address where something else answers.
            foreign = serve(other, '127.0.0.2')
            serve(ours, '127.0.0.1', foreign)
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
                create.entry_identity('127.0.0.2:%d' % foreign, ours['ca_crt'])
            self.assertIn('neither publicly trusted for this name nor from this Server', errors.getvalue())

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'Bash required')
    def test_posix_entry_dependency_setup(self):
        """Missing/old Python handled before qualified manifest parsing.

        Fake package manager is restricted to the disposable fixture. No host
        packages or OS trust configuration are altered by this regression.
        """
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            def exe(name, body):
                f = root / name
                f.write_text('#!/bin/sh\n' + body + '\n')
                f.chmod(0o755)
            exe('uname', 'printf Linux')
            exe('python3', 'exit 1')
            exe('python3.9', 'exit 0')
            exe('openssl', 'exit 0')
            exe('apt-get', 'printf "%s\\n" "$*" >> "$TEST_ROOT/transactions"; exit 81')
            env = dict(os.environ, PATH=d, TEST_ROOT=d)
            script = zt._entry_posix_runtime_setup()
            def run(tail):
                return subprocess.run([shutil.which('bash'), '-ec', script + '\n' + tail],
                                      env=env, capture_output=True, text=True, timeout=15)
            existing = run('entry_ensure_openssl; entry_ensure_python; printf "%s" "$ENTRY_PYTHON"')
            self.assertEqual(existing.returncode, 0, existing.stderr)
            self.assertEqual(existing.stdout, str(root / 'python3.9'))
            self.assertFalse((root/'transactions').exists())
            (root/'python3.9').unlink()
            failed = run('entry_ensure_python; echo EXECUTED')
            self.assertNotEqual(failed.returncode, 0)
            self.assertNotIn('EXECUTED', failed.stdout)
            self.assertIn('update -qq', (root/'transactions').read_text())
            (root/'transactions').unlink()
            (root/'openssl').unlink()
            exe('apt-get', r'''printf "%s\n" "$*" >> "$TEST_ROOT/transactions"
case "$*" in
  *install*openssl*) printf "#!/bin/sh\nexit 0\n" > "$TEST_ROOT/openssl"; /bin/chmod +x "$TEST_ROOT/openssl" ;;
  *install*python3*) printf "#!/bin/sh\nexit 0\n" > "$TEST_ROOT/python3"; /bin/chmod +x "$TEST_ROOT/python3" ;;
esac''')
            installed = run('entry_ensure_openssl; entry_ensure_python; printf "%s" "$ENTRY_PYTHON"')
            self.assertEqual(installed.returncode, 0, installed.stderr)
            self.assertEqual(installed.stdout, str(root / 'python3'))
            self.assertIn('install -y --no-install-recommends openssl', (root/'transactions').read_text())
            self.assertRegex((root/'transactions').read_text(),
                             r'install -y --no-install-recommends python3(?:9)?(?:\n|$)')
            choices = run('entry_linux_python_package rocky 8; printf " "; entry_linux_python_package rocky 9')
            self.assertEqual(choices.stdout, 'python39 python3')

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
shasum() { echo "''' + zt.MACOS_RUNTIME_SHA256 + r'''  archive"; }
curl() { :; }
tar() { cp -R "$TEST_ROOT/fresh/python" "${@: -1}/"; }
entry_macos_install_python "$TEST_ROOT/state" "$TEST_ROOT"
'''
                run = subprocess.run(['bash', '-c', script], env=dict(os.environ, TEST_ROOT=temp),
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
        """Real pinned download/extract/execute, no system Python/CLT setup."""
        with tempfile.TemporaryDirectory(prefix='drlink-macos-runtime-') as temp:
            base = Path(temp) / 'state'
            scratch = Path(temp) / 'scratch'
            scratch.mkdir(mode=0o700)
            env = dict(os.environ, TEST_STATE=str(base), TEST_SCRATCH=str(scratch),
                       PATH='/usr/bin:/bin:/usr/sbin:/sbin',
                       FRP_TEST_UNAME_S='Darwin', FRP_MACOS_STATE_ROOT='/state',
                       FRP_CLIENT_TEST_ROOT=temp,
                       TEST_COMMON=str(Path(__file__).resolve().parents[1]/'lib/frp-common.sh'))
            script = zt._entry_posix_runtime_setup() + r"""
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
            run = subprocess.run(['/bin/bash', '-euo', 'pipefail', '-c', script],
                                 env=env, capture_output=True, text=True, timeout=360)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn('MANAGED_PYTHON=3.11.18', run.stdout)
            self.assertIn('MACOS_MANAGED_RUNTIME_NATIVE=PASS', run.stdout)
            self.assertEqual(list((base/'runtime').glob('.python-install.*')), [])
            print(run.stdout.strip())

    @unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'Bash required')
    def test_macos_runtime_test_override_is_exact_and_no_redirect(self):
        with tempfile.TemporaryDirectory(prefix='drlink-macos-runtime-url-') as temp:
            root = Path(temp)
            base = root / 'state'
            scratch = root / 'scratch'
            scratch.mkdir(mode=0o700)
            curl_log = root / 'curl-args'
            script = r'''uname() { case "$1" in -s) echo Darwin;; -m) echo arm64;; *) command uname "$@";; esac; }
stat() { printf '%s 755' "$(id -u)"; }
''' + zt._entry_posix_runtime_setup() + r'''
curl() { printf '%s\n' "$@" > "$CURL_LOG"; return 77; }
entry_macos_install_python "$TEST_STATE" "$TEST_SCRATCH"
'''
            valid = ('https://download.datarelay.run/test/pr-339/' + 'a' * 40 +
                     '/12345/r2-package-runtime/macos-python-runtime.tar.gz')
            env = dict(os.environ, TEST_STATE=str(base), TEST_SCRATCH=str(scratch),
                       CURL_LOG=str(curl_log), PATH='/usr/bin:/bin:/usr/sbin:/sbin',
                       FRP_TEST_UNAME_S='Darwin', FRP_MACOS_STATE_ROOT='/state',
                       FRP_MACOS_RUNTIME_URL=valid)
            result = subprocess.run(['/bin/bash', '-euo', 'pipefail', '-c', script],
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            args = curl_log.read_text().splitlines()
            self.assertIn('--max-redirs', args)
            self.assertEqual(args[args.index('--max-redirs') + 1], '0')
            self.assertEqual(args[args.index('--max-time') + 2], valid)
            for invalid in (valid.replace('https://', 'http://'),
                            valid.replace('download.datarelay.run', 'evil.example'),
                            valid + '?redirect=1',
                            valid.replace('/test/pr-339/', '/stable/')):
                curl_log.unlink(missing_ok=True)
                bad_env = dict(env, FRP_MACOS_RUNTIME_URL=invalid)
                failed = subprocess.run(['/bin/bash', '-euo', 'pipefail', '-c', script],
                                        env=bad_env, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('invalid TEST macOS runtime URL', failed.stderr)
                self.assertFalse(curl_log.exists())

    def test_candidate_generation_skips_reserved(self):
        with patch.object(zt.secrets, "choice", side_effect=list("zt000000A3xK9mP2")):
            self.assertEqual(zt.new_bootstrap_locator(), "A3xK9mP2")
        self.assertTrue(all(zt.is_bootstrap_locator(zt.new_bootstrap_locator())
                            for _ in range(100)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
