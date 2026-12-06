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
        self.assertFalse(zt.accepted_bootstrap_credential("A3xK9mP2"))
        self.assertEqual(zt.bootstrap_record_id("A3xK9mP2"), "")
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
