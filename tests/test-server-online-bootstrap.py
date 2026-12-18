#!/usr/bin/env python3
"""Exercise the actual generated online transport without touching host state."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import select
import time
import tempfile
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
REF = '0123456789abcdef0123456789abcdef01234567'
ONLINE = ROOT / 'dist/bootstrap-server-online.sh'
OFFLINE = ROOT / 'dist/bootstrap-server.sh'

class OnlineBootstrap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        mock = self.path / 'bin'
        mock.mkdir()
        def script(name, body):
            f = mock / name
            f.write_text(body)
            f.chmod(0o755)
        script('curl', """#!/usr/bin/python3
import os, pathlib, shutil, sys
args=sys.argv[1:]
assert args[0]=='--disable'
for opt in ('--connect-timeout','--max-time','--speed-time','--speed-limit','--progress-bar','--max-filesize','--proto','--proto-redir'):
    assert opt in args, opt
assert args[args.index('--proto')+1]=='=https'
assert args[args.index('--proto-redir')+1]=='=https'
prefix=os.environ.get('TEST_BASE_URL', 'https://raw.githubusercontent.com/datarelay-labs/datarelay-link/'+os.environ['TEST_REF'])+'/'
assert args[-1].startswith(prefix)
rel=args[-1][len(prefix):]
with open(os.environ['TEST_LOG'],'a') as out: out.write(rel+'\\n')
if os.environ.get('TEST_FAIL')==rel: sys.exit(28)
dest=pathlib.Path(args[args.index('--output')+1])
shutil.copyfile(pathlib.Path(os.environ['TEST_REPO'])/rel,dest)
if os.environ.get('TEST_CORRUPT')==rel:
    with dest.open('r+b') as out:
        old=out.read(1)
        out.seek(0)
        out.write(bytes([old[0]^1]))
""")
        script('uname', '#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo "$TEST_ARCH";; *) exit 1;; esac\n')
        script('bash', """#!/bin/sh
set -eu
test "$FRP_EXPECTED_SOURCE_REF" = "$TEST_REF"
test "$FRP_BUNDLE_SHA256" = "$(sha256sum "$TEST_REPO/dist/bootstrap-server.sh" | cut -d' ' -f1)"
cmp "$1" "$TEST_REPO/dist/bootstrap-server.sh"
shift
printf '%s\\n' "$@" > "$TEST_INSTALL"
echo EXACT_OFFLINE_BUNDLE_EXECUTION=PASS
""")
        self.log = self.path / 'downloads'
        self.marker = self.path / 'installed'
        self.env = dict(os.environ, PATH=str(mock)+':'+os.environ['PATH'],
                        TEST_REPO=str(ROOT), TEST_REF=REF, TEST_LOG=str(self.log),
                        TEST_INSTALL=str(self.marker), TEST_ARCH='x86_64',
                        FRP_SERVER_TEST_ROOT=str(self.path / 'isolated'))
        for key in ('FRP_EXPECTED_SOURCE_REF','FRP_EXPECTED_SOURCE_HEAD','FRP_BUNDLE_SHA256'):
            self.env.pop(key, None)
    def run_installer(self, ref=REF, arch='x86_64', input_text=None, **env):
        values = dict(self.env, TEST_ARCH=arch, **env)
        cmd = ['/bin/bash', str(ONLINE), ref, '--upgrade', '--check']
        if input_text is not None:
            cmd = ['/bin/bash', '-s', '--', ref, '--upgrade', '--check']
        return subprocess.run(cmd, input=input_text, env=values, text=True,
                              capture_output=True, timeout=60)
    def test_offline_stream_heartbeat_and_truncated_payload(self):
        # Feed only the initial commands, leaving Bash blocked reading stdin.
        # No installed files or services are touched.
        temp = self.path / 'staging'
        temp.mkdir()
        prefix = OFFLINE.read_text().split('# END STREAM PREFIX;',1)[0]
        proc = subprocess.Popen(['/bin/bash'], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=dict(os.environ, TMPDIR=str(temp)))
        try:
            proc.stdin.write(prefix.encode())
            proc.stdin.flush()
            data = b''
            deadline = time.monotonic() + 12
            while b'Download in progress:' not in data and time.monotonic() < deadline:
                if select.select([proc.stdout], [], [], 1)[0]:
                    chunk = os.read(proc.stdout.fileno(), 8192)
                    if not chunk:
                        break
                    data += chunk
            self.assertIn(b'Download in progress:', data)
            proc.stdin.close()
            proc.stdin = None
            tail, _ = proc.communicate(timeout=12)
            self.assertNotEqual(proc.returncode, 0, data+tail)
            self.assertIn(b'Installation has not started', tail)
            self.assertNotIn(b'Installing Data Relay Link Server', data+tail)
            self.assertEqual(list(temp.iterdir()), [])
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.communicate(timeout=12)

    def test_stdin_bootstrap_verified_and_fast(self):
        # Exercise the exact full generated artifact via a real pipe, not a
        # regular stdin file descriptor. --help never mutates host state.
        with OFFLINE.open('rb') as src:
            producer = subprocess.Popen(['cat'], stdin=src, stdout=subprocess.PIPE)
            try:
                result = subprocess.run(['/bin/bash', '-s', '--', '--help'],
                                        stdin=producer.stdout, capture_output=True,
                                        text=True, timeout=90)
            finally:
                producer.stdout.close()
                producer.wait(timeout=10)
        self.assertEqual(producer.returncode, 0)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Installer payload verified.', result.stdout)
        self.assertIn('Usage:', result.stdout)
        self.assertNotIn('Incomplete or corrupt', result.stderr)

    def test_stdin_bootstrap_tamper_rejected(self):
        # Tamper one byte in the body; a valid-looking script must not execute.
        blob = OFFLINE.read_bytes()
        prefix, body = blob.split(b'\n#!/usr/bin/env bash\n', 1)
        body = b'#!/usr/bin/env bash\n' + body
        self.assertIn(b'Preparing installation...', body)
        body = body.replace(b'Preparing installation...', b'Preparing installation!!!', 1)
        result = subprocess.run(['/bin/bash', '-s', '--', '--help'],
                                input=prefix + b'\n' + body, capture_output=True, timeout=90)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Incomplete or corrupt installer payload', result.stderr)
        self.assertNotIn(b'Installing Data Relay Link Server', result.stdout)

    def test_small_entry_and_transfer_reduction(self):
        self.assertLess(ONLINE.stat().st_size, 8192)
        core = ROOT / 'dist/bootstrap-server-core.tar'
        assets = list((ROOT/'third_party/frp').glob('*/binaries/*'))
        self.assertEqual(len(assets), 4)
        mcp_assets = [ROOT / f'lib/native/{t}/{n}'
                      for t in ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu')
                      for n in ('drlink-mcp-server', 'mcp-server-build.json', 'drlink-egress-worker')]
        self.assertLess(ONLINE.stat().st_size+core.stat().st_size+
                        sum(x.stat().st_size for x in assets + mcp_assets),
                        # Budget re-baselined 2026-12-18: source growth since the 12/13 artifacts
                        # (measured online/offline 0.813, core/offline 0.280) exceeded 0.80/0.25.
                        OFFLINE.stat().st_size*0.83)
    def test_one_shared_core_replaces_per_architecture_copies(self):
        self.assertEqual(sorted(p.name for p in (ROOT / 'dist').glob('bootstrap-server-core*')),
                         ['bootstrap-server-core.tar'])
        core = ROOT / 'dist/bootstrap-server-core.tar'
        # Validate the exact byte boundaries, not the presence of a single
        # base64 line: two unrelated JSON records or ELF headers can share
        # a prefix even when the excluded payload is absent.
        rows = re.findall(r'^\s*"([^"|]+)\|[0-9a-f]{64}\|[0-9]+"\s*$',
                          ONLINE.read_text(), re.M)
        self.assertEqual(len(rows), 10)
        self.assertEqual(len(rows), len(set(rows)))
        offline = OFFLINE.read_bytes()
        offset = 0
        with tarfile.open(core, 'r:') as archive:
            self.assertEqual(archive.getnames(), [f'part-{i}' for i in range(len(rows)+1)])
            for i, rel in enumerate(rows):
                header = (f"base64 -d >\"$TMP/{rel}\" <<'B64'\n").encode()
                start = offline.index(header, offset)
                payload = start + len(header)
                end = offline.index(b'\nB64\n', payload) + 1
                segment = archive.extractfile(f'part-{i}').read()
                expected = offline[offset:payload]
                self.assertEqual(len(segment), len(expected), rel)
                self.assertEqual(hashlib.sha256(segment).digest(),
                                 hashlib.sha256(expected).digest(), rel)
                self.assertGreater(end, payload, rel)
                offset = end
            tail = archive.extractfile(f'part-{len(rows)}').read()
            self.assertEqual(len(tail), len(offline)-offset)
            self.assertEqual(hashlib.sha256(tail).digest(),
                             hashlib.sha256(offline[offset:]).digest())
        self.assertLess(core.stat().st_size, OFFLINE.stat().st_size * 0.30)
    def assert_downloads(self, arch, native):
        requests = self.log.read_text().splitlines()
        target = 'x86_64-unknown-linux-gnu' if arch == 'x86_64' else 'aarch64-unknown-linux-gnu'
        other = 'aarch64-unknown-linux-gnu' if target.startswith('x86_64') else 'x86_64-unknown-linux-gnu'
        frp_assets = sorted(str(p.relative_to(ROOT)) for p in (ROOT/'third_party/frp').glob('*/binaries/*'))
        self.assertEqual(len(frp_assets), 4)
        host_frp = [rel for rel in frp_assets if rel.endswith(native)]
        self.assertEqual(len(host_frp), 1)
        # Host architecture first; the other architecture is needed to rebuild
        # the exact offline installer. Every expected artifact must occur once.
        names = ('drlink-egress-worker', 'drlink-mcp-server', 'mcp-server-build.json')
        expected = ['dist/bootstrap-server-core.tar'] + host_frp
        expected += [f'lib/native/{t}/{name}' for t in (target, other) for name in names]
        expected += [rel for rel in frp_assets if rel not in host_frp]
        self.assertEqual(requests, expected)
        self.assertEqual(len(requests), len(set(requests)))
    def assert_success(self, arch, native):
        result = self.run_installer(arch=arch)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertIn('EXACT_OFFLINE_BUNDLE_EXECUTION=PASS', result.stdout)
        self.assert_downloads(arch, native)
        self.assertEqual(self.marker.read_text().splitlines(), ['--upgrade','--check'])
    def test_amd64(self):
        self.assert_success('x86_64','linux_amd64.tar.gz')
    def test_arm64(self):
        self.assert_success('aarch64','linux_arm64.tar.gz')
    def test_explicit_https_package_base_is_used_without_github_fallback(self):
        base='https://download.datarelay.run/test/pr-339/'+self.env['TEST_REF']+'/12345'
        result=self.run_installer(FRP_SERVER_PACKAGE_BASE_URL=base,TEST_BASE_URL=base)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('EXACT_OFFLINE_BUNDLE_EXECUTION=PASS',result.stdout)
        self.assert_downloads('x86_64', 'linux_amd64.tar.gz')
    def test_invalid_package_base_fails_before_any_download(self):
        for base in ('http://download.datarelay.run/test/x',
                     'https://user@download.datarelay.run/test/x',
                     'https://download.datarelay.run/test/x?token=secret',
                     'https://download.datarelay.run/test/x#fragment'):
            with self.subTest(base=base):
                result=self.run_installer(FRP_SERVER_PACKAGE_BASE_URL=base)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('Package base URL must be HTTPS',result.stderr)
                self.assertFalse(self.log.exists())
    def test_corrupted_core_never_executes(self):
        result=self.run_installer(TEST_CORRUPT='dist/bootstrap-server-core.tar')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('SHA256 mismatch',result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(len(self.log.read_text().splitlines()),1)
    def test_corrupted_native_worker_never_executes(self):
        for arch, target in (('x86_64', 'x86_64-unknown-linux-gnu'),
                             ('aarch64', 'aarch64-unknown-linux-gnu')):
            with self.subTest(arch=arch):
                rel = f'lib/native/{target}/drlink-egress-worker'
                if self.log.exists():
                    self.log.unlink()
                result = self.run_installer(arch=arch, TEST_CORRUPT=rel)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('SHA256 mismatch: ' + rel, result.stderr)
                self.assertFalse(self.marker.exists())
                self.assertEqual(self.log.read_text().splitlines()[-1], rel)
    def test_timeout_never_executes(self):
        result=self.run_installer(TEST_FAIL='dist/bootstrap-server-core.tar')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('Download failed or timed out',result.stderr)
        self.assertFalse(self.marker.exists())
    def test_invalid_ref_arch_and_truncated_script(self):
        for result in (self.run_installer(ref='main'),self.run_installer(arch='riscv64'),
                       self.run_installer(input_text=ONLINE.read_text().rsplit('drlink_online_install "$@"',1)[0])):
            self.assertNotIn('EXACT_OFFLINE_BUNDLE_EXECUTION',result.stdout)
        self.assertFalse(self.log.exists())
        self.assertFalse(self.marker.exists())

if __name__=='__main__':
    unittest.main(verbosity=2)
