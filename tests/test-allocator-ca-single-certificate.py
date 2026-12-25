#!/usr/bin/env python3
"""A pinned CA is one certificate: what else its file holds must not become trusted on the Agent."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_zero_touch as zt  # noqa: E402


def openssl(*args: str, cwd: Path) -> str:
    return subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


class SingleCertificate(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="drlink-ca-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        for name in ("server", "other"):
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                    "-subj", "/CN=" + name, "-keyout", name + ".key", "-out", name + ".crt", cwd=self.dir)
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=x",
                "-keyout", "leaf.key", "-out", "leaf.csr", cwd=self.dir)
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "other.crt", "-CAkey", "other.key", "-days", "1",
                "-CAcreateserial", "-out", "leaf.crt", cwd=self.dir)
        (self.dir / "joined.crt").write_text((self.dir / "server.crt").read_text() + (self.dir / "other.crt").read_text())
        self.pin = openssl("x509", "-in", "server.crt", "-noout", "-fingerprint", "-sha256",
                           cwd=self.dir).split("=")[1].strip().replace(":", "").lower()
        (self.dir / "tree/etc/drlink").mkdir(parents=True)
        self.installed = self.dir / "tree/etc/drlink/allocator-ca.crt"

    def shell(self, script: str, **env: str) -> subprocess.CompletedProcess:
        tree = str(self.dir / "tree")
        return subprocess.run(["bash", "-c", '. "$1" >/dev/null 2>&1; set +e; ' + script, "bash", str(ROOT / "lib/frp-client-common.sh")],
                              cwd=self.dir, capture_output=True, text=True,
                              env={**os.environ, "FRP_CLIENT_TEST_ROOT": tree, "FRP_DEPLOY_TEST_ROOT": tree,
                                   "FRP_CTL_TEST_ROOT": tree, "FRP_SKIP_SYSTEMD": "1", "PIN": self.pin, **env})

    def assert_only_the_server(self, path: Path):
        self.assertEqual(path.read_text().count("BEGIN CERTIFICATE"), 1)
        self.assertEqual(openssl("x509", "-in", str(path), "-noout", "-subject", cwd=self.dir).replace(" ", ""), "subject=CN=server\n")
        self.assertNotEqual(subprocess.run(["openssl", "verify", "-CAfile", str(path), "leaf.crt"], cwd=self.dir,
                                           capture_output=True).returncode, 0)

    def test_only_the_checked_certificate_is_installed(self):
        done = self.shell('frp_atomic_install_allocator_ca joined.crt "$PIN"')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_only_the_server(self.installed)
        self.assertNotEqual(self.shell('frp_atomic_install_allocator_ca other.crt "$PIN"').returncode, 0)
        self.assert_only_the_server(self.installed)

    def test_an_installed_file_with_more_is_reduced_by_the_next_update(self):
        # Both the product update of an enrolled Agent and an installer that runs again.
        for command in ("frp_client_upgrade_migrate_allocator_ca",
                        "frp_bootstrap_allocator_ca https://server.example.test:443"):
            with self.subTest(command=command):
                shutil.copy(self.dir / "joined.crt", self.installed)
                done = self.shell(command, FRP_ALLOCATOR_CA_SHA256=self.pin, FRP_ALLOCATOR_CA_FILE="")
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assert_only_the_server(self.installed)
        before = self.installed.stat()
        self.assertEqual(self.shell("frp_client_upgrade_migrate_allocator_ca").returncode, 0)
        self.assertEqual(self.installed.stat().st_mtime_ns, before.st_mtime_ns)

    def test_the_one_line_command_trusts_only_the_checked_certificate(self):
        script = zt._private_ca_pin_shell("https://server.example.test:443", self.pin)
        tools = self.dir / "bin"
        tools.mkdir()
        curl = tools / "curl"
        curl.write_text('#!/bin/bash\nwhile [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && cp "%s" "$2"; shift; done\n' % (self.dir / "joined.crt"))
        curl.chmod(0o755)
        done = subprocess.run(["bash", "-c", script + 'cp "$d/ca.crt" "$1"', "bash", str(self.dir / "used.crt")],
                              env={**os.environ, "PATH": "%s:%s" % (tools, os.environ["PATH"])}, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assert_only_the_server(self.dir / "used.crt")

    def test_windows_writes_the_checked_certificate_and_not_the_download(self):
        source = (ROOT / "windows/lib/FrpTls.ps1").read_text(encoding="utf-8-sig")
        body = source[source.index("function Save-FrpCaCertificate"):source.index("function Test-FrpDnsNameMatchesHostname")]
        self.assertIn("ToBase64String($Certificate.RawData)", body)
        self.assertNotIn("WriteAllBytes", body)


if __name__ == "__main__":
    unittest.main()
