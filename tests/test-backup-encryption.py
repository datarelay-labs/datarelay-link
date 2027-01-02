#!/usr/bin/env python3
"""A backup under a passphrase: no secret readable, no change unnoticed, the same restore."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_backup_seal as seal  # noqa: E402

PASSPHRASE = "correct horse battery"


class Seal(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.plain = self.dir / "plain"
        self.plain.write_bytes(b"ca.key and server_token " * 100000)
        self.sealed = self.dir / "sealed"
        seal.seal(self.plain, self.sealed, PASSPHRASE)

    def test_the_content_comes_back_and_is_unreadable_before(self):
        self.assertTrue(seal.is_sealed(self.sealed))
        self.assertFalse(seal.is_sealed(self.plain))
        self.assertNotIn(b"server_token", self.sealed.read_bytes())
        opened = seal.unseal(self.sealed, self.dir, PASSPHRASE)
        self.assertEqual(opened.read_bytes(), self.plain.read_bytes())
        self.assertEqual([p.stat().st_mode & 0o777 for p in (opened, self.sealed)], [0o600, 0o600])

    def test_a_wrong_passphrase_and_every_change_are_refused_before_decryption(self):
        raw = self.sealed.read_bytes()
        start = len(seal.MAGIC)
        changed = [raw[:at] + bytes([raw[at] ^ 1]) + raw[at + 1:]
                   for at in (start, start + seal.SALT, start + seal.SALT + seal.MAC + 9, len(raw) - 1)]
        with mock.patch.object(seal, "_openssl", side_effect=AssertionError("decrypted unverified data")):
            for content in (*changed, raw[:-1], raw + b"x", raw[:start + 5]):
                self.sealed.write_bytes(content)
                with self.assertRaises(seal.SealError):
                    seal.unseal(self.sealed, self.dir, PASSPHRASE)
            self.sealed.write_bytes(raw)
            with self.assertRaises(seal.SealError):
                seal.unseal(self.sealed, self.dir, PASSPHRASE + "!")
        self.assertEqual({p.name for p in self.dir.iterdir()}, {"plain", "sealed"})

    def test_the_passphrase_file_is_private_and_a_new_passphrase_is_long(self):
        secret = self.dir / "secret"
        with mock.patch.dict(os.environ, {seal.PASSPHRASE_FILE: str(secret)}):
            secret.write_text(PASSPHRASE + "\n")
            secret.chmod(0o640)
            self.assertRaises(seal.SealError, seal.ask)
            secret.chmod(0o600)
            self.assertEqual(seal.ask(new=True), PASSPHRASE)
            secret.write_text("short\n")
            self.assertRaises(seal.SealError, seal.ask, new=True)


class Tools(unittest.TestCase):
    """frp-backup and frp-restore on an isolated Server tree."""

    def test_a_sealed_backup_validates_only_with_its_passphrase(self):
        loader = SourceFileLoader("preflight_fixture", str(ROOT / "tests/test-restore-preflight.py"))
        fixture = module_from_spec(spec_from_loader("preflight_fixture", loader))
        loader.exec_module(fixture)
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(os.environ):
            root = Path(directory) / "root"
            root.mkdir()
            fixture.write_min_payload(root)
            config = root / "etc/drlink/config.json"
            config.write_text(json.dumps({**json.loads(config.read_text()), "public_ip": "192.0.2.1", "public_host": "192.0.2.1"}))
            secret, target = Path(directory) / "secret", Path(directory) / "out.sealed"
            secret.touch(0o600)
            secret.write_text(PASSPHRASE + "\n")
            env = dict(os.environ, FRP_DEPLOY_TEST_ROOT=str(root), **{seal.PASSPHRASE_FILE: str(secret)})

            def run(tool, *words):
                done = subprocess.run([sys.executable, str(ROOT / "tools" / tool), *words], env=env, text=True,
                                      stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
                return done.returncode, done.stdout + done.stderr
            code, text = run("frp-backup", str(target), "encrypted")
            self.assertEqual(code, 0, text)
            self.assertTrue(seal.is_sealed(target))
            self.assertEqual(list((root / "var/lib/drlink/backups").iterdir()), [], "a readable copy stayed behind")
            code, text = run("frp-restore", "--validate", str(target))
            self.assertEqual(code, 0, text)
            self.assertIn("Backup valid.", text)
            secret.write_text("another passphrase\n")
            code, text = run("frp-restore", "--validate", str(target))
            self.assertEqual(code, 1, text)
            self.assertIn("passphrase is wrong", text)
            code, text = run("frp-backup", str(target), "encrypted")
            self.assertEqual(code, 1, text)
            self.assertIn("exists already and is not replaced", text)
            del env[seal.PASSPHRASE_FILE]
            code, text = run("frp-backup", str(target) + ".2", "encrypted")
            self.assertEqual(code, 1, text)
            self.assertIn("asked for in a terminal", text)


if __name__ == "__main__":
    unittest.main()
