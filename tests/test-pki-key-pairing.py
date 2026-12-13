#!/usr/bin/env python3
"""IA-31/AUD-17: existing allocator PKI is reused or restored only when every
private key belongs to the certificate it is stored next to.

Independently valid files that do not belong together used to be reported as
action=reused while the real TLS stack rejected them (KEY_VALUES_MISMATCH).
All material is generated in a temporary directory.
"""
import hashlib
import ssl
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
import frp_pki  # noqa: E402

HOST = '203.0.113.10'


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class PkiKeyPairing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.pki = Path(self.tmp.name) / 'pki'
        self.first = frp_pki.ensure_pki(str(self.pki), HOST)
        self.paths = frp_pki.pki_paths(str(self.pki))

    def _foreign_key(self, name):
        path = Path(self.tmp.name) / name
        frp_pki._genrsa(path)
        return path.read_bytes()

    def _snapshot(self):
        return {k: digest(v) for k, v in self.paths.items()
                if k in ('ca_key', 'ca_crt', 'server_key', 'server_crt')}

    def test_matching_pki_is_reused(self):
        again = frp_pki.ensure_pki(str(self.pki), HOST)
        self.assertEqual(again['action'], 'reused')
        self.assertEqual(again['fingerprint'], self.first['fingerprint'])

    def test_server_key_from_another_pair_is_refused_and_files_are_kept(self):
        self.paths['server_key'].write_bytes(self._foreign_key('other-server.key'))
        before = self._snapshot()
        # The real TLS stack agrees the pair is unusable.
        with self.assertRaises(ssl.SSLError):
            ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
                str(self.paths['server_crt']), str(self.paths['server_key']))
        with self.assertRaises(frp_pki.PkiError) as ctx:
            frp_pki.ensure_pki(str(self.pki), HOST)
        self.assertIn('server', str(ctx.exception).lower())
        self.assertIn('does not match', str(ctx.exception))
        self.assertEqual(self._snapshot(), before)

    def test_ca_key_from_another_pair_is_refused_and_files_are_kept(self):
        self.paths['ca_key'].write_bytes(self._foreign_key('other-ca.key'))
        before = self._snapshot()
        with self.assertRaises(frp_pki.PkiError) as ctx:
            frp_pki.ensure_pki(str(self.pki), HOST)
        self.assertIn('CA', str(ctx.exception))
        self.assertIn('does not match', str(ctx.exception))
        self.assertEqual(self._snapshot(), before)

    def test_mismatch_is_refused_even_when_san_change_would_reissue(self):
        """A reissue must not paper over a mismatched stored key."""
        self.paths['server_key'].write_bytes(self._foreign_key('other-server.key'))
        before = self._snapshot()
        with self.assertRaises(frp_pki.PkiError):
            frp_pki.ensure_pki(str(self.pki), '192.0.2.50')
        self.assertEqual(self._snapshot(), before)


if __name__ == '__main__':
    unittest.main(verbosity=1)
