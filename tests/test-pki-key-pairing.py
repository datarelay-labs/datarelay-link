#!/usr/bin/env python3
"""IA-31/AUD-17: existing allocator PKI is reused or restored only when every
private key belongs to the certificate it is stored next to.

Independently valid files that do not belong together used to be reported as
action=reused while the real TLS stack rejected them (KEY_VALUES_MISMATCH).
All material is generated in a temporary directory.
"""
import hashlib
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
        subprocess.run(['openssl', 'genrsa', '-out', str(path), '2048'], check=True, capture_output=True)
        return path.read_bytes()

    def _snapshot(self):
        return {k: digest(v) for k, v in self.paths.items()
                if k in ('ca_key', 'ca_crt', 'server_key', 'server_crt')}

    def test_matching_pki_is_reused(self):
        again = frp_pki.ensure_pki(str(self.pki), HOST)
        self.assertEqual(again['action'], 'reused')
        self.assertEqual(again['fingerprint'], self.first['fingerprint'])

    def test_a_certificate_without_the_identifier_of_its_authority_is_issued_again(self):
        strict = ['openssl', 'verify', '-x509_strict', '-CAfile', str(self.paths['ca_crt']), str(self.paths['server_crt'])]
        self.assertEqual(subprocess.run(strict, capture_output=True).returncode, 0)
        before = self._snapshot()
        with mock.patch.object(frp_pki, 'cert_names_its_authority', return_value=False):
            frp_pki.ensure_pki(str(self.pki), HOST)
        after = self._snapshot()
        self.assertEqual({k for k in before if before[k] != after[k]}, {'server_crt'})
        self.assertTrue(frp_pki.cert_names_its_authority(self.paths['server_crt']))

    def test_a_product_update_issues_such_a_certificate_again_for_the_same_names(self):
        self.assertFalse(frp_pki.renew_incomplete_server_cert(str(self.pki)))
        frp_pki.ensure_pki(str(self.pki), HOST, ['other.example.test', '2001:db8::7'])
        names = frp_pki.read_cert_sans(self.paths['server_crt'])
        before = self._snapshot()
        with mock.patch.object(frp_pki, 'cert_names_its_authority', return_value=False):
            self.assertTrue(frp_pki.renew_incomplete_server_cert(str(self.pki)))
        after = self._snapshot()
        self.assertEqual({k for k in before if before[k] != after[k]}, {'server_crt'})
        self.assertEqual(frp_pki.read_cert_sans(self.paths['server_crt']), names)

    def _issue(self, days, ca=None):
        """A Server certificate for the stored key that ends after ``days``."""
        with mock.patch.object(frp_pki, 'SERVER_DAYS', days), tempfile.TemporaryDirectory() as work:
            frp_pki.issue_server_cert(dict(self.paths, **(ca or {})), *frp_pki.collect_identities(HOST, None), work)

    def test_a_certificate_that_ended_or_ends_soon_or_has_another_ca_is_issued_again(self):
        other = frp_pki.pki_paths(str(Path(self.tmp.name) / 'other'))
        frp_pki.ensure_pki(str(other['dir']), HOST)
        foreign = {'ca_key': other['ca_key'], 'ca_crt': other['ca_crt']}
        for label, days, ca in (('ended', 0, None), ('ends soon', 10, None), ('another CA', 3650, foreign)):
            for renew in ('installer', 'product update'):
                with self.subTest(state=label, by=renew):
                    self._issue(days, ca)
                    before = self._snapshot()
                    if renew == 'installer':
                        self.assertEqual(frp_pki.ensure_pki(str(self.pki), HOST)['action'], 'reissued-server')
                    else:
                        self.assertTrue(frp_pki.renew_incomplete_server_cert(str(self.pki)))
                    after = self._snapshot()
                    self.assertEqual({k for k in before if before[k] != after[k]}, {'server_crt'})
                    self.assertTrue(frp_pki.server_cert_is_current(self.paths))
                    self.assertEqual(frp_pki.ensure_pki(str(self.pki), HOST)['action'], 'reused')

    def test_a_damaged_serial_number_file_does_not_stop_a_new_certificate(self):
        for damage in ('', 'not a number\n'):
            with self.subTest(damage=damage):
                self.paths['serial'].write_text(damage)
                result = frp_pki.ensure_pki(str(self.pki), HOST, ['h%d.example.test' % len(damage)])
                self.assertEqual(result['action'], 'reissued-server')
                int(self.paths['serial'].read_text(), 16)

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
