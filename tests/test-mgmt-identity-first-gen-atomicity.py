#!/usr/bin/env python3
"""First generation of a management identity must be all-or-nothing.

Reserving the final key path with an empty file before generating the material
means any failure — openssl error, disk full, a kill between the two steps —
leaves a zero-byte private key behind. That file is not a usable identity but it
does exist, so the client reports the identity as unusable and every retry is
refused: the client can only be recovered by hand. A failed attempt must instead
leave nothing behind, and a retry must succeed.
"""
from __future__ import annotations

import importlib.util
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


MGMT = _load("frp_mgmt_auth_atomicity", ROOT / "lib" / "frp_mgmt_auth.py")


class _FailAtCall:
    """Fail the Nth openssl invocation, mimicking a write/tool failure."""

    def __init__(self, real, fail_on: int):
        self.real = real
        self.fail_on = int(fail_on)
        self.calls = 0

    def __call__(self, args, **kwargs):
        self.calls += 1
        if self.calls == self.fail_on:
            raise RuntimeError("simulated openssl write failure")
        return self.real(args, **kwargs)


class MgmtIdentityFirstGenAtomicity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-mgmt-atomic-")
        self.dir = Path(self.tmp.name) / "identity"
        self.dir.mkdir()
        self.key = self.dir / "client-identity.key"
        self.pub = self.dir / "client-identity.pub"
        self._orig_openssl = MGMT._run_openssl

    def tearDown(self):
        MGMT._run_openssl = self._orig_openssl
        self.tmp.cleanup()

    def _assert_usable_pair(self):
        self.assertTrue(MGMT.validate_private_key(self.key))
        self.assertEqual(stat.S_IMODE(self.key.stat().st_mode), 0o600)
        self.assertEqual(
            self.pub.read_text(encoding="utf-8"),
            MGMT.canonicalize_pubkey_from_private(self.key),
            "published public key must match the private key",
        )

    def _assert_nothing_left_behind(self):
        self.assertFalse(
            self.key.exists(),
            "failed generation left a private-key placeholder that blocks retry",
        )
        self.assertFalse(self.pub.exists(), "failed generation published a public key")
        self.assertEqual(
            sorted(p.name for p in self.dir.iterdir()), [], "temp files left behind"
        )

    def test_repeated_signature_verification_parses_public_key_once_but_verifies_every_message(self):
        from unittest import mock

        MGMT.generate_keypair(self.key, self.pub)
        pem = self.pub.read_text(encoding="utf-8")
        sig = MGMT.sign_message(self.key, "first")
        second = MGMT.sign_message(self.key, "second")
        other_key = self.dir / "other.key"
        other_pub = self.dir / "other.pub"
        MGMT.generate_keypair(other_key, other_pub)
        other_pem = other_pub.read_text(encoding="utf-8")
        with mock.patch.object(MGMT, "_NATIVE_EC", None), \
             mock.patch.object(MGMT, "canonicalize_pubkey_pem",
                               wraps=MGMT.canonicalize_pubkey_pem) as parse, \
             mock.patch.object(MGMT.subprocess, "run",
                               wraps=MGMT.subprocess.run) as openssl:
            self.assertTrue(MGMT.verify_signature(pem, "first", sig))
            self.assertTrue(MGMT.verify_signature(pem, "second", second))
            self.assertFalse(MGMT.verify_signature(pem, "second", sig))
            self.assertFalse(MGMT.verify_signature(other_pem, "first", sig))
            self.assertTrue(MGMT.verify_signature(pem, "first", sig))
            self.assertEqual(parse.call_count, 2,
                             "only exact validated public key material may be reused")
            verifies = [c for c in openssl.call_args_list
                        if "-verify" in c.args[0]]
            self.assertEqual(len(verifies), 5,
                             "ECDSA signature must be verified on every request")

    def test_native_verification_matches_openssl_without_per_request_subprocess(self):
        import base64
        from unittest import mock
        try:
            from cryptography.hazmat.backends import default_backend
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            self.skipTest("optional cryptography package unavailable")

        MGMT.generate_keypair(self.key, self.pub)
        pem = self.pub.read_text(encoding="utf-8")
        cli_signature = MGMT.sign_message(self.key, "first")
        native_key = serialization.load_pem_private_key(
            self.key.read_bytes(), password=None, backend=default_backend())
        native_signature = base64.b64encode(
            native_key.sign(b"second", ec.ECDSA(hashes.SHA256()))).decode("ascii")
        other_key = self.dir / "other.key"
        other_pub = self.dir / "other.pub"
        MGMT.generate_keypair(other_key, other_pub)
        wrong_pem = other_pub.read_text(encoding="utf-8")
        cases = [(pem, "first", cli_signature, True),
                 (pem, "second", native_signature, True),
                 (pem, "tampered", cli_signature, False),
                 (wrong_pem, "first", cli_signature, False),
                 (pem, "first", base64.b64encode(b"bad DER").decode(), False)]
        with mock.patch.object(MGMT.subprocess, "run", wraps=MGMT.subprocess.run) as openssl:
            for public, message, signature, expected in cases:
                self.assertEqual(MGMT.verify_signature(public, message, signature), expected)
            verifies = [c for c in openssl.call_args_list if "-verify" in c.args[0]]
            self.assertEqual(len(verifies), 0,
                             "native backend must not spawn a verifier for every request")
        # The identical DER wire signatures must also be accepted/rejected by
        # the existing OpenSSL CLI implementation on a portable Agent/Server.
        with mock.patch.object(MGMT, "_NATIVE_EC", None):
            for public, message, signature, expected in cases:
                self.assertEqual(MGMT.verify_signature(public, message, signature), expected)

    def test_canonical_p256_cold_verification_avoids_cli_and_retains_fallback(self):
        from unittest import mock
        if MGMT._NATIVE_EC is None:
            self.skipTest("optional cryptography package unavailable")
        MGMT.generate_keypair(self.key, self.pub)
        pem = self.pub.read_text(encoding="utf-8")
        sig = MGMT.sign_message(self.key, "message")
        MGMT._validated_verification_public_key.cache_clear()
        MGMT._native_verification_key.cache_clear()
        with mock.patch.object(MGMT.subprocess, "run",
                               wraps=MGMT.subprocess.run) as openssl:
            self.assertTrue(MGMT.verify_signature(pem, "message", sig))
            self.assertFalse(MGMT.verify_signature(pem, "tampered", sig))
            self.assertEqual(openssl.call_count, 0,
                             "canonical cold P-256 verification should be native")
        # A noncanonical but historically accepted public PEM uses the exact
        # existing CLI validator; do not expand accepted input formats.
        lines = pem.splitlines()
        alternate = lines[0] + "\n" + "".join(lines[1:-1]) + "\n" + lines[-1] + "\n"
        self.assertNotEqual(alternate, pem)
        with mock.patch.object(MGMT, "canonicalize_pubkey_pem",
                               wraps=MGMT.canonicalize_pubkey_pem) as legacy:
            self.assertTrue(MGMT.verify_signature(alternate, "message", sig))
            legacy.assert_called_once_with(alternate)
            with self.assertRaises(ValueError):
                MGMT.verify_signature(pem + self.key.read_text(), "message", sig)
        # Compare cold portable verification of the identical bytes.
        MGMT._validated_verification_public_key.cache_clear()
        with mock.patch.object(MGMT, "_NATIVE_EC", None):
            self.assertTrue(MGMT.verify_signature(pem, "message", sig))
            self.assertFalse(MGMT.verify_signature(pem, "tampered", sig))

    def test_native_canonical_public_key_parser_matches_legacy_validation(self):
        import base64
        if MGMT._NATIVE_EC is None:
            self.skipTest("optional cryptography package unavailable")
        MGMT.generate_keypair(self.key, self.pub)
        pem = self.pub.read_text(encoding="utf-8")
        p384 = self.dir / "p384-parity.key"
        MGMT._run_openssl(["ecparam", "-name", "secp384r1", "-genkey",
                          "-noout", "-out", str(p384)])
        rsa = self.dir / "rsa-parity.key"
        MGMT._run_openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt",
                           "rsa_keygen_bits:2048", "-out", str(rsa)])
        def public(path, *options):
            return MGMT._run_openssl(["pkey", "-in", str(path), "-pubout", *options]).decode()
        compressed = MGMT._run_openssl(["ec", "-in", str(self.key), "-pubout",
                                        "-conv_form", "compressed"]).decode()
        explicit = MGMT._run_openssl(["ec", "-in", str(self.key), "-pubout",
                                      "-param_enc", "explicit"]).decode()
        raw = base64.b64decode("".join(pem.splitlines()[1:-1]))
        damaged = ("-----BEGIN PUBLIC KEY-----\n"
                   + base64.b64encode(raw[:-1]).decode() +
                   "\n-----END PUBLIC KEY-----\n")
        cases = {
            "named_p256": pem, "compressed": compressed, "explicit": explicit,
            "wrong_curve": public(p384), "rsa": public(rsa),
            "truncated_der": damaged, "trailing_text": pem + "legacy text\n",
            "private_material": pem + self.key.read_text(),
            "not_a_key": "not a key\n", "oversized": "x" * 4097,
        }
        def disposition(fn, value):
            try:
                return ("accepted", fn(value))
            except (ValueError, RuntimeError) as exc:
                return ("rejected", type(exc).__name__)
        try:
            for name, value in cases.items():
                with self.subTest(name=name):
                    MGMT._validated_verification_public_key.cache_clear()
                    self.assertEqual(
                        disposition(MGMT._validated_verification_public_key, value),
                        disposition(MGMT.canonicalize_pubkey_pem, value))
        finally:
            MGMT._validated_verification_public_key.cache_clear()
            MGMT._native_verification_key.cache_clear()

    def test_management_signer_revalidates_permissions_and_rotated_key_each_request(self):
        from unittest import mock
        if getattr(MGMT, "_NATIVE_EC", None) is None:
            self.skipTest("optional cryptography package unavailable")

        MGMT.generate_keypair(self.key, self.pub)
        original_pem = self.pub.read_text(encoding="utf-8")
        first = MGMT.management_request_signer(self.key)("first")
        self.assertTrue(MGMT.verify_signature(original_pem, "first", first))
        self.key.chmod(0o644)
        with self.assertRaises(ValueError):
            MGMT.management_request_signer(self.key)
        self.key.chmod(0o600)

        rotated_key = self.dir / "rotated.key"
        rotated_pub = self.dir / "rotated.pub"
        MGMT.generate_keypair(rotated_key, rotated_pub)
        os.replace(rotated_key, self.key)
        second = MGMT.management_request_signer(self.key)("second")
        self.assertFalse(MGMT.verify_signature(original_pem, "second", second))
        self.assertTrue(MGMT.verify_signature(rotated_pub.read_text(), "second", second))
        # Portable fallback keeps the same permission validation and wire format.
        with mock.patch.object(MGMT, "_NATIVE_EC", None):
            portable = MGMT.management_request_signer(self.key)("portable")
            self.assertTrue(MGMT.verify_signature(rotated_pub.read_text(), "portable", portable))
            self.key.chmod(0o644)
            with self.assertRaises(ValueError):
                MGMT.management_request_signer(self.key)
        self.key.chmod(0o600)
        p384 = self.dir / "p384-sign.key"
        MGMT._run_openssl(["ecparam", "-name", "secp384r1", "-genkey",
                          "-noout", "-out", str(p384)])
        p384.chmod(0o600)
        with self.assertRaises(ValueError):
            MGMT.management_request_signer(p384)
        malformed = self.dir / "malformed.key"
        malformed.write_text("not a private key")
        malformed.chmod(0o600)
        with self.assertRaises(ValueError):
            MGMT.management_request_signer(malformed)
        with self.assertRaises((OSError, ValueError)):
            MGMT.management_request_signer(self.dir / "missing.key")

    def test_verification_cache_rejects_invalid_and_non_p256_keys(self):
        from unittest import mock

        MGMT.generate_keypair(self.key, self.pub)
        sig = MGMT.sign_message(self.key, "message")
        p384 = self.dir / "p384.key"
        MGMT._run_openssl(["ecparam", "-name", "secp384r1", "-genkey",
                          "-noout", "-out", str(p384)])
        wrong_curve = MGMT._run_openssl(["ec", "-in", str(p384), "-pubout"]).decode()
        with mock.patch.object(MGMT, "canonicalize_pubkey_pem",
                               wraps=MGMT.canonicalize_pubkey_pem) as parse:
            for _ in range(2):
                with self.assertRaises(ValueError):
                    MGMT.verify_signature(wrong_curve, "message", sig)
                with self.assertRaises(ValueError):
                    MGMT.verify_signature("not a key", "message", sig)
                with self.assertRaises(ValueError):
                    MGMT.verify_signature("x" * (MGMT.MAX_PUBKEY_PEM_LEN + 1),
                                          "message", sig)
            self.assertEqual(parse.call_count, 4, "invalid keys must never be cached")
        self.assertLessEqual(MGMT._validated_verification_public_key.cache_info().maxsize, 256)

    def test_failure_during_keygen_leaves_no_placeholder(self):
        MGMT._run_openssl = _FailAtCall(self._orig_openssl, 1)
        with self.assertRaises(RuntimeError):
            MGMT.generate_keypair(self.key, self.pub)
        self._assert_nothing_left_behind()

        # Retry on a healthy system must just work.
        MGMT._run_openssl = self._orig_openssl
        MGMT.generate_keypair(self.key, self.pub)
        self._assert_usable_pair()

    def test_failure_after_key_material_leaves_no_placeholder(self):
        # Second call is the pubout of freshly generated key material: the
        # window where a reserved final path would already exist but be empty.
        MGMT._run_openssl = _FailAtCall(self._orig_openssl, 2)
        with self.assertRaises(RuntimeError):
            MGMT.generate_keypair(self.key, self.pub)
        self._assert_nothing_left_behind()

        MGMT._run_openssl = self._orig_openssl
        MGMT.generate_keypair(self.key, self.pub)
        self._assert_usable_pair()

    def test_zero_byte_key_from_interrupted_run_is_regenerable(self):
        # State an older interrupted run (or a kill) could leave on disk.
        fd = os.open(str(self.key), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        self.assertEqual(self.key.stat().st_size, 0)
        MGMT.generate_keypair(self.key, self.pub)
        self._assert_usable_pair()

    def test_existing_key_with_content_is_never_overwritten(self):
        MGMT.generate_keypair(self.key, self.pub)
        self._assert_usable_pair()
        before_key = self.key.read_bytes()
        before_pub = self.pub.read_bytes()
        with self.assertRaises(FileExistsError):
            MGMT.generate_keypair(self.key, self.pub)
        self.assertEqual(self.key.read_bytes(), before_key)
        self.assertEqual(
            self.pub.read_bytes(),
            before_pub,
            "a refused regeneration must not publish a mismatched public key",
        )

    def test_concurrent_first_generation_publishes_one_consistent_pair(self):
        results: list = []
        lock = threading.Lock()
        start = threading.Barrier(4)

        def run():
            start.wait(30.0)
            try:
                MGMT.generate_keypair(self.key, self.pub)
                outcome = "created"
            except FileExistsError:
                outcome = "refused"
            with lock:
                results.append(outcome)

        threads = [threading.Thread(target=run, daemon=True) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60.0)
            self.assertFalse(thread.is_alive())
        self.assertEqual(results.count("created"), 1, "results=%r" % (results,))
        self._assert_usable_pair()
        self.assertEqual(
            sorted(p.name for p in self.dir.iterdir()),
            [self.key.name, self.pub.name],
            "temp files left behind",
        )


if __name__ == "__main__":
    unittest.main()
