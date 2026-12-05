#!/usr/bin/env python3
"""IA-14/IA-15: Agent-side verification of Server management responses.

* A missing / empty / unreadable response key is a repair failure, never "accept unsigned".
* The signed response is bound to the request that produced it (request nonce).
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_mgmt_sync as sync  # noqa: E402
import frp_mgmt_auth as MGMT  # noqa: E402

KEY = "k" * 64
NONCE = "n-request-1"


def _signed(payload: dict, nonce: str = NONCE, key: str = KEY) -> dict:
    """What the Server sends: payload + request_nonce, HMAC over both."""
    out = dict(payload)
    if nonce is not None:
        out["request_nonce"] = nonce
    out["response_hmac"] = MGMT.hmac_hex(key, MGMT.canonical_json(out))
    return out


class ResponseIntegrity(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="drlink-mgmt-resp-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        # Production mode: the hermetic-fixture escape must not be active.
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("DRLINK_TEST_ROOT", None)
        self.key_path = sync._identity_mac_path(self.root)

    def _write_key(self, text: str) -> None:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_path.write_text(text, encoding="utf-8")

    def _verify(self, data, nonce=NONCE):
        return sync._verify_response_mac(data, root=self.root, request_nonce=nonce)

    # -- IA-14 -----------------------------------------------------------------------------
    def test_missing_key_fails_closed(self):
        with self.assertRaises(sync.MgmtSyncError) as ctx:
            self._verify({"services": []})
        self.assertIn("response key", str(ctx.exception))
        self.assertIn("No changes were applied", str(ctx.exception))

    def test_empty_key_fails_closed(self):
        self._write_key("\n")
        with self.assertRaises(sync.MgmtSyncError):
            self._verify({"services": []})

    def test_unreadable_key_fails_closed(self):
        self.key_path.mkdir(parents=True)  # a directory where the key file should be
        with self.assertRaises(sync.MgmtSyncError):
            self._verify({"services": []})

    def test_unsigned_response_fails_even_with_a_key(self):
        self._write_key(KEY)
        with self.assertRaises(sync.MgmtSyncError):
            self._verify({"services": []})

    def test_hermetic_fixture_without_key_still_works_when_test_root_is_set(self):
        with mock.patch.dict(os.environ, {"DRLINK_TEST_ROOT": self.root}):
            self.assertEqual(self._verify({"services": [], "response_hmac": "x"}), {"services": []})

    # -- IA-15 -----------------------------------------------------------------------------
    def test_valid_signed_response_bound_to_this_request_is_accepted(self):
        self._write_key(KEY)
        got = self._verify(_signed({"services": [1]}))
        self.assertEqual(got, {"services": [1]})

    def test_response_for_a_different_request_is_rejected(self):
        self._write_key(KEY)
        with self.assertRaises(sync.MgmtSyncError):
            self._verify(_signed({"services": [1]}, nonce="n-someone-elses-request"))

    def test_signed_response_without_request_binding_is_rejected(self):
        self._write_key(KEY)
        with self.assertRaises(sync.MgmtSyncError):
            self._verify(_signed({"services": [1]}, nonce=None))

    def test_tampered_body_is_rejected(self):
        self._write_key(KEY)
        data = _signed({"services": [1]})
        data["services"] = [2]
        with self.assertRaises(sync.MgmtSyncError):
            self._verify(data)

    def test_server_binds_response_to_the_authenticated_request_nonce(self):
        auth = sync.MgmtAuthContext("m1", {"mgmt_mac_key": KEY}, NONCE, 1)
        out = sync._with_response_mac({"services": [1]}, auth)
        self.assertEqual(out["request_nonce"], NONCE)
        self._write_key(KEY)
        self.assertEqual(self._verify(out), {"services": [1]})

    def test_server_refuses_to_answer_unsigned_when_client_has_no_response_key(self):
        auth = sync.MgmtAuthContext("m1", {}, NONCE, 1)
        with self.assertRaises(sync.MgmtAuthError) as ctx:
            sync._with_response_mac({"services": [1]}, auth)
        self.assertIn("response authentication", str(ctx.exception))

    def test_server_rejects_request_before_any_mutation_when_client_has_no_response_key(self):
        class _Verifier:
            def authenticate(self, headers, body, *, op, method, path):
                return sync.MgmtAuthContext("m1", {"mgmt_mac_key": ""}, NONCE, 1)

        with self.assertRaises(sync.MgmtAuthError):
            sync._authenticate_mgmt_api(_Verifier(), {}, b"", op="x", method="POST", path="/v1/x")


if __name__ == "__main__":
    unittest.main()
