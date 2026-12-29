#!/usr/bin/env python3
"""IA-28: live Internet-egress sessions are re-authorized against the peer
the gateway actually connected to, not against the whole candidate set.

A hostname can resolve to several authorized addresses. If the address the
session is really using loses authorization while another candidate stays
authorized, the live session must be revoked.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_egress_runtime as RT  # noqa: E402

EG = RT.EG

PEER_A = "93.184.216.34"
PEER_B = "93.184.216.35"


class FakeCache:
    """authorize() allows only the candidates currently in ``allowed``."""

    def __init__(self, allowed):
        self.allowed = list(allowed)
        self.calls = []

    def authorize(self, *, candidate_ips=None, **kwargs):
        self.calls.append(list(candidate_ips or []))
        granted = [ip for ip in (candidate_ips or []) if ip in self.allowed]
        if not granted:
            return {"decision": EG.DECISION_DENY, "authorized_candidates": []}
        return {
            "decision": EG.DECISION_ALLOW,
            "authorized_candidates": granted,
            "policy_generation": 7,
        }


def _session(**extra):
    base = {
        "session_id": "s-1",
        "source_ip": "10.0.0.5",
        "hostname": "example.test",
        "port": 443,
        "protocol": EG.PROTOCOL_HTTPS,
        "method": "CONNECT",
        "candidate_ips": [PEER_A, PEER_B],
        "authorized_candidates": [PEER_A, PEER_B],
        "connected_ip": PEER_A,
    }
    base.update(extra)
    return base


def _load_gateway():
    spec = importlib.util.spec_from_file_location(
        "frp_egress_gateway_under_test", ROOT / "server" / "frp-egress-gateway.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _GwStub:
    def __init__(self, cache):
        self.cache = cache
        self.generations = []

    def update_session_generation(self, session_id, generation):
        self.generations.append((session_id, generation))


class PeerReauthTests(unittest.TestCase):
    def test_runtime_revokes_when_connected_peer_loses_authorization(self):
        cache = FakeCache(allowed=[PEER_B])  # A revoked, B still authorized
        self.assertFalse(
            RT.session_still_authorized(cache=cache, session=_session())
        )

    def test_runtime_keeps_session_while_connected_peer_stays_authorized(self):
        cache = FakeCache(allowed=[PEER_A])  # B revoked, A (in use) intact
        session = _session()
        self.assertTrue(RT.session_still_authorized(cache=cache, session=session))
        self.assertEqual(session["policy_generation"], 7)

    def test_runtime_reauthorizes_only_the_connected_peer(self):
        cache = FakeCache(allowed=[PEER_A, PEER_B])
        RT.session_still_authorized(cache=cache, session=_session())
        self.assertEqual(cache.calls, [[PEER_A]])

    def test_ipv6_peer_is_compared_in_compressed_form(self):
        peer = "2606:2800:220:1:248:1893:25c8:1946"
        cache = FakeCache(allowed=[peer])
        session = _session(
            connected_ip="2606:2800:0220:0001:0248:1893:25c8:1946",
            candidate_ips=[peer],
            authorized_candidates=[peer],
        )
        self.assertTrue(RT.session_still_authorized(cache=cache, session=session))

    def test_gateway_revokes_when_connected_peer_loses_authorization(self):
        gw_module = _load_gateway()
        gw = _GwStub(FakeCache(allowed=[PEER_B]))
        self.assertFalse(gw_module._session_still_authorized(gw, _session()))

    def test_gateway_keeps_session_while_connected_peer_stays_authorized(self):
        gw_module = _load_gateway()
        gw = _GwStub(FakeCache(allowed=[PEER_A]))
        session = _session()
        self.assertTrue(gw_module._session_still_authorized(gw, session))
        self.assertEqual(gw.generations, [("s-1", 7)])

    def test_native_connect_revalidates_exact_peer_without_mutating_live_session(self):
        gw_module = _load_gateway()
        gw = _GwStub(FakeCache(allowed=[PEER_A]))
        session = _session(policy_generation=6)
        cp, up = ("10.0.0.5", 1234), (PEER_A, 443)
        self.assertEqual(gw_module._native_connect_revision(gw, session, cp, up, 6), 7)
        self.assertEqual(session["policy_generation"], 6)
        self.assertIsNone(gw_module._native_connect_revision(gw, session, cp, up, 8))
        self.assertIsNone(gw_module._native_connect_revision(gw, session, cp, (PEER_B, 443), 6))
        self.assertIsNone(gw_module._native_connect_revision(gw, session, cp, (PEER_A, 444), 6))
        self.assertFalse(gw.generations)

    def test_session_without_connected_peer_fails_closed(self):
        cache = FakeCache(allowed=[PEER_A, PEER_B])
        session = _session()
        del session["connected_ip"]
        self.assertFalse(RT.session_still_authorized(cache=cache, session=session))


if __name__ == "__main__":
    unittest.main()
