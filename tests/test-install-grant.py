#!/usr/bin/env python3
"""IE-1/IE-2: time-limited installation grants over the existing Egress engine.

A grant is nothing but a narrowly scoped, expiring profile in the existing
Controlled Egress state plus a private grant record; there is no second proxy
engine, cache, mirror or package catalogue here.
"""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import frp_egress_control as EC  # noqa: E402
import drlink_install_grant as IG  # noqa: E402

REPOS = ["archive.ubuntu.com:80", "security.ubuntu.com:443"]
SOURCE = "203.0.113.77"
NOW = 1_800_000_000


class GrantLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = EC.empty_egress_state()
        self.store = self.root / "install-grants.json"

    def open(self, **kw):
        params = dict(holder_kind="enrollment", holder_id="enr-1234567890",
                      source_ip=SOURCE, repositories=REPOS, now=NOW,
                      state=self.state, store_path=self.store)
        params.update(kw)
        return IG.open_grant(**params)

    def test_grant_creates_one_scoped_enabled_profile(self):
        grant = self.open()
        self.assertTrue(grant["id"])
        self.assertEqual(grant["expires_at"], NOW + IG.DEFAULT_LIFETIME_SEC)
        profiles = [p for p in (self.state.get("egress_profiles") or {}).values()]
        self.assertEqual(len(profiles), 1)
        profile = profiles[0]
        self.assertEqual(profile["name"], grant["profile"])
        self.assertTrue(profile["enabled"])
        self.assertEqual([s["cidr"] for s in profile["sources"]], ["%s/32" % SOURCE])
        self.assertEqual(
            sorted((d["host"], d["port"], d["protocol"]) for d in profile["destinations"]),
            [("archive.ubuntu.com", 80, "http"), ("security.ubuntu.com", 443, "https")])
        for dest in profile["destinations"]:
            self.assertEqual(dest["match"], "exact")

    def test_engine_allows_only_the_granted_destinations(self):
        self.open()
        ok = EC.authorize_request(self.state, source_ip=SOURCE,
                                  hostname="security.ubuntu.com", port=443,
                                  protocol="https", method="CONNECT")
        self.assertEqual(ok["decision"], EC.DECISION_ALLOW, ok)
        for host, port, proto in (("evil.example", 443, "https"),
                                  ("security.ubuntu.com", 8443, "https"),
                                  ("archive.ubuntu.com", 443, "https")):
            out = EC.authorize_request(self.state, source_ip=SOURCE, hostname=host,
                                       port=port, protocol=proto, method="CONNECT")
            self.assertEqual(out["decision"], EC.DECISION_DENY, (host, port, out))
        other = EC.authorize_request(self.state, source_ip="198.51.100.9",
                                     hostname="security.ubuntu.com", port=443,
                                     protocol="https", method="CONNECT")
        self.assertEqual(other["decision"], EC.DECISION_DENY, other)

    def test_close_removes_the_profile_and_is_idempotent(self):
        grant = self.open()
        self.assertTrue(IG.close_grant(grant["id"], state=self.state, store_path=self.store,
                                       now=NOW + 10))
        self.assertEqual(self.state.get("egress_profiles") or {}, {})
        self.assertIsNone(IG.active_grant(grant["id"], store_path=self.store, now=NOW + 10))
        self.assertFalse(IG.close_grant(grant["id"], state=self.state, store_path=self.store,
                                        now=NOW + 11))

    def test_expiry_closes_the_grant_and_denies_again(self):
        grant = self.open()
        later = NOW + IG.DEFAULT_LIFETIME_SEC + 1
        self.assertIsNone(IG.active_grant(grant["id"], store_path=self.store, now=later))
        closed = IG.purge_expired_grants(state=self.state, store_path=self.store, now=later)
        self.assertEqual(closed, [grant["id"]])
        self.assertEqual(self.state.get("egress_profiles") or {}, {})
        out = EC.authorize_request(self.state, source_ip=SOURCE,
                                   hostname="security.ubuntu.com", port=443,
                                   protocol="https", method="CONNECT")
        self.assertEqual(out["decision"], EC.DECISION_DENY, out)

    def test_one_active_grant_per_holder(self):
        first = self.open()
        second = self.open(now=NOW + 5)
        self.assertNotEqual(first["id"], second["id"])
        self.assertIsNone(IG.active_grant(first["id"], store_path=self.store, now=NOW + 5))
        self.assertEqual(len(self.state.get("egress_profiles") or {}), 1)

    def test_revoked_grant_is_not_active(self):
        grant = self.open()
        IG.revoke_grants_for_holder("enrollment", "enr-1234567890", state=self.state,
                                    store_path=self.store, now=NOW + 1)
        self.assertIsNone(IG.active_grant(grant["id"], store_path=self.store, now=NOW + 1))
        self.assertEqual(self.state.get("egress_profiles") or {}, {})

    def test_store_is_owner_only_and_holds_no_plaintext_holder_id(self):
        self.open()
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o600)
        raw = self.store.read_text(encoding="utf-8")
        self.assertNotIn("enr-1234567890", raw)
        record = json.loads(raw)["grants"]
        self.assertTrue(all(g.get("holder", {}).get("id_sha256") for g in record.values()))

    def test_existing_profiles_are_untouched(self):
        pid, _ = EC.create_profile(self.state, "ops-lane", enabled=False)
        EC.add_source(self.state, pid, "198.51.100.0/24")
        EC.add_destination(self.state, pid, "repo.example.com", 443, protocol="https")
        EC.set_profile_enabled(self.state, pid, True)
        before = json.dumps(self.state["egress_profiles"][pid], sort_keys=True)
        grant = self.open()
        self.assertEqual(json.dumps(self.state["egress_profiles"][pid], sort_keys=True), before)
        IG.close_grant(grant["id"], state=self.state, store_path=self.store, now=NOW + 1)
        self.assertEqual(json.dumps(self.state["egress_profiles"][pid], sort_keys=True), before)
        self.assertIn(pid, self.state["egress_profiles"])


class GrantValidation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Path(self.tmp.name) / "install-grants.json"
        self.state = EC.empty_egress_state()

    def open(self, **kw):
        params = dict(holder_kind="enrollment", holder_id="enr-1234567890",
                      source_ip=SOURCE, repositories=REPOS, now=NOW,
                      state=self.state, store_path=self.store)
        params.update(kw)
        return IG.open_grant(**params)

    def test_repositories_must_be_approved_public_endpoints(self):
        for repos in ([],
                      ["archive.ubuntu.com:22"],
                      ["archive.ubuntu.com:8080"],
                      ["*.ubuntu.com:443"],
                      ["127.0.0.1:443"],
                      ["10.0.0.5:443"],
                      ["169.254.169.254:80"],
                      ["[::1]:443"],
                      ["archive.ubuntu.com:443/path"],
                      ["archive.ubuntu.com"],
                      ["a" * 300 + ":443"],
                      ["archive.ubuntu.com:443 ;id"],
                      ["r%d.example.com:443" % i for i in range(IG.MAX_REPOSITORIES + 1)]):
            with self.subTest(repos=repos), self.assertRaises(IG.GrantError):
                self.open(repositories=repos)
            self.assertEqual(self.state.get("egress_profiles") or {}, {})

    def test_holder_and_source_are_required(self):
        for kw in ({"holder_kind": ""}, {"holder_kind": "owner"}, {"holder_id": ""},
                   {"source_ip": ""}, {"source_ip": "not-an-ip"},
                   {"source_ip": "127.0.0.1"}, {"source_ip": "0.0.0.0"}):
            with self.subTest(kw=kw), self.assertRaises(IG.GrantError):
                self.open(**kw)

    def test_lifetime_is_bounded(self):
        for bad in (0, -1, IG.MAX_LIFETIME_SEC + 1, "abc"):
            with self.subTest(bad=bad), self.assertRaises(IG.GrantError):
                self.open(lifetime_sec=bad)
        grant = self.open(lifetime_sec=IG.MAX_LIFETIME_SEC)
        self.assertEqual(grant["expires_at"], NOW + IG.MAX_LIFETIME_SEC)

    def test_update_grants_bind_to_an_agent_identity(self):
        grant = self.open(holder_kind="agent", holder_id="host-a-0616534a")
        self.assertEqual(grant["holder_kind"], "agent")
        self.assertIsNotNone(IG.active_grant(grant["id"], store_path=self.store, now=NOW + 1))

    def test_unknown_grant_id_is_not_active(self):
        self.assertIsNone(IG.active_grant("ig_doesnotexist", store_path=self.store, now=NOW))
        self.assertIsNone(IG.active_grant("", store_path=self.store, now=NOW))


if __name__ == "__main__":
    unittest.main()
