#!/usr/bin/env python3
"""An https Remote Service with a hostname must reach the shared-443 SNI map.

Root cause (real install, single443): the Server-side Remote Service upsert
always stored published_services.service_type='tcp', while the legacy SNI route
builder only reads service_type='https'. An https Service Object published with
`hostname` therefore stayed on its allocated tcp port and never got an
ssl_preread route.

Contract under test:
  * Service Object application=https + hostname -> service_type 'https' and an
    SNI route hostname -> allocated public port;
  * no hostname, or a non-https Service Object -> service_type 'tcp', no route;
  * an unchanged re-upsert is still a no-op (no new revision);
  * clearing the hostname drops the route again.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane
import drlink_mgmt_sync as mgmt
import drlink_v24 as v24
import frp_frontend
from frp_hostname import remote_service_publication_type

OWNER = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
HOST = "portal.example.com"


def _auth(mid: str = OWNER) -> mgmt.MgmtAuthContext:
    return mgmt.MgmtAuthContext(mid, {"id": mid}, "nonce", 1, allocator=None)


class RemoteServiceHttpsSni(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-https-sni-")
        Path(self.tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.tmp, "etc/drlink/config.json").write_text(
            json.dumps({"role": "server"}) + "\n", encoding="utf-8"
        )
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        self.plane = ControlPlane(self.tmp)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_service_object(self.plane, "secure-web", type="tcp", port=443,
                               application="https", oneshot=True)
        v24.set_service_object(self.plane, "plain-tcp", type="tcp", port=5432, oneshot=True)
        self.plane.upsert_client(
            OWNER, label="relay-b", hostname="relay-b",
            addresses=[{"address": "10.0.0.20", "active": True}],
        )
        v24.set_network_object(
            self.plane, "web-target", type="fqdn", value="web.expected.invalid", oneshot=True
        )

    def tearDown(self):
        self.plane.close()
        for key in ("FRP_DEPLOY_TEST_ROOT", "DRLINK_CONFIRM", "DRLINK_SKIP_ACTIVATION"):
            os.environ.pop(key, None)

    def _upsert(self, **over):
        body = {"name": "portal", "destination": "web-target", "service": "secure-web",
                "enabled": True, "runtime_verified": True}
        body.update(over)
        return mgmt.server_upsert_remote_service(self.plane, _auth(), body)

    def _type(self):
        return self.plane.conn.execute(
            "SELECT service_type FROM published_services WHERE name='portal' AND released=0"
        ).fetchone()["service_type"]

    def _routes(self):
        return frp_frontend._legacy_service_sni_routes(self.plane)

    def _max_rev(self):
        return int(self.plane.conn.execute(
            "SELECT COALESCE(MAX(revision),0) AS r FROM config_revisions").fetchone()["r"])

    def test_helper_truth_table(self):
        https_obj = {"application": "https"}
        self.assertEqual(remote_service_publication_type(https_obj, HOST), "https")
        self.assertEqual(remote_service_publication_type(https_obj, None), "tcp")
        self.assertEqual(remote_service_publication_type(https_obj, ""), "tcp")
        self.assertEqual(remote_service_publication_type({"application": "http"}, HOST), "tcp")
        self.assertEqual(remote_service_publication_type({"application": "tcp"}, HOST), "tcp")
        self.assertEqual(remote_service_publication_type({}, HOST), "tcp")
        self.assertEqual(remote_service_publication_type(None, HOST), "tcp")

    def test_https_object_with_hostname_gets_sni_route(self):
        result = self._upsert(public_hostname=HOST)
        self.assertEqual(result["status"], "HEALTHY")
        self.assertEqual(self._type(), "https")
        port = self.plane.conn.execute(
            "SELECT public_port FROM published_services WHERE name='portal'").fetchone()["public_port"]
        self.assertEqual(self._routes(), {HOST: int(port)})

    def test_https_object_without_hostname_stays_tcp(self):
        self._upsert()
        self.assertEqual(self._type(), "tcp")
        self.assertEqual(self._routes(), {})

    def test_non_https_object_with_hostname_stays_tcp(self):
        self._upsert(service="plain-tcp", public_hostname=HOST)
        self.assertEqual(self._type(), "tcp")
        self.assertEqual(self._routes(), {})

    def test_unchanged_reupsert_is_noop(self):
        first = self._upsert(public_hostname=HOST)
        rev = self._max_rev()
        for _ in range(3):
            self.assertEqual(self._upsert(public_hostname=HOST), first)
        self.assertEqual(self._max_rev(), rev, "unchanged https upsert must not add a revision")
        self.assertEqual(self._type(), "https")

    def test_existing_tcp_row_is_upgraded_and_clear_drops_route(self):
        self._upsert()
        self.assertEqual(self._type(), "tcp")
        rev = self._max_rev()
        self._upsert(public_hostname=HOST)
        self.assertEqual(self._type(), "https")
        self.assertGreater(self._max_rev(), rev)
        self.assertIn(HOST, self._routes())
        self._upsert(public_hostname="")
        self.assertEqual(self._type(), "tcp")
        self.assertEqual(self._routes(), {})


if __name__ == "__main__":
    unittest.main()
