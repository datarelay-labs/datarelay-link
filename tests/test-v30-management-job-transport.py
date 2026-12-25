#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_agent_lifecycle import process_management_jobs_once
from drlink_control_plane import ControlPlane
import drlink_mgmt_sync as mgmt
import drlink_v24 as v24
from drlink_v30_jobs import ManagementJobEngine, QUEUED, SUCCEEDED
import frp_mgmt_auth as MGMT

MACHINE_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
MACHINE_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def write_identity(root: Path, machine_id: str, hostname: str):
    frp = root / "etc/frp"
    frp.mkdir(parents=True, exist_ok=True)
    (frp / "client-state.json").write_text(
        json.dumps(
            {"machine_id": machine_id, "hostname": hostname, "label": hostname},
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    (frp / "frpc.toml").write_text("[common]\n", encoding="utf-8")
    key = frp / "client-identity.key"
    pub = frp / "client-identity.pub"
    MGMT.generate_keypair(key, pub)
    os.chmod(key, 0o600)
    mac = MGMT.new_mac_key()
    mac_path = frp / "client-identity.mac"
    mac_path.write_text(mac, encoding="utf-8")
    os.chmod(mac_path, 0o600)
    return pub.read_text(encoding="utf-8"), mac


class V30SignedAgentSandboxBoundaryTests(unittest.TestCase):
    def test_marked_sandbox_rejects_hardlinks_to_external_state(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_signed_updater import (
            SANDBOX_MARKER, _MARKER_BYTES, _isolated_root,
        )

        with tempfile.TemporaryDirectory(prefix="drlink-signed-private-") as inside:
            with tempfile.TemporaryDirectory(prefix="drlink-signed-outside-") as outside:
                sandbox = Path(inside)
                marker = sandbox / SANDBOX_MARKER
                marker.write_bytes(_MARKER_BYTES)
                marker.chmod(0o600)
                self.assertEqual(_isolated_root(sandbox), sandbox)
                outer_file = Path(outside) / "state.txt"
                outer_file.write_bytes(b"external-state-untouched\n")
                link = sandbox / "state-link.txt"
                os.link(outer_file, link)
                self.assertEqual(outer_file.stat().st_nlink, 2)
                with self.assertRaisesRegex(AgentArtifactError, "hardlink|unsafe"):
                    _isolated_root(sandbox)
                self.assertEqual(outer_file.read_bytes(), b"external-state-untouched\n")
                link.unlink()
                if hasattr(os, "mkfifo"):
                    fifo = sandbox / "unsafe-special-file"
                    os.mkfifo(fifo, 0o600)
                    with self.assertRaisesRegex(AgentArtifactError, "unsafe"):
                        _isolated_root(sandbox)
                    fifo.unlink()
                self.assertEqual(_isolated_root(sandbox), sandbox)


class V30ManagementJobTransportTests(unittest.TestCase):
    def setUp(self):
        self.server_tmp = tempfile.mkdtemp(prefix="drlink-v30-job-srv-")
        self.agent_tmp = tempfile.mkdtemp(prefix="drlink-v30-job-agent-")
        os.environ["DRLINK_SKIP_ACTIVATION"] = "1"
        os.environ["DRLINK_CONFIRM"] = "yes"

        Path(self.server_tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.server_tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        Path(self.agent_tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.agent_tmp, "etc/drlink/config.json").write_text(
            '{"role":"client"}\n', encoding="utf-8"
        )

        pub_a, mac_a = write_identity(Path(self.agent_tmp), MACHINE_A, "agent-a")
        self.server = ControlPlane(self.server_tmp)
        v24.ensure_v2_schema(self.server.conn)
        v24.set_service_object(self.server, "ssh", type="tcp", port=22, oneshot=True)
        self.server.upsert_client(MACHINE_A, label="agent-a", hostname="agent-a")
        self.server.upsert_client(MACHINE_B, label="agent-b", hostname="agent-b")

        self.agent = ControlPlane(self.agent_tmp)
        v24.ensure_v2_schema(self.agent.conn)
        v24.set_service_object(self.agent, "ssh", type="tcp", port=22, oneshot=True)
        self.agent.close()

        self.verifier = mgmt.InMemoryMgmtVerifier()
        self.verifier.enroll(MACHINE_A, pub_a, mac_key=mac_a, hostname="agent-a")
        self.httpd, self.base, _ = mgmt.start_mgmt_server(
            self.server, verifier=self.verifier
        )
        os.environ["DRLINK_MGMT_URL"] = self.base
        Path(self.agent_tmp, "etc/frp/server-endpoint.json").write_text(
            json.dumps({"mgmt_url": self.base}) + "\n", encoding="utf-8"
        )

    def tearDown(self):
        mgmt.stop_mgmt_server(self.httpd)
        self.server.close()
        for key in ("DRLINK_SKIP_ACTIVATION", "DRLINK_CONFIRM", "DRLINK_MGMT_URL"):
            os.environ.pop(key, None)

    def test_signed_ai_claim_rejects_bad_limit_before_agent_job_claim(self):
        from unittest import mock

        endpoint = self.base + "/v1/ai-jobs/claim"
        invalid = (0, -1, True, False, 1.5, "2", None, [])
        with mock.patch.object(
            self.server, "claim_ai_jobs",
            side_effect=AssertionError("bad signed limit reached Core claim"),
        ) as core_claim:
            for value in invalid:
                with self.subTest(limit=value):
                    with self.assertRaises(mgmt.MgmtSyncError):
                        mgmt._request_json(
                            "POST", endpoint, {"limit": value}, root=self.agent_tmp
                        )
            core_claim.assert_not_called()

        with mock.patch.object(
            self.server, "claim_ai_jobs", return_value=[],
        ) as core_claim:
            for payload, expected in (({}, 4), ({"limit": 99}, 16), ({"limit": 2}, 2)):
                with self.subTest(payload=payload):
                    response = mgmt._request_json(
                        "POST", endpoint, payload, root=self.agent_tmp
                    )
                    self.assertEqual(response, {"jobs": []})
                    self.assertEqual(core_claim.call_args.args, (MACHINE_A, expected))

    def test_signed_agent_claim_skips_unqualified_rollout_but_keeps_doctor_available(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            rollout = engine.enqueue_rollout(
                targets=(MACHINE_A,), requested_by="web:admin", wave_size=1,
                artifact={"version": "3.0.0-rc.1", "source_ref": "a" * 40,
                          "sha256": "b" * 64},
            )
            doctor = engine.enqueue(
                job_type="doctor", targets=(MACHINE_A,), requested_by="web:admin"
            )
            response = mgmt.claim_management_jobs_on_server(
                root=self.agent_tmp, limit=4
            )
            self.assertEqual(
                [claim["job_id"] for claim in response["jobs"]], [doctor["id"]]
            )
            self.assertEqual(engine.get(rollout["id"])["status"], QUEUED)
            self.assertEqual(
                engine.get(rollout["id"])["targets"][0]["status"], QUEUED
            )
            self.assertEqual(engine.get(doctor["id"])["status"], "RUNNING")
        finally:
            engine.close()

    def test_signed_management_claim_rejects_nonpositive_or_coerced_limits(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            job = engine.enqueue(
                job_type="doctor", targets=[MACHINE_A],
                requested_by="web:admin",
            )
            for invalid in (0, -1, True, False, "1", 1.5, None, []):
                with self.subTest(limit=invalid):
                    with self.assertRaises(mgmt.MgmtSyncError):
                        mgmt._request_json(
                            "POST", self.base + "/v1/management-jobs/claim",
                            {"limit": invalid}, root=self.agent_tmp,
                        )
                    # Invalid signed requests cannot acquire or mutate a Job.
                    self.assertEqual(engine.get(job["id"])["status"], QUEUED)
            response = mgmt.claim_management_jobs_on_server(
                root=self.agent_tmp, limit=1,
            )
            self.assertEqual([x["job_id"] for x in response["jobs"]], [job["id"]])
        finally:
            engine.close()

    def test_agent_cannot_report_success_for_a_legacy_rollout_claim(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            rollout = engine.enqueue_rollout(
                targets=(MACHINE_A,), requested_by="web:admin", wave_size=1,
                artifact={"version": "3.0.0-rc.1", "source_ref": "a" * 40,
                          "sha256": "b" * 64},
            )
            # Simulate an in-flight claim issued by an older server before
            # the unqualified Agent transport was excluded.
            claim = engine.claim_targets(worker_id="legacy-worker", limit=1)[0]
            self.assertEqual(claim["job_id"], rollout["id"])
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt.complete_management_job_on_server(
                    root=self.agent_tmp, job_id=rollout["id"],
                    claim_token=claim["claim_token"], status="SUCCEEDED",
                    result={"claimed_success": True},
                )
            self.assertEqual(engine.get(rollout["id"])["status"], "RUNNING")
            self.assertEqual(
                engine.get(rollout["id"])["targets"][0]["status"], "RUNNING"
            )
        finally:
            engine.close()

    def test_signed_core_rejects_explicit_non_object_success_results(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            for invalid in (None, [], "", 0, False):
                with self.subTest(value=invalid):
                    job = engine.enqueue(
                        job_type="doctor", targets=[MACHINE_A],
                        requested_by="web:admin",
                    )
                    claim = mgmt.claim_management_jobs_on_server(
                        root=self.agent_tmp, limit=1
                    )["jobs"][0]
                    self.assertEqual(claim["job_id"], job["id"])
                    # Send the exact signed JSON request, without the Agent's
                    # client-side dict coercion hiding invalid wire values.
                    with self.assertRaises(mgmt.MgmtSyncError):
                        mgmt._request_json(
                            "POST", self.base + "/v1/management-jobs/complete",
                            {"id": claim["job_id"], "claim_token": claim["claim_token"],
                             "status": "SUCCEEDED", "result": invalid},
                            root=self.agent_tmp,
                        )
                    self.assertEqual(engine.get(job["id"])["status"], "RUNNING")
        finally:
            engine.close()

    def test_signed_core_rejects_untrusted_nested_diagnostic_receipts(self):
        # A signed Host is authenticated, but raw nested Agent messages must
        # not cross into Web-visible Core Job history as trusted evidence.
        engine = ManagementJobEngine(self.server_tmp)
        secret = "PRIVATE_AGENT_MESSAGE_DO_NOT_PERSIST"
        cases = (
            ("doctor", {}, {"operation": "doctor", "findings": [
                {"id": "pki", "status": "WARN", "message": secret}]}),
            ("doctor", {}, {"operation": "doctor", "findings": [
                {"id": "pki", "status": "WARN", "message": "",
                 "raw_private": secret}]}),
            ("doctor", {}, {"operation": "doctor", "findings": secret}),
            ("refresh", {}, {"operation": "refresh", "runtime_error": secret}),
            ("refresh", {}, {"operation": "refresh", "affected": [
                {"name": "ssh", "reason": secret}]}),
            ("refresh", {}, {"operation": "refresh", "affected": [
                {"name": "ssh", "reason": "", "raw_private": secret}]}),
            ("remote-service-set",
             {"name": "ssh-access", "destination": "this-host",
              "service": "ssh", "enabled": True},
             {"operation": "remote-service-set", "name": "ssh-access",
              "runtime_status": "HEALTHY", "reason": secret}),
        )
        try:
            for kind, payload, result in cases:
                with self.subTest(kind=kind, result=result):
                    job = engine.enqueue(
                        job_type=kind, targets=[MACHINE_A],
                        requested_by="web:admin", payload=payload,
                    )
                    claim = mgmt.claim_management_jobs_on_server(
                        root=self.agent_tmp, limit=1
                    )["jobs"][0]
                    self.assertEqual(claim["job_id"], job["id"])
                    with self.assertRaises(mgmt.MgmtSyncError):
                        mgmt._request_json(
                            "POST", self.base + "/v1/management-jobs/complete",
                            {"id": job["id"], "claim_token": claim["claim_token"],
                             "status": "SUCCEEDED", "result": result},
                            root=self.agent_tmp,
                        )
                    current = engine.get(job["id"])
                    self.assertEqual(current["status"], "RUNNING")
                    self.assertNotIn(secret, json.dumps(current))
        finally:
            engine.close()

    def test_core_diagnostic_success_requires_matching_claimed_job_type(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            for kind in ("doctor", "refresh", "version-check", "support-bundle"):
                with self.subTest(kind=kind):
                    job = engine.enqueue(
                        job_type=kind, targets=[MACHINE_A],
                        requested_by="web:admin",
                    )
                    claim = mgmt.claim_management_jobs_on_server(
                        root=self.agent_tmp, limit=1
                    )["jobs"][0]
                    self.assertEqual(claim["job_id"], job["id"])
                    for invalid in (
                        {}, {"operation": "remote-service-delete"},
                        {"operation": kind, "unreviewed_metadata": "raw"},
                    ):
                        with self.subTest(kind=kind, result=invalid):
                            with self.assertRaises(mgmt.MgmtSyncError):
                                mgmt._request_json(
                                    "POST", self.base + "/v1/management-jobs/complete",
                                    {"id": claim["job_id"],
                                     "claim_token": claim["claim_token"],
                                     "status": "SUCCEEDED", "result": invalid},
                                    root=self.agent_tmp,
                                )
                            self.assertEqual(engine.get(job["id"])["status"], "RUNNING")
                    # Support Bundle is evidence-bearing: unlike the other
                    # diagnostics, a bare operation name cannot prove success.
                    receipt = {"operation": kind}
                    if kind == "support-bundle":
                        receipt.update({
                            "artifact_path": "/var/lib/drlink/support-bundles/test.tar.gz",
                            "size": 1024, "sha256": "a" * 64,
                            "sanitized": True, "section_count": 3,
                            "skipped_count": 0, "role": "client",
                        })
                    elif kind == "version-check":
                        receipt.update({
                            "project_version": "3.0.0",
                            "relay_engine_version": "0.61.1",
                            "release_channel": "development",
                            "source_ref": "main", "source_head": "a" * 40,
                            "target_project_version": "3.0.1",
                            "target_relay_engine_version": "0.61.1",
                            "target_release_channel": "development",
                            "product_update_available": True,
                            "relay_engine_update_available": False,
                        })
                    elif kind == "doctor":
                        receipt.update({
                            "overall": "PASS", "exit_code": 0,
                            "check_count": 1, "counts": {"PASS": 1},
                            "findings": [], "network_probe_performed": False,
                        })
                    elif kind == "refresh":
                        receipt.update({
                            "status": "SYNCHRONIZED",
                            "updated": 1, "projected": 1,
                            "affected": [], "runtime_error": "",
                        })
                    reply = mgmt.complete_management_job_on_server(
                        root=self.agent_tmp, job_id=job["id"],
                        claim_token=claim["claim_token"], status="SUCCEEDED",
                        result=receipt,
                    )
                    self.assertIs(reply["ok"], True)
                    self.assertEqual(engine.get(job["id"])["status"], SUCCEEDED)
        finally:
            engine.close()

    def test_signed_diagnostic_success_requires_native_evidence_fields(self):
        canonical = {
            "doctor": {
                "operation": "doctor", "overall": "PASS", "exit_code": 0,
                "check_count": 1, "counts": {"PASS": 1}, "findings": [],
                "network_probe_performed": False,
            },
            "refresh": {
                "operation": "refresh", "status": "SYNCHRONIZED",
                "updated": 1, "projected": 1, "affected": [],
                "runtime_error": "",
            },
        }
        invalid = {
            "doctor": (
                {"operation": "doctor"},
                {**canonical["doctor"], "overall": "HEALTHY"},
                {**canonical["doctor"], "exit_code": True},
                {**canonical["doctor"], "check_count": -1},
                {**canonical["doctor"], "counts": {"PASS": 2}},
                {**canonical["doctor"], "findings": None},
                {**canonical["doctor"], "network_probe_performed": True},
                {**canonical["doctor"], "overall": "secrets\nhidden"},
                {**canonical["doctor"], "counts": {"FAIL": 1}},
                {**canonical["doctor"], "overall": "PASS_WITH_WARNINGS"},
                {**canonical["doctor"], "overall": "FAIL", "exit_code": 1},
                {**canonical["doctor"], "overall": "ERROR"},
                {**canonical["doctor"], "exit_code": 2},
                {**canonical["doctor"], "overall": "FAIL",
                 "counts": {"FAIL": 1}},
                {**canonical["doctor"], "overall": "PASS_WITH_WARNINGS",
                 "counts": {"WARN": 1}, "exit_code": 1},
            ),
            "refresh": (
                {"operation": "refresh"},
                {**canonical["refresh"], "status": "HEALTHY"},
                {**canonical["refresh"], "updated": True},
                {**canonical["refresh"], "projected": -1},
                {**canonical["refresh"], "affected": None},
                {**canonical["refresh"], "runtime_error": "secret-data"},
                {**canonical["refresh"], "updated": 1000000000},
                {key: value for key, value in canonical["refresh"].items()
                 if key != "status"},
            ),
        }
        engine = ManagementJobEngine(self.server_tmp)
        try:
            for kind, cases in invalid.items():
                for result in cases:
                    with self.subTest(kind=kind, result=str(result)[:90]):
                        job = engine.enqueue(
                            job_type=kind, targets=[MACHINE_A],
                            requested_by="web:admin",
                        )
                        claim = mgmt.claim_management_jobs_on_server(
                            root=self.agent_tmp, limit=1,
                        )["jobs"][0]
                        self.assertEqual(claim["job_id"], job["id"])
                        with self.assertRaises(mgmt.MgmtSyncError):
                            mgmt._request_json(
                                "POST", self.base + "/v1/management-jobs/complete",
                                {"id": job["id"],
                                 "claim_token": claim["claim_token"],
                                 "status": "SUCCEEDED", "result": result},
                                root=self.agent_tmp,
                            )
                        self.assertEqual(engine.get(job["id"])["status"], "RUNNING")
            for kind, receipt in canonical.items():
                job = engine.enqueue(
                    job_type=kind, targets=[MACHINE_A],
                    requested_by="web:admin",
                )
                claim = mgmt.claim_management_jobs_on_server(
                    root=self.agent_tmp, limit=1,
                )["jobs"][0]
                reply = mgmt.complete_management_job_on_server(
                    root=self.agent_tmp, job_id=job["id"],
                    claim_token=claim["claim_token"], status="SUCCEEDED",
                    result=receipt,
                )
                self.assertTrue(reply["ok"])
                self.assertEqual(engine.get(job["id"])["status"], SUCCEEDED)
        finally:
            engine.close()

    def test_version_check_success_requires_consistent_bounded_receipt(self):
        # Native Agent emits a complete version comparison. A signed Host
        # reporting just an operation name is not version evidence.
        canonical = {
            "operation": "version-check", "project_version": "3.0.0",
            "relay_engine_version": "0.61.1", "release_channel": "development",
            "source_ref": "main", "source_head": "a" * 40,
            "target_project_version": "3.0.1",
            "target_relay_engine_version": "0.61.1",
            "target_release_channel": "development",
            "product_update_available": True,
            "relay_engine_update_available": False,
        }
        invalid = (
            {"operation": "version-check"},
            {key: value for key, value in canonical.items()
             if key != "project_version"},
            {**canonical, "project_version": ""},
            {**canonical, "relay_engine_version": {}},
            {**canonical, "source_ref": "a" * 400},
            {**canonical, "source_head": "secret\ninjected"},
            {**canonical, "release_channel": 3},
            {**canonical, "target_project_version": "3.0\nsecret"},
            {**canonical, "target_release_channel": ""},
            {**canonical, "product_update_available": 1},
            {**canonical, "relay_engine_update_available": "false"},
            {**canonical, "product_update_available": False},
            {**canonical, "relay_engine_update_available": True},
            {**canonical, "project_version": "unknown",
             "product_update_available": True},
        )
        engine = ManagementJobEngine(self.server_tmp)
        try:
            for result in invalid:
                with self.subTest(result=str(result)[:80]):
                    job = engine.enqueue(
                        job_type="version-check", targets=[MACHINE_A],
                        requested_by="web:admin",
                    )
                    claim = mgmt.claim_management_jobs_on_server(
                        root=self.agent_tmp, limit=1,
                    )["jobs"][0]
                    self.assertEqual(claim["job_id"], job["id"])
                    with self.assertRaises(mgmt.MgmtSyncError):
                        mgmt._request_json(
                            "POST", self.base + "/v1/management-jobs/complete",
                            {"id": job["id"], "claim_token": claim["claim_token"],
                             "status": "SUCCEEDED", "result": result},
                            root=self.agent_tmp,
                        )
                    self.assertEqual(engine.get(job["id"])["status"], "RUNNING")
            healthy = engine.enqueue(
                job_type="version-check", targets=[MACHINE_A],
                requested_by="web:admin",
            )
            claim = mgmt.claim_management_jobs_on_server(
                root=self.agent_tmp, limit=1,
            )["jobs"][0]
            reply = mgmt.complete_management_job_on_server(
                root=self.agent_tmp, job_id=healthy["id"],
                claim_token=claim["claim_token"], status="SUCCEEDED",
                result=canonical,
            )
            self.assertTrue(reply["ok"])
            self.assertEqual(engine.get(healthy["id"])["status"], SUCCEEDED)
        finally:
            engine.close()

    def test_support_bundle_success_requires_bounded_artifact_receipt(self):
        # A signed Agent identity does not prove a support archive exists.
        # A bare operation name must not become a Core Job SUCCESS.
        canonical = {
            "operation": "support-bundle",
            "artifact_path": "/var/lib/drlink/support-bundle-job.tar.gz",
            "size": 1024, "sha256": "a" * 64, "sanitized": True,
            "section_count": 3, "skipped_count": 0, "role": "client",
        }
        invalid = (
            {"operation": "support-bundle"},
            {**canonical, "artifact_path": ""},
            {**canonical, "artifact_path": "relative/archive.tar.gz"},
            {**canonical, "artifact_path": "/tmp/invalid\narchive.tar.gz"},
            {**canonical, "size": 0},
            {**canonical, "size": True},
            {**canonical, "sha256": "a" * 63},
            {**canonical, "sha256": "z" * 64},
            {**canonical, "sanitized": False},
            {**canonical, "sanitized": "true"},
            {**canonical, "section_count": -1},
            {**canonical, "skipped_count": "0"},
            {**canonical, "role": ["client"]},
        )
        engine = ManagementJobEngine(self.server_tmp)
        try:
            for result in invalid:
                with self.subTest(result=result):
                    job = engine.enqueue(
                        job_type="support-bundle", targets=[MACHINE_A],
                        requested_by="web:admin",
                    )
                    claim = mgmt.claim_management_jobs_on_server(
                        root=self.agent_tmp, limit=1,
                    )["jobs"][0]
                    self.assertEqual(claim["job_id"], job["id"])
                    with self.assertRaises(mgmt.MgmtSyncError):
                        mgmt._request_json(
                            "POST", self.base + "/v1/management-jobs/complete",
                            {"id": job["id"], "claim_token": claim["claim_token"],
                             "status": "SUCCEEDED", "result": result},
                            root=self.agent_tmp,
                        )
                    self.assertEqual(engine.get(job["id"])["status"], "RUNNING")
            healthy = engine.enqueue(
                job_type="support-bundle", targets=[MACHINE_A],
                requested_by="web:admin",
            )
            claim = mgmt.claim_management_jobs_on_server(
                root=self.agent_tmp, limit=1,
            )["jobs"][0]
            self.assertEqual(claim["job_id"], healthy["id"])
            reply = mgmt.complete_management_job_on_server(
                root=self.agent_tmp, job_id=healthy["id"],
                claim_token=claim["claim_token"],
                status="SUCCEEDED", result=canonical,
            )
            self.assertTrue(reply["ok"])
            self.assertEqual(engine.get(healthy["id"])["status"], SUCCEEDED)
        finally:
            engine.close()

    def test_core_remote_service_success_requires_exact_claimed_operation_and_name(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            cases = [
                ("remote-service-set",
                 {"name": "ssh-access", "destination": "this-host",
                  "service": "ssh", "enabled": True},
                 {"operation": "remote-service-set", "name": "ssh-access",
                  "runtime_status": "HEALTHY", "endpoint": "127.0.0.1:6022"}),
                ("remote-service-delete", {"name": "ssh-access"},
                 {"operation": "remote-service-delete", "name": "ssh-access",
                  "status": "DELETED", "runtime_verified": False}),
                ("remote-service-set",
                 {"name": "ssh-access", "destination": "this-host",
                  "service": "ssh", "enabled": False},
                 {"operation": "remote-service-set", "name": "ssh-access",
                  "runtime_status": "DISABLED", "endpoint": None}),
            ]
            for kind, payload, valid in cases:
                with self.subTest(kind=kind):
                    job = engine.enqueue(
                        job_type=kind, targets=[MACHINE_A],
                        requested_by="web:admin", resource_type="remote-service",
                        resource_ref="ssh-access", payload=payload,
                    )
                    claim = mgmt.claim_management_jobs_on_server(
                        root=self.agent_tmp, limit=1
                    )["jobs"][0]
                    self.assertEqual(claim["job_id"], job["id"])
                    invalid_results = [
                        {}, {**valid, "operation": "doctor"},
                        {**valid, "name": "another-service"},
                        {**valid, "unreviewed_metadata": "raw"},
                    ]
                    if kind == "remote-service-set":
                        invalid_results.extend([
                            {**valid, "runtime_status": None},
                            {**valid, "runtime_status": "UNKNOWN"},
                            {**valid, "runtime_status": True},
                            {**valid, "endpoint": {"private": "unsafe"}},
                            {**valid, "endpoint": "a" * 2049},
                            {**valid, "endpoint": "host\nsecret"},
                            {**valid, "endpoint": False},
                            {**valid, "endpoint": []},
                            {**valid, "reason": "credential\nsecret"},
                        ])
                        if payload["enabled"] is False:
                            invalid_results.extend([
                                {**valid, "runtime_status": "HEALTHY"},
                                {**valid, "runtime_status": "DEGRADED"},
                            ])
                    else:
                        invalid_results.extend([
                            {**valid, "runtime_verified": True},
                            {**valid, "runtime_verified": None},
                            {key: value for key, value in valid.items()
                             if key != "runtime_verified"},
                        ])
                    for result in invalid_results:
                        with self.subTest(kind=kind, result=result):
                            with self.assertRaises(mgmt.MgmtSyncError):
                                mgmt._request_json(
                                    "POST", self.base + "/v1/management-jobs/complete",
                                    {"id": claim["job_id"],
                                     "claim_token": claim["claim_token"],
                                     "status": "SUCCEEDED", "result": result},
                                    root=self.agent_tmp,
                                )
                            self.assertEqual(engine.get(job["id"])["status"], "RUNNING")
                    reply = mgmt.complete_management_job_on_server(
                        root=self.agent_tmp, job_id=job["id"],
                        claim_token=claim["claim_token"], status="SUCCEEDED",
                        result=valid,
                    )
                    self.assertIs(reply["ok"], True)
                    self.assertEqual(engine.get(job["id"])["status"], SUCCEEDED)
        finally:
            engine.close()

    def test_core_signed_completion_never_persists_untrusted_agent_error_text(self):
        engine = ManagementJobEngine(self.server_tmp)
        secret = "Bearer fixture-only-untrusted-signed-completion"
        try:
            job = engine.enqueue(
                job_type="doctor", targets=[MACHINE_A], requested_by="web:admin"
            )
            claims = mgmt.claim_management_jobs_on_server(root=self.agent_tmp, limit=1)
            self.assertEqual(len(claims["jobs"]), 1)
            claim = claims["jobs"][0]
            self.assertEqual(claim["job_id"], job["id"])
            mgmt.complete_management_job_on_server(
                root=self.agent_tmp, job_id=claim["job_id"],
                claim_token=claim["claim_token"], status="FAILED",
                result={"untrusted_failure_payload": secret},
                error="Untrusted exception: " + secret,
            )
            final = engine.get(job["id"])
            self.assertEqual(final["status"], "FAILED")
            self.assertEqual(final["targets"][0]["result"], {})
            self.assertEqual(final["targets"][0]["error"],
                             "AGENT_JOB_EXECUTION_FAILED")
            self.assertEqual(final["last_error"], "AGENT_JOB_EXECUTION_FAILED")
            self.assertNotIn(secret, json.dumps(final))
        finally:
            engine.close()

    def test_core_ignores_untrusted_error_text_on_signed_success(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            job = engine.enqueue(
                job_type="doctor", targets=[MACHINE_A], requested_by="web:admin"
            )
            claim = mgmt.claim_management_jobs_on_server(
                root=self.agent_tmp, limit=1
            )["jobs"][0]
            mgmt.complete_management_job_on_server(
                root=self.agent_tmp, job_id=claim["job_id"],
                claim_token=claim["claim_token"], status="SUCCEEDED",
                result={
                    "operation": "doctor", "overall": "PASS", "exit_code": 0,
                    "check_count": 1, "counts": {"PASS": 1}, "findings": [],
                    "network_probe_performed": False,
                }, error="Bearer untrusted-success-string",
            )
            final = engine.get(job["id"])
            self.assertEqual(final["status"], "SUCCEEDED")
            self.assertEqual(final["targets"][0]["error"], "")
            self.assertNotIn("untrusted-success-string", json.dumps(final))
        finally:
            engine.close()

    def test_signed_agent_claim_is_target_bound_and_cross_target_completion_fails(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            job_a = engine.enqueue(
                job_type="doctor",
                targets=[MACHINE_A],
                requested_by="web:admin",
            )
            job_b = engine.enqueue(
                job_type="doctor",
                targets=[MACHINE_B],
                requested_by="web:admin",
            )
            claimed = mgmt.claim_management_jobs_on_server(
                root=self.agent_tmp, limit=4
            )
            self.assertEqual(len(claimed["jobs"]), 1)
            self.assertEqual(claimed["jobs"][0]["job_id"], job_a["id"])
            self.assertEqual(claimed["jobs"][0]["target_id"], MACHINE_A)

            b_claim = engine.claim_targets_for_target(
                target_id=MACHINE_B, worker_id="agent-b", limit=1
            )[0]
            with self.assertRaises(mgmt.MgmtSyncError):
                mgmt.complete_management_job_on_server(
                    root=self.agent_tmp,
                    job_id=job_b["id"],
                    claim_token=b_claim["claim_token"],
                    status="SUCCEEDED",
                    result={"forbidden": True},
                )
            self.assertNotEqual(engine.get(job_b["id"])["status"], SUCCEEDED)
        finally:
            engine.close()

    def test_safe_diagnostic_jobs_execute_on_agent_and_return_bounded_results(self):
        Path(self.agent_tmp, "etc/drlink/version").write_text(
            "PROJECT_VERSION=3.0.0\n"
            "FRP_VERSION=0.61.1\n"
            "RELEASE_CHANNEL=dev\n"
            "SOURCE_REF=feature/v3.0-drl3-0\n"
            "SOURCE_HEAD=0123456789abcdef\n",
            encoding="utf-8",
        )
        engine = ManagementJobEngine(self.server_tmp)
        try:
            jobs = {}
            for kind in ("doctor", "refresh", "version-check", "support-bundle"):
                payload = {}
                if kind == "version-check":
                    payload = {
                        "target_project_version": "3.0.1",
                        "target_relay_engine_version": "0.61.1",
                        "target_release_channel": "dev",
                    }
                jobs[kind] = engine.enqueue(
                    job_type=kind,
                    targets=[MACHINE_A],
                    requested_by="web:admin",
                    resource_type="managed-host",
                    resource_ref=MACHINE_A,
                    payload=payload,
                )
            result = process_management_jobs_once(self.agent_tmp, limit=4)
            self.assertEqual(result, {"processed": 4, "failed": 0})

            doctor = engine.get(jobs["doctor"]["id"])
            self.assertEqual(doctor["status"], SUCCEEDED)
            doctor_result = doctor["targets"][0]["result"]
            self.assertEqual(doctor_result["operation"], "doctor")
            self.assertFalse(doctor_result["network_probe_performed"])
            self.assertLessEqual(len(doctor_result["findings"]), 20)
            self.assertLess(
                len(json.dumps(doctor_result, sort_keys=True).encode("utf-8")),
                16 * 1024,
            )

            refresh = engine.get(jobs["refresh"]["id"])
            self.assertEqual(refresh["status"], SUCCEEDED)
            refresh_result = refresh["targets"][0]["result"]
            self.assertEqual(refresh_result["operation"], "refresh")
            self.assertIn(
                refresh_result["status"],
                ("SYNCHRONIZED", "DEGRADED", "OFFLINE"),
            )
            self.assertLessEqual(len(refresh_result["affected"]), 20)

            version = engine.get(jobs["version-check"]["id"])
            self.assertEqual(version["status"], SUCCEEDED)
            version_result = version["targets"][0]["result"]
            self.assertEqual(version_result["operation"], "version-check")
            self.assertEqual(version_result["project_version"], "3.0.0")
            self.assertEqual(version_result["relay_engine_version"], "0.61.1")
            self.assertEqual(version_result["target_project_version"], "3.0.1")
            self.assertEqual(version_result["target_relay_engine_version"], "0.61.1")
            self.assertTrue(version_result["product_update_available"])
            self.assertFalse(version_result["relay_engine_update_available"])
            self.assertNotIn("token", json.dumps(version_result).lower())

            support = engine.get(jobs["support-bundle"]["id"])
            self.assertEqual(support["status"], SUCCEEDED)
            support_result = support["targets"][0]["result"]
            self.assertEqual(support_result["operation"], "support-bundle")
            self.assertTrue(support_result["sanitized"])
            self.assertTrue(
                support_result["artifact_path"].startswith(
                    "/var/lib/drlink/support-bundles/"
                )
            )
            self.assertGreater(support_result["size"], 0)
            self.assertEqual(len(support_result["sha256"]), 64)
            artifact = Path(
                self.agent_tmp, support_result["artifact_path"].lstrip("/")
            )
            self.assertTrue(artifact.is_file())
            self.assertNotIn("sections", support_result)

        finally:
            engine.close()

    def test_signed_agent_failure_persists_only_safe_core_job_error(self):
        from unittest import mock
        engine = ManagementJobEngine(self.server_tmp)
        secret = "Bearer fixture-only-signed-job-credential"
        try:
            job = engine.enqueue(
                job_type="remote-service-set",
                targets=[MACHINE_A],
                requested_by="web:admin",
                resource_type="remote-service",
                resource_ref="ssh-access",
                payload={"name": "ssh-access", "destination": "this-host",
                         "service": "ssh", "enabled": True},
            )
            with mock.patch(
                "drlink_agent_lifecycle._execute_management_job",
                side_effect=ValueError("remote failure with " + secret),
            ):
                self.assertEqual(
                    process_management_jobs_once(self.agent_tmp, limit=1),
                    {"processed": 1, "failed": 1},
                )
            final = engine.get(job["id"])
            self.assertEqual(final["status"], "FAILED")
            self.assertEqual(final["targets"][0]["status"], "FAILED")
            self.assertEqual(final["targets"][0]["error"],
                             "AGENT_JOB_EXECUTION_FAILED")
            self.assertEqual(final["last_error"], "AGENT_JOB_EXECUTION_FAILED")
            self.assertNotIn(secret, json.dumps(final))
        finally:
            engine.close()

    def test_remote_service_job_executes_on_agent_and_completes_truthfully(self):
        engine = ManagementJobEngine(self.server_tmp)
        try:
            job = engine.enqueue(
                job_type="remote-service-set",
                targets=[MACHINE_A],
                requested_by="web:admin",
                resource_type="remote-service",
                resource_ref="ssh-access",
                payload={
                    "name": "ssh-access",
                    "destination": "this-host",
                    "service": "ssh",
                    "enabled": True,
                },
                timeout_seconds=120,
            )
            result = process_management_jobs_once(self.agent_tmp, limit=4)
            self.assertEqual(result, {"processed": 1, "failed": 0})

            final = engine.get(job["id"])
            self.assertEqual(final["status"], SUCCEEDED)
            target = final["targets"][0]
            self.assertEqual(target["status"], SUCCEEDED)
            self.assertEqual(target["result"]["operation"], "remote-service-set")
            self.assertNotEqual(target["result"]["runtime_status"], "UNKNOWN")

            agent = ControlPlane(self.agent_tmp)
            try:
                row = agent.conn.execute(
                    "SELECT name,status FROM agent_remote_services WHERE name=?",
                    ("ssh-access",),
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertIn(str(row["status"]), ("HEALTHY", "DEGRADED"))
            finally:
                agent.close()

            server_row = self.server.conn.execute(
                "SELECT name FROM published_services WHERE client_id=? AND name=? "
                "AND released=0",
                (MACHINE_A, "ssh-access"),
            ).fetchone()
            self.assertIsNotNone(server_row)

            # The same signed Agent path must verify real local deletion, not
            # a synthetic "DELETED" status lacking an operation receipt.
            deletion = engine.enqueue(
                job_type="remote-service-delete",
                targets=[MACHINE_A],
                requested_by="web:admin",
                resource_type="remote-service",
                resource_ref="ssh-access",
                payload={"name": "ssh-access"},
            )
            self.assertEqual(
                process_management_jobs_once(self.agent_tmp, limit=1),
                {"processed": 1, "failed": 0},
            )
            deleted_job = engine.get(deletion["id"])
            self.assertEqual(deleted_job["status"], SUCCEEDED)
            receipt = deleted_job["targets"][0]["result"]
            self.assertEqual(receipt["operation"], "remote-service-delete")
            self.assertEqual(receipt["name"], "ssh-access")
            self.assertEqual(receipt["status"], "DELETED")
            self.assertIs(receipt["runtime_verified"], False)
            agent_after = ControlPlane(self.agent_tmp)
            try:
                row = agent_after.conn.execute(
                    "SELECT name FROM agent_remote_services WHERE name=?",
                    ("ssh-access",),
                ).fetchone()
                self.assertIsNone(row)
            finally:
                agent_after.close()
        finally:
            engine.close()


    def test_agent_remote_service_jobs_require_matching_local_mutation_receipts(self):
        from unittest import mock
        from drlink_agent_lifecycle import _execute_management_job

        set_claim = {
            "job_type": "remote-service-set",
            "payload": {
                "name": "ssh-access", "destination": "this-host",
                "service": "ssh", "enabled": True,
            },
        }
        delete_claim = {
            "job_type": "remote-service-delete",
            "payload": {"name": "ssh-access"},
        }
        entity = {
            "type": "remote-service", "id": "ssh-access", "name": "ssh-access",
        }
        valid_set = {
            "operation": "set", "entity": entity,
            "view": {
                "name": "ssh-access", "service": "ssh", "enabled": True,
                "status": "HEALTHY", "endpoint": "127.0.0.1:6022",
            },
        }
        valid_delete = {"operation": "delete", "entity": entity}
        bad_set = [
            {}, {"view": valid_set["view"]},
            {**valid_set, "entity": {**entity, "id": "another-service"}},
            {**valid_set, "view": {**valid_set["view"], "enabled": False}},
            {**valid_set, "operation": "pending"},
        ]
        for response in bad_set:
            with self.subTest(set_result=response), mock.patch(
                "drlink_v24.set_remote_service_agent", return_value=response
            ):
                with self.assertRaisesRegex(ValueError, "receipt UNKNOWN"):
                    _execute_management_job(set_claim, root=self.agent_tmp)
        bad_delete = [
            {}, {"status": "DELETED"},
            {**valid_delete, "entity": {**entity, "name": "another-service"}},
            {**valid_delete, "operation": "pending"},
        ]
        for response in bad_delete:
            with self.subTest(delete_result=response), mock.patch(
                "drlink_v24.unset_remote_service_agent", return_value=response
            ):
                with self.assertRaisesRegex(ValueError, "receipt UNKNOWN"):
                    _execute_management_job(delete_claim, root=self.agent_tmp)
        with mock.patch("drlink_v24.set_remote_service_agent", return_value=valid_set):
            self.assertEqual(
                _execute_management_job(set_claim, root=self.agent_tmp)["runtime_status"],
                "HEALTHY",
            )
        with mock.patch(
            "drlink_v24.unset_remote_service_agent", return_value=valid_delete
        ):
            removed = _execute_management_job(delete_claim, root=self.agent_tmp)
        self.assertEqual(removed["status"], "DELETED")
        self.assertIs(removed["runtime_verified"], False)

    def test_agent_diagnostic_job_results_do_not_export_raw_private_messages(self):
        from types import SimpleNamespace
        from unittest import mock
        from drlink_agent_lifecycle import _execute_management_job

        secret = "Bearer fixture-only-diagnostic-private-token"
        report = SimpleNamespace(
            checks=[{"id": "pki", "status": "WARN",
                     "message": "management token invalid: " + secret}],
            overall=lambda: "WARN",
        )
        with mock.patch("frp_doctor.run_doctor", return_value=("", 1, report)):
            doctor = _execute_management_job(
                {"job_type": "doctor"}, root=self.agent_tmp
            )
        self.assertEqual(doctor["findings"][0]["id"], "pki")
        self.assertEqual(doctor["findings"][0]["status"], "WARN")
        self.assertNotIn(secret, json.dumps(doctor))

        with mock.patch(
            "drlink_v24.synchronize_agent_remote_services",
            return_value={
                "status": "DEGRADED", "updated": 0, "projected": 1,
                "affected": [{"name": "ssh-access", "reason": "RPC error " + secret}],
                "runtime_error": "connection failed with " + secret,
            },
        ):
            refresh = _execute_management_job(
                {"job_type": "refresh"}, root=self.agent_tmp
            )
        self.assertEqual(refresh["status"], "DEGRADED")
        self.assertEqual(refresh["affected"][0]["name"], "ssh-access")
        self.assertNotIn(secret, json.dumps(refresh))

        with mock.patch(
            "drlink_v24.set_remote_service_agent",
            return_value={
                "operation": "set",
                "entity": {
                    "type": "remote-service", "id": "ssh-access",
                    "name": "ssh-access",
                },
                "view": {
                    "name": "ssh-access", "service": "ssh", "enabled": True,
                    "status": "DEGRADED", "reason": "secret relay URL " + secret,
                    "endpoint": "127.0.0.1:6022",
                },
            },
        ):
            service = _execute_management_job({
                "job_type": "remote-service-set",
                "payload": {
                    "name": "ssh-access", "destination": "this-host",
                    "service": "ssh", "enabled": True,
                },
            }, root=self.agent_tmp)
        self.assertEqual(service["name"], "ssh-access")
        self.assertEqual(service["runtime_status"], "DEGRADED")
        self.assertNotIn(secret, json.dumps(service))


class V30AgentCompletionAcknowledgementBoundaryTests(unittest.TestCase):
    """A lost Core completion acknowledgement must NEVER cause a second,
    conflicting FAILED completion for an already executed Agent mutation.
    Pure signed-RPC mock: no network, production Host or Agent effect.
    """

    def setUp(self):
        # The actual signed management request obtains its machine identity
        # from the Agent client-state; isolated mocked transport tests use
        # a pinned local identity to exercise the same verification boundary.
        from unittest import mock
        identity = mock.patch(
            "drlink_mgmt_sync._agent_identity",
            return_value={"machine_id": MACHINE_A},
        )
        identity.start()
        self.addCleanup(identity.stop)
        from datetime import datetime, timedelta, timezone
        instant=datetime.now(timezone.utc).replace(microsecond=0)
        self.claim_times={
            "lease_expires_at": (instant+timedelta(minutes=2)).isoformat().replace("+00:00","Z"),
            "deadline_at": (instant+timedelta(minutes=10)).isoformat().replace("+00:00","Z"),
        }

    def test_sequential_batch_rechecks_lease_before_each_agent_mutation(self):
        from unittest import mock
        from datetime import datetime, timedelta, timezone
        from drlink_agent_lifecycle import process_management_jobs_once
        baseline = datetime.now(timezone.utc).replace(microsecond=0)
        lease = (baseline + timedelta(seconds=3)).isoformat().replace("+00:00", "Z")
        first = {
            "job_id": "mjob_" + "6" * 24,
            "target_id": MACHINE_A,
            "claim_token": "6" * 32,
            "job_type": "remote-service-set",
            "lease_expires_at": lease,
            "deadline_at": self.claim_times["deadline_at"],
        }
        second = {**first, "job_id": "mjob_" + "7" * 24,
                  "claim_token": "7" * 32}
        def acknowledged(*, job_id, **kwargs):
            return {"ok": True, "job": {
                "id": job_id, "job_type": "remote-service-set",
                "status": "SUCCEEDED",
                "targets": [{"target_id": MACHINE_A, "status": "SUCCEEDED"}],
            }}
        with mock.patch("drlink_agent_lifecycle.datetime", wraps=datetime) as clock, mock.patch(
            "drlink_mgmt_sync.claim_management_jobs_on_server",
            return_value={"jobs": [first, second]},
        ), mock.patch(
            "drlink_agent_lifecycle._execute_management_job",
            return_value={"operation": "remote-service-set", "status": "COMMITTED"},
        ) as executed, mock.patch(
            "drlink_mgmt_sync.complete_management_job_on_server",
            side_effect=acknowledged,
        ) as completed:
            # Core's two claims are live at initial validation. By the time
            # the second task would begin, the short lease has expired.
            clock.now.side_effect = [
                baseline, baseline, baseline + timedelta(seconds=5),
            ]
            with self.assertRaisesRegex(ValueError,"claim response UNKNOWN"):
                process_management_jobs_once(root="/tmp/unused-agent-fixture")
        self.assertEqual(executed.call_count,1)
        self.assertEqual(completed.call_count,1)
        self.assertEqual(completed.call_args.kwargs["job_id"], first["job_id"])

    def test_stale_or_unverified_core_claim_time_rejects_batch_before_any_agent_work(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once
        good = {
            "job_id": "mjob_" + "4" * 24,
            "claim_token": "4" * 32,
            "job_type": "remote-service-set",
            "target_id": MACHINE_A,
            **self.claim_times,
        }
        wrong = [
            {"lease_expires_at": "2020-01-01T00:00:00Z"},
            {"deadline_at": "2020-01-01T00:00:00Z"},
            {"lease_expires_at": None},
            {"deadline_at": {"token": "DO_NOT_COPY"}},
            {"lease_expires_at": "yesterday"},
            {"lease_expires_at": "2026-02-31T00:00:00Z"},
            {"deadline_at": "2026-02-31T00:00:00Z"},
            {"lease_expires_at": "2030-01-01T00:00:00"},  # naive calendar time
            {"lease_expires_at": "2030-01-01T00:00:00+14:00"},  # non-Core clock
        ]
        for change in wrong:
            batch = [good, {**good, "job_id": "mjob_" + "5" * 24,
                            "claim_token": "5" * 32, **change}]
            with self.subTest(change=change), mock.patch(
                "drlink_mgmt_sync.claim_management_jobs_on_server",
                return_value={"jobs": batch},
            ), mock.patch(
                "drlink_agent_lifecycle._execute_management_job",
            ) as executed, mock.patch(
                "drlink_mgmt_sync.complete_management_job_on_server",
            ) as completed:
                with self.assertRaisesRegex(ValueError,"claim response UNKNOWN"):
                    process_management_jobs_once(root="/tmp/unused-agent-fixture")
                executed.assert_not_called()
                completed.assert_not_called()

    def test_signed_claim_for_another_host_is_rejected_before_any_agent_side_effect(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once
        own = {"job_id": "mjob_" + "1" * 24,
               "claim_token": "a" * 32, "target_id": MACHINE_A,
               "job_type": "remote-service-set", **self.claim_times}
        other = {**own, "job_id": "mjob_" + "2" * 24,
                 "claim_token": "b" * 32, "target_id": MACHINE_B}
        for claims in ([other], [own, other], [other, own]):
            with self.subTest(claims=claims), mock.patch(
                "drlink_mgmt_sync.claim_management_jobs_on_server",
                return_value={"jobs": claims},
            ), mock.patch(
                "drlink_agent_lifecycle._execute_management_job",
                return_value={"operation": "remote-service-set"},
            ) as executed, mock.patch(
                "drlink_mgmt_sync.complete_management_job_on_server",
                return_value={"ok": True},
            ) as completed:
                with self.assertRaisesRegex(ValueError, "claim response UNKNOWN"):
                    process_management_jobs_once(root="/tmp/unused-agent-fixture")
                executed.assert_not_called()
                completed.assert_not_called()

    def test_empty_or_malformed_local_agent_identity_never_executes_signed_jobs(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once
        claim = {"job_id": "mjob_" + "3" * 24,
                 "claim_token": "c" * 32, "target_id": MACHINE_A,
                 "job_type": "doctor", **self.claim_times}
        for identity in ({}, {"machine_id": None}, {"machine_id": "  "},
                         {"machine_id": {"secret": "UNTRUSTED"}}):
            with self.subTest(identity=identity), mock.patch(
                "drlink_mgmt_sync._agent_identity", return_value=identity,
            ), mock.patch(
                "drlink_mgmt_sync.claim_management_jobs_on_server",
                return_value={"jobs": [claim]},
            ), mock.patch(
                "drlink_agent_lifecycle._execute_management_job",
                return_value={"operation": "doctor"},
            ) as executed, mock.patch(
                "drlink_mgmt_sync.complete_management_job_on_server",
            ) as completed:
                with self.assertRaisesRegex(ValueError, "claim response UNKNOWN"):
                    process_management_jobs_once(root="/tmp/unused-agent-fixture")
                executed.assert_not_called()
                completed.assert_not_called()

    def test_malformed_or_duplicate_signed_claim_batch_is_unknown_before_any_agent_mutation(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once
        valid = {
            "job_id": "mjob_" + "f" * 24,
            "claim_token": "opaque-once",
            "job_type": "remote-service-delete",
            "target_id": MACHINE_A,
            **self.claim_times,
        }
        cases = [
            None, {}, {"jobs": None}, {"jobs": "unexpected"},
            {"jobs": [{}]}, {"jobs": [None]},
            {"jobs": [{**valid, "job_id": ""}]},
            {"jobs": [{**valid, "target_id": ""}]},
            {"jobs": [{**valid, "claim_token": ""}]},
            {"jobs": [{**valid, "job_type": "agent-update-rollout"}]},
            {"jobs": [{**valid, "job_type": "unknown-privileged"}]},
            {"jobs": [{**valid, "job_type": {"secret": "private"}}]},
            {"jobs": [{**valid, "claim_token": "opaque\nspoof"}]},
            {"jobs": [{**valid, "claim_token": {"token": "private"}}]},
            {"jobs": [valid] * 5},
            {"jobs": [valid, valid]},
            {"jobs": [valid, {**valid, "claim_token": "another-one"}]},
        ]
        for response in cases:
            with self.subTest(response=str(response)[:120]), mock.patch(
                "drlink_mgmt_sync.claim_management_jobs_on_server",
                return_value=response,
            ), mock.patch(
                "drlink_agent_lifecycle._execute_management_job",
                return_value={"operation": "remote-service-delete"},
            ) as executed, mock.patch(
                "drlink_mgmt_sync.complete_management_job_on_server",
                return_value={"ok": True},
            ) as completed:
                with self.assertRaisesRegex(ValueError, "claim response UNKNOWN"):
                    process_management_jobs_once(root="/tmp/unused-agent-fixture")
                executed.assert_not_called()
                completed.assert_not_called()
        with mock.patch(
            "drlink_mgmt_sync.claim_management_jobs_on_server",
            return_value={"jobs": []},
        ):
            self.assertEqual(process_management_jobs_once(root="/tmp/unused-agent-fixture"),
                             {"processed": 0, "failed": 0})

    def test_lost_success_ack_never_sends_second_failure_completion(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once

        claim = {
            "job_id": "mjob_" + "a" * 24,
            "claim_token": "opaque-claim-token",
            "job_type": "remote-service-set",
            "target_id": MACHINE_A,
            **self.claim_times,
        }
        with mock.patch(
            "drlink_mgmt_sync.claim_management_jobs_on_server",
            return_value={"jobs": [claim]},
        ), mock.patch(
            "drlink_agent_lifecycle._execute_management_job",
            return_value={"operation": "remote-service-set", "status": "COMMITTED"},
        ) as executed, mock.patch(
            "drlink_mgmt_sync.complete_management_job_on_server",
            side_effect=TimeoutError("Core reply lost after possible commit"),
        ) as completion:
            with self.assertRaisesRegex(TimeoutError, "Core reply lost"):
                process_management_jobs_once(root="/tmp/unused-agent-fixture")
        executed.assert_called_once_with(claim, root="/tmp/unused-agent-fixture")
        self.assertEqual(
            completion.call_count, 1,
            "A possibly committed Core success MUST NOT be followed by "
            "a second contradictory FAILED completion using the same claim token.",
        )
        self.assertEqual(completion.call_args.kwargs["status"], "SUCCEEDED")

    def test_core_reply_rejects_late_target_failure_instead_of_fabricating_agent_success(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once
        claim = {
            "job_id": "mjob_" + "c" * 24,
            "claim_token": "opaque-current",
            "job_type": "remote-service-set",
            "target_id": MACHINE_A,
            **self.claim_times,
        }
        # Core can legally mark a late SUCCEEDED completion FAILED because its
        # signed claim lease/deadline expired during Agent work.
        late = {"ok": True, "job": {
            "id": claim["job_id"], "job_type": claim["job_type"],
            "status": "FAILED",
            "targets": [{"target_id": MACHINE_A, "status": "FAILED"}],
        }}
        with mock.patch(
            "drlink_mgmt_sync.claim_management_jobs_on_server",
            return_value={"jobs": [claim]},
        ), mock.patch(
            "drlink_agent_lifecycle._execute_management_job",
            return_value={"operation": "remote-service-set"},
        ), mock.patch(
            "drlink_mgmt_sync.complete_management_job_on_server",
            return_value=late,
        ) as complete:
            with self.assertRaisesRegex(ValueError, "completion receipt UNKNOWN"):
                process_management_jobs_once(root="/tmp/unused-agent-fixture")
        complete.assert_called_once()
        self.assertEqual(complete.call_args.kwargs["status"], "SUCCEEDED")

    def test_current_target_ack_identity_required_and_one_valid_ack_accepted(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once
        claim = {
            "job_id": "mjob_" + "d" * 24,
            "claim_token": "opaque-current",
            "job_type": "doctor",
            "target_id": MACHINE_A,
            **self.claim_times,
        }
        correct = {"ok": True, "job": {
            "id": claim["job_id"], "job_type": "doctor",
            "status": "SUCCEEDED",
            "targets": [{"target_id": MACHINE_A, "status": "SUCCEEDED"}],
        }}
        for reply in [
            {}, {"ok": True}, {"ok": "true", "job": correct["job"]},
            {"ok": True, "job": {**correct["job"], "id": "mjob_" + "e" * 24}},
            {"ok": True, "job": {**correct["job"], "job_type": "support-bundle"}},
            {"ok": True, "job": {**correct["job"], "targets": []}},
            {"ok": True, "job": {**correct["job"], "targets": [
                {"target_id": MACHINE_B, "status": "SUCCEEDED"}]}},
            {"ok": True, "job": {**correct["job"], "targets": [
                {"target_id": MACHINE_A, "status": "SUCCEEDED"},
                {"target_id": MACHINE_A, "status": "SUCCEEDED"}]}},
        ]:
            with self.subTest(reply=str(reply)[:90]), mock.patch(
                "drlink_mgmt_sync.claim_management_jobs_on_server",
                return_value={"jobs": [claim]},
            ), mock.patch(
                "drlink_agent_lifecycle._execute_management_job",
                return_value={"operation": "doctor"},
            ), mock.patch(
                "drlink_mgmt_sync.complete_management_job_on_server",
                return_value=reply,
            ) as complete:
                with self.assertRaisesRegex(ValueError, "completion receipt UNKNOWN"):
                    process_management_jobs_once(root="/tmp/unused-agent-fixture")
                complete.assert_called_once()
        with mock.patch(
            "drlink_mgmt_sync.claim_management_jobs_on_server",
            return_value={"jobs": [claim]},
        ), mock.patch(
            "drlink_agent_lifecycle._execute_management_job",
            return_value={"operation": "doctor"},
        ), mock.patch(
            "drlink_mgmt_sync.complete_management_job_on_server",
            return_value=correct,
        ) as complete:
            self.assertEqual(process_management_jobs_once(root="/tmp/unused-agent-fixture"),
                             {"processed": 1, "failed": 0})
            complete.assert_called_once()

    def test_agent_handler_failure_sends_one_failed_completion_not_false_success(self):
        from unittest import mock
        from drlink_agent_lifecycle import process_management_jobs_once
        claim = {
            "job_id": "mjob_" + "b" * 24,
            "claim_token": "opaque-claim",
            "job_type": "doctor",
            "target_id": MACHINE_A,
            **self.claim_times,
        }
        with mock.patch(
            "drlink_mgmt_sync.claim_management_jobs_on_server",
            return_value={"jobs": [claim]},
        ), mock.patch(
            "drlink_agent_lifecycle._execute_management_job",
            side_effect=ValueError("LOCAL_DIAGNOSTIC_FAILURE"),
        ), mock.patch(
            "drlink_mgmt_sync.complete_management_job_on_server",
            return_value={"ok": True, "job": {
                "id": claim["job_id"], "job_type": claim["job_type"],
                "status": "FAILED",
                "targets": [{"target_id": MACHINE_A, "status": "FAILED"}],
            }},
        ) as completion:
            summary = process_management_jobs_once(root="/tmp/unused-agent-fixture")
        self.assertEqual(summary, {"processed": 1, "failed": 1})
        completion.assert_called_once()
        self.assertEqual(completion.call_args.kwargs["status"], "FAILED")
        self.assertEqual(completion.call_args.kwargs["result"], {})

    def test_agent_failure_does_not_send_exception_secrets_to_core_job_history(self):
        from unittest import mock
        claim = {
            "job_id": "mjob_" + "9" * 24,
            "claim_token": "opaque-redaction-claim",
            "job_type": "remote-service-set",
            "target_id": MACHINE_A,
            **self.claim_times,
        }
        secret = "Bearer secret-agent-credential-in-exception"
        receipt = {"ok": True, "job": {
            "id": claim["job_id"], "job_type": claim["job_type"],
            "targets": [{"target_id": MACHINE_A, "status": "FAILED"}],
        }}
        with mock.patch(
            "drlink_mgmt_sync.claim_management_jobs_on_server",
            return_value={"jobs": [claim]},
        ), mock.patch(
            "drlink_agent_lifecycle._execute_management_job",
            side_effect=ValueError("Unauthorized remote-service-set: " + secret),
        ), mock.patch(
            "drlink_mgmt_sync.complete_management_job_on_server",
            return_value=receipt,
        ) as completion:
            self.assertEqual(process_management_jobs_once(root="/tmp/unused-agent-fixture"),
                             {"processed": 1, "failed": 1})
        completion.assert_called_once()
        self.assertEqual(completion.call_args.kwargs["status"], "FAILED")
        self.assertEqual(completion.call_args.kwargs["result"], {})
        self.assertEqual(completion.call_args.kwargs["error"], "AGENT_JOB_EXECUTION_FAILED")
        self.assertNotIn(secret, str(completion.call_args.kwargs))


class SignedRolloutArtifactOfflineTests(unittest.TestCase):
    """Release-signed immutable Agent bundle validation, with disposable keys."""

    def setUp(self):
        import hashlib

        from drlink_v30_agent_artifact import AGENT_REL

        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-v30-signed-artifact-")
        self.root = Path(self.tmp.name)
        self.key = self.root / "release-private-test-only.pem"
        self.pub = self.root / "release-public-test-only.pem"
        MGMT.generate_keypair(self.key, self.pub)
        self.bundle = self.root / "bootstrap-client.sh"
        self.bundle.write_bytes(b"#!/bin/sh\necho verified-fixture\n")
        self.target = {
            "version": "3.0.0",
            "source_ref": "a" * 40,
            "sha256": hashlib.sha256(self.bundle.read_bytes()).hexdigest(),
        }
        self.manifest = {
            "schema_version": 1,
            "qualification_status": "PASS",
            "channel": "development",
            "project_version": "3.0.0",
            "source_head": self.target["source_ref"],
            "git_ref": self.target["source_ref"],
            "immutable_source_ref": self.target["source_ref"],
            "artifacts": [{
                "relative_path": AGENT_REL,
                "artifact_type": "agent-installer",
                "platform": "linux",
                "source_head": self.target["source_ref"],
                "sha256": self.target["sha256"],
                "size": self.bundle.stat().st_size,
            }],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def _verify(self, *, manifest=None, signature=None, target=None,
                pubkey=None, bundle=None, channel="development"):
        from drlink_v30_agent_artifact import verify_signed_agent_bundle

        data = json.dumps(
            self.manifest if manifest is None else manifest,
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        signed = MGMT.sign_message(self.key, data) if signature is None else signature
        return verify_signed_agent_bundle(
            manifest_bytes=data, signature_b64=signed,
            trusted_release_public_key=(
                self.pub.read_text() if pubkey is None else pubkey
            ),
            bundle_path=self.bundle if bundle is None else bundle,
            target=self.target if target is None else target,
            expected_channel=channel,
        )

    def test_signed_manifest_and_exact_bundle_verify_without_apply(self):
        result = self._verify()
        self.assertTrue(result["signature_verified"])
        self.assertEqual(result["source_ref"], self.target["source_ref"])
        self.assertEqual(result["sha256"], self.target["sha256"])
        self.assertFalse(result["update_completed"])
        self.assertFalse(result["post_update_health_verified"])
        self.assertFalse(result["rollback_verified"])
        self.assertEqual(self.bundle.read_bytes(), b"#!/bin/sh\necho verified-fixture\n")

    def test_wrong_release_key_or_changed_signed_bytes_fail_closed(self):
        from drlink_v30_agent_artifact import AgentArtifactError, verify_signed_agent_bundle

        different = self.root / "other.key"
        other_pub = self.root / "other.pub"
        MGMT.generate_keypair(different, other_pub)
        with self.assertRaises(AgentArtifactError):
            self._verify(pubkey=other_pub.read_text())
        with self.assertRaises(AgentArtifactError):
            self._verify(pubkey=self.key.read_text())
        raw = json.dumps(self.manifest, sort_keys=True, separators=(",", ":")).encode()
        sig = MGMT.sign_message(self.key, raw)
        changed = raw.replace(b'"development"', b'"stable"')
        with self.assertRaises(AgentArtifactError):
            verify_signed_agent_bundle(
                manifest_bytes=changed, signature_b64=sig,
                trusted_release_public_key=self.pub.read_text(),
                bundle_path=self.bundle, target=self.target,
                expected_channel="development",
            )
        with self.assertRaises(AgentArtifactError):
            self._verify(signature="unsigned")

    def test_signed_but_unqualified_or_wrong_target_refused(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        for change in (
            {"qualification_status": "PENDING"},
            {"channel": "stable"},
            {"source_head": "b" * 40},
            {"immutable_source_ref": "main"},
            {"project_version": "3.0.1"},
            {"schema_version": 2},
            {"schema_version": True},
            {"artifacts": self.manifest["artifacts"] * 2},
            {"artifacts": [{**self.manifest["artifacts"][0], "sha256": "f" * 64}]},
            {"artifacts": [{**self.manifest["artifacts"][0], "platform": "windows"}]},
        ):
            with self.subTest(change=change), self.assertRaises(AgentArtifactError):
                self._verify(manifest={**self.manifest, **change})
        with self.assertRaises(AgentArtifactError):
            self._verify(target={**self.target, "source_ref": "main"})
        with self.assertRaises(AgentArtifactError):
            self._verify(channel="stable")
        with self.assertRaises(AgentArtifactError):
            self._verify(
                manifest={**self.manifest, "project_version": "٣.٠.٠"},
                target={**self.target, "version": "٣.٠.٠"},
            )

    def test_signed_duplicate_json_key_must_fail_even_with_valid_signature(self):
        from drlink_v30_agent_artifact import (
            AgentArtifactError, verify_signed_agent_bundle,
        )

        original = json.dumps(
            self.manifest, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        ambiguous = original.replace(
            b'{"artifacts":', b'{"source_head":"' + (b"f" * 40) + b'","artifacts":',
            1,
        )
        self.assertNotEqual(original, ambiguous)
        # A genuine signature alone is not enough: duplicate identity fields
        # can be interpreted differently by two consumers of the manifest.
        signature = MGMT.sign_message(self.key, ambiguous)
        with self.assertRaises(AgentArtifactError):
            verify_signed_agent_bundle(
                manifest_bytes=ambiguous, signature_b64=signature,
                trusted_release_public_key=self.pub.read_text(),
                bundle_path=self.bundle, target=self.target,
                expected_channel="development",
            )

    def test_read_only_preflight_cli_checks_real_files_and_rejects_bad_signature(self):
        import subprocess

        raw = json.dumps(
            self.manifest, sort_keys=True, separators=(",", ":")
        ).encode()
        manifest = self.root / "manifest.json"
        signature = self.root / "manifest.sig"
        manifest.write_bytes(raw)
        signature.write_text(MGMT.sign_message(self.key, raw) + "\n")
        args = [
            sys.executable, str(ROOT / "lib/drlink_v30_agent_artifact.py"),
            "--manifest", str(manifest),
            "--signature", str(signature),
            "--release-public-key", str(self.pub),
            "--bundle", str(self.bundle),
            "--source-head", self.target["source_ref"],
            "--version", self.target["version"],
            "--sha256", self.target["sha256"],
            "--channel", "development",
        ]
        before = self.bundle.read_bytes()
        accepted = subprocess.run(args, capture_output=True, text=True, timeout=12)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        result = json.loads(accepted.stdout)
        self.assertTrue(result["signature_verified"])
        self.assertFalse(result["update_completed"])
        self.assertFalse(result["post_update_health_verified"])
        self.assertEqual(self.bundle.read_bytes(), before)

        signature.write_text("invalid-signature\n")
        rejected = subprocess.run(args, capture_output=True, text=True, timeout=12)
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("AGENT_ARTIFACT_UNQUALIFIED", rejected.stderr)
        # Keep the negative leak assertion while avoiding a false source-only
        # PEM-header match in the strict tracked-secret scanner.
        self.assertNotIn("BEGIN " "PRIVATE KEY", rejected.stderr)
        self.assertEqual(self.bundle.read_bytes(), before)

    def test_bundle_mutation_and_symlink_are_denied(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        link = self.root / "bundle-link.sh"
        link.symlink_to(self.bundle)
        with self.assertRaises(AgentArtifactError):
            self._verify(bundle=link)
        self.bundle.write_bytes(b"#!/bin/sh\necho tampered\n")
        with self.assertRaises(AgentArtifactError):
            self._verify()

    def test_installed_exact_identity_and_hashes_are_required(self):
        import shutil

        from drlink_agent_payload import AGENT_LIB_FILES, write_installed_manifest
        from drlink_v30_agent_artifact import (
            AgentArtifactError, verify_installed_agent_lineage,
        )

        verified = self._verify()
        target_root = self.root / "agent-root"
        libdir = target_root / "usr/local/lib/drlink"
        libdir.mkdir(parents=True)
        for filename in AGENT_LIB_FILES:
            shutil.copy2(ROOT / "lib" / filename, libdir / filename)
        write_installed_manifest(libdir)
        version = target_root / "etc/drlink/version"
        version.parent.mkdir(parents=True)
        exact = (
            "PROJECT_VERSION=3.0.0\nRELEASE_CHANNEL=development\n"
            "SOURCE_REF={head}\nSOURCE_HEAD={head}\nBUNDLE_SHA256={digest}\n"
        ).format(head=self.target["source_ref"], digest=self.target["sha256"])
        version.write_text(exact)
        state = verify_installed_agent_lineage(target_root, verified_bundle=verified)
        self.assertTrue(state["installed_identity_verified"])
        self.assertTrue(state["runtime_lineage_verified"])
        self.assertFalse(state["post_update_health_verified"])
        self.assertFalse(state["rollback_verified"])
        version.write_text(exact.replace("SOURCE_HEAD=" + self.target["source_ref"],
                                         "SOURCE_HEAD=" + "b" * 40))
        with self.assertRaises(AgentArtifactError):
            verify_installed_agent_lineage(target_root, verified_bundle=verified)
        version.write_text(exact)
        (libdir / "drlink_v30_agent_artifact.py").write_text("# corrupted\n")
        with self.assertRaises(AgentArtifactError):
            verify_installed_agent_lineage(target_root, verified_bundle=verified)
        shutil.copy2(ROOT / "lib/drlink_v30_agent_artifact.py",
                     libdir / "drlink_v30_agent_artifact.py")
        (libdir / "runtime-sha256.json").unlink()
        with self.assertRaises(AgentArtifactError):
            verify_installed_agent_lineage(target_root, verified_bundle=verified)
        with self.assertRaises(AgentArtifactError):
            verify_installed_agent_lineage(
                target_root, verified_bundle={**verified, "signature_verified": False}
            )
        write_installed_manifest(libdir)
        current = libdir / "drlink_v30_agent_artifact.py"
        redirect = libdir / "redirect-copy.py"
        shutil.copy2(current, redirect)
        current.unlink()
        current.symlink_to(redirect)
        with self.assertRaises(AgentArtifactError):
            verify_installed_agent_lineage(target_root, verified_bundle=verified)



class SignedDistributionStagingTests(unittest.TestCase):
    """Offline Server-side detached-signature staging with test-only keys."""

    def setUp(self):
        import hashlib

        import drlink_qualified_artifacts as qa

        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-v30-dist-stage-")
        self.root = Path(self.tmp.name)
        self.unsigned = self.root / "unsigned"
        agent_dir = self.unsigned / "agent"
        agent_dir.mkdir(parents=True)
        self.staging = self.root / "staging"
        self.staging.mkdir()
        self.key = self.root / "release-test-only.key"
        self.pub = self.root / "release-test-only.pub"
        MGMT.generate_keypair(self.key, self.pub)
        self.fingerprint = MGMT.pubkey_fingerprint(self.pub.read_text())
        self.agent = agent_dir / "bootstrap-client.sh"
        self.agent.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.target = {
            "source_ref": "a" * 40,
            "version": "3.0.0",
            "sha256": hashlib.sha256(self.agent.read_bytes()).hexdigest(),
        }
        manifest = {
            "schema_version": 1,
            "drlink_version": qa.DRLINK_VERSION,
            "frp_version": qa.FRP_VERSION,
            "qualification_status": "PASS",
            "channel": "development",
            "source_head": self.target["source_ref"],
            "git_ref": self.target["source_ref"],
            "immutable_source_ref": self.target["source_ref"],
            "project_version": self.target["version"],
            "artifacts": [{
                "artifact_type": "agent-installer",
                "platform": "linux",
                "architecture": "any",
                "relative_path": "agent/bootstrap-client.sh",
                "source_head": self.target["source_ref"],
                "sha256": self.target["sha256"],
                "size": self.agent.stat().st_size,
            }],
        }
        self.manifest = self.unsigned / "manifest.json"
        self.manifest.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        (self.unsigned / "SHA256SUMS").write_text(
            self.target["sha256"] + "  agent/bootstrap-client.sh\n"
        )
        self.signature = self.root / "manifest.sig"
        self.signature.write_text(
            MGMT.sign_message(self.key, self.manifest.read_bytes()) + "\n"
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _stage(self, **overrides):
        from drlink_v30_signed_distribution import stage_signed_candidate

        args = {
            "unsigned_artifact_root": self.unsigned,
            "detached_signature_file": self.signature,
            "trusted_release_public_key_file": self.pub,
            "pinned_release_key_fingerprint": self.fingerprint,
            "target": self.target,
            "expected_channel": "development",
            "staging_parent": self.staging,
        }
        args.update(overrides)
        return stage_signed_candidate(**args)

    def test_external_signature_stages_separate_unpublished_tree(self):
        import drlink_qualified_artifacts as qa
        from drlink_v30_signed_distribution import (
            SIGNATURE_REL, verify_signed_server_tree,
        )

        before = self.manifest.read_bytes()
        staged = self._stage()
        new_root = Path(staged["candidate_path"])
        self.assertNotEqual(new_root, self.unsigned)
        self.assertTrue(new_root.is_dir())
        self.assertTrue(staged["staged_signature_verified"])
        self.assertFalse(staged["published"])
        self.assertFalse(staged["update_completed"])
        self.assertFalse(staged["rollback_verified"])
        self.assertEqual(staged["signed_manifest_endpoint"],
                         "/artifacts/agent/manifest.sig")
        self.assertEqual(
            qa.resolve_http_path(new_root, "/artifacts/agent/manifest.sig"),
            new_root / SIGNATURE_REL,
        )
        self.assertEqual((new_root / "manifest.json").read_bytes(), before)
        self.assertFalse((self.unsigned / SIGNATURE_REL).exists())
        report = verify_signed_server_tree(
            new_root,
            trusted_release_public_key_file=self.pub,
            pinned_release_key_fingerprint=self.fingerprint,
            target=self.target, expected_channel="development",
        )
        self.assertTrue(report["staged_signature_verified"])
        self.assertEqual(report["target"]["source_ref"], self.target["source_ref"])
        self.assertFalse(report["target"]["post_update_health_verified"])

    def test_pinned_key_and_signature_are_not_trusted_from_distribution(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        for bad_pin in ("0" * 64, "bad-fingerprint", ""):
            with self.subTest(bad_pin=bad_pin), self.assertRaises(AgentArtifactError):
                self._stage(pinned_release_key_fingerprint=bad_pin)
        other_key = self.root / "untrusted-release.key"
        other_pub = self.root / "untrusted-release.pub"
        MGMT.generate_keypair(other_key, other_pub)
        self.signature.write_text(
            MGMT.sign_message(other_key, self.manifest.read_bytes()) + "\n"
        )
        with self.assertRaises(AgentArtifactError):
            self._stage()
        self.assertEqual(list(self.staging.iterdir()), [])
        # The candidate cannot carry its own replacement release trust anchor.
        self.signature.write_text(
            MGMT.sign_message(self.key, self.manifest.read_bytes()) + "\n"
        )
        imported_pub = self.unsigned / "release-public.pem"
        imported_pub.write_text(self.pub.read_text())
        with self.assertRaises(AgentArtifactError):
            self._stage(trusted_release_public_key_file=imported_pub)
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_tamper_missing_sidecar_symlink_and_extra_sidecar_fail_closed(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_signed_distribution import verify_signed_server_tree

        staged = self._stage()
        new_root = Path(staged["candidate_path"])
        bundle = new_root / "agent/bootstrap-client.sh"
        bundle.write_bytes(bundle.read_bytes() + b"tampered")
        with self.assertRaises(AgentArtifactError):
            verify_signed_server_tree(
                new_root,
                trusted_release_public_key_file=self.pub,
                pinned_release_key_fingerprint=self.fingerprint,
                target=self.target, expected_channel="development",
            )
        signature = self.unsigned / "agent/manifest.sig"
        signature.write_text(self.signature.read_text())
        with self.assertRaises(AgentArtifactError):
            self._stage()
        signature.unlink()
        link = self.unsigned / "agent/untrusted-symlink"
        link.symlink_to(self.key)
        with self.assertRaises(AgentArtifactError):
            self._stage()

    def test_unsigned_extra_agent_payload_file_cannot_enter_signed_stage(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        (self.unsigned / "agent/unlisted-installer.sh").write_bytes(
            b"#!/bin/sh\\necho unsigned-extra\\n"
        )
        with self.assertRaises(AgentArtifactError):
            self._stage()
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_unlisted_frp_http_artifact_cannot_enter_signed_candidate(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        extra = self.unsigned / "frp/0.71.0/unlisted.bin"
        extra.parent.mkdir(parents=True)
        extra.write_bytes(b"unsigned binary")
        with self.assertRaises(AgentArtifactError):
            self._stage()
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_server_install_manifest_includes_offline_verifier_only(self):
        from frp_project_files import load_entries

        entries = load_entries(ROOT / "lib/server-project-files.manifest")
        included = {item.source for item in entries}
        self.assertIn("lib/drlink_v30_agent_artifact.py", included)
        self.assertIn("lib/drlink_v30_signed_distribution.py", included)
        self.assertIn("lib/drlink_agent_payload.py", included)
        self.assertNotIn("lib/drlink-v30-signing-private-key.pem", included)



class SignedAgentEnrolledHTTPSTests(unittest.TestCase):
    """A disposable TLS Server proves the Agent's read-only signed preflight."""

    def setUp(self):
        import ipaddress
        import ssl
        import threading
        from datetime import datetime, timedelta, timezone
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        self.fixture = SignedDistributionStagingTests(
            "test_external_signature_stages_separate_unpublished_tree"
        )
        self.fixture.setUp()
        self.root = self.fixture.root
        published = Path(self.fixture._stage()["candidate_path"])
        self.payloads = {
            "/artifacts/manifest.json": (published / "manifest.json").read_bytes(),
            "/artifacts/agent/manifest.sig": (
                published / "agent/manifest.sig"
            ).read_bytes(),
            "/artifacts/agent/bootstrap-client.sh": (
                published / "agent/bootstrap-client.sh"
            ).read_bytes(),
        }
        self.requests = []
        self.redirect = False

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "drlink-local-test")])
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
                ), critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        self.ca = self.root / "enrollment-ca.pem"
        private = self.root / "local-tls.key"
        self.ca.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        private.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        private.chmod(0o600)
        parent = self

        class Receiver(BaseHTTPRequestHandler):
            def do_GET(self):
                parent.requests.append(self.path)
                if parent.redirect and self.path == "/artifacts/manifest.json":
                    self.send_response(302)
                    self.send_header("Location", "http://untrusted.example.test/manifest.json")
                    self.end_headers()
                    return
                data = parent.payloads.get(self.path)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.ca), str(private))
        self.server.socket = context.wrap_socket(
            self.server.socket, server_side=True
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = "https://127.0.0.1:%d" % self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()
        self.fixture.tearDown()

    def _preflight(self, **overrides):
        from drlink_v30_agent_artifact_transport import (
            verify_enrolled_server_candidate,
        )

        kwargs = {
            "enrolled_https_origin": self.origin,
            "enrollment_ca_file": self.ca,
            "trusted_release_public_key_file": self.fixture.pub,
            "pinned_release_key_fingerprint": self.fixture.fingerprint,
            "target": self.fixture.target,
            "expected_channel": "development",
        }
        kwargs.update(overrides)
        return verify_enrolled_server_candidate(**kwargs)

    def test_real_tls_verified_download_has_no_apply_side_effects(self):
        candidate = self._preflight()
        self.assertTrue(candidate["signature_verified"])
        self.assertEqual(candidate["source_ref"], self.fixture.target["source_ref"])
        self.assertEqual(candidate["transport"], "ENROLLED_SERVER_HTTPS")
        self.assertFalse(candidate["update_completed"])
        self.assertFalse(candidate["rollback_verified"])
        self.assertFalse(candidate["post_update_health_verified"])
        self.assertEqual(self.requests, [
            "/artifacts/manifest.json", "/artifacts/agent/manifest.sig",
            "/artifacts/agent/bootstrap-client.sh",
        ])
        self.assertFalse((self.root / "usr/local/bin/drlink").exists())

    def _stage(self, parent=None, **overrides):
        from drlink_v30_agent_artifact_transport import (
            stage_enrolled_server_candidate,
        )

        kwargs = {
            "enrolled_https_origin": self.origin,
            "enrollment_ca_file": self.ca,
            "trusted_release_public_key_file": self.fixture.pub,
            "pinned_release_key_fingerprint": self.fixture.fingerprint,
            "target": self.fixture.target,
            "expected_channel": "development",
            "staging_parent": parent or self._private_stage_parent(),
        }
        kwargs.update(overrides)
        return stage_enrolled_server_candidate(**kwargs)

    def _private_stage_parent(self):
        parent = self.root / "private-agent-stage"
        parent.mkdir(mode=0o700, exist_ok=True)
        return parent

    def test_verified_download_is_retained_private_and_reverified_before_use(self):
        import stat
        from drlink_v30_agent_artifact_transport import verify_staged_enrolled_candidate

        staged = self._stage()
        directory = Path(staged["candidate_dir"])
        self.assertTrue(staged["candidate_staged"])
        self.assertEqual(staged["source_ref"], self.fixture.target["source_ref"])
        self.assertFalse(staged["update_completed"])
        self.assertFalse(staged["post_update_health_verified"])
        self.assertFalse(staged["rollback_verified"])
        self.assertEqual(
            stat.S_IMODE(directory.stat().st_mode), 0o700,
        )
        for path, original in (
            (directory / "manifest.json", self.payloads["/artifacts/manifest.json"]),
            (directory / "agent/manifest.sig", self.payloads["/artifacts/agent/manifest.sig"]),
            (directory / "agent/bootstrap-client.sh", self.payloads["/artifacts/agent/bootstrap-client.sh"]),
        ):
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        verified = verify_staged_enrolled_candidate(
            candidate_dir=directory,
            trusted_release_public_key_file=self.fixture.pub,
            pinned_release_key_fingerprint=self.fixture.fingerprint,
            target=self.fixture.target, expected_channel="development",
        )
        self.assertTrue(verified["signature_verified"])
        self.assertFalse(verified["update_completed"])
        self.assertFalse((self.root / "usr/local/bin/drlink").exists())
        self.assertEqual(len(self.requests), 3)

    def test_staged_bundle_signature_and_file_substitution_fail_closed(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_artifact_transport import verify_staged_enrolled_candidate

        staged = self._stage()
        directory = Path(staged["candidate_dir"])
        def reverify():
            return verify_staged_enrolled_candidate(
                candidate_dir=directory,
                trusted_release_public_key_file=self.fixture.pub,
                pinned_release_key_fingerprint=self.fixture.fingerprint,
                target=self.fixture.target, expected_channel="development",
            )
        bundle = directory / "agent/bootstrap-client.sh"
        old = bundle.read_bytes()
        bundle.write_bytes(old + b"altered")
        with self.assertRaises(AgentArtifactError):
            reverify()
        bundle.write_bytes(old)
        signature = directory / "agent/manifest.sig"
        previous_signature = signature.read_bytes()
        signature.write_bytes(b"invalid-signature\n")
        with self.assertRaises(AgentArtifactError):
            reverify()
        signature.write_bytes(previous_signature)
        outside = self.root / "not-an-agent.sh"
        outside.write_bytes(old)
        bundle.unlink()
        bundle.symlink_to(outside)
        with self.assertRaises(AgentArtifactError):
            reverify()
        bundle.unlink()
        bundle.write_bytes(old)
        (directory / "agent/extra-script.sh").write_bytes(b"unexpected")
        with self.assertRaises(AgentArtifactError):
            reverify()

    def test_staged_agent_directory_symlink_is_never_accepted(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_artifact_transport import verify_staged_enrolled_candidate

        candidate = Path(self._stage()["candidate_dir"])
        agent = candidate / "agent"
        moved = self.root / "relocated-agent-directory"
        agent.rename(moved)
        agent.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(AgentArtifactError):
            verify_staged_enrolled_candidate(
                candidate_dir=candidate,
                trusted_release_public_key_file=self.fixture.pub,
                pinned_release_key_fingerprint=self.fixture.fingerprint,
                target=self.fixture.target, expected_channel="development",
            )

    def test_invalid_signed_download_leaves_no_persistent_candidate(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        parent = self._private_stage_parent()
        self.redirect = True
        with self.assertRaises(AgentArtifactError):
            self._stage(parent=parent)
        self.assertEqual(list(parent.iterdir()), [])
        self.redirect = False
        self.requests.clear()
        self.payloads["/artifacts/agent/bootstrap-client.sh"] += b"changed"
        with self.assertRaises(AgentArtifactError):
            self._stage(parent=parent)
        self.assertEqual(list(parent.iterdir()), [])

    def test_candidate_staging_refuses_unbounded_accumulation(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        parent = self._private_stage_parent()
        existing = [Path(self._stage(parent=parent)["candidate_dir"]) for _ in range(3)]
        self.assertEqual(len(list(parent.iterdir())), 3)
        requests_before = len(self.requests)
        with self.assertRaises(AgentArtifactError):
            self._stage(parent=parent)
        # A rejected fourth update must not retry downloads, delete old
        # candidates, or silently reuse a stale candidate.
        self.assertEqual(len(self.requests), requests_before)
        self.assertEqual({p.name for p in parent.iterdir()},
                         {p.name for p in existing})
        self.assertTrue(all(p.is_dir() for p in existing))

    def test_parallel_staging_has_no_more_than_three_candidate_slots(self):
        from concurrent.futures import ThreadPoolExecutor
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_artifact_transport import verify_staged_enrolled_candidate

        parent = self._private_stage_parent()

        def attempt(_):
            try:
                return self._stage(parent=parent)["candidate_dir"]
            except AgentArtifactError:
                return None

        with ThreadPoolExecutor(max_workers=5) as workers:
            outcomes = list(workers.map(attempt, range(5)))
        created = [Path(item) for item in outcomes if item is not None]
        self.assertGreaterEqual(len(created), 1)
        self.assertLessEqual(len(created), 3)
        self.assertEqual(
            {item.name for item in created},
            {item.name for item in parent.iterdir()},
        )
        for item in created:
            report = verify_staged_enrolled_candidate(
                candidate_dir=item,
                trusted_release_public_key_file=self.fixture.pub,
                pinned_release_key_fingerprint=self.fixture.fingerprint,
                target=self.fixture.target, expected_channel="development",
            )
            self.assertTrue(report["signature_verified"])
            self.assertFalse(report["update_completed"])

    def test_candidate_staging_requires_independent_private_directory(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        parent = self.root / "public-stage"
        parent.mkdir(mode=0o755)
        with self.assertRaises(AgentArtifactError):
            self._stage(parent=parent)
        self.assertEqual(list(parent.iterdir()), [])
        alias = self.root / "stage-symlink"
        private = self._private_stage_parent()
        alias.symlink_to(private, target_is_directory=True)
        with self.assertRaises(AgentArtifactError):
            self._stage(parent=alias)
        self.assertEqual(list(private.iterdir()), [])

    def _provision_disposable_local_trust(self):
        """Test-only provision of Agent enrollment and release PUBLIC trust."""
        import shutil

        from drlink_v30_agent_local_trust import (
            AGENT_IDENTITY_KEY, AGENT_IDENTITY_PUB, AGENT_IDENTITY_MAC,
            STATE_FILE, ENROLLMENT_CA, RELEASE_PUB, RELEASE_PIN, PRIVATE_STAGE,
        )

        for rel in (STATE_FILE, ENROLLMENT_CA, RELEASE_PUB, PRIVATE_STAGE):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
        pub = self.root / AGENT_IDENTITY_PUB
        key = self.root / AGENT_IDENTITY_KEY
        pub.parent.mkdir(parents=True, exist_ok=True)
        if not key.exists():
            MGMT.generate_keypair(key, pub)
        key.chmod(0o600)
        mac = self.root / AGENT_IDENTITY_MAC
        mac.write_text(MGMT.new_mac_key() + "\n")
        mac.chmod(0o600)
        state = {
            "machine_id": MACHINE_A,
            "allocator_url": self.origin + "/enroll",
            "frp_transport": "tcp",
            "frp_server_port": 7000,
        }
        (self.root / STATE_FILE).write_text(json.dumps(state) + "\n")
        (self.root / STATE_FILE).chmod(0o600)
        shutil.copyfile(self.ca, self.root / ENROLLMENT_CA)
        (self.root / ENROLLMENT_CA).chmod(0o644)
        (self.root / RELEASE_PUB).write_text(self.fixture.pub.read_text())
        (self.root / RELEASE_PUB).chmod(0o644)
        (self.root / RELEASE_PIN).write_text(self.fixture.fingerprint + "\n")
        (self.root / RELEASE_PIN).chmod(0o600)
        pub.chmod(0o644)
        (self.root / PRIVATE_STAGE).mkdir(mode=0o700, exist_ok=True)
        for rel in ("etc", "etc/frp", "etc/drlink",
                    "var", "var/lib", "var/lib/drlink"):
            (self.root / rel).chmod(0o755)
        (self.root / PRIVATE_STAGE).chmod(0o700)
        return state

    def test_agent_local_trust_binds_real_https_and_private_stage(self):
        from drlink_v30_agent_local_trust import (
            resolve_local_agent_update_trust, preflight_local_enrolled_agent_update,
            stage_local_enrolled_agent_update, reverify_local_staged_agent_update,
        )

        self._provision_disposable_local_trust()
        trust = resolve_local_agent_update_trust(self.root)
        self.assertEqual(trust["enrolled_https_origin"], self.origin)
        self.assertEqual(trust["pinned_release_key_fingerprint"], self.fixture.fingerprint)
        self.assertNotIn("private_key", trust)
        self.assertEqual(
            preflight_local_enrolled_agent_update(
                root=self.root, target=self.fixture.target, expected_channel="development",
            )["signature_verified"], True,
        )
        staged = stage_local_enrolled_agent_update(
            root=self.root, target=self.fixture.target, expected_channel="development",
        )
        self.assertTrue(staged["candidate_staged"])
        self.assertFalse(staged["update_completed"])
        self.assertEqual(
            reverify_local_staged_agent_update(
                root=self.root, candidate_dir=staged["candidate_dir"],
                target=self.fixture.target, expected_channel="development",
            )["signature_verified"], True,
        )
        self.assertEqual(len(self.requests), 6)

    def test_local_trust_ignores_environment_override_and_converts_single443(self):
        from drlink_v30_agent_local_trust import (
            resolve_local_agent_update_trust, preflight_local_enrolled_agent_update,
            STATE_FILE,
        )

        state = self._provision_disposable_local_trust()
        state.update({
            "allocator_url": "https://127.0.0.1:6099/enroll",
            "frp_transport": "wss",
            "frp_server_port": self.server.server_address[1],
        })
        (self.root / STATE_FILE).write_text(json.dumps(state) + "\n")
        previous = {
            key: os.environ.get(key)
            for key in ("DRLINK_MGMT_URL", "DRLINK_MGMT_INSECURE")
        }
        os.environ["DRLINK_MGMT_URL"] = "http://untrusted.invalid:8080"
        os.environ["DRLINK_MGMT_INSECURE"] = "1"
        try:
            self.assertEqual(
                resolve_local_agent_update_trust(self.root)["enrolled_https_origin"],
                self.origin,
            )
            result = preflight_local_enrolled_agent_update(
                root=self.root, target=self.fixture.target, expected_channel="development",
            )
            self.assertTrue(result["signature_verified"])
            self.assertFalse(result["update_completed"])
            self.assertEqual(len(self.requests), 3)
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_missing_local_signer_or_enrollment_state_fails_without_network(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_local_trust import (
            preflight_local_enrolled_agent_update, RELEASE_PIN, RELEASE_PUB,
            AGENT_IDENTITY_KEY, STATE_FILE,
        )

        self._provision_disposable_local_trust()

        def run():
            return preflight_local_enrolled_agent_update(
                root=self.root, target=self.fixture.target, expected_channel="development",
            )

        pin = self.root / RELEASE_PIN
        pin.unlink()
        with self.assertRaises(AgentArtifactError):
            run()
        pin.write_text(self.fixture.fingerprint + "\n")
        pin.write_text("0" * 64 + "\n")
        with self.assertRaises(AgentArtifactError):
            run()
        pin.write_text(self.fixture.fingerprint + "\n")
        pub = self.root / RELEASE_PUB
        pub.chmod(0o666)
        with self.assertRaises(AgentArtifactError):
            run()
        pub.chmod(0o644)
        pub.unlink()
        pub.symlink_to(self.fixture.pub)
        with self.assertRaises(AgentArtifactError):
            run()
        pub.unlink()
        pub.write_text(self.fixture.pub.read_text())
        (self.root / AGENT_IDENTITY_KEY).unlink()
        with self.assertRaises(AgentArtifactError):
            run()
        self._provision_disposable_local_trust()
        state_file = self.root / STATE_FILE
        state = json.loads(state_file.read_text())
        state["allocator_url"] = "http://untrusted.invalid"
        state_file.write_text(json.dumps(state) + "\n")
        with self.assertRaises(AgentArtifactError):
            run()
        self.assertEqual(self.requests, [])

    def test_untrusted_enrollment_json_or_invalid_port_is_denied_before_fetch(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_local_trust import (
            preflight_local_enrolled_agent_update, STATE_FILE,
        )

        self._provision_disposable_local_trust()
        path = self.root / STATE_FILE
        before = path.read_bytes()

        def preflight():
            return preflight_local_enrolled_agent_update(
                root=self.root, target=self.fixture.target, expected_channel="development",
            )

        try:
            path.write_bytes(before.replace(b'"machine_id":', b'"machine_id":"evil-duplicate", "machine_id":'))
            with self.assertRaises(AgentArtifactError):
                preflight()
            path.write_text(json.dumps({
                "machine_id": MACHINE_A,
                "allocator_url": "https://127.0.0.1:0/enroll",
            }) + "\n")
            with self.assertRaises(AgentArtifactError):
                preflight()
            path.write_text(json.dumps({
                "machine_id": MACHINE_A,
                "allocator_url": "https://127.0.0.1:6099/enroll",
                "frp_transport": "wss",
                "frp_server_port": 0,
            }) + "\n")
            # A private allocator URL without a usable WSS public-port
            # mapping must never contact the legacy private backend.
            with self.assertRaises(AgentArtifactError):
                preflight()
        finally:
            path.write_bytes(before)
        self.assertEqual(self.requests, [])

    def test_invalid_binary_release_pin_is_fail_closed_with_bounded_error(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_local_trust import (
            resolve_local_agent_update_trust, RELEASE_PIN,
        )

        self._provision_disposable_local_trust()
        (self.root / RELEASE_PIN).write_bytes(b"\xff\xfe\n")
        with self.assertRaisesRegex(AgentArtifactError, "AGENT_ARTIFACT_UNQUALIFIED"):
            resolve_local_agent_update_trust(self.root)
        self.assertEqual(self.requests, [])

    def test_local_trust_rejects_symlinked_or_writable_parent_directory(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_local_trust import resolve_local_agent_update_trust

        self._provision_disposable_local_trust()
        etc_drlink = self.root / "etc/drlink"
        moved = self.root / "untrusted-release-config"
        etc_drlink.rename(moved)
        etc_drlink.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(AgentArtifactError):
            resolve_local_agent_update_trust(self.root)
        self.assertEqual(self.requests, [])
        etc_drlink.unlink()
        moved.rename(etc_drlink)
        etc_drlink.chmod(0o777)
        with self.assertRaises(AgentArtifactError):
            resolve_local_agent_update_trust(self.root)
        etc_drlink.chmod(0o755)
        self.assertEqual(
            resolve_local_agent_update_trust(self.root)["pinned_release_key_fingerprint"],
            self.fixture.fingerprint,
        )

    def test_local_staged_candidate_cannot_be_reverified_outside_trusted_parent(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_local_trust import (
            stage_local_enrolled_agent_update, reverify_local_staged_agent_update,
            PRIVATE_STAGE,
        )

        self._provision_disposable_local_trust()
        target = self.fixture.target
        staged = stage_local_enrolled_agent_update(
            root=self.root, target=target, expected_channel="development",
        )
        candidate = Path(staged["candidate_dir"])
        sibling = self.root / candidate.name
        candidate.rename(sibling)
        with self.assertRaises(AgentArtifactError):
            reverify_local_staged_agent_update(
                root=self.root, candidate_dir=sibling,
                target=target, expected_channel="development",
            )
        alias = self.root / PRIVATE_STAGE / candidate.name
        alias.symlink_to(sibling, target_is_directory=True)
        with self.assertRaises(AgentArtifactError):
            reverify_local_staged_agent_update(
                root=self.root, candidate_dir=alias,
                target=target, expected_channel="development",
            )

    def test_redirect_and_signed_bundle_tamper_fail_closed(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        self.redirect = True
        with self.assertRaises(AgentArtifactError):
            self._preflight()
        self.assertEqual(self.requests, ["/artifacts/manifest.json"])
        self.redirect = False
        self.requests.clear()
        self.payloads["/artifacts/agent/bootstrap-client.sh"] += b"tamper"
        with self.assertRaises(AgentArtifactError):
            self._preflight()
        self.assertEqual(len(self.requests), 3)

    def test_wrong_tls_ca_release_fingerprint_or_http_origin_denied(self):
        from drlink_v30_agent_artifact import AgentArtifactError

        self.ca.write_text("not a CA")
        with self.assertRaises(AgentArtifactError):
            self._preflight()
        self.assertEqual(self.requests, [])
        with self.assertRaises(AgentArtifactError):
            self._preflight(pinned_release_key_fingerprint="0" * 64)
        self.assertEqual(self.requests, [])
        for origin in (
            "http://127.0.0.1", "https://user:pass@127.0.0.1",
            "https://127.0.0.1/artifacts/manifest.json",
            "https://127.0.0.1/?redirect=true",
            "https://127.0.0.1:0",
        ):
            with self.subTest(origin=origin), self.assertRaises(AgentArtifactError):
                self._preflight(enrolled_https_origin=origin)


class SignedAgentIsolatedUpdaterTests(unittest.TestCase):
    """Real canonical bundle check/apply/rollback on a disposable Agent root.

    An ephemeral test signer and loopback HTTPS fixture are never release trust.
    The public rollout dispatcher remains deliberately unconnected.
    """

    @classmethod
    def setUpClass(cls):
        import hashlib
        import shutil
        import subprocess

        cls.build = tempfile.TemporaryDirectory(prefix="drlink-v30-updater-build-")
        cls.build_root = Path(cls.build.name) / "source"
        shutil.copytree(
            ROOT, cls.build_root,
            ignore=shutil.ignore_patterns(
                ".git", "dist", "node_modules", "__pycache__", ".venv", ".pytest_cache"
            ),
        )
        # The source identity inside BOTH self-contained bundles is exact.
        manifest_path = cls.build_root / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text())
        head = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True,
        ).strip()
        cls.source_head = head
        manifest.update(
            source_head=head, git_ref=head, immutable_source_ref=head,
            project_version="3.0.0", channel="development",
        )
        manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        build_cmd = [sys.executable, str(cls.build_root / "scripts/build-bundles.py")]
        subprocess.run(build_cmd, check=True, capture_output=True, timeout=120)
        cls.before_bundle = Path(cls.build.name) / "before-bootstrap.sh"
        shutil.copyfile(cls.build_root / "dist/bootstrap-client.sh", cls.before_bundle)
        with (cls.build_root / "tools/frpctl").open("a") as script:
            script.write("\n# isolated signed candidate regression marker\n")
        subprocess.run(build_cmd, check=True, capture_output=True, timeout=120)
        cls.after_bundle = cls.build_root / "dist/bootstrap-client.sh"
        cls.before_sha = hashlib.sha256(cls.before_bundle.read_bytes()).hexdigest()
        cls.after_sha = hashlib.sha256(cls.after_bundle.read_bytes()).hexdigest()
        assert cls.before_sha != cls.after_sha

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        import hashlib
        from drlink_v30_agent_signed_updater import SANDBOX_MARKER

        self.fixture = SignedAgentEnrolledHTTPSTests(
            "test_real_tls_verified_download_has_no_apply_side_effects"
        )
        self.fixture.setUp()
        self.fixture._provision_disposable_local_trust()
        self.root = self.fixture.root
        (self.root / SANDBOX_MARKER).write_bytes(
            b"DRLINK_SIGNED_AGENT_UPDATER_ISOLATED_TEST_ONLY\n"
        )
        (self.root / SANDBOX_MARKER).chmod(0o600)
        # A self-contained bootstrap built from source, not a mock installer.
        data = self.after_bundle.read_bytes()
        signed = self.fixture.fixture
        signed.agent.write_bytes(data)
        signed.target.update(
            source_ref=self.source_head,
            version="3.0.0",
            sha256=self.after_sha,
        )
        manifest = json.loads(signed.manifest.read_text())
        manifest.update(
            source_head=self.source_head, git_ref=self.source_head,
            immutable_source_ref=self.source_head, project_version="3.0.0",
        )
        manifest["artifacts"][0].update(
            source_head=self.source_head, sha256=self.after_sha, size=len(data),
        )
        signed.manifest.write_text(json.dumps(manifest, sort_keys=True) + "\n")
        signed.signature.write_text(
            MGMT.sign_message(signed.key, signed.manifest.read_bytes()) + "\n"
        )
        self.fixture.payloads.update({
            "/artifacts/manifest.json": signed.manifest.read_bytes(),
            "/artifacts/agent/manifest.sig": signed.signature.read_bytes(),
            "/artifacts/agent/bootstrap-client.sh": data,
        })
        (self.root / "usr/local/bin").mkdir(parents=True, exist_ok=True)
        frpc = self.root / "usr/local/bin/frpc"
        frpc.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = --version ]; then echo 'frpc version 0.71.0'; fi\n"
            "exit 0\n"
        )
        frpc.chmod(0o755)
        (self.root / "etc/frp/frpc.toml").write_text(
            'serverAddr = "203.0.113.10"\n'
            'serverPort = 443\n'
            'auth.method = "token"\n'
            'auth.token = "disposable-isolated-only"\n'
            'transport.protocol = "websocket"\n'
            'transport.tls.enable = true\n'
        )
        (self.root / "etc/frp/frpc.toml").chmod(0o600)
        (self.root / "etc/frp/access-info.txt").write_text(
            "Public SSH: 203.0.113.10:6003\n"
        )
        state = json.loads((self.root / "etc/frp/client-state.json").read_text())
        state.update({
            "schema_version": 1,
            "frp_server": "203.0.113.10", "frp_server_port": 443,
            "transport": "wss", "hostname": "isolated-agent",
            "host_id": "signed-isolated-agent",
            "services": {"ssh": {
                "id": "ssh", "name": "SSH", "preset": "ssh",
                "enabled": True, "protocol": "tcp",
                "local_ip": "127.0.0.1", "local_port": 22, "remote_port": 6003,
            }},
        })
        (self.root / "etc/frp/client-state.json").write_text(
            json.dumps(state) + "\n"
        )
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "FRP_CLIENT_TEST_ROOT": str(self.root),
            "FRP_SKIP_SYSTEMD": "1",
            "FRP_SKIP_DOWNLOAD": "1",
            "FRP_CLIENT_SKIP_SERVER_VERSION_GATE": "1",
            "FRP_RELEASE_CHANNEL": "development",
            "FRP_EXPECTED_RELEASE_CHANNEL": "development",
            "FRP_EXPECTED_SOURCE_REF": self.source_head,
            "FRP_EXPECTED_SOURCE_HEAD": self.source_head,
            "FRP_BUNDLE_SHA256": self.before_sha,
            "FRP_BUNDLE_FILE": str(self.before_bundle),
            "_FRP_CLIENT_UPDATE_KIND": "bundle",
        }
        import subprocess
        self.initial = subprocess.run(
            ["bash", str(self.before_bundle), "--upgrade"],
            env=self.env, capture_output=True, text=True, timeout=120,
        )
        if self.initial.returncode:
            self.fail(
                "initial isolated canonical install failed:\n"
                + self.initial.stdout[-1400:] + self.initial.stderr[-1400:]
            )
        from drlink_v30_agent_local_trust import stage_local_enrolled_agent_update
        self.staged = stage_local_enrolled_agent_update(
            root=self.root, target=signed.target, expected_channel="development",
        )

    def tearDown(self):
        self.fixture.tearDown()

    def _run(self, **kwargs):
        from drlink_v30_agent_signed_updater import run_isolated_signed_agent_update
        return run_isolated_signed_agent_update(
            root=self.root, candidate_dir=self.staged["candidate_dir"],
            target=self.fixture.fixture.target, expected_channel="development",
            **kwargs,
        )

    def test_signed_candidate_check_then_canonical_apply_and_lineage(self):
        from drlink_v30_agent_artifact import verify_installed_agent_lineage
        import hashlib

        before = (self.root / "etc/drlink/version").read_bytes()
        checked = self._run(check_only=True)
        self.assertTrue(checked["sandbox_check_passed"])
        self.assertEqual((self.root / "etc/drlink/version").read_bytes(), before)
        self.assertFalse(checked["public_rollout_apply_allowed"])
        applied = self._run()
        self.assertTrue(applied["sandbox_update_completed"])
        self.assertTrue(applied["sandbox_lineage_verified"])
        self.assertTrue(applied["sandbox_readonly_status_verified"])
        self.assertFalse(applied["post_update_health_verified"])
        self.assertFalse(applied["public_rollout_apply_allowed"])
        version = (self.root / "etc/drlink/version").read_text()
        self.assertIn("SOURCE_HEAD=" + self.source_head, version)
        self.assertIn("BUNDLE_SHA256=" + self.after_sha, version)
        self.assertTrue(
            verify_installed_agent_lineage(self.root, verified_bundle=applied)[
                "installed_identity_verified"
            ]
        )

    def test_canonical_verify_failure_restores_prior_runtime_and_identity(self):
        from drlink_v30_agent_signed_updater import _snapshot, _RESTORE, _PRESERVE

        before = _snapshot(self.root, _RESTORE + _PRESERVE)
        for phase in ("install", "verify", "version"):
            with self.subTest(failure_phase=phase):
                result = self._run(failure_hook=phase)
                self.assertFalse(result["sandbox_update_completed"])
                self.assertTrue(result["sandbox_rollback_verified"])
                self.assertEqual(_snapshot(self.root, _RESTORE + _PRESERVE), before)
                self.assertFalse(result["public_rollout_apply_allowed"])

    def test_tamper_or_unmarked_root_denied_before_execution(self):
        from drlink_v30_agent_artifact import AgentArtifactError
        from drlink_v30_agent_signed_updater import SANDBOX_MARKER

        marker = self.root / SANDBOX_MARKER
        marker.unlink()
        with self.assertRaises(AgentArtifactError):
            self._run()
        marker.write_bytes(b"DRLINK_SIGNED_AGENT_UPDATER_ISOLATED_TEST_ONLY\n")
        marker.chmod(0o600)
        bundle = Path(self.staged["candidate_dir"]) / "agent/bootstrap-client.sh"
        bundle.write_bytes(bundle.read_bytes() + b"\n# tampered\n")
        with self.assertRaises(AgentArtifactError):
            self._run()
        self.assertIn("BUNDLE_SHA256=" + self.before_sha,
                      (self.root / "etc/drlink/version").read_text())


if __name__ == "__main__":
    unittest.main()
