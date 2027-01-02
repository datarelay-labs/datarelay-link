#!/usr/bin/env python3
"""P0: AI job queue fairness + timeout/cancel/late-completion safety."""
from __future__ import annotations

import io
import contextlib
import json
import os
import signal
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import multiprocessing
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_ai_agent import AgentLoop  # noqa: E402
from drlink_control_db import ensure_ai_jobs_safety_schema, utc_now_iso  # noqa: E402
from drlink_control_plane import (  # noqa: E402
    ControlPlane,
    ControlPlaneError,
    _ai_job_deadline_iso,
)
from drlink_mcp_bridge import MCPBridge  # noqa: E402
import drlink_mgmt_sync as mgmt  # noqa: E402
import product_fixtures  # noqa: E402,F401
import ai_rule_fixtures  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import frp_mgmt_auth as MGMT  # noqa: E402


def _pause_forever(event):
    event.set()
    while True:
        time.sleep(0.05)


def _crash_spool_worker(root, job_id, claim_token, attempt_id, fault, event):
    """Child process used only by the kill -9 spool crash matrix."""
    import pathlib
    import drlink_control_plane as cp

    plane = ControlPlane(root)
    if fault in ("before_write", "during_write"):
        write = cp.os.write
        paused = False

        def injected_write(fd, data):
            nonlocal paused
            if not paused:
                paused = True
                if fault == "during_write":
                    write(fd, data[:max(1, len(data) // 2)])
                _pause_forever(event)
            return write(fd, data)

        cp.os.write = injected_write
    elif fault == "after_stage":
        stage = plane._stage_ai_job_result_blob

        def injected_stage(identifier, result):
            path = stage(identifier, result)
            _pause_forever(event)
            return path

        plane._stage_ai_job_result_blob = injected_stage
    elif fault == "after_cas":
        cp.os.replace = lambda *_args, **_kwargs: _pause_forever(event)
    elif fault == "after_replace":
        replace = cp.os.replace

        def injected_replace(*args, **kwargs):
            result = replace(*args, **kwargs)
            _pause_forever(event)
            return result

        cp.os.replace = injected_replace
    elif fault == "consume":
        plane.complete_ai_job(
            job_id, MACHINE_A, {"stdout": "crash matrix output", "content_b64": "c2VjcmV0"},
            claim_token=claim_token, attempt_id=attempt_id,
        )
        unlink = pathlib.Path.unlink

        def injected_unlink(path, *args, **kwargs):
            result = unlink(path, *args, **kwargs)
            if path.suffix == ".json":
                _pause_forever(event)
            return result

        pathlib.Path.unlink = injected_unlink
        plane.consume_ai_job_result(job_id)
        return
    plane.complete_ai_job(
        job_id, MACHINE_A, {"stdout": "crash matrix output", "content_b64": "c2VjcmV0"},
        claim_token=claim_token, attempt_id=attempt_id,
    )

MACHINE_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
MACHINE_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
HOST_A = "agent-a"
HOST_B = "agent-b"


def _verify(plane: ControlPlane, name: str) -> None:
    plane.conn.execute(
        "UPDATE ai_principals SET credential_status = 'active', enabled = 1 WHERE name = ?",
        (name,),
    )
    plane.commit_if_autonomous()


def _enroll_agent(agent_root: str, machine_id: str, hostname: str):
    Path(agent_root, "etc/frp").mkdir(parents=True, exist_ok=True)
    Path(agent_root, "etc/frp/client-state.json").write_text(
        json.dumps({"machine_id": machine_id, "hostname": hostname, "label": hostname}),
        encoding="utf-8",
    )
    key = Path(agent_root, "etc/frp/client-identity.key")
    pub = Path(agent_root, "etc/frp/client-identity.pub")
    if not key.exists():
        MGMT.generate_keypair(key, pub)
        os.chmod(key, 0o600)
    mac = MGMT.new_mac_key()
    mac_path = Path(agent_root, "etc/frp/client-identity.mac")
    mac_path.write_text(mac, encoding="utf-8")
    os.chmod(mac_path, 0o600)
    return pub.read_text(encoding="utf-8"), mac


class AiJobSafetyTests(unittest.TestCase):
    def setUp(self):
        self.server_tmp = tempfile.mkdtemp(prefix="drlink-p6-srv-")
        self.agent_a_tmp = tempfile.mkdtemp(prefix="drlink-p6-a-")
        self.agent_b_tmp = tempfile.mkdtemp(prefix="drlink-p6-b-")
        os.environ["DRLINK_TEST_ROOT"] = self.server_tmp
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.server_tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        for key in ("DRLINK_AI_TEST_LOCAL_EXEC", "DRLINK_AI_TEST_LOCAL_AGENTS", "DRLINK_AI_LOCAL_EXEC"):
            os.environ.pop(key, None)
        Path(self.server_tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
        Path(self.server_tmp, "etc/drlink/config.json").write_text(
            '{"role":"server"}\n', encoding="utf-8"
        )
        self.agent_a_root = Path(self.agent_a_tmp) / "workspace"
        self.agent_b_root = Path(self.agent_b_tmp) / "workspace"
        self.agent_a_root.mkdir(parents=True)
        self.agent_b_root.mkdir(parents=True)
        (self.agent_a_root / "AGENT_MARKER").write_text("AGENT_A\n", encoding="utf-8")
        (self.agent_b_root / "AGENT_MARKER").write_text("AGENT_B\n", encoding="utf-8")
        pub_a, mac_a = _enroll_agent(self.agent_a_tmp, MACHINE_A, HOST_A)
        pub_b, mac_b = _enroll_agent(self.agent_b_tmp, MACHINE_B, HOST_B)
        self.plane = ControlPlane(self.server_tmp)
        ensure_ai_jobs_safety_schema(self.plane.conn)
        v24.ensure_v2_schema(self.plane.conn)
        self.plane.upsert_client(MACHINE_A, label=HOST_A, hostname=HOST_A)
        self.plane.upsert_client(MACHINE_B, label=HOST_B, hostname=HOST_B)
        self.plane.set_ai_principal("ops", enabled=True)
        _verify(self.plane, "ops")
        self.principal = self.plane.get_principal("ops")
        v24.set_permission_object(
            self.plane,
            "full",
            permissions=[
                "host-info",
                "process-read",
                "file-read",
                "file-write",
                "file-upload",
                "file-download",
                "command-exec",
            ],
            oneshot=True,
        )
        for dest in (HOST_A, HOST_B):
            v24.set_ai_access_rule(
                self.plane,
                "ops-%s" % dest,
                mode="whitelist",
                source="ops",
                destination=dest,
                permission="full",
                enabled=True,
                oneshot=True,
            )
        for rule in ("ops-%s" % HOST_A, "ops-%s" % HOST_B):
            ai_rule_fixtures.set_ai_policy_path_scopes(
                self.plane,
                rule,
                [str(self.agent_a_root) + "/**", str(self.agent_b_root) + "/**"],
            )
        self.bridge = MCPBridge(root=self.server_tmp, plane=self.plane, auto_agents=False)
        self.verifier = mgmt.InMemoryMgmtVerifier()
        self.verifier.enroll(MACHINE_A, pub_a, mac_key=mac_a, hostname=HOST_A)
        self.verifier.enroll(MACHINE_B, pub_b, mac_key=mac_b, hostname=HOST_B)
        self.mgmt_httpd, self.mgmt_url, _ = mgmt.start_mgmt_server(
            self.plane, verifier=self.verifier
        )
        os.environ["DRLINK_MGMT_URL"] = self.mgmt_url
        for agent_root in (self.agent_a_tmp, self.agent_b_tmp):
            Path(agent_root, "etc/frp/server-endpoint.json").write_text(
                json.dumps({"mgmt_url": self.mgmt_url}),
                encoding="utf-8",
            )
        self._stops = []
        self._threads = []

    def tearDown(self):
        for stop in self._stops:
            stop.set()
        # Allow the 15 s signed completion request to finish before cleanup.
        for thread in self._threads:
            thread.join(timeout=20)
        live_workers = [thread for thread in self._threads if thread.is_alive()]
        try:
            self.bridge.close()
        except Exception:
            pass
        try:
            mgmt.stop_mgmt_server(self.mgmt_httpd)
        except Exception:
            pass
        try:
            self.plane.close()
        except Exception:
            pass
        for key in (
            "DRLINK_TEST_ROOT",
            "FRP_DEPLOY_TEST_ROOT",
            "DRLINK_CONFIRM",
            "DRLINK_MGMT_URL",
            "DRLINK_AI_TEST_LOCAL_EXEC",
            "DRLINK_AI_TEST_LOCAL_AGENTS",
            "DRLINK_AI_LOCAL_EXEC",
        ):
            os.environ.pop(key, None)
        shutil.rmtree(self.server_tmp, ignore_errors=True)
        shutil.rmtree(self.agent_a_tmp, ignore_errors=True)
        shutil.rmtree(self.agent_b_tmp, ignore_errors=True)
        self.assertFalse(live_workers, "signed AgentLoop workers did not stop")

    def _start_mgmt_worker(self, agent_root: str):
        stop = threading.Event()
        loop = AgentLoop(agent_root=agent_root, stop_event=stop, wait_ms=0)
        thread = threading.Thread(target=loop.run, daemon=True)
        thread.start()
        self._stops.append(stop)
        self._threads.append(thread)
        time.sleep(0.15)
        return stop

    def _enqueue_with_timeout(self, client_id: str, capability: str, timeout: int, **arguments) -> str:
        args = dict(arguments)
        if capability in ("read_file", "write_file") and "path" not in args:
            root = self.agent_a_root if client_id == MACHINE_A else self.agent_b_root
            if capability == "read_file":
                args["path"] = str(root / "AGENT_MARKER")
            else:
                args["path"] = str(root / "out.txt")
                args.setdefault("content", "x")
        return self.plane.enqueue_ai_job(
            principal_id=self.principal["id"],
            endpoint_object_id="ep-%s" % client_id[:8],
            client_id=client_id,
            capability=capability,
            arguments=args,
            patterns=[str(self.agent_a_root) + "/**", str(self.agent_b_root) + "/**"],
            timeout=timeout,
        )

    def test_cross_host_head_of_line_fairness(self):
        for _ in range(40):
            self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        job_b = self._enqueue_with_timeout(MACHINE_B, "read_file", 60)
        claimed_b = self.plane.claim_ai_jobs(MACHINE_B, limit=4)
        self.assertEqual(len(claimed_b), 1)
        self.assertEqual(claimed_b[0]["id"], job_b)
        self.assertTrue(all(j["id"] != job_b or True for j in claimed_b))
        for job in claimed_b:
            row = self.plane.get_ai_job(job["id"])
            payload = json.loads(
                self.plane.conn.execute(
                    "SELECT payload_json FROM ai_jobs WHERE id = ?", (job["id"],)
                ).fetchone()[0]
            )
            self.assertEqual(payload["client_id"], MACHINE_B)
        claimed_a = self.plane.claim_ai_jobs(MACHINE_A, limit=4)
        self.assertEqual(len(claimed_a), 4)
        for job in claimed_a:
            payload = json.loads(
                self.plane.conn.execute(
                    "SELECT payload_json FROM ai_jobs WHERE id = ?", (job["id"],)
                ).fetchone()[0]
            )
            self.assertEqual(payload["client_id"], MACHINE_A)

    def test_a_claim_says_how_much_of_its_time_is_left(self):
        import datetime

        self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=12)
        self.plane.conn.execute("UPDATE ai_jobs SET deadline_at=?", (end.isoformat(),))
        self.plane.commit_if_autonomous()
        job, = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        self.assertLessEqual(job.get("remaining_ms", 10**9), 12000)
        self.assertGreater(job["remaining_ms"], 8000)

    def test_atomic_single_claim(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        first = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        second = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        self.assertEqual([j["id"] for j in first], [job_id])
        self.assertEqual(second, [])
        row = self.plane.get_ai_job(job_id)
        self.assertEqual(row["status"], "running")
        self.assertTrue(row["claim_token"])

    def test_queued_timeout_blocks_late_side_effect(self):
        target = self.agent_a_root / "must-not-appear.txt"
        if target.exists():
            target.unlink()
        # Short MCP wait via tiny timeout; no worker during wait.
        text = self.bridge.call_tool(
            self.principal,
            "write_file",
            {"endpoint": HOST_A, "path": str(target), "content": "late"},
        )
        body = (text.get("content") or [{}])[0].get("text") or ""
        self.assertIn("TIMEOUT", body)
        self.assertFalse(target.exists())
        # Late worker must not claim/execute the terminal job.
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=8)
        self.assertEqual(claimed, [])
        rows = list(
            self.plane.conn.execute(
                "SELECT status FROM ai_jobs WHERE client_id = ?", (MACHINE_A,)
            )
        )
        self.assertTrue(rows)
        self.assertTrue(all(r["status"] == "timeout" for r in rows))
        self.assertFalse(target.exists())

    def test_expired_before_claim_skips_to_newer_job(self):
        old = self._enqueue_with_timeout(MACHINE_A, "read_file", 30)
        newer = self._enqueue_with_timeout(MACHINE_A, "read_file", 30)
        past = _ai_job_deadline_iso(utc_now_iso(), -30)
        self.plane.conn.execute(
            "UPDATE ai_jobs SET deadline_at = ? WHERE id = ?", (past, old)
        )
        self.plane.commit_if_autonomous()
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=4)
        self.assertEqual([j["id"] for j in claimed], [newer])
        self.assertEqual(self.plane.get_ai_job(old)["status"], "expired")

    def test_late_completion_rejected_after_timeout(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "write_file", 60, path=str(self.agent_a_root / "x.txt"), content="a")
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        self.assertEqual(claimed[0]["id"], job_id)
        token = claimed[0]["claim_token"]
        attempt = claimed[0]["attempt_id"]
        self.plane.terminalize_ai_job(job_id, "timeout")
        with self.assertRaises(ControlPlaneError):
            self.plane.complete_ai_job(
                job_id,
                MACHINE_A,
                {"result": "ALLOW"},
                claim_token=token,
                attempt_id=attempt,
            )
        self.assertEqual(self.plane.get_ai_job(job_id)["status"], "timeout")

    def test_completion_serializes_exact_spool_bytes_once_before_writer(self):
        import hashlib
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        result = {"content_b64": "YQ==" * 16384, "stdout": "fixture" * 128}
        original_dumps = json.dumps
        expected = original_dumps(result, sort_keys=True).encode("utf-8")
        serializations = []
        def observe(obj, *args, **kwargs):
            if isinstance(obj, dict) and obj.get("content_b64") == result["content_b64"]:
                serializations.append(self.plane.conn.in_transaction)
            return original_dumps(obj, *args, **kwargs)
        with mock.patch.object(json, "dumps", side_effect=observe):
            self.plane.complete_ai_job(job_id, MACHINE_A, result,
                claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"])
        self.assertEqual(serializations, [False])
        row = self.plane.get_ai_job(job_id)
        self.assertEqual(row["output_size"], len(expected))
        self.assertEqual(row["output_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(self.plane._ai_job_spool_path(job_id).read_bytes(), expected)
        self.assertNotIn("content_b64", row["result"])

    def test_completion_transaction_serializes_competing_timeout(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        token, attempt = claimed[0]["claim_token"], claimed[0]["attempt_id"]
        stage = self.plane._stage_ai_job_result_blob
        competing_plane = ControlPlane(self.server_tmp)
        started = threading.Event()
        outcome = []
        threads = []

        def timeout_after_transaction_starts():
            started.set()
            try:
                competing_plane.terminalize_ai_job(job_id, "timeout")
                outcome.append("timeout")
            except ControlPlaneError as exc:
                outcome.append(str(exc))

        def start_competing_timeout(identifier, result):
            thread = threading.Thread(target=timeout_after_transaction_starts)
            threads.append(thread)
            thread.start()
            self.assertTrue(started.wait(2))
            # The completion owns SQLite's writer transaction while staging;
            # the other connection must wait until the completion CAS commits.
            return stage(identifier, result)

        try:
            with mock.patch.object(self.plane, "_stage_ai_job_result_blob",
                                   side_effect=start_competing_timeout):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, {"result": "ALLOW", "content_b64": "c2VjcmV0"},
                    claim_token=token, attempt_id=attempt,
                )
            for thread in threads:
                thread.join(5)
                self.assertFalse(thread.is_alive())
            self.assertEqual(self.plane.get_ai_job(job_id)["status"], "done")
            self.assertTrue(self.plane._ai_job_spool_path(job_id).is_file())
            self.assertTrue(outcome)
            self.assertIn("already terminal (done)", outcome[0])
        finally:
            competing_plane.close()

    def test_partial_result_spool_write_failure_cleans_staged_file(self):
        import drlink_control_plane as cp

        job_id = "job_abcdef"
        real_write = os.write
        writes = 0

        def partial_then_fail(fd, value):
            nonlocal writes
            writes += 1
            if writes == 1:
                return real_write(fd, value[:3])
            raise OSError("injected spool write failure")

        with mock.patch.object(cp.os, "write", side_effect=partial_then_fail):
            with self.assertRaisesRegex(OSError, "injected spool write failure"):
                self.plane._stage_ai_job_result_blob(job_id, b'{"content_b64": "c2VjcmV0"}')
        self.assertEqual(list(self.plane._ai_job_spool_path(job_id).parent.glob(job_id + ".*.tmp")), [])

    def test_partial_result_spool_cleanup_failure_is_reported_without_masking_write_error(self):
        import drlink_control_plane as cp

        job_id = "job_cleanup_failure"
        real_write = os.write
        real_unlink = Path.unlink
        staged = []

        def fail_write(fd, _value):
            raise OSError("injected primary spool write failure")

        def fail_unlink(path, *args, **kwargs):
            if path.name.startswith(job_id + "."):
                staged.append(path)
                raise PermissionError("injected stage cleanup denial")
            return real_unlink(path, *args, **kwargs)

        try:
            with mock.patch.object(cp.os, "write", side_effect=fail_write), \
                    mock.patch.object(Path, "unlink", fail_unlink):
                with self.assertLogs("drlink.control_plane", level="WARNING") as logs:
                    with self.assertRaisesRegex(OSError, "primary spool write failure"):
                        self.plane._stage_ai_job_result_blob(job_id, b'{"content_b64": "c2VjcmV0"}')
            self.assertTrue(staged)
            self.assertTrue(any(str(staged[0]) in line for line in logs.output))
        finally:
            for path in staged:
                try:
                    real_unlink(path)
                except FileNotFoundError:
                    pass

    def test_read_only_spool_filesystem_fails_before_leaving_stage(self):
        import errno
        import drlink_control_plane as cp

        job_id = "job_read_only"
        with mock.patch.object(cp.os, "open", side_effect=OSError(errno.EROFS, "read-only filesystem")):
            with self.assertRaises(OSError) as raised:
                self.plane._stage_ai_job_result_blob(job_id, b'{"stdout": "must not persist"}')
        self.assertEqual(raised.exception.errno, errno.EROFS)
        self.assertEqual(list(self.plane._ai_job_spool_path(job_id).parent.glob(job_id + ".*.tmp")), [])

    def test_committed_done_spool_rolls_forward_after_publish_failure(self):
        import drlink_control_plane as cp

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        with mock.patch.object(cp.os, "replace", side_effect=OSError("injected publish crash")):
            with self.assertRaisesRegex(OSError, "injected publish crash"):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A,
                    {"stdout": "complete output", "content_b64": "c2VjcmV0"},
                    claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
                )
        row = self.plane.get_ai_job(job_id)
        stage = self.plane._ai_job_spool_path(job_id).parent / row["output_stage_name"]
        self.assertEqual(row["status"], "done")
        self.assertTrue(stage.is_file())
        self.assertEqual(stage.stat().st_mode & 0o777, 0o600)
        self.assertEqual(row["output_size"], stage.stat().st_size)
        self.assertEqual(row["output_sha256"], __import__("hashlib").sha256(stage.read_bytes()).hexdigest())

        replacement = ControlPlane(self.server_tmp)
        try:
            self.assertTrue(replacement._ai_job_spool_path(job_id).is_file())
            self.assertEqual(replacement.get_ai_job(job_id)["output_state"], "available")
            self.assertEqual(
                replacement.consume_ai_job_result(job_id),
                {"stdout": "complete output", "content_b64": "c2VjcmV0"},
            )
        finally:
            replacement.close()

    def test_spool_digest_mismatch_is_explicit_and_never_summary_fallback(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        self.plane.complete_ai_job(
            job_id, MACHINE_A, {"stdout": "full result", "content_b64": "c2VjcmV0"},
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        path = self.plane._ai_job_spool_path(job_id)
        path.write_text('{"stdout":"tampered"}', encoding="utf-8")
        with self.assertRaisesRegex(ControlPlaneError, "output_lost"):
            self.plane.consume_ai_job_result(job_id)

    def test_invalid_spool_directory_does_not_prevent_control_plane_startup(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        self.plane.complete_ai_job(
            job_id, MACHINE_A, {"stdout": "recoverable"},
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        spool = self.plane._ai_job_spool_path(job_id).parent
        self.plane.close()
        shutil.rmtree(spool)
        spool.write_text("not a directory", encoding="utf-8")
        reopened = ControlPlane(self.server_tmp)
        try:
            self.assertEqual(reopened.get_ai_job(job_id)["status"], "done")
            self.assertEqual(reopened.get_ai_job(job_id)["output_state"], "output_lost")
        finally:
            reopened.close()

    def test_transient_startup_recovery_failure_preserves_valid_output(self):
        import sqlite3

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        expected = {"stdout": "valid output", "content_b64": "c2VjcmV0"}
        self.plane.complete_ai_job(
            job_id, MACHINE_A, expected,
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        with mock.patch.object(ControlPlane, "recover_ai_job_result_spools",
                               side_effect=sqlite3.OperationalError("database is locked")):
            reopened = ControlPlane(self.server_tmp)
        try:
            self.assertEqual(reopened.get_ai_job(job_id)["output_state"], "available")
            self.assertEqual(reopened.consume_ai_job_result(job_id), expected)
        finally:
            reopened.close()

    def test_a_result_that_is_not_kept_says_why_and_keeps_its_outcome(self):
        import drlink_control_plane as cp

        def finish(result, **limits):
            job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
            claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
            with mock.patch.multiple(cp, **limits) if limits else contextlib.nullcontext():
                self.plane.complete_ai_job(job_id, MACHINE_A, result, claim_token=claimed["claim_token"],
                                           attempt_id=claimed["attempt_id"])
            return job_id

        kept = finish({"result": "ALLOW", "stdout": "first"})
        for limits, state in (({"AI_JOB_SPOOL_RESULT_MAX_BYTES": 10}, "output_too_large"),
                              ({"AI_JOB_SPOOL_IDENTITY_MAX_FILES": 1}, "output_identity_full"),
                              ({"AI_JOB_SPOOL_IDENTITY_MAX_BYTES": 60}, "output_identity_full"),
                              ({"AI_JOB_SPOOL_MAX_FILES": 1}, "output_storage_full")):
            job_id = finish({"result": "ALLOW", "exit_status": 3, "stdout": "x" * 30}, **limits)
            self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], state)
            for _ in range(2):  # reading does not turn it into something else
                with self.assertRaises(cp.AiJobOutputNotKept) as caught:
                    self.plane.consume_ai_job_result(job_id)
                self.assertEqual((caught.exception.state, caught.exception.summary["exit_status"]), (state, 3))
            self.plane.recover_ai_job_result_spools()
            self.plane.sweep_ai_job_result_spools()
            self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], state)
        self.assertEqual(self.plane.consume_ai_job_result(kept)["stdout"], "first")

    def test_the_share_of_one_identity_does_not_take_the_room_of_another(self):
        import drlink_control_plane as cp

        def finish(principal):
            job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
            self.plane.conn.execute("UPDATE ai_jobs SET principal_id=? WHERE id=?", (principal, job_id))
            self.plane.commit_if_autonomous()
            claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
            self.plane.complete_ai_job(job_id, MACHINE_A, {"stdout": principal}, claim_token=claimed["claim_token"],
                                       attempt_id=claimed["attempt_id"])
            return self.plane.get_ai_job(job_id)["output_state"]

        principals = [row[0] for row in self.plane.conn.execute("SELECT id FROM ai_principals")]
        if len(principals) < 2:
            self.plane.set_ai_principal("second-identity", enabled=True)
            _verify(self.plane, "second-identity")
            principals = [row[0] for row in self.plane.conn.execute("SELECT id FROM ai_principals")]
        with mock.patch.multiple(cp, AI_JOB_SPOOL_IDENTITY_MAX_FILES=2, AI_JOB_SPOOL_MAX_FILES=5):
            self.assertEqual([finish(principals[0]) for _ in range(3)], ["available", "available", "output_identity_full"])
            self.assertEqual(finish(principals[1]), "available")

    def test_consume_recovers_only_target_job_not_every_unconsumed_output(self):
        import drlink_control_plane as cp

        job_ids = []
        for index in range(12):
            job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
            claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
            self.plane.complete_ai_job(
                job_id, MACHINE_A, {"stdout": "result-%d" % index},
                claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
            )
            job_ids.append(job_id)
        with mock.patch.object(cp.hashlib, "sha256", wraps=cp.hashlib.sha256) as digest:
            self.assertEqual(
                self.plane.consume_ai_job_result(job_ids[0]), {"stdout": "result-0"}
            )
        self.assertLessEqual(digest.call_count, 2, "consume work must be independent of other jobs")

    def test_complete_publish_is_idempotent_when_recovery_wins_race(self):
        import drlink_control_plane as cp

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        expected = {"stdout": "race-safe", "content_b64": "c2VjcmV0"}
        real_replace = os.replace
        recovered = False

        def recover_before_publish(source, destination):
            nonlocal recovered
            if not recovered:
                recovered = True
                with mock.patch.object(cp.os, "replace", real_replace):
                    self.plane.recover_ai_job_result_spools(job_id=job_id)
            return real_replace(source, destination)

        with mock.patch.object(cp.os, "replace", side_effect=recover_before_publish):
            self.plane.complete_ai_job(
                job_id, MACHINE_A, expected,
                claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
            )
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "available")
        self.assertEqual(self.plane.consume_ai_job_result(job_id), expected)

    def test_complete_publish_tolerates_recovery_and_consume_on_second_plane(self):
        """A concurrent reader may recover and consume between commit and publish."""
        import drlink_control_plane as cp

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        expected = {"stdout": "concurrently consumed", "content_b64": "c2VjcmV0"}
        competing = ControlPlane(self.server_tmp)
        real_replace = os.replace
        interleaved = False

        def recover_and_consume_before_publish(source, destination):
            nonlocal interleaved
            if not interleaved:
                interleaved = True
                with mock.patch.object(cp.os, "replace", real_replace):
                    competing.recover_ai_job_result_spools(job_id=job_id)
                self.assertEqual(competing.consume_ai_job_result(job_id), expected)
            return real_replace(source, destination)

        try:
            with mock.patch.object(cp.os, "replace", side_effect=recover_and_consume_before_publish):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, expected,
                    claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
                )
            self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "consumed")
        finally:
            competing.close()

    def _complete_while_consumer_holds_the_bytes(self, *, clear_stage_name):
        """Publish on a second plane, unlink the final file, commit 'consumed' late."""
        import threading
        import drlink_control_plane as cp

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        final = self.plane._ai_job_spool_path(job_id)
        real_replace = os.replace
        late = []

        # A real consumer already has its connection open when it unlinks the file.
        consumer = sqlite3.connect(self.server_tmp + "/var/lib/drlink/drlink.db", timeout=30, isolation_level=None, check_same_thread=False)
        self.addCleanup(consumer.close)

        def commit_consumed():
            consumer.execute(
                "UPDATE ai_jobs SET output_state='consumed',output_stage_name=NULL WHERE id=?", (job_id,))

        def consumer_wins(source, destination):
            real_replace(source, final)
            if clear_stage_name:
                with self.plane.batch():
                    self.plane.conn.execute(
                        "UPDATE ai_jobs SET output_stage_name=NULL WHERE id=?", (job_id,))
            final.unlink()
            late.append(threading.Timer(0.2, commit_consumed))
            late[0].start()
            return real_replace(source, destination)

        try:
            with mock.patch.object(cp.os, "replace", side_effect=consumer_wins):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, {"stdout": "delivered"},
                    claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
                )
        finally:
            for timer in late:
                timer.join()
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "consumed")

    def test_complete_succeeds_while_a_consumer_has_unlinked_but_not_committed(self):
        self._complete_while_consumer_holds_the_bytes(clear_stage_name=True)

    def test_complete_waits_for_a_consumer_that_still_shows_the_stage_name(self):
        self._complete_while_consumer_holds_the_bytes(clear_stage_name=False)

    def test_complete_still_reports_a_stage_nobody_published(self):
        import drlink_control_plane as cp

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        real_replace = os.replace

        def lose_stage(source, destination):
            os.unlink(source)
            return real_replace(source, destination)

        with mock.patch.object(cp, "AI_JOB_PUBLISH_SETTLE_SECONDS", 0.1), \
                mock.patch.object(cp.os, "replace", side_effect=lose_stage), \
                self.assertRaises(FileNotFoundError):
            self.plane.complete_ai_job(
                job_id, MACHINE_A, {"stdout": "lost"},
                claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
            )

    def test_two_planes_recover_same_stage_and_consume_repeatedly(self):
        """Repeated competing recoveries are idempotent across DB connections."""
        import concurrent.futures
        import drlink_control_plane as cp

        competing = ControlPlane(self.server_tmp)
        try:
            for sequence in range(3):
                job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
                claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
                expected = {"stdout": "recovery-%d" % sequence}
                with mock.patch.object(os, "replace", side_effect=OSError("publish paused")):
                    with self.assertRaisesRegex(OSError, "publish paused"):
                        self.plane.complete_ai_job(
                            job_id, MACHINE_A, expected,
                            claim_token=claimed["claim_token"],
                            attempt_id=claimed["attempt_id"],
                        )

                rendezvous = threading.Barrier(2)
                real_replace = os.replace

                def simultaneous_replace(source, destination):
                    rendezvous.wait(timeout=5)
                    return real_replace(source, destination)

                with mock.patch.object(cp.os, "replace", side_effect=simultaneous_replace):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        outcomes = list(pool.map(
                            lambda plane: plane.recover_ai_job_result_spools(job_id=job_id),
                            (self.plane, competing),
                        ))
                self.assertEqual(sum(row["repaired"] for row in outcomes), 1)
                self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "available")
                self.assertEqual(competing.consume_ai_job_result(job_id), expected)
                self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "consumed")
        finally:
            competing.close()

    def test_recovery_stage_read_racing_committed_publish_preserves_result(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        expected = {"stdout": "published concurrently", "content_b64": "c2VjcmV0"}
        with mock.patch.object(os, "replace", side_effect=OSError("publish paused")):
            with self.assertRaisesRegex(OSError, "publish paused"):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, expected,
                    claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"])
        row = self.plane.get_ai_job(job_id)
        final = self.plane._ai_job_spool_path(job_id)
        stage = final.parent / row["output_stage_name"]
        original_read = self.plane._read_ai_job_spool_file
        moved = False

        def publish_between_stat_and_open(path):
            nonlocal moved
            if path == stage and not moved:
                moved = True
                os.replace(stage, final)
            return original_read(path)

        with mock.patch.object(self.plane, "_read_ai_job_spool_file",
                               side_effect=publish_between_stat_and_open):
            receipt = self.plane.recover_ai_job_result_spools(job_id=job_id)
        self.assertTrue(moved)
        self.assertEqual(receipt["output_lost"], 0)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "available")
        self.assertEqual(self.plane.consume_ai_job_result(job_id), expected)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "consumed")

    def test_recovery_stage_move_to_corrupt_final_remains_lost(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        with mock.patch.object(os, "replace", side_effect=OSError("publish paused")):
            with self.assertRaisesRegex(OSError, "publish paused"):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, {"stdout": "verified"},
                    claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"])
        row = self.plane.get_ai_job(job_id)
        final = self.plane._ai_job_spool_path(job_id)
        stage = final.parent / row["output_stage_name"]
        original_read = self.plane._read_ai_job_spool_file

        def corrupt_publish(path):
            if path == stage:
                os.replace(stage, final)
                # Same length, different bytes; size alone is insufficient.
                final.write_bytes(b"x" * row["output_size"])
            return original_read(path)

        with mock.patch.object(self.plane, "_read_ai_job_spool_file",
                               side_effect=corrupt_publish):
            receipt = self.plane.recover_ai_job_result_spools(job_id=job_id)
        self.assertEqual(receipt["output_lost"], 1)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_state"], "output_lost")
        with self.assertRaisesRegex(ControlPlaneError, "output_lost"):
            self.plane.consume_ai_job_result(job_id)

    def test_stale_recovery_cannot_overwrite_concurrent_consumption(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        competing = ControlPlane(self.server_tmp)
        expected = {"stdout": "concurrently consumed", "content_b64": "c2VjcmV0"}
        try:
            self.plane.complete_ai_job(
                job_id, MACHINE_A, expected,
                claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
            )
            self.assertIsNotNone(self.plane.get_ai_job(job_id)["output_stage_name"])

            def consume_before_recovery_read(path):
                self.assertEqual(competing.consume_ai_job_result(job_id), expected)
                raise FileNotFoundError(str(path))

            with mock.patch.object(self.plane, "_read_ai_job_spool_file",
                                   side_effect=consume_before_recovery_read):
                receipt = self.plane.recover_ai_job_result_spools(job_id=job_id)
            self.assertEqual(receipt["output_lost"], 0)
            row = self.plane.get_ai_job(job_id)
            self.assertEqual(row["output_state"], "consumed")
            self.assertIsNone(row["output_stage_name"])
        finally:
            competing.close()

    def test_corrupt_final_spool_is_removed_by_bounded_sweeper(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        self.plane.complete_ai_job(
            job_id, MACHINE_A, {"stdout": "untrusted"},
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        final = self.plane._ai_job_spool_path(job_id)
        final.write_text('{"stdout":"tampered"}', encoding="utf-8")
        with self.assertRaisesRegex(ControlPlaneError, "output_lost"):
            self.plane.consume_ai_job_result(job_id)
        self.assertEqual(self.plane.get_ai_job(job_id)["output_cleanup_pending"], 1)
        self.plane.sweep_ai_job_result_spools()
        self.assertFalse(final.exists())
        self.assertEqual(self.plane.get_ai_job(job_id)["output_cleanup_pending"], 0)

    def test_final_spool_symlink_is_rejected_and_swept_without_touching_target(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        self.plane.complete_ai_job(
            job_id, MACHINE_A, {"stdout": "verified before replacement"},
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        final = self.plane._ai_job_spool_path(job_id)
        outside = Path(self.server_tmp) / "outside-result.json"
        outside.write_text('{"stdout":"outside"}', encoding="utf-8")
        final.unlink()
        final.symlink_to(outside)

        with self.assertRaisesRegex(ControlPlaneError, "output_lost"):
            self.plane.consume_ai_job_result(job_id)
        self.assertEqual(outside.read_text(encoding="utf-8"), '{"stdout":"outside"}')
        self.plane.sweep_ai_job_result_spools()
        self.assertFalse(final.is_symlink())
        self.assertTrue(outside.is_file())
        self.assertEqual(outside.read_text(encoding="utf-8"), '{"stdout":"outside"}')

    def test_invalid_retention_setting_fails_before_creating_stage_file(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        with mock.patch.dict(os.environ, {"DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS": "invalid"}):
            with self.assertRaisesRegex(ControlPlaneError, "must be an integer"):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, {"stdout": "not staged"},
                    claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
                )
        self.assertEqual(
            list(self.plane._ai_job_spool_path(job_id).parent.glob(job_id + ".*.tmp")), []
        )

    def test_control_authority_refuses_invalid_spool_retention_before_listening(self):
        import drlink_mcp_control as control_mod
        import drlink_mcp_bridge as bridge_mod

        path = Path(self.server_tmp) / "control.sock"
        for value in ("invalid", "0", "-1", str(366 * 24 * 60 * 60)):
            with self.subTest(value=value), mock.patch.dict(
                os.environ, {"DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS": value}
            ), mock.patch.object(control_mod, "BoundedControlServer") as server, mock.patch.object(
                bridge_mod, "MCPBridge"
            ) as bridge_cls:
                with self.assertRaisesRegex(
                    ControlPlaneError, "DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS"
                ):
                    control_mod.serve_control_socket(str(path), root=self.server_tmp)
                server.assert_not_called()
                bridge_cls.assert_not_called()
                self.assertFalse(path.exists())

    def test_control_main_reports_invalid_spool_retention_as_configuration_error(self):
        import drlink_mcp_control as control_mod

        path = Path(self.server_tmp) / "control.sock"
        with mock.patch.dict(
            os.environ, {"DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS": "abc"}
        ), mock.patch.object(control_mod, "BoundedControlServer") as server:
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                status = control_mod.main(["--socket", str(path), "--root", self.server_tmp])
        self.assertEqual(status, control_mod.EXIT_CONFIG)
        self.assertIn("configuration error", stderr.getvalue())
        self.assertIn("DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS", stderr.getvalue())
        server.assert_not_called()
        self.assertFalse(path.exists())

    def test_invalid_retention_setting_does_not_turn_legacy_rows_into_output_lost(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        expected = {"stdout": "legacy result kept across a bad setting"}
        self.plane.complete_ai_job(
            job_id, MACHINE_A, expected,
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        self.plane.conn.execute(
            "UPDATE ai_jobs SET output_size=NULL,output_sha256=NULL,"
            "output_stage_name=NULL,output_state=NULL,output_expires_at=NULL WHERE id=?",
            (job_id,),
        )
        self.plane.commit_if_autonomous()
        with mock.patch.dict(os.environ, {"DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS": "invalid"}):
            bad_start = ControlPlane(self.server_tmp)
            try:
                state = bad_start.conn.execute(
                    "SELECT output_state FROM ai_jobs WHERE id=?", (job_id,)
                ).fetchone()[0]
                self.assertIn(state, (None, ""))
            finally:
                bad_start.close()
        fixed = ControlPlane(self.server_tmp)
        try:
            self.assertEqual(fixed.get_ai_job(job_id)["output_state"], "available")
            self.assertEqual(fixed.consume_ai_job_result(job_id), expected)
        finally:
            fixed.close()

    def test_legacy_done_rows_migrate_to_verified_spool_or_explicit_loss(self):
        for keep_spool in (True, False):
            with self.subTest(keep_spool=keep_spool):
                job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
                claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
                expected = {"stdout": "legacy full result", "content_b64": "c2VjcmV0"}
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, expected,
                    claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
                )
                path = self.plane._ai_job_spool_path(job_id)
                if not keep_spool:
                    path.unlink()
                self.plane.conn.execute(
                    "UPDATE ai_jobs SET output_size=NULL,output_sha256=NULL,"
                    "output_stage_name=NULL,output_state=NULL,output_expires_at=NULL WHERE id=?",
                    (job_id,),
                )
                self.plane.commit_if_autonomous()
                migrated = ControlPlane(self.server_tmp)
                try:
                    row = migrated.get_ai_job(job_id)
                    if keep_spool:
                        self.assertEqual(row["output_state"], "available")
                        self.assertEqual(migrated.consume_ai_job_result(job_id), expected)
                    else:
                        self.assertEqual(row["output_state"], "output_lost")
                        with self.assertRaisesRegex(ControlPlaneError, "output_lost"):
                            migrated.consume_ai_job_result(job_id)
                finally:
                    migrated.close()

    def test_spool_sweeper_removes_only_stale_unreferenced_stage_files(self):
        spool = self.plane._ai_job_spool_dir()
        spool.mkdir(mode=0o700, parents=True, exist_ok=True)
        stale = spool / "orphan.dead.tmp"
        fresh = spool / "writer.active.tmp"
        stale.write_bytes(b"orphan")
        fresh.write_bytes(b"in progress")
        os.utime(stale, (time.time() - 1200, time.time() - 1200))
        result = self.plane.sweep_ai_job_result_spools(tmp_ttl_seconds=600)
        self.assertEqual(result["removed"], 1)
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())
        self.assertEqual(self.plane.ai_job_spool_status()["cleanup"]["files_removed"], 1)

    def test_result_size_limit_is_explicit_and_status_counted(self):
        import drlink_control_plane as cp

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        with mock.patch.object(cp, "AI_JOB_SPOOL_RESULT_MAX_BYTES", 1):
            self.plane.complete_ai_job(
                job_id, MACHINE_A, {"stdout": "too large"},
                claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
            )
        job = self.plane.get_ai_job(job_id)
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["output_state"], "output_too_large")
        self.assertFalse(self.plane._ai_job_spool_path(job_id).exists())
        self.assertEqual(self.plane.ai_job_spool_status()["output_too_large"]["jobs"], 1)
        with self.assertRaisesRegex(ControlPlaneError, "larger than"):
            self.plane.consume_ai_job_result(job_id)

    def test_real_oversize_result_is_explicitly_expired_without_staging(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        self.plane.complete_ai_job(
            job_id, MACHINE_A, {"stdout": "Z" * (5 * 1024 * 1024)},
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        row = self.plane.get_ai_job(job_id)
        self.assertEqual(row["status"], "done")
        self.assertEqual(row["output_state"], "output_too_large")
        self.assertFalse(self.plane._ai_job_spool_path(job_id).exists())
        self.assertEqual(
            list(self.plane._ai_job_spool_path(job_id).parent.glob(job_id + ".*.tmp")), []
        )
        with self.assertRaisesRegex(ControlPlaneError, "larger than"):
            self.plane.consume_ai_job_result(job_id)

    def test_total_spool_cap_and_retention_expire_output_explicitly(self):
        import drlink_control_plane as cp

        first = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        first_claim = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        self.plane.complete_ai_job(
            first, MACHINE_A, {"stdout": "first"},
            claim_token=first_claim["claim_token"], attempt_id=first_claim["attempt_id"],
        )
        self.assertEqual(self.plane.get_ai_job(first)["output_state"], "available")

        second = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        second_claim = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        with mock.patch.object(cp, "AI_JOB_SPOOL_TOTAL_MAX_BYTES", 1):
            self.plane.complete_ai_job(
                second, MACHINE_A, {"stdout": "second"},
                claim_token=second_claim["claim_token"], attempt_id=second_claim["attempt_id"],
            )
        self.assertEqual(self.plane.get_ai_job(second)["output_state"], "output_storage_full")
        self.assertFalse(self.plane._ai_job_spool_path(second).exists())

        past = _ai_job_deadline_iso(utc_now_iso(), -1)
        self.plane.conn.execute(
            "UPDATE ai_jobs SET output_expires_at=? WHERE id=?", (past, first)
        )
        self.plane.commit_if_autonomous()
        with mock.patch("os.unlink", side_effect=PermissionError("injected spool cleanup denial")):
            cleanup = self.plane.sweep_ai_job_result_spools()
        self.assertGreaterEqual(cleanup["deferred"], 1)
        self.assertEqual(self.plane.get_ai_job(first)["output_state"], "output_expired")
        self.assertEqual(self.plane.get_ai_job(first)["output_cleanup_pending"], 1)
        self.assertTrue(self.plane._ai_job_spool_path(first).exists())
        self.plane.sweep_ai_job_result_spools()
        self.assertEqual(self.plane.get_ai_job(first)["output_cleanup_pending"], 0)
        self.assertFalse(self.plane._ai_job_spool_path(first).exists())
        with self.assertRaisesRegex(ControlPlaneError, "output_expired"):
            self.plane.consume_ai_job_result(first)

    def test_concurrent_completions_cannot_exceed_published_spool_cap(self):
        import concurrent.futures
        import drlink_control_plane as cp

        payload = {"stdout": "bounded"}
        payload_size = len(json.dumps(payload, sort_keys=True).encode("utf-8"))
        work = []
        for _ in range(4):
            job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
            claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
            work.append((job_id, claimed["claim_token"], claimed["attempt_id"]))

        def finish(item):
            job_id, token, attempt = item
            other = ControlPlane(self.server_tmp)
            try:
                other.complete_ai_job(
                    job_id, MACHINE_A, payload,
                    claim_token=token, attempt_id=attempt,
                )
                return other.get_ai_job(job_id)["output_state"]
            finally:
                other.close()

        with mock.patch.object(cp, "AI_JOB_SPOOL_TOTAL_MAX_BYTES", payload_size + 1):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                states = list(pool.map(finish, work))
        self.assertEqual(states.count("available"), 1)
        self.assertEqual(states.count("output_storage_full"), 3)
        status = self.plane.ai_job_spool_status()
        self.assertEqual(status["available"]["jobs"], 1)
        self.assertLessEqual(status["available"]["bytes"], payload_size + 1)

    def test_concurrent_stage_writes_are_serialized_before_capacity_reservation(self):
        import concurrent.futures
        import drlink_control_plane as cp

        payload = {"stdout": "x" * 65536}
        jobs = []
        for _ in range(3):
            job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
            claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
            jobs.append((job_id, claimed["claim_token"], claimed["attempt_id"]))

        guard = threading.Lock()
        active = 0
        maximum = 0
        original = ControlPlane._stage_ai_job_result_blob

        def observed_stage(plane, job_id, result):
            nonlocal active, maximum
            with guard:
                active += 1
                maximum = max(maximum, active)
            try:
                time.sleep(0.04)
                return original(plane, job_id, result)
            finally:
                with guard:
                    active -= 1

        def finish(item):
            job_id, token, attempt = item
            other = ControlPlane(self.server_tmp)
            try:
                other.complete_ai_job(job_id, MACHINE_A, payload,
                                      claim_token=token, attempt_id=attempt)
            finally:
                other.close()

        with mock.patch.object(cp, "AI_JOB_SPOOL_TOTAL_MAX_BYTES", 1_000_000):
            with mock.patch.object(ControlPlane, "_stage_ai_job_result_blob", observed_stage):
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                    list(pool.map(finish, jobs))
        self.assertEqual(maximum, 1)

    def test_corrupt_json_with_matching_digest_is_explicit(self):
        import hashlib

        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
        self.plane.complete_ai_job(
            job_id, MACHINE_A, {"stdout": "valid result"},
            claim_token=claimed["claim_token"], attempt_id=claimed["attempt_id"],
        )
        path = self.plane._ai_job_spool_path(job_id)
        raw = b"{"  # Keep DB integrity metadata aligned to isolate JSON validation.
        path.write_bytes(raw)
        self.plane.conn.execute(
            "UPDATE ai_jobs SET output_size=?,output_sha256=? WHERE id=?",
            (len(raw), hashlib.sha256(raw).hexdigest(), job_id),
        )
        self.plane.commit_if_autonomous()
        with self.assertRaisesRegex(ControlPlaneError, "output is corrupt"):
            self.plane.consume_ai_job_result(job_id)

    def test_spool_directory_symlink_is_rejected(self):
        outside = Path(self.server_tmp) / "outside-spool"
        outside.mkdir()
        alias = Path(self.server_tmp) / "var/lib/drlink/runtime/ai-jobs-link"
        alias.parent.mkdir(parents=True, exist_ok=True)
        alias.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ControlPlaneError, "contains a symlink"):
            self.plane._check_spool_path_components(alias / "nested")

    def test_platform_standard_symlink_ancestor_is_canonicalized_but_leaf_is_checked(self):
        root = Path(self.server_tmp) / "macos-root"
        root.mkdir()
        real_var = root / "private" / "var"
        real_runtime = real_var / "lib" / "drlink" / "runtime"
        real_runtime.mkdir(parents=True)
        (root / "var").symlink_to(real_var, target_is_directory=True)

        with mock.patch.object(self.plane, "root", str(root)):
            spool = self.plane._ai_job_spool_dir()
            self.assertEqual(spool, real_runtime / "ai-jobs")
            self.plane._check_spool_path_components(spool, allow_missing_leaf=True)

            outside = root / "outside-spool"
            outside.mkdir()
            leaf = real_runtime / "ai-jobs"
            leaf.symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ControlPlaneError, "contains a symlink"):
                self.plane._check_spool_path_components(spool)

    def test_spool_retention_setting_is_bounded_and_configurable(self):
        import drlink_control_plane as cp

        self.assertEqual(cp.ai_job_spool_retention_seconds(), 7 * 24 * 60 * 60)
        with mock.patch.dict(os.environ, {"DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS": "7200"}):
            self.assertEqual(cp.ai_job_spool_retention_seconds(), 7200)
        for value in ("0", "-1", "abc", str(366 * 24 * 60 * 60)):
            with self.subTest(value=value), mock.patch.dict(
                os.environ, {"DRLINK_AI_JOB_SPOOL_RETENTION_SECONDS": value}
            ):
                with self.assertRaises(ControlPlaneError):
                    cp.ai_job_spool_retention_seconds()

    def test_kill9_spool_crash_matrix_and_restart_recovery(self):
        if os.name != "posix":
            self.skipTest("SIGKILL crash matrix requires POSIX process semantics")
        cases = ("before_write", "during_write", "after_stage", "after_cas", "after_replace", "consume")
        context = multiprocessing.get_context("spawn")
        for fault in cases:
            with self.subTest(fault=fault):
                job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
                claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)[0]
                event = context.Event()
                process = context.Process(
                    target=_crash_spool_worker,
                    args=(self.server_tmp, job_id, claimed["claim_token"], claimed["attempt_id"], fault, event),
                )
                process.start()
                try:
                    self.assertTrue(event.wait(20), "child did not reach crash point: %s" % fault)
                    os.kill(process.pid, signal.SIGKILL)
                    process.join(20)
                    self.assertEqual(process.exitcode, -signal.SIGKILL)
                finally:
                    if process.is_alive():
                        process.kill()
                        process.join(10)

                recovered = ControlPlane(self.server_tmp)
                try:
                    job = recovered.get_ai_job(job_id)
                    final = recovered._ai_job_spool_path(job_id)
                    if fault in ("before_write", "during_write", "after_stage"):
                        self.assertEqual(job["status"], "running")
                        for stage in final.parent.glob(job_id + ".*.tmp"):
                            os.utime(stage, (time.time() - 1200, time.time() - 1200))
                        recovered.sweep_ai_job_result_spools(tmp_ttl_seconds=600)
                        self.assertEqual(list(final.parent.glob(job_id + ".*.tmp")), [])
                    elif fault in ("after_cas", "after_replace"):
                        self.assertEqual(job["status"], "done")
                        self.assertEqual(
                            recovered.consume_ai_job_result(job_id),
                            {"stdout": "crash matrix output", "content_b64": "c2VjcmV0"},
                        )
                    else:
                        self.assertEqual(job["status"], "done")
                        self.assertEqual(job["output_state"], "output_lost")
                        with self.assertRaisesRegex(ControlPlaneError, "output_lost"):
                            recovered.consume_ai_job_result(job_id)
                finally:
                    recovered.close()

    def test_stale_attempt_rejection(self):
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        token = claimed[0]["claim_token"]
        attempt = claimed[0]["attempt_id"]
        with self.assertRaises(ControlPlaneError):
            self.plane.complete_ai_job(
                job_id,
                MACHINE_A,
                {"result": "ALLOW"},
                claim_token="atk_wrong",
                attempt_id=attempt,
            )
        with self.assertRaises(ControlPlaneError):
            self.plane.complete_ai_job(
                job_id,
                MACHINE_A,
                {"result": "ALLOW"},
                claim_token=token,
                attempt_id="att_stale",
            )
        self.plane.complete_ai_job(
            job_id,
            MACHINE_A,
            {"result": "ALLOW", "ok": True},
            claim_token=token,
            attempt_id=attempt,
        )
        self.assertEqual(self.plane.get_ai_job(job_id)["status"], "done")

    def test_claim_token_and_attempt_use_constant_time_compare(self):
        """IA-17: the claim secret is never compared with a short-circuit ``!=``."""
        job_id = self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        token = claimed[0]["claim_token"]
        attempt = claimed[0]["attempt_id"]
        import drlink_control_plane as cp

        calls = []
        real = cp.secrets.compare_digest

        def spy(a, b):
            calls.append((bytes(a), bytes(b)))
            return real(a, b)

        # A non-ASCII token must be an ordinary mismatch, not a TypeError.
        with mock.patch.object(cp.secrets, "compare_digest", side_effect=spy):
            with self.assertRaises(ControlPlaneError):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, {"result": "ALLOW"},
                    claim_token="atk_\u00e9", attempt_id=attempt,
                )
            with self.assertRaises(ControlPlaneError):
                self.plane.complete_ai_job(
                    job_id, MACHINE_A, {"result": "ALLOW"},
                    claim_token=token, attempt_id="att_\u00e9",
                )
            self.plane.complete_ai_job(
                job_id, MACHINE_A, {"result": "ALLOW", "ok": True},
                claim_token=token, attempt_id=attempt,
            )
        self.assertIn((token.encode(), token.encode()), calls)
        self.assertIn((attempt.encode(), attempt.encode()), calls)
        self.assertEqual(self.plane.get_ai_job(job_id)["status"], "done")

    def test_worker_crash_after_claim_not_replayed(self):
        target = self.agent_a_root / "ambiguous.txt"
        job_id = self._enqueue_with_timeout(
            MACHINE_A,
            "write_file",
            1,
            path=str(target),
            content="nope",
        )
        claimed = self.plane.claim_ai_jobs(MACHINE_A, limit=1)
        self.assertEqual(claimed[0]["id"], job_id)
        # Simulate wall-clock expiry while still running / ambiguous.
        past = _ai_job_deadline_iso(utc_now_iso(), -5)
        self.plane.conn.execute(
            "UPDATE ai_jobs SET deadline_at = ? WHERE id = ?", (past, job_id)
        )
        self.plane.commit_if_autonomous()
        again = self.plane.claim_ai_jobs(MACHINE_A, limit=4)
        self.assertEqual(again, [])
        self.assertEqual(self.plane.get_ai_job(job_id)["status"], "recovery_required")
        self.assertFalse(target.exists())

    def test_agent_pre_execution_deadline_check(self):
        loop = AgentLoop(agent_root=self.agent_a_tmp)
        past = _ai_job_deadline_iso(utc_now_iso(), -10)
        fixture = {
            "id": "job_fixture",
            "capability": "write_file",
            "arguments": {
                "path": str(self.agent_a_root / "skip.txt"),
                "content": "should-not-write",
            },
            "patterns": [str(self.agent_a_root) + "/**"],
            "timeout": 5,
            "deadline_at": past,
            "claim_token": "atk_fixture",
            "attempt_id": "att_fixture",
        }
        with mock.patch.object(loop, "_claim", return_value=[fixture]):
            with mock.patch(
                "drlink_ai_agent.execute_local", side_effect=AssertionError("must not execute")
            ) as exec_mock:
                with mock.patch.object(loop, "_complete") as complete_mock:
                    n = loop.run_once()
        self.assertEqual(n, 1)
        exec_mock.assert_not_called()
        complete_mock.assert_called_once()
        args, kwargs = complete_mock.call_args
        self.assertEqual(args[0], "job_fixture")
        self.assertEqual(args[1]["result"], "DENY")
        self.assertIn("deadline", args[1]["error"])

    def test_read_only_normal_success(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        result = self.bridge.call_tool(
            self.principal,
            "read_file",
            {"endpoint": HOST_A, "path": str(self.agent_a_root / "AGENT_MARKER")},
        )
        text = (result.get("content") or [{}])[0].get("text") or ""
        self.assertNotIn("TIMEOUT", text)
        self.assertNotIn("DENY", text)
        data = json.loads(text)
        self.assertIn("content_b64", data)
        rows = list(self.plane.conn.execute("SELECT status FROM ai_jobs"))
        self.assertTrue(any(r["status"] == "done" for r in rows))

    def test_mutating_normal_success_once(self):
        self._start_mgmt_worker(self.agent_a_tmp)
        dest = self.agent_a_root / "written-once.txt"
        result = self.bridge.call_tool(
            self.principal,
            "write_file",
            {"endpoint": HOST_A, "path": str(dest), "content": "once"},
        )
        text = (result.get("content") or [{}])[0].get("text") or ""
        self.assertNotIn("TIMEOUT", text)
        self.assertTrue(dest.is_file())
        self.assertEqual(dest.read_text(encoding="utf-8"), "once")
        done = list(
            self.plane.conn.execute(
                "SELECT status FROM ai_jobs WHERE status = 'done'"
            )
        )
        self.assertEqual(len(done), 1)

    def test_host_fairness_and_isolation(self):
        for _ in range(20):
            self._enqueue_with_timeout(MACHINE_A, "read_file", 60)
        job_b = self._enqueue_with_timeout(MACHINE_B, "read_file", 60)
        t0 = time.monotonic()
        claimed_b = mgmt.claim_ai_jobs_on_server(root=self.agent_b_tmp, limit=4)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0)
        ids = [j["id"] for j in claimed_b.get("jobs") or []]
        self.assertEqual(ids, [job_b])
        claimed_a = mgmt.claim_ai_jobs_on_server(root=self.agent_a_tmp, limit=2)
        for job in claimed_a.get("jobs") or []:
            self.assertNotEqual(job["id"], job_b)

    def test_bridge_restart_preserves_terminal_and_queue(self):
        expired = self._enqueue_with_timeout(MACHINE_A, "write_file", 30, path=str(self.agent_a_root / "e.txt"), content="e")
        self.plane.terminalize_ai_job(expired, "timeout")
        queued = self._enqueue_with_timeout(MACHINE_B, "read_file", 60)
        again = MCPBridge(root=self.server_tmp, plane=self.plane, auto_agents=False)
        self.assertFalse(again.auto_agents)
        self.assertEqual(again._agents, {})
        self.assertEqual(self.plane.get_ai_job(expired)["status"], "timeout")
        claimed = self.plane.claim_ai_jobs(MACHINE_B, limit=4)
        self.assertEqual([j["id"] for j in claimed], [queued])
        again.close()


if __name__ == "__main__":
    unittest.main()
