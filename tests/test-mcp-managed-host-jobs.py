#!/usr/bin/env python3
"""MHJ Control Plane / Bridge integration for Managed Host long jobs (issue #302).

The Agent-side supervisor is covered by test-v24-managed-host-long-jobs.py. These
tests drive the real MCP Bridge + Control DB + the real Agent dispatch
(`drlink_ai_agent.execute_local`) through the job_start/job_poll/job_input/job_stop
tools and prove the server-owned parts of the contract:

- owner, host and the job key are assigned by the server, never taken from the model;
- every operation re-runs AI Access authorization (grant revoked -> DENY + stop);
- jobs are bound to the principal and the Managed Host that started them;
- an Agent without the job API is reported as unsupported and never runs the command;
- the command is carried only as `job_command`, never as `command`/`operand`.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from mcp_dispatch_fixture import HOST, MACHINE, DispatchFixture, rpc_call

import drlink_ai_agent as agent  # noqa: E402
import drlink_agent_jobs as job_runtime  # noqa: E402
import drlink_v24 as v24  # noqa: E402
from drlink_agent_jobs import JobSupervisor  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
import product_fixtures  # noqa: E402,F401
from drlink_mcp_bridge import MCPBridge, TOOL_DEFS  # noqa: E402

JOB_TOOLS = ("job_start", "job_poll", "job_input", "job_stop")


class _JobFixture(DispatchFixture):
    """Fixture whose fake Agent runs the real execute_local with a real supervisor."""

    def setUp(self):
        self.jobs_root = tempfile.mkdtemp(prefix="drlink-mhj-agent-")
        self.supervisor = JobSupervisor(self.jobs_root, max_concurrent=4, monitor_interval=0.05)
        self._sup_patch = mock.patch.object(agent, "default_supervisor", lambda: self.supervisor)
        self._sup_patch.start()
        super().setUp()
        self.plane.set_ai_principal("other", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'active', enabled = 1 WHERE name = 'other'")
        self.plane.commit_if_autonomous()
        self.other = self.plane.get_principal("other")
        v24.set_ai_access_rule(self.plane, "other-run", mode="whitelist", source="other",
                               destination=HOST, permission="run", enabled=True, oneshot=True)

    def tearDown(self):
        super().tearDown()
        self.supervisor.shutdown_children()
        self._sup_patch.stop()

    def _agent_loop(self):
        agent_plane = ControlPlane(self.tmp)
        try:
            while not self._stop.is_set():
                for job in agent_plane.claim_ai_jobs(MACHINE, limit=4):
                    try:
                        result = agent.execute_local(job["capability"], job.get("arguments") or {},
                                                     patterns=job.get("patterns") or [],
                                                     timeout=job.get("timeout"))
                    except Exception as exc:  # the test agent reports, like the real one
                        result = {"result": "ERROR", "error": str(exc)}
                    agent_plane.complete_ai_job(job["id"], MACHINE, result,
                                                claim_token=job["claim_token"],
                                                attempt_id=job["attempt_id"])
                    self.completed.append(job["id"])
                time.sleep(0.01)
        finally:
            agent_plane.close()

    def call(self, tool, principal=None, **arguments):
        # The Rust listener owns JSON-RPC; tool calls go through the production
        # Control Plane mapping (drlink_mcp_control.invoke_tool).
        status, reply = rpc_call(self.bridge, principal or self.principal, tool, arguments, req_id=5)
        self.assertEqual(status, 200, reply)
        self.assertIn("result", reply, reply)
        result = reply["result"]
        text = result["content"][0]["text"]
        try:
            payload = json.loads(text)
        except ValueError:
            payload = {"text": text}
        return bool(result.get("isError")), payload

    def start(self, command, **extra):
        is_error, payload = self.call("job_start", endpoint=HOST, command=command,
                                      execution_timeout=extra.pop("execution_timeout", 30), **extra)
        self.assertFalse(is_error, payload)
        return payload

    def test_get_host_exposes_execution_accounts_and_job_start_schema_accepts_run_as(self):
        v24.set_permission_object(self.plane, "host-info", permissions=["host-info"], oneshot=True)
        v24.set_ai_access_rule(self.plane, "ops-host-info", mode="whitelist", source="ops",
                               destination=HOST, permission="host-info", enabled=True, oneshot=True)
        self.plane.conn.execute(
            "UPDATE clients SET ai_execution_version=1, ai_execution_profile_json='{}', "
            "ai_execution_enrollment='fixture' WHERE id=?", (MACHINE,))
        self.plane.commit_if_autonomous()
        profile = {"accounts": {"allowed": {}, "denied": {}}}
        def grant(_plane, *, identity, principal_id, destination, capability, run_as,
                  local_accounts, approved_profile):
            self.assertEqual((identity, destination, capability), ("ops", HOST, "exec"))
            self.assertEqual(local_accounts, ["allowed", "denied"])
            return {"action": "ALLOW" if run_as == "allowed" else "DENY"}
        with mock.patch.object(v24, "normalize_approved_execution_profile", return_value=profile), \
             mock.patch.object(v24, "resolve_ai_execution_grant", side_effect=grant):
            is_error, host = self.call("get_host", endpoint=HOST)
        self.assertFalse(is_error, host)
        self.assertEqual(host["execution_accounts"], ["allowed"])
        descriptor = next(item for item in TOOL_DEFS if item[0] == "job_start")
        self.assertIn("run_as", descriptor[3]["properties"])

    def test_legacy_job_start_refuses_run_as_without_protocol_support(self):
        is_error, result = self.call("job_start", endpoint=HOST, command="true", run_as="nobody")
        self.assertTrue(is_error)
        self.assertIn("run_as requires an account-bound", result["text"])

    def test_account_bound_job_start_rechecks_requested_account(self):
        grant = {"account": "alice", "client": MACHINE,
                 "identity": {"generation": "fixture"}, "operand": "/"}
        with mock.patch.object(self.plane, "_uei_job_authority", return_value=grant) as authorize, \
             mock.patch.object(self.bridge, "_reserve_managed_job", return_value=True), \
             mock.patch.object(self.bridge, "_granted_uid", return_value=1000), \
             mock.patch.object(self.plane, "enqueue_uei_job") as enqueue, \
             mock.patch.object(self.plane, "record_ai_activity"):
            self.bridge._uei_managed_job_start(self.principal, {"id": "ep", "name": HOST},
                                               {"id": MACHINE}, "true", 30, run_as="alice")
        args = authorize.call_args[0][-1]
        self.assertEqual(args["run_as"], "alice")
        self.assertEqual(enqueue.call_args.kwargs["arguments"]["run_as"], "alice")

    def test_job_timeout_cap_uses_min_server_agent_rule_and_audits_deny(self):
        self.supervisor.max_execution_seconds = 12
        config = Path(self.tmp, "etc/drlink/config.json")
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps({"managed_job_timeout_cap_seconds": 20}), encoding="utf-8")
        v24.set_ai_access_rule(self.plane, "other-run", job_timeout_seconds=15)
        is_error, denied = self.call("job_start", principal=self.other, endpoint=HOST,
                                     command="true", execution_timeout=13)
        self.assertTrue(is_error)
        self.assertIn("effective cap 12 seconds (source: agent)", denied["text"])
        audit = self.plane.list_ai_activity(principal="other", endpoint=HOST)[0]
        self.assertEqual(audit["result"], "DENY")
        self.assertIn("requested=13 effective_cap=12 cap_source=agent", audit["operand_summary"])
        config.write_text(json.dumps({"managed_job_timeout_cap_seconds": 10}), encoding="utf-8")
        is_error, server_denied = self.call("job_start", principal=self.other, endpoint=HOST,
                                            command="true", execution_timeout=11)
        self.assertTrue(is_error)
        self.assertIn("effective cap 10 seconds (source: server)", server_denied["text"])
        audit = self.plane.list_ai_activity(principal="other", endpoint=HOST)[0]
        self.assertIn("requested=11 effective_cap=10 cap_source=server", audit["operand_summary"])
        config.write_text(json.dumps({"managed_job_timeout_cap_seconds": 20}), encoding="utf-8")
        v24.set_ai_access_rule(self.plane, "other-run", job_timeout_seconds=8)
        is_error, rule_denied = self.call("job_start", principal=self.other, endpoint=HOST,
                                          command="true", execution_timeout=9)
        self.assertTrue(is_error)
        self.assertIn("effective cap 8 seconds (source: rule)", rule_denied["text"])
        audit = self.plane.list_ai_activity(principal="other", endpoint=HOST)[0]
        self.assertIn("requested=9 effective_cap=8 cap_source=rule", audit["operand_summary"])
        is_error, started = self.call("job_start", principal=self.other, endpoint=HOST,
                                      command="true", execution_timeout=12)
        self.assertTrue(is_error, started)
        is_error, started = self.call("job_start", principal=self.other, endpoint=HOST,
                                      command="true", execution_timeout=8)
        self.assertFalse(is_error, started)
        completed, _out, _err = self.wait_done(started["job_id"], principal=self.other)
        self.assertEqual(completed["state"], "DONE")

    def test_a_lost_answer_leads_back_to_the_same_job(self):
        seen = Path(self.tmp, "runs")
        request = dict(endpoint=HOST, command="echo run >> %s; echo out; sleep 60" % seen, execution_timeout=90)
        first = self.start(request["command"], execution_timeout=90, request_id="request-0001")
        # The caller never saw ``first``: it only knows what it asked for.
        is_error, again = self.call("job_start", request_id="request-0001", **request)
        self.assertFalse(is_error, again)
        self.assertEqual(again["job_id"], first["job_id"])
        self.assertTrue(again["repeated_request"])
        until = time.monotonic() + 10
        while not base64.b64decode(again.get("stdout", {}).get("data_b64", "")) and time.monotonic() < until:
            again = self.call("job_start", request_id="request-0001", **request)[1]
        self.assertEqual(base64.b64decode(again["stdout"]["data_b64"]), b"out\n")
        self.assertEqual(seen.read_text(), "run\n")
        self.assertEqual(self._active_reservations(), 1)
        # Not for another request, and unknown to another identity: that one gets a job of its own.
        is_error, denied = self.call("job_start", request_id="request-0001", **dict(request, command="true"))
        self.assertTrue(is_error)
        self.assertIn("already used", denied["text"])
        is_error, other = self.call("job_start", principal=self.other, request_id="request-0001",
                                    endpoint=HOST, command="true", execution_timeout=30)
        self.assertFalse(is_error, other)
        self.assertNotEqual(other["job_id"], first["job_id"])
        self.assertTrue(self.call("job_poll", principal=self.other, job_id=first["job_id"])[0])
        # Without the right to run it there is no answer about it, and the job ends.
        is_error, stopped = self.call("job_stop", job_id=again["job_id"])
        self.assertFalse(is_error, stopped)
        self.wait_done(first["job_id"])
        v24.set_ai_access_rule(self.plane, "ops-run", enabled=False)
        is_error, refused = self.call("job_start", request_id="request-0001", **request)
        self.assertTrue(is_error, refused)
        self.assertNotIn("stdout", refused)
        self.assertEqual(seen.read_text(), "run\n")

    def test_concurrent_repeats_start_one_job(self):
        seen, answers = Path(self.tmp, "runs"), []

        def call():
            with self.plane.request_scope():  # as the MCP service does for each request
                answers.append(self.call("job_start", endpoint=HOST, command="echo run >> %s" % seen,
                                         execution_timeout=30, request_id="request-0002"))
        threads = [threading.Thread(target=call) for _ in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual({answer[1].get("job_id") for answer in answers}, {answers[0][1]["job_id"]}, answers)
        self.wait_done(answers[0][1]["job_id"])
        self.assertEqual(seen.read_text(), "run\n")

    def test_a_repeat_while_the_first_call_still_starts_the_job(self):
        entered, go, first = threading.Event(), threading.Event(), []
        real = self.bridge._reserve_managed_job

        def slow(*a, **k):
            entered.set()
            go.wait(20)
            return real(*a, **k)
        request = dict(endpoint=HOST, command="true", execution_timeout=30, request_id="request-0004")
        with mock.patch.object(self.bridge, "_reserve_managed_job", slow):
            def start():
                with self.plane.request_scope():
                    first.append(self.call("job_start", **request))
            thread = threading.Thread(target=start)
            thread.start()
            self.assertTrue(entered.wait(20))
            is_error, again = self.call("job_start", **request)
            self.assertFalse(is_error, again)
            self.assertEqual((again["state"], again["repeated_request"]), ("STARTING", True))
            self.assertIn("not started yet", self.call("job_stop", job_id=again["job_id"])[1]["text"])
            self.assertIn("not_found", self.call("job_poll", principal=self.other, job_id=again["job_id"])[1]["text"])
            go.set()
            thread.join()
        self.assertEqual(first[0][1]["job_id"], again["job_id"])
        self.wait_done(again["job_id"])
        # One that never came to its end does not look like a job for ever.
        self.plane.claim_ai_job_request(self.principal["id"], "request-0005", "f", "mhj_" + "0" * 32)
        self.plane.conn.execute("UPDATE ai_job_requests SET created_at='2026-01-01T00:00:00Z' WHERE request_id='request-0005'")
        self.assertIn("another request_id", self.call("job_poll", job_id="mhj_" + "0" * 32)[1]["text"])

    def test_a_request_that_started_nothing_can_be_repeated(self):
        for bad in ("short", "with space 1", "x" * 129, 12345678):
            self.assertTrue(self.call("job_start", endpoint=HOST, command="true", request_id=bad)[0], bad)
        with mock.patch.object(self.bridge, "_reserve_managed_job", return_value=False):
            self.assertTrue(self.call("job_start", endpoint=HOST, command="true", request_id="request-0003")[0])
        self.assertNotIn("repeated_request", self.start("true", execution_timeout=3600, request_id="request-0003"))

    def test_accepted_input_can_be_read_back(self):
        job = self.start("cat", execution_timeout=30)["job_id"]
        self.assertFalse(self.call("job_input", job_id=job, data_b64=base64.b64encode(b"12345").decode())[0])
        self.assertEqual(self.call("job_poll", job_id=job)[1]["stdin_accepted_bytes"], 5)
        self.call("job_stop", job_id=job)

    def test_malformed_persisted_rule_timeout_cap_denies_without_queue_or_reservation(self):
        v24.set_ai_access_rule(self.plane, "other-run", job_timeout_seconds=15)
        self.plane.conn.execute(
            "UPDATE ai_policy_rules SET job_timeout_seconds='broken' WHERE name='other-run'"
        )
        self.plane.commit_if_autonomous()
        queued_before = len(self.jobs())
        is_error, denied = self.call("job_start", principal=self.other, endpoint=HOST,
                                     command="true", execution_timeout=10)
        self.assertTrue(is_error, denied)
        self.assertIn("DENY", denied["text"])
        self.assertIn("timeout cap", denied["text"].lower())
        self.assertEqual(len(self.jobs()), queued_before)
        self.assertEqual(self._active_reservations(), 0)
        audit = self.plane.list_ai_activity(principal="other", endpoint=HOST)[0]
        self.assertEqual(audit["result"], "DENY")

    def _active_reservations(self):
        return self.plane.conn.execute(
            "SELECT COUNT(*) FROM managed_job_reservations WHERE terminal_state IS NULL"
        ).fetchone()[0]

    def test_invalid_server_cap_configuration_denies_without_leaking_quota_or_queueing(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.parent.mkdir(parents=True, exist_ok=True)
        queued_before = len(self.jobs())
        for bad in ("abc", 0, -5, 86401, True, 1.5):
            with self.subTest(value=bad):
                config.write_text(json.dumps({"managed_job_timeout_cap_seconds": bad}), encoding="utf-8")
                is_error, denied = self.call("job_start", endpoint=HOST, command="true", execution_timeout=5)
                self.assertTrue(is_error, denied)
                self.assertIn("DENY", denied["text"])
                self.assertIn("managed_job_timeout_cap_seconds", denied["text"])
                self.assertEqual(self._active_reservations(), 0)
                self.assertEqual(len(self.jobs()), queued_before)
                audit = self.plane.list_ai_activity(principal=self.principal["name"], endpoint=HOST)
                self.assertTrue(audit and audit[0]["result"] == "DENY", audit[:1])
        config.write_text("{not json", encoding="utf-8")
        is_error, denied = self.call("job_start", endpoint=HOST, command="true", execution_timeout=5)
        self.assertTrue(is_error, denied)
        self.assertIn("DENY", denied["text"])
        self.assertEqual(self._active_reservations(), 0)
        config.write_text(json.dumps({"managed_job_timeout_cap_seconds": 20}), encoding="utf-8")
        self.assertEqual(self.start("true", execution_timeout=5)["state"].upper() in ("STARTING", "RUNNING", "DONE"), True)

    def test_external_exec_cannot_forge_internal_job_start_arguments(self):
        self.supervisor.max_execution_seconds = 12
        queued_before = len(self.jobs())
        forged = dict(endpoint=HOST, op="job_start", job_command="true", job_key="mhj_forged",
                      owner="someone-else", host_id="forged-host", execution_timeout=86400,
                      agent_max_execution_seconds=86400)
        variants = {
            "inflated-agent-cap": forged,
            "missing-agent-cap": {k: v for k, v in forged.items() if k != "agent_max_execution_seconds"},
            "string-agent-cap": dict(forged, agent_max_execution_seconds="86400"),
        }
        for label, arguments in variants.items():
            with self.subTest(variant=label):
                is_error, payload = self.call("exec", **arguments)
                self.assertTrue(is_error, payload)
                self.assertIn("DENY", payload["text"])
                self.assertEqual(len(self.jobs()), queued_before)
                self.assertEqual(self._active_reservations(), 0)

    def test_server_job_timeout_cap_setting_persists_and_unsets(self):
        config = Path(self.tmp, "etc/drlink/config.json")
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps({"role": "server", "public_ip": "192.0.2.1"}), encoding="utf-8")
        env = dict(os.environ, FRP_DEPLOY_TEST_ROOT=self.tmp,
                   PYTHONPATH=str(Path(__file__).resolve().parents[1] / "lib"))
        tool = Path(__file__).resolve().parents[1] / "tools/frp-server-set"
        set_result = subprocess.run([str(tool), "managed-job-timeout-cap", "123"],
                                    env=env, text=True, capture_output=True)
        self.assertEqual(set_result.returncode, 0, set_result.stderr)
        self.assertEqual(json.loads(config.read_text())["managed_job_timeout_cap_seconds"], 123)
        unset_result = subprocess.run([str(tool), "managed-job-timeout-cap", "--unset"],
                                      env=env, text=True, capture_output=True)
        self.assertEqual(unset_result.returncode, 0, unset_result.stderr)
        self.assertNotIn("managed_job_timeout_cap_seconds", json.loads(config.read_text()))

    def test_agent_local_timeout_cap_is_loaded_from_service_environment(self):
        with mock.patch.object(job_runtime, "_default_supervisor", None), mock.patch.dict(
                os.environ, {"DRLINK_AGENT_JOBS_DIR": self.jobs_root,
                             "DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS": "17"}):
            supervisor = job_runtime.default_supervisor()
            try:
                self.assertEqual(supervisor.max_execution_seconds, 17)
                self.assertEqual(supervisor.dispatch("job_capabilities", {})["max_execution_seconds"], 17)
            finally:
                supervisor.shutdown_children()

    def wait_done(self, job_id, principal=None, seconds=20):
        end = time.monotonic() + seconds
        out = err = b""
        so = se = 0
        last = {}
        while time.monotonic() < end:
            is_error, last = self.call("job_poll", principal=principal, job_id=job_id,
                                       stdout_cursor=so, stderr_cursor=se, wait_ms=200)
            self.assertFalse(is_error, last)
            for name, store in (("stdout", "o"), ("stderr", "e")):
                page = last.get(name) or {}
                data = base64.b64decode(page.get("data_b64") or "")
                if name == "stdout":
                    out += data
                    so = page.get("next_cursor", so)
                else:
                    err += data
                    se = page.get("next_cursor", se)
            if last.get("state") not in ("STARTING", "RUNNING"):
                return last, out, err
        self.fail("job did not finish: %r" % last)


class ToolSurfaceTests(unittest.TestCase):
    def test_job_tools_are_listed_and_exec_is_unchanged(self):
        names = {entry[0] for entry in TOOL_DEFS}
        self.assertTrue(set(JOB_TOOLS) <= names)
        exec_entry = next(entry for entry in TOOL_DEFS if entry[0] == "exec")
        self.assertEqual(exec_entry[3], {"endpoint": "string", "command": "string"})

    def test_managed_job_tools_use_standard_client_neutral_json_schemas(self):
        tools = {entry[0]: entry for entry in TOOL_DEFS}
        for name in JOB_TOOLS:
            schema = tools[name][3]
            self.assertEqual(schema.get("type"), "object", name)
            self.assertFalse(schema.get("additionalProperties", True), name)
            self.assertTrue(schema.get("required"), name)
            self.assertTrue(set(schema["required"]) <= set(schema["properties"]), name)
            for prop, definition in schema["properties"].items():
                self.assertIn(definition.get("type"), {"string", "integer", "boolean"},
                              (name, prop, definition))


class ManagedHostJobTests(_JobFixture):
    def test_job_start_enforces_quota_and_stop_releases_capacity(self):
        for i in range(7):
            self.assertTrue(self.bridge._reserve_managed_job(
                "quota-prefill-%d" % i, self.principal["id"],
                self.bridge._managed_client_id(HOST), 300))

        started = self.start("sleep 30", execution_timeout=60)
        self.assertEqual(started.get("state"), "RUNNING", started)
        is_error, denied = self.call("job_start", endpoint=HOST, command="printf SHOULD_NOT_RUN",
                                     execution_timeout=30)
        self.assertTrue(is_error)
        self.assertIn("quota", json.dumps(denied).lower())
        self.assertEqual(self._supervisor_state(started["job_id"]), "RUNNING")

        is_error, stopped = self.call("job_stop", job_id=started["job_id"])
        self.assertFalse(is_error, stopped)
        self.assertIn(stopped.get("state"), ("STOPPED", "DONE"), stopped)
        replacement = self.start("printf 'QUOTA_RELEASE_OK\\n'")
        done, stdout, _stderr = self.wait_done(replacement["job_id"])
        self.assertEqual(done.get("state"), "DONE", done)
        self.assertIn(b"QUOTA_RELEASE_OK", stdout)

    def test_server_quota_is_aggregate_and_terminal_observation_releases_capacity(self):
        bridge = self.bridge
        principal_id = self.principal["id"]
        for i in range(8):
            self.assertTrue(bridge._reserve_managed_job("quota-%d" % i, principal_id, "host-a", 300))
        self.assertFalse(bridge._reserve_managed_job("quota-over", principal_id, "host-a", 300))
        # A different principal cannot exceed the same host's aggregate limit.
        self.assertFalse(bridge._reserve_managed_job("quota-other", self.other["id"], "host-a", 300))
        bridge._observe_managed_job_state("quota-0", "DONE")
        self.assertTrue(bridge._reserve_managed_job("quota-after-done", self.other["id"], "host-a", 300))

    def test_server_quota_is_also_bounded_per_principal_across_hosts(self):
        bridge = self.bridge
        principal_id = self.principal["id"]
        for i in range(8):
            self.assertTrue(bridge._reserve_managed_job("principal-%d" % i, principal_id, "host-%d" % i, 300))
        self.assertFalse(bridge._reserve_managed_job("principal-over", principal_id, "another-host", 300))

    def test_server_quota_reclaims_expired_uncertain_start_reservation(self):
        bridge = self.bridge
        principal_id = self.principal["id"]
        self.assertTrue(bridge._reserve_managed_job("expired-uncertain", principal_id, "host-expired", 30))
        self.plane.conn.execute(
            "UPDATE managed_job_reservations SET expires_at=? WHERE job_id=?",
            ("2000-01-01T00:00:00+00:00", "expired-uncertain"))
        self.plane.commit_if_autonomous()

        self.assertTrue(bridge._reserve_managed_job("after-expiry", principal_id, "host-expired", 30))
        self.assertIsNone(self.plane.conn.execute(
            "SELECT job_id FROM managed_job_reservations WHERE job_id='expired-uncertain'"
        ).fetchone())

    def test_server_quota_serializes_concurrent_reservations_across_bridges(self):
        second_plane = ControlPlane(self.tmp)
        second_bridge = MCPBridge(root=self.tmp, plane=second_plane, auto_agents=False)
        try:
            barrier = threading.Barrier(16)
            results = []
            failures = []
            result_lock = threading.Lock()

            def reserve(i):
                try:
                    barrier.wait(timeout=5)
                    bridge = self.bridge if i % 2 == 0 else second_bridge
                    result = bridge._reserve_managed_job(
                        "concurrent-quota-%d" % i, self.principal["id"], "shared-host", 300)
                    with result_lock:
                        results.append(result)
                except BaseException as exc:
                    with result_lock:
                        failures.append(exc)

            workers = [threading.Thread(target=reserve, args=(i,)) for i in range(16)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=10)
            self.assertFalse(any(worker.is_alive() for worker in workers), "quota workers did not finish")
            self.assertEqual(failures, [])
            self.assertEqual(len(results), 16)
            self.assertEqual(sum(results), 8)
        finally:
            second_bridge.close()
            second_plane.close()

    def test_async_job_completes_past_the_unchanged_sync_exec_limit(self):
        started = self.start("sleep 31; printf 'ASYNC_31_SECONDS_OK\\n'", execution_timeout=60)
        done, stdout, _stderr = self.wait_done(started["job_id"], seconds=45)
        self.assertEqual(done.get("state"), "DONE", done)
        self.assertIn(b"ASYNC_31_SECONDS_OK", stdout)

    def test_async_job_full_path_10_and_29_second_cases(self):
        for duration in (10, 29):
            with self.subTest(duration=duration):
                marker = ("ASYNC_%d_SECONDS_OK" % duration).encode()
                started = self.start("sleep %d; printf '%s\\n'" % (duration, marker.decode()),
                                     execution_timeout=duration + 30)
                done, stdout, _stderr = self.wait_done(started["job_id"], seconds=duration + 15)
                self.assertEqual(done.get("state"), "DONE", done)
                self.assertIn(marker, stdout)

    @unittest.skipUnless(os.environ.get("DRLINK_FAST_PR") != "1",
                         "60-second managed-job acceptance runs in the full suite")
    def test_async_job_full_path_60_second_case(self):
        started = self.start("sleep 60; printf 'ASYNC_60_SECONDS_OK\\n'", execution_timeout=90)
        done, stdout, _stderr = self.wait_done(started["job_id"], seconds=75)
        self.assertEqual(done.get("state"), "DONE", done)
        self.assertIn(b"ASYNC_60_SECONDS_OK", stdout)

    @unittest.skipUnless(os.environ.get("DRLINK_FAST_PR") != "1",
                         "300-second managed-job acceptance runs in the full suite")
    def test_async_job_full_path_300_second_case(self):
        started = self.start("sleep 300; printf 'ASYNC_300_SECONDS_OK\\n'", execution_timeout=360)
        done, stdout, _stderr = self.wait_done(started["job_id"], seconds=315)
        self.assertEqual(done.get("state"), "DONE", done)
        self.assertIn(b"ASYNC_300_SECONDS_OK", stdout)

    def test_start_poll_done_full_path_with_server_assigned_identity(self):
        payload = self.start("echo hello; echo oops 1>&2", job_key="attacker-key",
                             owner="attacker", host_id="evil-host")
        job_id = payload["job_id"]
        self.assertTrue(job_id and job_id != "attacker-key", payload)
        self.assertIn(payload["state"], ("STARTING", "RUNNING", "DONE"))
        final, out, err = self.wait_done(job_id)
        self.assertEqual(final["state"], "DONE")
        self.assertEqual(final["exit_status"], 0)
        self.assertEqual(out, b"hello\n")
        self.assertEqual(err, b"oops\n")
        # The Agent saw the server's owner/host, not the model's.
        meta = json.loads((Path(self.jobs_root) / self.supervisor._check_key(
            self._agent_job_key(job_id)) / "meta.json").read_text())
        self.assertNotEqual(meta["owner"], "attacker")
        self.assertNotEqual(meta["host_id"], "evil-host")
        self.assertEqual(meta["host_id"], MACHINE)

    def _agent_job_key(self, job_id):
        # The server-assigned job id IS the Agent job key; the ai_jobs row must agree.
        row = self.plane.conn.execute(
            "SELECT json_extract(payload_json, '$.arguments.job_key') AS key FROM ai_jobs "
            "WHERE json_extract(payload_json, '$.arguments.job_key') = ? LIMIT 1", (job_id,)).fetchone()
        self.assertIsNotNone(row, "no ai_jobs row correlates with the returned job id")
        return row["key"]

    def test_command_never_travels_as_command_or_operand(self):
        self.start("echo secret-marker")
        started = [j for j in self.jobs()
                   if json.loads(j["payload_json"]).get("arguments", {}).get("op") == "job_start"
                   and "secret-marker" in j["payload_json"]]
        self.assertTrue(started)
        for row in started:
            arguments = json.loads(row["payload_json"])["arguments"]
            self.assertNotIn("command", arguments)
            self.assertNotIn("operand", arguments)
            self.assertEqual(arguments.get("job_command"), "echo secret-marker")
            self.assertEqual(arguments.get("op"), "job_start")

    def test_other_principal_cannot_poll_input_or_stop(self):
        job_id = self.start("sleep 30")["job_id"]
        for tool, extra in (("job_poll", {}), ("job_input", {"data_b64": "eA=="}), ("job_stop", {})):
            is_error, payload = self.call(tool, principal=self.other, job_id=job_id, **extra)
            self.assertTrue(is_error, (tool, payload))
        # The owner can still stop it, and it really stops.
        is_error, payload = self.call("job_stop", job_id=job_id)
        self.assertFalse(is_error, payload)
        final, _out, _err = self.wait_done(job_id)
        self.assertEqual(final["state"], "STOPPED")

    def test_unknown_job_id_is_not_found(self):
        is_error, payload = self.call("job_poll", job_id="mhj_does_not_exist")
        self.assertTrue(is_error)
        self.assertIn("not_found", json.dumps(payload))

    def test_stdin_and_eof_roundtrip(self):
        job_id = self.start("cat")["job_id"]
        is_error, payload = self.call("job_input", job_id=job_id,
                                      data_b64=base64.b64encode(b"ping\n").decode(), eof=True)
        self.assertFalse(is_error, payload)
        final, out, _err = self.wait_done(job_id)
        self.assertEqual(final["state"], "DONE")
        self.assertEqual(out, b"ping\n")

    def test_revoked_grant_denies_and_stops_the_running_job(self):
        job_id = self.start("sleep 60")["job_id"]
        v24.set_ai_access_rule(self.plane, "ops-run", mode="whitelist", source="ops",
                               destination=HOST, permission="run", enabled=False, oneshot=True)
        is_error, payload = self.call("job_poll", job_id=job_id)
        self.assertTrue(is_error)
        self.assertIn("DENY", json.dumps(payload))
        # Fail closed: the revoked job is stopped on the Agent without further grants.
        end = time.monotonic() + 15
        state = None
        while time.monotonic() < end:
            key = self._agent_job_key(job_id)
            state = self.supervisor.poll(key, self._agent_owner(key))["state"]
            if state not in ("STARTING", "RUNNING"):
                break
            time.sleep(0.2)
        self.assertEqual(state, "STOPPED")

    def _agent_owner(self, key):
        return json.loads((Path(self.jobs_root) / key / "meta.json").read_text())["owner"]


    def _lose_results_for(self, op, status="TIMEOUT"):
        """Make the Bridge see no result for one op, as if the Agent link dropped."""
        original = type(self.bridge)._await_job_result

        def lost(bridge, job_id, client_id, capability, arguments, patterns, timeout, **options):
            result = original(bridge, job_id, client_id, capability, arguments, patterns, timeout, **options)
            if arguments.get("op") == op:
                return {"result": status, "error": "agent did not complete the job"}
            return result

        return mock.patch.object(type(self.bridge), "_await_job_result", lost)

    def test_lost_start_result_returns_job_id_and_never_invites_resubmit(self):
        with self._lose_results_for("job_start", "RECOVERY_REQUIRED"):
            is_error, payload = self.call("job_start", endpoint=HOST, command="echo recovered",
                                          execution_timeout=30)
        self.assertTrue(is_error)
        self.assertEqual(payload["result"], "RECOVERY_REQUIRED")
        self.assertTrue(str(payload.get("job_id", "")).startswith("mhj_"), payload)
        self.assertIs(payload.get("retryable"), False)
        # The job did start on the Agent: polling the same id learns the truth.
        final, out, _err = self.wait_done(payload["job_id"])
        self.assertEqual(final["state"], "DONE")
        self.assertEqual(out, b"recovered\n")

    def test_lost_poll_and_stop_are_retryable_but_lost_input_is_not(self):
        job_id = self.start("cat")["job_id"]
        with self._lose_results_for("job_poll"):
            _e, poll = self.call("job_poll", job_id=job_id)
        with self._lose_results_for("job_input"):
            _e, inp = self.call("job_input", job_id=job_id, data_b64="eA==")
        with self._lose_results_for("job_stop"):
            _e, stop = self.call("job_stop", job_id=job_id)
        self.assertIs(poll.get("retryable"), True, poll)
        self.assertIs(inp.get("retryable"), False, inp)
        self.assertIs(stop.get("retryable"), True, stop)
        self.assertEqual(poll.get("job_id"), job_id)

    def test_job_poll_resumes_through_replacement_bridge_without_restarting_command(self):
        counter = Path(self.tmp) / "resume-command-count"
        command = "echo run >> '%s'; sleep 0.3; printf 'RESUME_OK\\n'" % counter
        started = self.start(command)
        second_plane = ControlPlane(self.tmp)
        second_bridge = MCPBridge(root=self.tmp, plane=second_plane, auto_agents=False)
        try:
            principal = second_plane.get_principal("ops")
            payload = {}
            for _ in range(20):
                result = second_bridge.call_tool(principal, "job_poll", {
                    "job_id": started["job_id"], "stdout_cursor": 0,
                    "stderr_cursor": 0, "wait_ms": 0,
                })
                payload = json.loads(result["content"][0]["text"])
                if payload.get("state") not in ("STARTING", "RUNNING"):
                    break
                time.sleep(0.1)
            self.assertEqual(payload.get("state"), "DONE", payload)
            stdout = base64.b64decode(payload["stdout"]["data_b64"])
            self.assertIn(b"RESUME_OK", stdout)
            self.assertEqual(counter.read_text().splitlines(), ["run"])
        finally:
            second_bridge.close()
            second_plane.close()

    def test_lost_start_result_recovers_after_bridge_replacement_without_duplicate_execution(self):
        counter = Path(self.tmp) / "lost-start-command-count"
        command = "echo run >> '%s'; printf 'LOST_START_RECOVERED\\n'" % counter
        with self._lose_results_for("job_start", "RECOVERY_REQUIRED"):
            is_error, payload = self.call("job_start", endpoint=HOST, command=command,
                                          execution_timeout=30)
        self.assertTrue(is_error)
        self.assertEqual(payload.get("result"), "RECOVERY_REQUIRED")
        job_id = payload.get("job_id")
        self.assertTrue(str(job_id).startswith("mhj_"), payload)

        # A replacement Bridge sharing the durable Control Plane can recover the
        # uncertain start by polling its server-issued key; it must never resubmit.
        second_plane = ControlPlane(self.tmp)
        second_bridge = MCPBridge(root=self.tmp, plane=second_plane, auto_agents=False)
        try:
            principal = second_plane.get_principal("ops")
            result = second_bridge.call_tool(principal, "job_poll", {
                "job_id": job_id, "stdout_cursor": 0, "stderr_cursor": 0, "wait_ms": 0,
            })
            payload = json.loads(result["content"][0]["text"])
            self.assertEqual(payload.get("state"), "DONE", payload)
            stdout = base64.b64decode(payload["stdout"]["data_b64"])
            self.assertIn(b"LOST_START_RECOVERED", stdout)
            self.assertEqual(counter.read_text().splitlines(), ["run"])
            queued = second_plane.conn.execute(
                "SELECT id, correlation_id FROM ai_jobs "
                "WHERE json_extract(payload_json, '$.arguments.job_key') = ?", (job_id,)
            ).fetchone()
            self.assertIsNotNone(queued, "server job id has no correlated dispatch row")
            activities = second_plane.conn.execute(
                "SELECT result FROM ai_activity WHERE correlation_id = ? ORDER BY timestamp, rowid",
                (queued["correlation_id"],),
            ).fetchall()
            self.assertEqual([row["result"] for row in activities],
                             ["DISPATCHING", "RECOVERY_REQUIRED"])
        finally:
            second_bridge.close()
            second_plane.close()

    def _supervisor_state(self, job_id):
        return self.supervisor.poll(job_id, self._agent_owner(job_id))["state"]

    def _wait_state(self, job_id, wanted, seconds=15):
        end = time.monotonic() + seconds
        state = None
        while time.monotonic() < end:
            state = self._supervisor_state(job_id)
            if state in wanted:
                break
            time.sleep(0.2)
        return state

    def test_sweeper_stops_unattended_job_after_grant_revocation_once(self):
        kept = self.start("sleep 60")["job_id"]
        revoked_job = self.start("sleep 61")["job_id"]
        count = lambda: self.plane.conn.execute("SELECT COUNT(*) FROM ai_activity").fetchone()[0]
        before = count()
        self.assertEqual(self.bridge.sweep_managed_jobs(), 0)  # nothing revoked yet
        self.assertEqual(count(), before, "looking after a job is no activity of the AI")
        # Revoke the whole grant: both of this principal's jobs lose authorization.
        v24.set_ai_access_rule(self.plane, "ops-run", mode="whitelist", source="ops",
                               destination=HOST, permission="run", enabled=False, oneshot=True)
        self.assertEqual(self.bridge.sweep_managed_jobs(), 2)
        for job_id in (kept, revoked_job):
            self.assertEqual(self._wait_state(job_id, ("STOPPED",)), "STOPPED")
        self.assertEqual(self.bridge.sweep_managed_jobs(), 0)  # no duplicate stop

    def test_sweeper_rechecks_authorization_when_job_timestamp_is_malformed(self):
        job_id = self.start("sleep 60")["job_id"]
        changed = self.plane.conn.execute(
            "UPDATE ai_jobs SET created_at = 'not-a-timestamp' "
            "WHERE json_extract(payload_json, '$.arguments.job_key') = ?", (job_id,))
        self.assertEqual(changed.rowcount, 1)
        self.plane.commit_if_autonomous()
        v24.set_ai_access_rule(self.plane, "ops-run", mode="whitelist", source="ops",
                               destination=HOST, permission="run", enabled=False, oneshot=True)

        self.assertEqual(self.bridge.sweep_managed_jobs(), 1)
        self.assertEqual(self._wait_state(job_id, ("STOPPED",)), "STOPPED")

    def test_background_sweeper_stops_a_revoked_job_without_any_poll(self):
        job_id = self.start("sleep 60")["job_id"]
        thread = self.bridge.start_job_sweeper(0.2)
        self.assertIsNotNone(thread)
        self.assertIs(self.bridge.start_job_sweeper(0.2), thread)  # idempotent
        v24.set_ai_access_rule(self.plane, "ops-run", mode="whitelist", source="ops",
                               destination=HOST, permission="run", enabled=False, oneshot=True)
        self.assertEqual(self._wait_state(job_id, ("STOPPED",), seconds=20), "STOPPED")

    def test_sweeper_leaves_authorized_jobs_alone(self):
        job_id = self.start("sleep 60")["job_id"]
        self.assertEqual(self.bridge.sweep_managed_jobs(), 0)
        time.sleep(0.5)
        self.assertEqual(self._supervisor_state(job_id), "RUNNING")
        # Nobody asked for these looks, so the log of what the AI did does not list them.
        def recorded():
            return self.plane.conn.execute("SELECT COUNT(*) FROM ai_activity").fetchone()[0]
        before = recorded()
        for _ in range(3):
            self.assertEqual(self.bridge.sweep_managed_jobs(), 0)
        self.assertEqual(recorded(), before)
        self.call("job_poll", job_id=job_id, stdout_cursor=0, stderr_cursor=0, wait_ms=0)
        self.assertGreater(recorded(), before)
        self.call("job_stop", job_id=job_id)

    def test_sweeper_observes_terminal_authorized_job_and_releases_server_quota(self):
        job_id = self.start("printf 'TERMINAL_SWEEP_OK\\n'")["job_id"]
        self.assertEqual(self._wait_state(job_id, ("DONE",)), "DONE")
        reservation = self.plane.conn.execute(
            "SELECT terminal_state FROM managed_job_reservations WHERE job_id=?", (job_id,)
        ).fetchone()
        self.assertIsNone(reservation["terminal_state"])

        self.assertEqual(self.bridge.sweep_managed_jobs(), 0)
        reservation = self.plane.conn.execute(
            "SELECT terminal_state FROM managed_job_reservations WHERE job_id=?", (job_id,)
        ).fetchone()
        self.assertEqual(reservation["terminal_state"], "DONE")
        is_error, caller_poll = self.call("job_poll", job_id=job_id, stdout_cursor=0,
                                          stderr_cursor=0, wait_ms=0)
        self.assertFalse(is_error, caller_poll)
        self.assertIn(b"TERMINAL_SWEEP_OK", base64.b64decode(caller_poll["stdout"]["data_b64"]))

    def test_sweeper_leaves_jobs_of_an_identity_connected_by_oauth_alone(self):
        self.plane.conn.execute("UPDATE ai_principals SET credential_status = 'verified' WHERE name = 'ops'")
        self.plane.commit_if_autonomous()
        self.principal = self.plane.get_principal("ops")
        job_id = self.start("sleep 60")["job_id"]
        self.assertEqual(self.bridge.sweep_managed_jobs(), 0)
        self.assertEqual(self._supervisor_state(job_id), "RUNNING")
        self.call("job_stop", job_id=job_id)

    def test_the_control_service_releases_finished_jobs_nobody_asks_about(self):
        job_id = self.start("true")["job_id"]
        self.plane.conn.execute(
            "UPDATE ai_jobs SET status='done', payload_json=json_set(payload_json, '$.authz.execution', "
            "json('{\"execution_timeout\": 30}')) WHERE json_extract(payload_json, '$.arguments.job_key') = ? "
            "AND json_extract(payload_json, '$.arguments.op') = 'job_start'", (job_id,))
        self.plane.commit_if_autonomous()
        with tempfile.TemporaryDirectory(prefix="drlink-ctl-") as folder:
            service = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve().parents[1] / "lib/drlink_mcp_control.py"), "--socket", folder + "/c.sock", "--root", self.tmp],
                env={**os.environ, "DRLINK_MCP_JOB_SWEEP_SECONDS": "0.2"}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                end = time.monotonic() + 15
                state = None
                while state is None and time.monotonic() < end and service.poll() is None:
                    time.sleep(0.1)
                    state = self.plane.conn.execute(
                        "SELECT terminal_state FROM managed_job_reservations WHERE job_id=?", (job_id,)).fetchone()[0]
            finally:
                service.terminate()
                output = service.communicate(timeout=15)[0]
        self.assertEqual(state, "RECONCILED", output[-500:])

    def test_sweeper_stops_jobs_of_a_disabled_principal(self):
        job_id = self.start("sleep 60")["job_id"]
        self.plane.conn.execute("UPDATE ai_principals SET enabled = 0 WHERE name = 'ops'")
        self.plane.commit_if_autonomous()
        self.assertEqual(self.bridge.sweep_managed_jobs(), 1)
        self.assertEqual(self._wait_state(job_id, ("STOPPED",)), "STOPPED")


class OldAgentTests(DispatchFixture):
    """Default fixture Agent = an Agent that predates the job API (plain exec result)."""

    def test_start_on_old_agent_is_explicitly_unsupported(self):
        arguments = {"endpoint": HOST, "command": "touch /tmp/must-not-exist-mhj",
                     "execution_timeout": 30}
        status, reply = rpc_call(self.bridge, self.principal, "job_start", arguments, req_id=1)
        self.assertEqual(status, 200)
        self.assertIn("result", reply, reply)
        result = reply["result"]
        self.assertTrue(result.get("isError"))
        self.assertIn("unsupported", result["content"][0]["text"].lower())
        self.assertFalse(Path("/tmp/must-not-exist-mhj").exists())


if __name__ == "__main__":
    unittest.main()
