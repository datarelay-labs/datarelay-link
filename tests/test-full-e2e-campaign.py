#!/usr/bin/env python3
"""One Full campaign: what may become a PASS and what may not. Synthetic ledgers, no host contact."""
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import cli_e2e_companion as companion
import cli_only_e2e_inventory as cli
import e2e_execution_plan as plan
import e2e_proof as proofs
import e2e_scenario_lifecycle as life
import full_e2e_campaign as joint

HEAD = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
BLOCK = "cause=consent page needs the owner; attempted=login from the client; error=owner not signed in; alternative=no second account"
CLIENTS = proofs.CLIENTS


def agent(alias, profile, kind="linux"):
    return {"ssh_alias": alias, "role": "agent" if kind == "linux" else "native-agent", "profile": profile, "disposable": True,
            "expected_hostname": alias, "tunnel_user": "aella", "platform_kind": kind}


ESTATE = {"version": 1, "hosts": [
    {"ssh_alias": "server", "role": "server", "disposable": True},
    {"ssh_alias": "mcp", "role": "mcp-server", "disposable": True, "server_ip": "192.0.2.2", "public_hostname": "mcp.example.test", "server_purpose": "mcp-only"},
    agent("ubuntu", "ubuntu-24.04"), agent("rocky", "rocky-linux-9"), agent("windows", "windows-10", "windows"), agent("macos", "macos-arm64", "macos")]}


class Clock:
    def __init__(self, day):
        self.t = dt.datetime(2026, 12, day, tzinfo=dt.timezone.utc)

    def __call__(self):
        return self.t.isoformat(timespec="seconds")

    def go(self, seconds):
        self.t += dt.timedelta(seconds=seconds)
        return self()


class Campaign(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(tmp.cleanup)
        self.base, self.clock, self.count = Path(tmp.name), Clock(25), 0
        for ctx in (patch.dict(os.environ, {"DRLINK_E2E_COORDINATION_DIR": str(self.base / "coord")}), patch("os.fsync"),
                    patch.object(life, "now", lambda: self.clock()), patch.object(cli, "utc_now", lambda: self.clock())):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.root = self.start("pass1", "PASS1")

    def start(self, name, which):
        root = self.base / name
        root.mkdir(mode=0o700)
        joint.init(root, HEAD, which, ESTATE)
        (root / "clean.txt").write_text("read back")
        proofs.add_readings(root, [self.version(root, h["ssh_alias"]) for h in ESTATE["hosts"]])
        return root

    def version(self, root, alias, head=HEAD, role=None):
        self.count += 1
        out = "version%d.txt" % self.count
        role = role or ("DRLink Server" if alias in {"server", "mcp"} else "Agent Host")
        (root / out).write_text("Source HEAD: %s\nRole: %s\n" % (head, role))
        return proofs.reading(root, {"on": alias, "exit": 0, "utc": self.clock(), "output": out})

    def call(self, identity="ai-a", operation="read_file", result="ALLOW", on="ubuntu", **extra):
        extra.setdefault("tool", operation)
        return {"identity": identity, "destination": {"mcp": "server:self"}.get(on, on), "operation": operation, "result": result, "on": on,
                "asked": "show me the project file", **extra}

    def proof(self, sid, calls=(), client=None, *, root=None, steps=None, observed=None, state=1, log=None, **extra):
        root = root or self.root
        self.count += 1
        n, begin = self.count, self.clock.go(5)
        for i, c in enumerate(calls):
            c.update(utc=self.clock.go(3), output="call%d-%d.txt" % (n, i))
            (root / c["output"]).write_text("client answer %d %d" % (n, i))
        rows = [dict(time=c["utc"], identity=c["identity"], destination=c["destination"], operation=c["operation"], result=c["result"])
                for c in calls if c["result"] != "REFUSED"] if log is None else log
        (root / ("log%d.txt" % n)).write_text("$ drlink show ai-access-log --json\n%s\n[exit 0]\n" % json.dumps({"ok": True, "data": rows}))
        steps = steps or [{"on": "mcp", "typed": "show ai-access-log --json", "exit": 0, "utc": self.clock(), "output": "log%d.txt" % n}]
        seen = observed or {a: "effect read on the host" for a in {c["on"] for c in calls} | {"mcp"}}
        return proofs.save(root, "p%d.json" % n, {
            "scenario": sid, "installed_head": HEAD, "persona": "owner of the project", "start_state": "own identity", "variant": "new chat",
            "found_by": "HELP", "context": "idle", "repeat": {"kind": "state", "index": state}, "steps": steps, "observed": seen,
            "final_state": "nothing left open", "started_utc": begin, "ended_utc": self.clock.go(5), **({"calls": list(calls)} if calls else {}),
            **({"client": client if isinstance(client, dict) else {"name": client, "version": "1.2", "surface": "chat"}} if client else {}), **extra})

    def lease(self, sid, *hosts, root=None):
        life.begin(root or self.root, sid, list(hosts), sid.lower())

    def row(self, sid, root=None):
        return next(r for r in joint.derive(root or self.root) if r["SCENARIO_ID"] == sid)

    def pass_all(self, sid, root=None):
        """Real path for every criterion of one AI entry."""
        root = root or self.root
        hosts = ["mcp", "ubuntu", "windows", "macos"]
        self.lease(sid, *hosts, root=root)
        book = joint.read_ai(root)
        for cid in joint.own_criteria(book, sid):
            shown, cells = book["catalog"][cid]["shown"], book["catalog"][cid]["cells"]
            for client in [c for c in cells if c in CLIENTS] or ["Claude Code"]:
                who = "id-" + client.replace(" ", "")
                on = [{"linux": "ubuntu", "server": "mcp"}.get(c, c) for c in cells if c not in CLIENTS] or ["ubuntu"]
                calls = [self.call(who, result=r, on=h) for h in on for r in ("ALLOW", "DENY")] + [self.call(who, result="REFUSED")]
                if "two" in shown:
                    calls.append(self.call("id-second"))
                if cid == "A-016.A02":
                    calls += [self.call(who, proofs.logged_as(x), "DISPATCHING" if x == "job_start" else "ALLOW", "mcp" if "server" in x else "ubuntu", tool=x)
                              for x in book["tools"]]
                for state in (1, 2) if cid.endswith("01") else (1,):
                    cli_only = shown == ["cli"]
                    name = self.proof(sid, [] if cli_only else [dict(c) for c in calls], None if cli_only else client, root=root, state=state)
                    joint.apply(root, name, [cid])
        joint.close(root, sid, "DONE", "clean.txt")

    # --- structure ---
    def test_one_run_holds_both_roles_and_never_declares_a_pass(self):
        state = json.loads(life.path(self.root).read_text())
        self.assertEqual((len(joint.derive(self.root)), len(state["plan"])), (116, 102 + 14 + 14 + 10))
        # The joined A3/A4 catalog contains 1025 public-form variants with
        # 1674 role cells; docs/E1_FORM_AND_CELL_RECONCILIATION.md records the
        # full old/new form and cell diff.
        self.assertEqual(sum(len(v) for k, v in companion.read(self.root)["results"].items() if k not in companion.ai_cells()), 1674)
        self.assertEqual(len(cli.read_criteria(self.root)["results"]), 359)
        for sid, rule in state["plan"].items():
            want = "mcp" if sid in life.MCP_ONLY or sid in life.AI_PARTS or sid in life.MCP_DA else "functional"
            self.assertEqual(rule["server_lane"], want, sid)
            if want == "functional":  # the AI part of a scenario must not make its Direct part hold the Server alone
                self.assertEqual(rule["server_access"], plan.server_resources(sid)[0], sid)
        owned = [c for rule in state["plan"].values() for c in rule["criteria"]]
        self.assertEqual(len(owned), len(set(owned)))
        self.assertEqual(set(owned), set(cli.criteria_catalog()) | set(joint.catalog()))
        for sid in ("O-013", "O-014"):
            self.assertEqual(self.row(sid)["RETAINED_AI_MCP_REQUIRED"], "NO")
        for sid in ("U-003", "U-007"):
            self.assertEqual(self.row(sid)["RETAINED_AI_MCP_REQUIRED"], "YES")
        # Work that nobody started is NOT_RUN, not IN_PROGRESS.
        self.assertEqual({r["FINAL_RESULT"] for r in joint.derive(self.root)}, {"NOT_RUN", "NOT_APPLICABLE"})
        report = joint.verify(self.root)
        self.assertFalse(report["ledgers_ready_for_release_gate"])
        self.assertNotIn("FULL_USER_E2E_PASS", json.dumps(report))
        with self.assertRaisesRegex(ValueError, "never converted"):
            joint.init(self.root, HEAD, "PASS2", ESTATE)

    def test_direct_and_ai_part_of_one_scenario_run_side_by_side(self):
        self.lease("U-013", "server", "ubuntu")
        self.lease("O-001", "server", "rocky")
        self.lease("AI-U-013", "mcp")
        with self.assertRaisesRegex(ValueError, "its own ledger tool"):
            life.close(self.root, "AI-U-013", "FAIL", "DONE", "clean.txt", "x")

    def test_next_lists_ai_entries_with_their_open_cells(self):
        work = {w["scenario_id"]: w for w in plan.next_work(self.root)}
        self.assertEqual(len(work["U-007"]["open"]["U-007.A01"]), 4)
        self.assertEqual(work["AI-U-003"]["state"], "WAITS_FOR")
        joint.scope_out(self.root, "X-001", "OWNER-2026-12-25 https://example.test/1 Plugin is outside this release", "clean.txt")
        self.assertNotIn("X-001", {w["scenario_id"] for w in plan.next_work(self.root)})
        self.assertEqual(self.row("X-001")["APPLICABLE"], "NO")
        with self.assertRaisesRegex(ValueError, "conditional Plugin"):
            joint.scope_out(self.root, "U-007", "OWNER-2026-12-25 https://example.test/1 no client available", "clean.txt")
        with self.assertRaisesRegex(ValueError, "owner decision"):
            joint.scope_out(self.root, "X-002", "no token available today, so it is skipped", "clean.txt")

    # --- false PASS ---
    def test_every_mcp_tool_must_work_for_a_real_client(self):
        tools = joint.read_ai(self.root)["tools"]
        self.assertEqual(len(tools), 24)
        self.assertLessEqual({"server_git", "job_input", "delete_file", "list_processes"}, set(tools))
        self.lease("AI-A-016", "mcp", "rocky")
        for bad, why in ((dict(tool=""), "name the MCP tool"), (dict(tool="write_file"), "name the MCP tool"),
                         (dict(operation="exec", tool="job_magic"), "no such MCP tool")):
            with self.assertRaisesRegex(ValueError, why):
                joint.apply(self.root, self.proof("AI-A-016", [self.call(on="rocky", **bad)], "Codex"), ["A-016.A02"])
        for cid in ("A-016.A01", "A-016.A02"):
            joint.apply(self.root, self.proof("AI-A-016", [self.call(on="rocky")], "Codex"), [cid])
        with self.assertRaisesRegex(ValueError, "MCP tool get_server"):
            joint.close(self.root, "AI-A-016", "DONE", "clean.txt")

    def test_a_file_a_direct_proof_or_an_invented_call_is_no_ai_pass(self):
        self.lease("U-007", "mcp", "ubuntu")
        with self.assertRaisesRegex(ValueError, "written by tools"):
            joint.apply(self.root, "clean.txt", ["U-007.A03"])
        with self.assertRaisesRegex(ValueError, "needs a real AI client"):
            joint.apply(self.root, self.proof("U-007"), ["U-007.A03"])
        with self.assertRaisesRegex(ValueError, "no row for this call"):
            joint.apply(self.root, self.proof("U-007", [self.call()], "Codex", log=[]), ["U-007.A03"])
        old = [dict(time="2026-12-24T10:00:00+00:00", identity="ai-a", destination="ubuntu", operation="read_file", result="ALLOW")]
        with self.assertRaisesRegex(ValueError, "no row for this call"):
            joint.apply(self.root, self.proof("U-007", [self.call()], "Codex", log=old), ["U-007.A03"])
        one = self.proof("U-007", [self.call(), self.call()], "Codex")
        text = self.root / ("log%d.txt" % self.count)
        data = json.loads(text.read_text().split("\n")[1])
        data["data"] = data["data"][:1]
        text.write_text("$\n%s\n" % json.dumps(data))
        with self.assertRaisesRegex(ValueError, "output of a step changed"):
            joint.apply(self.root, one, ["U-007.A03"])
        with self.assertRaisesRegex(ValueError, "lacks a refused call"):
            joint.apply(self.root, self.proof("U-007", [self.call()], "Codex"), ["U-007.A04"])
        with self.assertRaisesRegex(ValueError, "name the AI client"):
            joint.apply(self.root, self.proof("U-007", [self.call()], {"name": "Codex"}), ["U-007.A03"])
        self.assertEqual({c["result"] for c in joint.read_ai(self.root)["results"]["U-007.A03"].values()}, {"NOT_RUN"})

    def test_four_clients_need_four_identities_and_their_own_calls(self):
        self.lease("U-007", "mcp", "ubuntu")
        first = self.proof("U-007", [self.call("id-1")], "ChatGPT Web")
        joint.apply(self.root, first, ["U-007.A01"])
        cells = joint.read_ai(self.root)["results"]["U-007.A01"]
        self.assertEqual({k: v["result"] for k, v in cells.items()}, {c: "PASS" if c == "ChatGPT Web" else "NOT_RUN" for c in CLIENTS})
        with self.assertRaisesRegex(ValueError, "belongs to ChatGPT Web"):
            joint.apply(self.root, self.proof("U-007", [self.call("id-1")], "Codex"), ["U-007.A01"])
        with self.assertRaisesRegex(ValueError, "no client or platform"):
            joint.apply(self.root, self.proof("U-007", [self.call("id-9")], "Test Harness"), ["U-007.A01"])
        with self.assertRaisesRegex(ValueError, "cells have no result yet"):
            joint.close(self.root, "U-007", "DONE", "clean.txt")

    def test_platform_cell_needs_a_call_that_reached_that_platform(self):
        self.lease("U-011", "mcp", "ubuntu", "windows", "macos")
        both = [self.call(result=r) for r in ("ALLOW", "DENY")]
        name = self.proof("U-011", both, "Codex", observed={"ubuntu": "file read there", "windows": "nothing asked", "mcp": "log read"})
        joint.apply(self.root, name, ["U-011.A03"])
        cells = joint.read_ai(self.root)["results"]["U-011.A03"]
        self.assertEqual({k: v["result"] for k, v in cells.items()}, {"linux": "PASS", "windows": "NOT_RUN", "server": "NOT_RUN"})

    def test_proof_goes_to_another_entry_only_where_the_table_says_so(self):
        self.lease("A-006", "mcp", "ubuntu")
        name = self.proof("A-006", [self.call(), self.call(result="DENY")], "Codex")
        joint.apply(self.root, name, ["U-003.A01", "A-004.A01", "U-011.A14"])
        with self.assertRaisesRegex(ValueError, "takes no proof from A-006"):
            joint.apply(self.root, name, ["C-006.A02"])
        life.begin(self.root, "U-001", ["server", "rocky"], "direct")
        direct = self.proof("U-001", steps=[{"on": "rocky", "typed": "show status", "exit": 0, "utc": self.clock(), "output": "clean.txt"}],
                            observed={"rocky": "status was shown"})
        with self.assertRaisesRegex(ValueError, "takes no proof from U-001"):
            joint.apply(self.root, direct, ["U-013.A01"])

    # --- identity of the installed candidate and role ---
    def test_every_host_shows_its_candidate_and_role(self):
        self.lease("U-007", "mcp", "ubuntu")
        proofs.add_readings(self.root, [self.version(self.root, "ubuntu", head="b" * 40)])
        with self.assertRaisesRegex(ValueError, "ubuntu runs bbbb"):
            joint.apply(self.root, self.proof("U-007", [self.call()], "Codex"), ["U-007.A03"])
        self.clock.go(1)
        proofs.add_readings(self.root, [self.version(self.root, "ubuntu", role="DRLink Server")])
        with self.assertRaisesRegex(ValueError, "registered as agent but runs as server"):
            joint.apply(self.root, self.proof("U-007", [self.call()], "Codex"), ["U-007.A03"])
        self.clock.go(1)
        proofs.add_readings(self.root, [self.version(self.root, "ubuntu")])
        joint.apply(self.root, self.proof("U-007", [self.call()], "Codex"), ["U-007.A03"])
        with self.assertRaisesRegex(ValueError, "found_by"):
            self.proof("U-007", [self.call()], "Codex", found_by="")

    def test_a_host_without_a_version_reading_proves_nothing(self):
        (self.root / "ledger/host-identity.json").write_text("[]")
        self.lease("U-007", "mcp", "ubuntu")
        with self.assertRaisesRegex(ValueError, "no 'system version'"):
            joint.apply(self.root, self.proof("U-007", [self.call()], "Codex"), ["U-007.A03"])

    # --- failures ---
    def test_a_failure_stays_also_when_it_is_seen_late(self):
        self.pass_all("AI-U-003")
        self.assertEqual(self.row("U-003")["RETAINED_AI_MCP_RESULT"], "PASS")
        self.lease("A-006", "mcp", "ubuntu")
        late = self.proof("A-006", [self.call("id-ClaudeCode")], "Claude Code")
        joint.apply(self.root, late, ["U-003.A01"], "FAIL", "expired Rule still allowed a call")
        row = self.row("U-003")
        self.assertEqual((row["RETAINED_AI_MCP_RESULT"], row["FINAL_RESULT"]), ("FAIL", "FAIL"))
        self.assertTrue(any("failure without a row in findings.tsv" in p for p in joint.verify(self.root)["first"]))

    def test_open_failure_blocker_and_retry(self):
        self.lease("AI-A-011", "mcp", "ubuntu")
        with self.assertRaisesRegex(ValueError, "cause="):
            joint.block(self.root, ["A-011.A01"], [], "BLOCKED_ENVIRONMENT", "clean.txt", "no time left")
        joint.block(self.root, ["A-011.A01"], [], "BLOCKED_ENVIRONMENT", "clean.txt", BLOCK)
        self.assertEqual(joint.close(self.root, "AI-A-011", "DONE", "clean.txt")["result"], "BLOCKED_ENVIRONMENT")
        self.assertEqual(self.row("A-011")["RETAINED_AI_MCP_RESULT"], "BLOCKED_ENVIRONMENT")
        self.lease("AI-S-017", "mcp", "ubuntu")
        joint.apply(self.root, self.proof("AI-S-017", [self.call()], "Codex"), ["S-017.A01"], "FAIL", "client accepted the wrong name")
        with self.assertRaisesRegex(ValueError, "does not remove an observed failure"):
            joint.apply(self.root, self.proof("AI-S-017", [self.call()], "Codex"), ["S-017.A01"])
        self.assertEqual(self.row("S-017")["FINAL_RESULT"], "FAIL")
        joint.apply(self.root, self.proof("AI-S-017", [self.call()], "Codex"), ["S-017.A01"], "PASS", cli.RETEST + " the test used the old name")

    def test_ai_administration_counts_for_its_scenario(self):
        self.pass_all("A-006")
        row = self.row("A-006")
        self.assertEqual((row["RETAINED_AI_MCP_RESULT"], row["DIRECT_RESULT"], row["FINAL_RESULT"]), ("PASS", "NOT_RUN", "IN_PROGRESS"))

    # --- rows for the release gate ---
    def direct(self, sid, result, root=None):
        """Direct ledger as it is after real work; its own rules have their own tests."""
        root = root or self.root
        rows = cli.read_ledger(root)
        next(r for r in rows if r["SCENARIO_ID"] == sid).update(RESULT=result, EVIDENCE="clean.txt", INSTALLED_HEAD=HEAD, END_UTC=self.clock(),
            SKIP_REASON="NO_APPROVED_NUMERIC_SLO: none" if "NUMERIC" in result else "")
        cli.write_atomic(cli.ledger_path(root), rows)
        with life.transaction(root) as (state, _):
            state["history"].append({"scenario_id": sid, "namespace": "x" + sid, "result": result, "started_utc": self.clock(), "ended_utc": self.clock(),
                                     "targets": [], "resources": {}, "cleanup_receipt": life.evidence(root, "clean.txt")})

    def test_load_without_an_approved_limit_can_pass_and_says_so(self):
        self.direct("P-003", "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED")
        row = self.row("P-003")
        self.assertEqual((row["DIRECT_RESULT"], row["FINAL_RESULT"], row["BLOCK_REASON"]), ("PASS", "PASS", joint.NUMERIC))
        self.assertEqual(joint.verify(self.root)["numeric_not_qualified"], ["P-003"])
        self.direct("P-004", "MEASURED_NOT_QUALIFIED")
        self.assertNotEqual(self.row("P-004")["FINAL_RESULT"], "PASS")

    def test_a_late_direct_failure_changes_the_canonical_row(self):
        self.direct("P-002", "PASS")
        self.assertEqual(self.row("P-002")["FINAL_RESULT"], "PASS")
        data = cli.read_criteria(self.root)
        data["late_failures"] = [{"criterion": "P-002.01", "result": "FAIL", "evidence": "clean.txt"}]
        cli.write_json_atomic(cli.criterion_path(self.root), data)
        joint.checkpoint(self.root)
        rows = joint.read_table(self.root / "ledger/scenario-results.tsv", joint.FIELDS)
        self.assertEqual(next(r for r in rows if r["SCENARIO_ID"] == "P-002")["FINAL_RESULT"], "FAIL")

    def test_an_edited_row_or_proof_is_found(self):
        self.pass_all("AI-A-007")
        joint.checkpoint(self.root)
        path = self.root / "ledger/scenario-results.tsv"
        path.write_text(path.read_text().replace("NOT_RUN", "PASS"))
        self.assertIn("scenario-results.tsv is not current; run checkpoint", joint.verify(self.root)["first"])
        name = next(a["evidence"] for a in joint.read_ai(self.root)["attempts"])
        (self.root / name).write_text("{}")
        with self.assertRaisesRegex(ValueError, "AI evidence changed"):
            joint.derive(self.root)

    def complete(self, root):
        """Everything passed: the Direct side is set, the AI side takes its real path."""
        book = companion.read(root)
        for sid in joint.read_campaign(root)["scenarios"]:
            if sid.startswith("X-"):
                joint.scope_out(root, sid, "OWNER-2026-12-25 https://example.test/1 Plugin is outside this release", "clean.txt")
            elif sid not in cli.EXCLUDED and sid != "P-019":
                self.direct(sid, "PASS", root)
        with life.transaction(root) as (state, _):
            state["history"].append({"scenario_id": "O-013", "namespace": "forms", "result": "SUSPENDED", "started_utc": self.clock(), "ended_utc": "2026-12-31T00:00:00+00:00",
                                     "targets": ["server"], "resources": {"server": "exclusive"}, "servers": ["server"], "cleanup_receipt": life.evidence(root, "clean.txt")})
            entry = dict(state["history"][-1])
        self.count += 1
        name = proofs.save(root, "forms.json", {"scenario": "O-013", "installed_head": HEAD, "found_by": "HELP", "started_utc": self.clock.go(1),
                           "ended_utc": self.clock.go(1), "steps": [{"on": "server", "typed": "show status", "exit": 0, "utc": self.clock(), "output": "clean.txt"}]}, entry)
        cell = {"result": "PASS", "evidence": name, "receipt_sha256": life.evidence(root, name)["sha256"], "target": "server"}
        for fid, form in book["plan"]["commands"].items():
            book["results"][fid] = {c: cell for c in form["cells"]}
        for da in book["plan"]["ai"]:
            book["results"][da] = {"server": cell}
        cli.write_json_atomic(companion.ledger(root), book)
        plan_ = cli.read_criteria(root)
        done = {"result": "PASS", "evidence": name, "receipt_sha256": cell["receipt_sha256"], "reason": ""}
        plan_["results"] = {c: dict(done, attempts=[done]) for c in plan_["results"]}
        cli.write_json_atomic(cli.criterion_path(root), plan_)
        for da in companion.ai_cells():
            with life.transaction(root) as (state, _):
                state["history"].append({"scenario_id": da, "namespace": da, "result": "PASS", "started_utc": self.clock(), "ended_utc": self.clock(),
                                         "targets": [], "resources": {}, "cleanup_receipt": life.evidence(root, "clean.txt")})
        with patch.dict(plan.CASES, {"P-011": []}):
            for sid in [s for s in cli.EXCLUDED if not s.startswith("X-")] + list(life.AI_PARTS):
                self.pass_all(sid, root)

    def test_a_complete_run_satisfies_the_release_gate_and_two_runs_share_nothing(self):
        with patch.object(proofs, "check_identity"):
            self.complete(self.root)
            joint.checkpoint(self.root)
            second = self.start("pass2", "PASS2")
            self.complete(second)
            joint.checkpoint(second)
        self.assertEqual({r["FINAL_RESULT"] for r in joint.derive(self.root)}, {"PASS", "NOT_APPLICABLE"})
        for root in (self.root, second):
            report = joint.trace(root)
            rows = joint.read_table(root / "ledger/cli-command-traceability.tsv", joint.TRACE_FIELDS)
            self.assertGreater(len(rows), 900)
            self.assertEqual({"U-007", "U-011", "C-006", "P-011", "O-013", "O-014"} - {r["SCENARIO_ID"] for r in rows}, set())
            self.assertTrue(report["incomplete"])  # the one test proof typed only 'show status'
            for r in rows:
                r["DISCOVERY_SOURCE"] = r["DISCOVERY_SOURCE"] or "HELP"
            joint.write_table(root / "ledger/cli-command-traceability.tsv", joint.TRACE_FIELDS, rows)
        with patch.object(joint, "git", lambda *a: subprocess.CompletedProcess(a, 0, cli.CANONICAL.read_bytes(), b"")):
            for root in (self.root, second):
                report = joint.verify(root)
                self.assertEqual(report["first"], [])
                self.assertTrue(report["ledgers_ready_for_release_gate"])
            self.assertEqual(joint.pair(self.root, second)["problems"], [])
            self.assertIn("name the PASS1 directory first", joint.pair(second, self.root)["problems"][0])
            # The same work under another proof name is still the same work.
            with patch.object(joint, "actions", lambda root: {("server", "show status", "2026-12-25T00:00:00+00:00", "")}):
                self.assertIn("1 actions of the first run are shown again as the second run, first: server show status",
                              joint.pair(self.root, second)["problems"][0])
            trace = second / "ledger/cli-command-traceability.tsv"
            kept = trace.read_bytes()
            rows = joint.read_table(trace, joint.TRACE_FIELDS)
            rows[0]["DIRECT_EVIDENCE"] = "another.json"
            joint.write_table(trace, joint.TRACE_FIELDS, rows)
            self.assertIn("cli-command-traceability.tsv is not what the proofs show; run trace", joint.verify(second)["first"])
            trace.write_bytes(kept)
            with patch.object(joint, "receipts", lambda root: {"same"}):
                self.assertIn("1 proofs or log rows are used in both runs", joint.pair(self.root, second)["problems"])

    # --- stop, resume, side by side ---
    def test_suspend_resume_and_parallel_writers(self):
        self.lease("U-007", "mcp", "ubuntu")
        names = [(self.proof("U-007", [self.call("id-" + c)], c), c) for c in CLIENTS]
        errors = []

        def work(name):
            try:
                joint.apply(self.root, name, ["U-007.A01"])
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)
        threads = [threading.Thread(target=work, args=(n,)) for n, _ in names]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])
        self.assertEqual({c["result"] for c in joint.read_ai(self.root)["results"]["U-007.A01"].values()}, {"PASS"})
        life.suspend(self.root, "U-007", "reconnect each client in a new session", "DONE", "clean.txt")
        self.assertEqual(self.row("U-007")["FINAL_RESULT"], "IN_PROGRESS")
        self.lease("A-006", "mcp")
        life.suspend(self.root, "A-006", "continue with the second client", "DONE", "clean.txt")
        life.begin(self.root, "U-007", ["mcp", "ubuntu"], "u-007-b")
        joint.apply(self.root, self.proof("U-007", [self.call("id-Codex")], "Codex", state=2), ["U-007.A02"])
        self.assertEqual({c["result"] for c in joint.read_ai(self.root)["results"]["U-007.A01"].values()}, {"PASS"})

    def test_a_stop_while_writing_leaves_the_old_ledger(self):
        self.lease("U-007", "mcp", "ubuntu")
        name = self.proof("U-007", [self.call()], "Codex")
        before = joint.ai_path(self.root).read_bytes()
        with patch.object(joint.life, "atomic", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            joint.apply(self.root, name, ["U-007.A03"])
        self.assertEqual(joint.ai_path(self.root).read_bytes(), before)
        joint.apply(self.root, name, ["U-007.A03"])
        joint.apply(self.root, name, ["U-007.A03"])  # the same call again adds nothing
        self.assertEqual(joint.read_ai(self.root)["results"]["U-007.A03"]["Codex"]["result"], "PASS")


if __name__ == "__main__":
    unittest.main()
