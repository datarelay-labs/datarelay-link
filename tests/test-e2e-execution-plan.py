#!/usr/bin/env python3
"""Execution plan, platform cells, continuation and companion ledger. No host contact."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import cli_e2e_companion as companion
import cli_only_e2e_inventory as cli
import e2e_execution_plan as plan
import e2e_host_inventory as inventory
import e2e_scenario_lifecycle as life
import generate_full_user_e2e_inventory as full

HEAD = "a" * 40
BLOCK = "cause=public DNS zone missing; attempted=set server publication-domain; error=NXDOMAIN; alternative=no other zone in the estate"


def host(alias, profile, kind="linux"):
    return {"ssh_alias": alias, "role": "agent" if kind == "linux" else "native-agent", "disposable": True,
            "profile": profile, "platform_kind": kind, "expected_hostname": alias, "tunnel_user": "aella",
            "test_roles": ["native-agent"]}


def data(recovery=False):
    hosts = [{"ssh_alias": "server", "role": "server", "disposable": True, "test_roles": ["functional-server"]},
             host("ubuntu", "ubuntu-24.04"), host("debian", "debian-13"), host("rocky", "rocky-linux-9"),
             host("windows", "windows-10", "windows"), host("macos", "macos-arm64", "macos")]
    if recovery:
        hosts.append({"ssh_alias": "spare", "role": "server", "disposable": True, "test_roles": ["recovery-server"]})
    return {"version": 1, "hosts": hosts}


class PlanTest(unittest.TestCase):
    def test_plan_covers_contract_and_names_real_criteria(self):
        text = cli.CANONICAL.read_text(encoding="utf-8")
        ids = [r["SCENARIO_ID"] for r in cli.scopes(text)]
        plan.validate(ids, cli.criteria_catalog(text))
        with self.assertRaisesRegex(ValueError, "plan and contract differ"):
            plan.validate(ids[1:], cli.criteria_catalog(text))
        with patch.dict(plan.PLAN, {"U-001": dict(plan.PLAN["U-001"], after=["U-002"])}):
            with self.assertRaisesRegex(ValueError, "cycle"):
                plan.validate(ids, cli.criteria_catalog(text))

    def test_every_public_command_path_is_in_the_contract(self):
        text = cli.CANONICAL.read_text(encoding="utf-8")
        section = text.split("# 14. Complete CLI", 1)[1].split("# 15.", 1)[0].splitlines()
        rows = json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text(encoding="utf-8"))
        paths = [" ".join(r["path"]) for r in rows if not r.get("hidden")]
        self.assertEqual([p for p in paths if not any(l == p or l.startswith(p + " ") for l in section)], [])

    def test_schedule_respects_locks_and_runs_everything_once(self):
        ids = plan.cli_ids()
        for recovery in (False, True):
            result = plan.simulate(ids, plan.estate_hosts(), recovery)
            log = result["log"]
            self.assertEqual({t["sid"] for t in log}, set(ids))
            for i, a in enumerate(log):
                for b in log[i + 1:]:
                    if a["begin"] < b["end"] and b["begin"] < a["end"]:
                        self.assertFalse(set(a["hosts"]) & set(b["hosts"]), (a, b))
                    if a["start"] < b["end"] and b["start"] < a["end"] and a["server"] == b["server"]:
                        self.assertEqual((a["mode"], b["mode"]), ("shared", "shared"), (a, b))
            for t in log:
                for before in plan.predecessors(t["sid"], ids):
                    parts = [p for p in log if p["sid"] == before]
                    same = [p for p in parts if set(p["cells"]) & set(t["cells"])]
                    self.assertTrue(all(t["begin"] >= p["end"] for p in same) and (same or any(t["begin"] >= p["end"] for p in parts)),
                                    (t["sid"], before))
        self.assertNotIn("P-019", ids)

    def test_load_case_keeps_contract_durations(self):
        """The numbers are read from the contract, so neither side can change alone."""
        text = cli.CANONICAL.read_text(encoding="utf-8")
        for line in ("WARMUP=60s", "STEADY_STATE_EACH_CASE=300s", "SOAK=3600s", "PERFORMANCE_POINT_SAMPLES=AT_LEAST_3_AFTER_WARMUP_WHERE_MEASURABLE"):
            self.assertIn(line, text)
        self.assertEqual((plan.WARMUP_MIN, plan.STEADY_MIN, plan.SAMPLES, plan.SOAK_MIN["P-013"]), (1, 5, 3, 60))
        self.assertEqual(sum(len(v) for v in plan.CASES.values()), 50)
        self.assertEqual(plan.timing("P-013")["held"], plan.PLAN["P-013"]["core"])

    def test_repetitions_are_not_below_the_contract(self):
        least = {"cycle": 3, "fresh": 2, "refused": 1, "recovery": 3, "round": 3, "fault": 2, "contexts": 2, "state": 2}
        for sid in plan.PLAN:
            for kind, count in plan.repeats(sid).items():
                if sid != "C-001":  # one state of the whole fleet, not a race
                    self.assertGreaterEqual(count, least[kind], (sid, kind))

    def test_estimate_separates_the_three_results(self):
        rows = plan.estimate(plan.estate_hosts())
        one = {name: v[0]["one_pass"] for name, v in rows.items()}
        self.assertLess(one["CLI_ONLY_E2E"], one["ALL_CLI_USER_JOURNEYS"])
        for v in rows.values():
            for r in v:
                self.assertEqual(r["two_passes"], 2 * r["one_pass"])
                self.assertGreaterEqual(r["one_pass"], r["chain_minutes"])


class RunTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path.home())
        self.root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {"DRLINK_E2E_COORDINATION_DIR": str(self.root / "coord")})
        self.env.start()
        # Durability is not under test here; a shared disk makes each flush slow.
        self.bound = [patch.object(m, "bound_installed_head") for m in (cli, companion)] + [patch("os.fsync")]
        for b in self.bound:
            b.start()
        companion.initialize(self.root, HEAD, host_inventory=data())
        (self.root / "action.txt").write_text("synthetic fixture")
        (self.root / "cleanup.txt").write_text("synthetic cleanup")

    def tearDown(self):
        for b in self.bound:
            b.stop()
        self.env.stop()
        self.tmp.cleanup()

    def begin(self, sid, *hosts, ns=None):
        return life.begin(self.root, sid, ["server", *hosts], ns or sid.lower())

    def criterion(self, cid, result, target, reason=""):
        cli.record_criterion(self.root, cid, result=result, installed_head=HEAD, target=target,
                             command="fixture", evidence="action.txt", reason=reason)

    def close(self, sid, result, target, **extra):
        return cli.record(self.root, sid, **{**dict(result=result, target=target, installed_head=HEAD, command="fixture",
                          cleanup="DONE", evidence="action.txt", skip_reason="", notes="", cleanup_evidence="cleanup.txt"), **extra})

    def state(self, cid):
        return cli.read_criteria(self.root)["results"][cid]

    def test_one_linux_host_does_not_pass_windows_and_macos(self):
        self.begin("U-001", "ubuntu", "windows", "macos")
        for n in (1, 2, 3):
            self.criterion(f"U-001.0{n}", "PASS", "ubuntu")
        self.assertEqual(self.state("U-001.01")["result"], "NOT_RUN")
        self.assertEqual(cli.open_cells(self.state("U-001.01")), ["windows", "macos"])
        with self.assertRaisesRegex(ValueError, "finish every"):
            self.close("U-001", "PASS", "server;ubuntu")
        for n in (1, 2, 3):
            self.criterion(f"U-001.0{n}", "PASS", "windows;macos")
        self.assertEqual(self.close("U-001", "PASS", "server;ubuntu;windows;macos")["RESULT"], "PASS")

    def test_wrong_platform_is_no_receipt(self):
        self.begin("U-006", "ubuntu", "windows")
        with self.assertRaisesRegex(ValueError, "does not prove"):
            self.criterion("U-006.01", "PASS", "windows")

    def test_suspend_frees_hosts_and_continues_on_another_platform(self):
        self.begin("U-001", "ubuntu")
        for n in (1, 2, 3):
            self.criterion(f"U-001.0{n}", "PASS", "ubuntu")
        with self.assertRaisesRegex(ValueError, "next user goal"):
            cli.suspend(self.root, "U-001", continuation="", cleanup="DONE", cleanup_evidence="cleanup.txt")
        cli.suspend(self.root, "U-001", continuation="Publish SSH on Windows and macOS", cleanup="DONE", cleanup_evidence="cleanup.txt")
        row = next(r for r in cli.read_ledger(self.root) if r["SCENARIO_ID"] == "U-001")
        self.assertEqual((row["RESULT"], row["END_UTC"]), ("IN_PROGRESS", ""))
        self.begin("U-002", "ubuntu")
        work = {w["scenario_id"]: w for w in plan.next_work(self.root)}
        self.assertEqual((work["U-002"]["state"], work["U-001"]["state"]), ("ACTIVE", "CONTINUE"))
        self.assertEqual(work["U-001"]["open"]["U-001.01"], ["windows", "macos"])
        self.assertEqual(list(work)[:2], ["U-002", "U-001"])
        entry = self.begin("U-001", "windows", "macos")
        self.assertEqual(entry["continues"], "Publish SSH on Windows and macOS")
        for n in (1, 2, 3):
            self.criterion(f"U-001.0{n}", "PASS", "windows;macos")
        self.close("U-001", "PASS", "server;windows;macos")
        self.assertNotIn("U-001", {w["scenario_id"] for w in plan.next_work(self.root)})
        self.assertEqual(plan.pace(self.root)["closed"], 1)

    def test_blocker_needs_an_attempt_and_is_not_unfinished_work(self):
        self.begin("A-018", "ubuntu", "windows", "macos")
        for text in ("no time left", "cause=session ended; attempted=none yet; error=none seen; alternative=none known",
                     "cause=미실행 항목; attempted=none yet; error=none seen; alternative=none known"):
            with self.assertRaisesRegex(ValueError, "blocker"):
                self.criterion("A-018.04", "BLOCKED_ENVIRONMENT", "ubuntu", text)
        self.criterion("A-018.04", "BLOCKED_ENVIRONMENT", "ubuntu", BLOCK)
        self.assertEqual(self.state("A-018.04")["result"], "BLOCKED_ENVIRONMENT")

    def test_failure_is_not_replaced_and_attempts_stay(self):
        self.begin("S-002", "ubuntu")
        self.criterion("S-002.01", "FAIL", "ubuntu", "state changed after a refused command")
        with self.assertRaisesRegex(ValueError, "does not remove"):
            self.criterion("S-002.01", "PASS", "ubuntu")
        self.criterion("S-002.01", "PASS", "ubuntu", cli.RETEST + " the receipt was from another host")
        self.assertEqual([a["result"] for a in self.state("S-002.01")["attempts"]], ["FAIL", "PASS"])

    def test_partial_platform_with_proven_blocker_closes_as_partial(self):
        self.begin("U-001", "ubuntu", "windows", "macos")
        for n in (1, 2, 3):
            self.criterion(f"U-001.0{n}", "PASS", "ubuntu;windows")
            self.criterion(f"U-001.0{n}", "BLOCKED_ENVIRONMENT", "macos", BLOCK)
        with self.assertRaisesRegex(ValueError, "PARTIAL"):
            self.close("U-001", "BLOCKED_ENVIRONMENT", "server;ubuntu", skip_reason=BLOCK)
        self.assertEqual(self.close("U-001", "PARTIAL", "server;ubuntu", skip_reason=BLOCK)["RESULT"], "PARTIAL")

    def test_stop_between_row_and_lease_is_finished_by_the_same_command(self):
        self.begin("S-002", "ubuntu")
        for n in (1, 2, 3):
            self.criterion(f"S-002.0{n}", "PASS", "ubuntu")

        def stop(*args, commit_parent=None, **kwargs):
            commit_parent()
            raise KeyboardInterrupt
        with patch.object(life, "close", side_effect=stop), self.assertRaises(KeyboardInterrupt):
            self.close("S-002", "PASS", "server;ubuntu")
        self.assertTrue(life.active(self.root, "S-002"))
        self.close("S-002", "PASS", "server;ubuntu")
        self.assertIsNone(life.active(self.root, "S-002"))
        with self.assertRaisesRegex(ValueError, "freeze passed"):
            self.close("S-002", "PASS", "server;ubuntu")

    def test_failed_agent_cleanup_does_not_stop_the_server(self):
        self.begin("S-002", "ubuntu")
        for n in (1, 2, 3):
            self.criterion(f"S-002.0{n}", "PASS", "ubuntu")
        self.close("S-002", "FAIL", "server;ubuntu", cleanup="FAILED", skip_reason="Agent did not uninstall", failed_targets=["ubuntu"])
        self.begin("S-014", "debian")
        with self.assertRaisesRegex(ValueError, "cleanup"):
            self.begin("O-013", "ubuntu")
        with self.assertRaisesRegex(ValueError, "outside"):
            cli.suspend(self.root, "S-014", continuation="continue with selectors", cleanup="FAILED",
                        cleanup_evidence="cleanup.txt", failed_targets=["rocky"])

    def test_shared_server_planes_and_exclusive_scenarios(self):
        self.begin("U-006", "ubuntu", "rocky")
        with self.assertRaisesRegex(ValueError, "#ia"):
            self.begin("A-005", "debian", "windows")
        self.assertIn("server", life.available(self.root, "A-005")["busy_or_cleanup"])
        self.begin("S-014", "debian")
        with self.assertRaisesRegex(ValueError, "unfinished scenario"):
            self.begin("A-004", "windows")

    def test_recovery_server_only_for_rebuild_scenarios(self):
        root = self.root / "two"
        root.mkdir(mode=0o700)
        inventory.validate(data(True))
        cli.initialize(root, cli.CANONICAL.read_text(encoding="utf-8"), HEAD, host_inventory=data(True))
        life.begin(root, "S-014", ["server", "ubuntu"], "names")
        life.begin(root, "A-009", ["spare", "debian"], "restore")
        with self.assertRaisesRegex(ValueError, "assigned candidates"):
            life.begin(root, "O-013", ["spare", "rocky"], "one-resource")

    def test_missing_platform_is_reported_not_dropped(self):
        root = self.root / "small"
        root.mkdir(mode=0o700)
        small = {"version": 1, "hosts": data()["hosts"][:3]}
        cli.initialize(root, cli.CANONICAL.read_text(encoding="utf-8"), HEAD, host_inventory=small)
        missing = cli.read_criteria(root)["platforms_not_assigned"]
        self.assertIn("U-001.01", missing["windows"])
        self.assertIn("U-006.01", missing["linux-rpm"])
        out = subprocess.run([sys.executable, str(ROOT / "tools/cli_only_e2e_inventory.py"), "summary", "--run-root", str(root)],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("macos", json.loads(out)["PLATFORMS_NOT_ASSIGNED"])

    def test_full_run_checks_platforms_of_the_direct_persona(self):
        root = self.root / "full"
        root.mkdir(mode=0o700)
        full.write_inventory(root=root, content=cli.CANONICAL.read_text(encoding="utf-8"), repo_head=HEAD, host_inventory=data())
        (root / "action.txt").write_text("synthetic fixture")
        first = plan.next_work(root)
        self.assertEqual({w["scenario_id"] for w in first}, {s for s in plan.PLAN if s[:3] not in ("DA-", "AI-")})
        life.begin(root, "U-001", ["server", "ubuntu", "windows", "macos"], "full-one")
        names = json.loads(life.path(root).read_text())["plan"]["U-001"]["criteria"]

        def receipts(targets):
            for role, result in (("direct", "PASS"), ("ai", "NOT_APPLICABLE")):
                (root / (role + ".json")).write_text(json.dumps({"scenario_id": "U-001", "role": role, "criteria": [
                    {"id": c, "result": result, "reason": "no AI step", "evidence": "action.txt", "targets": targets} for c in names]}))
            return life.close(root, "U-001", "PASS", "DONE", "action.txt", "", {"direct": "direct.json", "ai": "ai.json"})
        with self.assertRaisesRegex(ValueError, "windows, macos"):
            receipts(["ubuntu"])
        self.assertEqual(receipts(["ubuntu", "windows", "macos"])["result"], "PASS")

    def test_companion_covers_commands_and_ai_cells(self):
        forms = companion.variants()
        rows = json.loads((ROOT / "lib/frp_cli_final_commands.json").read_text(encoding="utf-8"))
        self.assertEqual({v["path"] for v in forms.values()}, {" ".join(r["path"]) for r in rows if not r.get("hidden")})
        used = {v["form"] for v in forms.values()}
        for form in ("system backup /mnt/backup/server.sealed encrypted", "set ai-access <RULE> job-timeout <seconds|inherit>",
                     "set managed-host <HOST> remote-service <NAME> move cancel", "system execution … exception"):
            self.assertTrue(form in used, form)
        self.begin("O-001", "ubuntu", "windows")
        with self.assertRaisesRegex(ValueError, "outside scenario lease"):
            companion.record(self.root, "show.status#01", "O-001", result="PASS", target="macos", installed_head=HEAD, command="show status", evidence="action.txt")
        with self.assertRaisesRegex(ValueError, "pattern proves nothing"):
            companion.record(self.root, "show.status#*", "O-001", result="PASS", target="ubuntu", installed_head=HEAD, command="show status", evidence="action.txt")
        with self.assertRaisesRegex(ValueError, "pattern proves nothing"):
            companion.record(self.root, "show.status#01", "O-001", result="PASS", target="ubuntu;windows", installed_head=HEAD, command="show status", evidence="action.txt")
        changed = companion.record(self.root, "show.status#01", "O-001", result="PASS", target="ubuntu", installed_head=HEAD, command="show status", evidence="action.txt")
        self.assertEqual(changed, ["show.status#01@linux"])
        self.assertEqual(companion.remaining(self.root, "show status")[0]["open"], ["server", "windows", "macos"])
        cli.suspend(self.root, "O-001", continuation="Repeat discovery on macOS", cleanup="NO_OWNED_RESOURCES", cleanup_evidence="cleanup.txt")
        self.begin("DA-01")
        with self.assertRaisesRegex(ValueError, "record the result first"):
            companion.close(self.root, "DA-01", "DONE", "cleanup.txt")
        companion.record(self.root, "DA-01", "DA-01", result="PASS", target="server", installed_head=HEAD, command="set mcp-server", evidence="action.txt")
        companion.close(self.root, "DA-01", "DONE", "cleanup.txt")
        report = companion.summary(self.root)
        self.assertEqual(report["ai_administration"]["PASS"], 1)
        self.assertFalse(report["ALL_CLI_USER_JOURNEYS_PASS"] or report["CLI_ONLY_E2E_PASS"] or report["FULL_USER_E2E_PASS"])
        self.assertEqual(report["open_leases"], ["O-001"])

    def test_whole_run_can_reach_pass(self):
        """Every mandatory scenario can be opened, recorded and closed with the planned hosts."""
        agents = ["ubuntu", "debian", "rocky", "windows", "macos"]
        everyone = ";".join(["server", *agents])
        book = json.loads(companion.ledger(self.root).read_text())
        for cells in book["results"].values():
            for cell in cells:
                cells[cell] = {"result": "BLOCKED_TOOLING"}  # the command ledger is not under test here
        cli.write_json_atomic(companion.ledger(self.root), book)
        order = plan.validate([s for s in plan.PLAN if s[:3] not in ("DA-", "AI-")], cli.criteria_catalog())
        in_run = [s for s in plan.cli_ids(companion=False) if s != "P-019"]
        for sid in sorted(in_run, key=lambda s: order[s]):
            self.begin(sid, *agents)
            for cid in [c for c in cli.criteria_catalog() if c.startswith(sid + ".")]:
                self.criterion(cid, "PASS", everyone)
            result = "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED" if sid.startswith("P-") else "PASS"
            self.close(sid, result, everyone, skip_reason="NO_APPROVED_NUMERIC_SLO: none approved" if sid.startswith("P-") else "")
        report = cli.summary(cli.read_ledger(self.root), cli.read_criteria(self.root))
        self.assertTrue(report["CLI_FUNCTIONAL_E2E_PASS"] and report["EXECUTABLE_SCOPE_COMPLETE"])
        self.assertFalse(report["PERFORMANCE_NUMERIC_QUALIFIED"])


    def test_next_needs_the_platform_not_the_closed_predecessor(self):
        self.begin("U-001", "ubuntu", "debian")
        for n in (1, 2, 3):
            self.criterion(f"U-001.0{n}", "PASS", "ubuntu")
        work = {w["scenario_id"]: w for w in plan.next_work(self.root)}
        self.assertEqual((work["U-005"]["waits_for"], work["U-005"]["ready_platforms"]), ([], ["linux"]))
        self.assertEqual(work["U-008"]["ready_platforms"], ["linux"])
        self.assertEqual(work["S-022"]["waits_for"], ["U-002"])
        self.assertEqual(work["U-003"]["waits_for"], [])  # Linux only
        self.assertIn("U-003", work["S-001"]["proof_can_come_from"])
        mechanical = [v for v in companion.variants().values() if v["primary"] == "U-013" and "windows" in v["cells"]]
        self.assertEqual(work["U-013"]["open_forms"]["windows"], len(mechanical))

    def test_prepare_lock_unlock(self):
        entry = life.begin(self.root, "A-018", ["server", "ubuntu"], "names", prepare=True)
        self.assertNotIn("server", entry["resources"])
        self.begin("S-014", "debian")
        with self.assertRaisesRegex(ValueError, "unfinished scenario"):
            life.lock(self.root, "A-018")
        cli.suspend(self.root, "S-014", continuation="continue with selectors", cleanup="DONE", cleanup_evidence="cleanup.txt")
        self.assertEqual(life.lock(self.root, "A-018")["resources"]["server"], "exclusive")
        with self.assertRaisesRegex(ValueError, "unfinished scenario"):
            self.begin("S-002", "debian")
        life.unlock(self.root, "A-018", "cleanup.txt")
        self.begin("S-002", "debian")
        self.assertEqual(len(life.alone(life.active(self.root, "A-018"))), 1)
        with self.assertRaisesRegex(ValueError, "Server alone is prepared"):
            life.begin(self.root, "U-002", ["server", "rocky"], "web", prepare=True)

    def test_extend_and_release_platform_lanes(self):
        self.begin("U-001", "ubuntu")
        self.begin("U-002", "windows")
        with self.assertRaisesRegex(ValueError, "unfinished scenario"):
            life.extend(self.root, "U-001", ["windows"])
        life.extend(self.root, "U-001", ["macos"])
        with self.assertRaisesRegex(ValueError, "leased Agent hosts"):
            life.release(self.root, "U-001", ["server"], "DONE", "cleanup.txt")
        life.release(self.root, "U-001", ["ubuntu"], "DONE", "cleanup.txt")
        self.begin("S-014", "ubuntu")
        entry = life.active(self.root, "U-001")
        self.assertIsNotNone(life.held(entry, "ubuntu")[0][1])
        self.assertIsNone(life.held(entry, "macos")[0][1])
        life.release(self.root, "U-001", ["macos"], "FAILED", "cleanup.txt")
        with self.assertRaisesRegex(ValueError, "cleanup"):
            self.begin("O-013", "macos")

    def test_lost_run_is_freed_only_without_its_ledger(self):
        lost = self.root / "lost"
        lost.mkdir(mode=0o700)
        cli.initialize(lost, cli.CANONICAL.read_text(encoding="utf-8"), HEAD, host_inventory=data())
        life.begin(lost, "S-014", ["server", "rocky"], "lost-one")
        with self.assertRaisesRegex(ValueError, "still has its ledger"):
            life.forget(self.root, str(lost.resolve()), "cleanup.txt")
        life.path(lost).unlink()
        with self.assertRaisesRegex(ValueError, "RESOURCE_BUSY"):
            self.begin("O-013", "rocky")
        life.forget(self.root, str(lost.resolve()), "cleanup.txt")
        self.begin("O-013", "rocky")


class EstateTest(unittest.TestCase):
    def test_estate_comparison_names_differences(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config"
            config.write_text("Host server ubuntu extra\n HostName fixture\n")
            report = plan.check_estate(data(), config)
        self.assertIn("extra", report["ssh_alias_not_registered"])
        self.assertIn("windows", report["registered_without_ssh_alias"])
        self.assertIn("frp-e2e-server", report["documented_but_not_registered"])
        self.assertEqual(report["reachability"], "not-tested")


if __name__ == "__main__":
    unittest.main()
