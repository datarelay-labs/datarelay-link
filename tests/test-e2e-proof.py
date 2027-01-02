#!/usr/bin/env python3
"""Proof receipts: what one action may prove and what it may not. Synthetic, no host contact."""
from pathlib import Path
import datetime as dt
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
import e2e_proof as proofs
import e2e_scenario_lifecycle as life

HEAD = "a" * 40


def host(alias, profile, kind="linux"):
    return {"ssh_alias": alias, "role": "agent" if kind == "linux" else "native-agent", "disposable": True, "profile": profile,
            "platform_kind": kind, "expected_hostname": alias, "tunnel_user": "aella", "test_roles": ["native-agent"]}


ESTATE = {"version": 1, "hosts": [
    {"ssh_alias": "server", "role": "server", "disposable": True, "test_roles": ["functional-server"]},
    host("ubuntu", "ubuntu-24.04"), host("rocky", "rocky-linux-9"), host("windows", "windows-10", "windows"),
    host("macos", "macos-arm64", "macos")]}


class Clock:
    """Time moves only when a test says so."""
    def __init__(self):
        self.t = dt.datetime(2026, 12, 25, tzinfo=dt.timezone.utc)

    def __call__(self):
        return self.t.isoformat(timespec="seconds")

    def go(self, seconds):
        self.t += dt.timedelta(seconds=seconds)
        return self()


class Run(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.clock = Clock()
        for ctx in (patch.dict(os.environ, {"DRLINK_E2E_COORDINATION_DIR": str(self.root / "coord")}), patch("os.fsync"),
                    patch.object(cli, "bound_installed_head"), patch.object(companion, "bound_installed_head"),
                    patch.object(life, "now", self.clock)):
            ctx.start()
            self.addCleanup(ctx.stop)
        companion.initialize(self.root, HEAD, host_inventory=ESTATE, proof=True)
        (self.root / "clean.txt").write_text("read back")
        self.count = 0

    def proof(self, sid, steps, observed, *, repeat=("cycle", 1), context="idle", seconds=60, load=None, start=None, head=HEAD):
        """steps: (host, typed, exit, output, extra)"""
        begin = start or self.clock.go(1)
        rows = []
        for on, typed, code, *rest in steps:
            self.count += 1
            out = "out%d.txt" % self.count
            (self.root / out).write_text(rest[0] if rest else "ok")
            rows.append({"on": on, "typed": typed, "exit": code, "utc": begin, "output": out, **(rest[1] if len(rest) > 1 else {})})
        name = "p%d.json" % self.count
        return proofs.save(self.root, name, {
            "scenario": sid, "installed_head": head, "persona": "operator", "start_state": "namespaced objects", "variant": "shell",
            "context": context, "repeat": {"kind": repeat[0], "index": repeat[1]}, "steps": rows, "observed": observed,
            "final_state": "as intended", "started_utc": begin, "ended_utc": self.clock.go(seconds), **({"load": load} if load else {})})

    def result(self, cid):
        return cli.read_criteria(self.root)["results"][cid]

    def close(self, sid, target, result="PASS", **extra):
        return cli.record(self.root, sid, **{**dict(result=result, target=target, installed_head=HEAD, command="x", cleanup="DONE",
                          evidence="clean.txt", skip_reason="", notes="", cleanup_evidence="clean.txt"), **extra})


class ProofTest(Run):
    def test_pass_needs_a_proof_and_three_real_cycles(self):
        life.begin(self.root, "U-001", ["server", "ubuntu", "windows", "macos"], "ssh")
        with self.assertRaisesRegex(ValueError, "proof receipt"):
            cli.record_criterion(self.root, "U-001.01", result="PASS", installed_head=HEAD, target="ubuntu", command="x", evidence="clean.txt", reason="")
        every = {a: "login and equal hash" for a in ("ubuntu", "windows", "macos")}
        wanted = ["U-001.01", "U-001.02", "U-001.03"]
        first = self.proof("U-001", [(a, "show remote-services", 0) for a in every], every)
        companion.apply(self.root, first, wanted)
        self.assertEqual(self.result("U-001.01")["result"], "PASS")
        with self.assertRaisesRegex(ValueError, "cycle 1 of 3"):
            self.close("U-001", "server;ubuntu;windows;macos")
        again = self.proof("U-001", [("ubuntu", "show remote-services", 0)], {"ubuntu": "login and equal hash"})
        companion.apply(self.root, again, wanted)  # the same repeat number does not count twice
        for n in (2, 3):
            with self.assertRaisesRegex(ValueError, "cycle %d of 3" % (n - 1)):
                self.close("U-001", "server;ubuntu;windows;macos")
            companion.apply(self.root, self.proof("U-001", [("ubuntu", "show remote-services", 0)], {"ubuntu": "login and equal hash"}, repeat=("cycle", n)), wanted)
        self.assertEqual(self.close("U-001", "server;ubuntu;windows;macos")["RESULT"], "PASS")

    def test_host_time_lease_and_identity_are_checked(self):
        life.begin(self.root, "U-001", ["server", "ubuntu"], "ssh")
        early = self.clock()
        bad = self.proof("U-001", [("windows", "show status", 0)], {"windows": "login worked well"})
        with self.assertRaisesRegex(ValueError, "not leased"):
            companion.apply(self.root, bad, ["U-001.01"])
        old = self.proof("U-001", [("ubuntu", "show status", 0)], {"ubuntu": "login worked well"}, start="2026-12-24T00:00:00+00:00")
        with self.assertRaisesRegex(ValueError, "no lease"):
            companion.apply(self.root, old, ["U-001.01"])
        good = self.proof("U-001", [("ubuntu", "show status", 0)], {"ubuntu": "login worked well"})
        with self.assertRaisesRegex(ValueError, "no effect on"):
            cli.record_criterion(self.root, "U-001.01", result="PASS", installed_head=HEAD, target="ubuntu;server", command="x", evidence=good, reason="")
        draft = json.loads((self.root / good).read_text())
        for field, value, message in (("source_head", "b" * 40, "another run or candidate"), ("run_id", "other", "another run"),
                                      ("observed", {}, "observed effect"), ("steps", [], "typed command")):
            (self.root / "forged.json").write_text(json.dumps(dict(draft, **{field: value})))
            with self.assertRaisesRegex(ValueError, message):
                companion.apply(self.root, "forged.json", ["U-001.01"])
        (self.root / draft["steps"][0]["output"]).write_text("edited later")
        with self.assertRaisesRegex(ValueError, "output of a step changed"):
            companion.apply(self.root, good, ["U-001.01"])
        self.assertEqual(self.result("U-001.01")["result"], "NOT_RUN")
        self.assertTrue(early)

    def test_a_question_is_no_change_and_a_reader_changes_nothing(self):
        life.begin(self.root, "U-013", ["server", "ubuntu"], "read")
        asked = [("server", "set server ?", 0), ("server", "help set remote-access enabled", 0), ("server", "set server", 0, "x", {"key": "tab"})]
        companion.apply(self.root, self.proof("U-013", asked, {"server": "help was shown"}), [])
        bad = self.proof("U-013", [("server", "set network-object a type ip", 0)], {"server": "object was made"})
        with self.assertRaisesRegex(ValueError, "read-only scenario changed"):
            companion.apply(self.root, bad, [])

    def test_the_soak_leaves_the_server_to_readers_only(self):
        life.begin(self.root, "P-013", ["server", "ubuntu"], "soak")
        life.begin(self.root, "O-008", ["server", "rocky"], "look")
        with self.assertRaisesRegex(ValueError, "server#change"):
            life.begin(self.root, "U-001", ["server", "windows"], "change")
        with self.assertRaisesRegex(ValueError, "unfinished scenario"):
            life.begin(self.root, "P-001", ["server", "windows"], "load")

    def test_shared_proof_only_where_the_plan_names_it(self):
        life.begin(self.root, "A-013", ["server", "ubuntu"], "pool")
        p = self.proof("A-013", [("server", "show managed-services", 0)], {"ubuntu": "maximum, refusal, reuse"})
        companion.apply(self.root, p, ["A-013.03", "S-013.03"])
        self.assertEqual(self.result("S-013.03")["cells"]["linux"]["evidence"], p)
        with self.assertRaisesRegex(ValueError, "no shared proof from A-013"):
            companion.apply(self.root, p, ["C-011.02"])
        with self.assertRaisesRegex(ValueError, "no shared proof|under load"):
            companion.apply(self.root, p, ["P-018.01"])
        self.assertEqual(self.result("C-011.02")["result"], "NOT_RUN")

    def test_linux_proof_does_not_become_windows(self):
        life.begin(self.root, "O-006", ["server", "ubuntu"], "restart")
        p = self.proof("O-006", [("ubuntu", "system restart", 0)], {"ubuntu": "same port after restart"}, repeat=("recovery", 1))
        companion.apply(self.root, p, ["U-008.01"])
        self.assertEqual({k: v["result"] for k, v in self.result("U-008.01")["cells"].items()},
                         {"linux": "PASS", "windows": "NOT_RUN", "macos": "NOT_RUN"})

    def test_server_alone_is_needed_at_the_time_of_the_action(self):
        life.begin(self.root, "A-018", ["server", "ubuntu"], "names", prepare=True)
        outside = self.proof("A-018", [("server", "set server public-hostname a.example", 0)], {"ubuntu": "name opened well"})
        life.lock(self.root, "A-018")
        inside = self.proof("A-018", [("server", "set server public-hostname a.example", 0)], {"ubuntu": "name opened well"})
        self.clock.go(1)
        life.unlock(self.root, "A-018", "clean.txt")
        with self.assertRaisesRegex(ValueError, "Server alone"):
            companion.apply(self.root, outside, ["A-018.03"])
        companion.apply(self.root, inside, ["A-018.03"])  # recorded after the Server was given back
        life.begin(self.root, "S-014", ["server", "rocky"], "shared")
        glob = self.proof("S-014", [("server", "set remote-access disabled", 0)], {"rocky": "refused as expected"})
        with self.assertRaisesRegex(ValueError, "change for the whole Server"):
            companion.apply(self.root, glob, ["S-014.01"])
        refused = self.proof("S-014", [("server", "set remote-access disabled now", 2)], {"rocky": "refused as expected"})
        companion.apply(self.root, refused, ["S-014.01"])

    def load(self, case, samples=3, steady=300, warm=60, spread=100):
        start = self.clock.t + dt.timedelta(seconds=1 + warm)
        return {"case": case, "warmup_seconds": warm, "steady_seconds": steady, "samples": [
            {"utc": (start + dt.timedelta(seconds=10 + i * spread)).isoformat(), "metrics": {"mbit": 900}} for i in range(samples)]}

    def test_load_windows_and_samples(self):
        life.begin(self.root, "P-002", ["server", "ubuntu", "rocky"], "load")
        seen = {"ubuntu": "receiver hash equal"}
        for wrong, seconds, message in ((self.load("stream", steady=120), 400, "300 s of steady"), (self.load("stream", samples=2), 400, "each third"),
                                        (self.load("stream", spread=10), 400, "each third"), (self.load("stream"), 120, "shorter than")):
            p = self.proof("P-002", [("server", "show status", 0)], seen, context="load", seconds=seconds, load=wrong)
            with self.assertRaisesRegex(ValueError, message):
                companion.apply(self.root, p, ["P-002.01"])
        for case in ("stream", "file"):
            companion.apply(self.root, self.proof("P-002", [("server", "show status", 0)], seen, context="load", seconds=400,
                                                  load=self.load(case)), ["P-002.01", "P-002.02"])
            if case == "stream":
                with self.assertRaisesRegex(ValueError, "load case file"):
                    self.close("P-002", "server;ubuntu", "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED", skip_reason="NO_APPROVED_NUMERIC_SLO: none")
        self.close("P-002", "server;ubuntu", "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED", skip_reason="NO_APPROVED_NUMERIC_SLO: none")
        short = [{"load": {"case": "soak", "steady_seconds": 1800}, "repeat": {"kind": "state", "index": i}, "scenario": "P-013",
                  "namespace": "n", "context": "load"} for i in (1, 2)]
        self.assertEqual(proofs.shortfall("P-013", short), ["one unbroken window of 60 minutes"])

    def test_forms_come_from_what_was_typed(self):
        commands = companion.variants()
        fid = lambda text: next(k for k, v in commands.items() if v["form"] == text)
        life.begin(self.root, "O-012", ["server", "ubuntu", "macos"], "place")
        wrong = "\nRemote Access policy is managed on the DRLink Server.\nNo changes were applied.\nRun this command on the DRLink Server."
        p = self.proof("O-012", [
            ("ubuntu", "drlink set remote-access zz", 1, wrong), ("ubuntu", "sudo drlink show status", 0), ("ubuntu", "show status zz", 2),
            ("macos", "set remote-access zz", 0, wrong), ("macos", "show status --json", 0), ("server", "help show status", 0, "show status: what runs"),
            ("server", "show status ?", 0, "show status [--json]"), ("server", "show status", 0, "x", {"key": "tab"})],
            {"ubuntu": "refused with the place", "macos": "answered as written"}, repeat=("read", 1))
        got = companion.apply(self.root, p, [])["forms"]
        role = fid("set remote-access on the wrong role: exit code 1 and where to run it")
        self.assertIn(role + "@linux", got)
        self.assertNotIn(role + "@macos", got)  # exit code 0 is not a refusal
        bare = self.proof("O-012", [("macos", "set remote-access zz", 1, wrong)], {"macos": "refused with the place"}, repeat=("read", 2))
        self.assertEqual(companion.apply(self.root, bare, [])["forms"], [])  # the host showed no role of its own
        self.assertIn(fid("show status") + "@linux", got)
        self.assertIn(fid("show status with an unknown word or option: exit code 2 and the right form") + "@linux", got)
        self.assertIn(fid("show status ?, help and Tab show the form and change nothing") + "@server", got)
        self.assertNotIn(fid("show status --json: answer, and refusal with the same form") + "@macos", got)
        self.assertFalse([f for f in got if f.startswith("system.")])
        with self.assertRaisesRegex(ValueError, "do not show the form"):
            companion.record(self.root, fid("show agent"), "O-012", result="PASS", target="ubuntu", installed_head=HEAD, command="show agent", evidence=p)

    def test_an_exit_code_alone_shows_no_json_and_no_help(self):
        rows = companion.variants()
        row = lambda text: next(v for v in rows.values() if v["form"] == text)
        step = lambda typed, code, text, **k: dict(on="s", typed=typed, exit=code, output="", text=text, **k)
        good = '{"schema": "drlink.cli/v1", "exit_code": 0, "ok": true, "data": {"a": 1}, "error": null}'
        no = '{"schema": "drlink.cli/v1", "exit_code": 2, "ok": false, "data": null, "error": {"code": "USAGE", "message": "m"}}'
        json_form = row("show status --json: answer, and refusal with the same form")

        def shown(answer, refusal):
            return proofs.form_shown(json_form, [step("show status --json", 0, answer), step("show status --zz --json", 2, refusal)])
        self.assertTrue(shown("$ drlink show status --json\n" + good + "\n[exit 0]\n", no))
        for answer, refusal in (("Server : Active", no), (good, "unknown option"), (good, good), (no, no), ("{}", no),
                                (good.replace('{"a": 1}', "null"), no), (good.replace("v1", "v9"), no)):
            with self.subTest(answer=answer, refusal=refusal):
                self.assertFalse(shown(answer, refusal))
        help_form = row("show status ?, help and Tab show the form and change nothing")

        def helped(text):
            return proofs.form_shown(help_form, [step("help show status", 0, text), step("show status ?", 0, text),
                                                 step("show status", 0, "show status", key="tab")])
        self.assertTrue(helped("show status   what runs here"))
        self.assertFalse(helped("$ drlink help show status\nAn internal error occurred.\n[exit 0]"))

    def test_a_version_read_before_the_product_was_changed_does_not_count(self):
        step = lambda typed, utc: {"on": "ubuntu", "typed": typed, "exit": 0, "utc": utc}
        at = "2026-12-25T00:0%d:00+00:00"
        reading = {"on": "ubuntu", "head": HEAD, "role": "agent", "utc": at % 1, "output": "clean.txt",
                   "sha256": life.evidence(self.root, "clean.txt")["sha256"]}
        proof = {"steps": [step("system update product", at % 2)], "observed": {"ubuntu": "x"}, "ended_utc": at % 5, "installed_head": HEAD}
        for readings_, message in (([reading], "read its 'system version' again"), ([reading, dict(reading, utc=at % 3)], None)):
            with patch.object(proofs, "readings", lambda root: readings_):
                if message:
                    with self.assertRaisesRegex(ValueError, message):
                        proofs.check_identity(self.root, proof, ESTATE["hosts"])
                else:
                    proofs.check_identity(self.root, proof, ESTATE["hosts"])
        with patch.object(proofs, "readings", lambda root: [reading]):
            proofs.check_identity(self.root, dict(proof, steps=[step("system update product --check", at % 2)]), ESTATE["hosts"])

    def test_nothing_is_typed_without_the_lease_of_that_host(self):
        def never(*a, **k):
            raise AssertionError("a command was typed")
        draft = {"scenario": "U-001", "steps": [{"on": "ubuntu", "typed": "show status"}], "observed": {"ubuntu": "it answered"}}
        with patch.object(proofs.subprocess, "run", never), patch.object(proofs.subprocess, "Popen", never):
            with self.assertRaisesRegex(ValueError, "begin the scenario"):
                proofs.run_action(self.root, draft, "x")
            with self.assertRaisesRegex(ValueError, "begin the scenario"):
                companion.probe(self.root, "U-001", "ubuntu", "probe.json", HEAD)
            life.begin(self.root, "U-001", ["server", "ubuntu"], "ssh")
            for wrong in (dict(draft, steps=[{"on": "windows", "typed": "show status"}]), dict(draft, observed={"windows": "it answered"})):
                with self.assertRaisesRegex(ValueError, "nothing was typed: windows"):
                    proofs.run_action(self.root, wrong, "x")
            with self.assertRaisesRegex(ValueError, "nothing was typed: windows"):
                companion.probe(self.root, "U-001", "windows", "probe.json", HEAD)
        typed = []

        def ends(root, alias, *a, **k):
            typed.append(alias)
            life.suspend(self.root, "U-001", "the lease ends in the middle", "DONE", "clean.txt")
            return {"on": alias, "typed": "show status", "exit": 0, "output": "clean.txt", "utc": self.clock()}
        with patch.object(proofs, "run_step", ends), self.assertRaisesRegex(ValueError, "nothing was typed"):
            proofs.run_action(self.root, dict(draft, steps=draft["steps"] * 2), "x")
        self.assertEqual(typed, ["ubuntu"])

    def test_options_and_confirmations_need_their_own_words(self):
        rows = companion.variants()
        row = lambda text: next(v for v in rows.values() if v["form"] == text)
        step = lambda typed, code=0, **k: dict(on="s", typed=typed, exit=code, output="", **k)
        self.assertFalse(proofs.form_shown(row("set ai-identity … rotate"), [step("set ai-identity bot revoke")]))
        self.assertTrue(proofs.form_shown(row("set ai-identity … rotate"), [step("set ai-identity bot rotate")]))
        self.assertFalse(proofs.form_shown(row("set ai-identity … rotate"), [step("set ai-identity bot rotate", 1)]))
        no = row("unset ai-access policy: default No and end of input change nothing")
        self.assertFalse(proofs.form_shown(no, [step("unset ai-access policy", 1, answer="no")]))
        self.assertTrue(proofs.form_shown(no, [step("unset ai-access policy", 1, answer="no"), step("unset ai-access policy", 1, answer="end")]))
        tty = row("system restore: --yes is refused, a terminal is required")
        self.assertFalse(proofs.form_shown(tty, [step("system restore b.tar.gz --yes", 0)]))
        self.assertTrue(proofs.form_shown(tty, [step("system restore b.tar.gz --yes", 1)]))

    def test_apply_continues_after_a_stop_between_the_ledgers(self):
        life.begin(self.root, "U-001", ["server", "ubuntu"], "ssh")
        p = self.proof("U-001", [("ubuntu", "show remote-services", 0)], {"ubuntu": "login and equal hash"})
        real, calls = cli.write_json_atomic, []

        def stop(path, data):
            calls.append(path.name)
            if path.name == "companion.json":
                raise KeyboardInterrupt
            real(path, data)
        with patch.object(cli, "write_json_atomic", stop), self.assertRaises(KeyboardInterrupt):
            companion.apply(self.root, p, ["U-001.01"])
        self.assertEqual(calls, ["criteria.json", "companion.json"])
        again = companion.apply(self.root, p, ["U-001.01"])
        self.assertEqual((again["already"], len(self.result("U-001.01")["attempts"])), (["U-001.01"], 1))
        self.assertTrue(again["forms"])
        self.assertEqual(companion.apply(self.root, p, ["U-001.01"])["forms"], [])

    def test_failure_is_recorded_and_stays(self):
        life.begin(self.root, "S-014", ["server", "ubuntu"], "names")
        form = next(k for k, v in companion.variants().items() if v["form"] == "show network-objects")
        p = self.proof("S-014", [("server", "show network-objects", 0)], {"ubuntu": "object kept after refusal"})
        companion.apply(self.root, p, ["S-014.01"], result="FAIL", reason="a refused name was stored", failed_forms=[form])
        self.assertEqual(self.result("S-014.01")["result"], "FAIL")
        self.assertEqual(companion.read(self.root)["results"][form]["server"]["result"], "FAIL")
        q = self.proof("S-014", [("server", "show network-objects", 0)], {"ubuntu": "object kept after refusal"}, repeat=("cycle", 2))
        self.assertNotIn(form + "@server", companion.apply(self.root, q, [])["forms"])
        with self.assertRaisesRegex(ValueError, "does not remove"):
            companion.apply(self.root, q, ["S-014.01"])

    def test_failure_seen_after_the_scenario_closed_disqualifies_the_run(self):
        life.begin(self.root, "S-014", ["server", "ubuntu"], "names")
        for n in (1, 2, 3):
            companion.apply(self.root, self.proof("S-014", [("server", "show network-objects", 0)], {"ubuntu": "refused, state unchanged"},
                                                  repeat=("cycle", n)), ["S-014.01", "S-014.02", "S-014.03", "S-014.04", "S-002.01"])
        self.close("S-014", "server;ubuntu")
        life.begin(self.root, "S-002", ["server", "ubuntu"], "later")
        cli.record_criterion(self.root, "S-002.02", result="FAIL", installed_head=HEAD, target="ubuntu", command="x", evidence="clean.txt", reason="stored")
        rows, book = cli.read_ledger(self.root), cli.read_criteria(self.root)
        cli._stage_criterion(self.root, book, rows, "S-014.01", result="FAIL", installed_head=HEAD, target="ubuntu", command="x",
                             evidence="clean.txt", reason="seen again", receipts={}, lease_state={"sessions": {"S-014": {"targets": ["ubuntu"]}}})
        self.assertEqual(book["results"]["S-014.01"]["result"], "PASS")
        self.assertEqual(book["late_failures"][0]["criterion"], "S-014.01")
        self.assertFalse(cli.summary(rows, book)["CLI_FUNCTIONAL_E2E_PASS"])

    def test_ai_cell_needs_two_states_of_its_own(self):
        life.begin(self.root, "DA-03", ["server"], "perm")
        p = self.proof("DA-03", [("server", "set permission-object ro permissions file-read", 0)], {"server": "shown and referenced"}, repeat=("state", 1))
        companion.apply(self.root, p, ["DA-03"])
        with self.assertRaisesRegex(ValueError, "state 1 of 2"):
            companion.record(self.root, "DA-03", "DA-03", result="PASS", target="server", installed_head=HEAD, command="x", evidence=p)
        q = self.proof("DA-03", [("server", "unset permission-object ro --yes", 0)], {"server": "refused while referenced"}, repeat=("state", 2))
        self.assertEqual(companion.record(self.root, "DA-03", "DA-03", result="PASS", target="server", installed_head=HEAD, command="x", evidence=q),
                         ["DA-03@server"])

    def test_every_scenario_can_pass_under_these_rules(self):
        """No rule contradicts another: with the planned hosts each mandatory scenario can be closed as PASS."""
        book = companion.read(self.root)
        for cells in book["results"].values():
            for cell in cells:
                cells[cell] = {"result": "BLOCKED_TOOLING"}  # command forms have their own tests
        cli.write_json_atomic(companion.ledger(self.root), book)
        hosts = [h["ssh_alias"] for h in ESTATE["hosts"]]
        seen = {a: "effect observed here" for a in hosts}
        steps = [(a, "show status", 0) for a in hosts]
        catalog = cli.criteria_catalog()
        order = plan.validate([s for s in plan.PLAN if s[:3] not in ("DA-", "AI-")], catalog)
        for sid in sorted(plan.cli_ids(companion=False), key=lambda s: order[s]):
            life.begin(self.root, sid, hosts, sid.lower())
            busy = "load" if plan.needs_load(sid + ".01") else "idle"
            shots = [dict(repeat=("read", 1)), dict(repeat=("read", 2), context="load")] if "contexts" in plan.repeats(sid) else []
            shots += [dict(repeat=(k, i), context=busy) for k, n in plan.repeats(sid).items() if k != "contexts" for i in range(1, n + 1)]
            for case in plan.CASES.get(sid, []) + (["soak"] if sid in plan.SOAK_MIN else []):
                shots.append(dict(context="load", case=case))
            for shot in shots or [dict(context=busy)]:
                case = shot.pop("case", None)
                if case == "soak":
                    shot.update(seconds=3700, load=self.load(case, steady=3600, spread=1200))
                elif case:
                    shot.update(seconds=400, load=self.load(case))
                companion.apply(self.root, self.proof(sid, steps, seen, **shot), [c for c in catalog if c.startswith(sid + ".")])
            load = sid.startswith("P-")
            self.close(sid, ";".join(hosts), "FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED" if load else "PASS",
                       skip_reason="NO_APPROVED_NUMERIC_SLO: none" if load else "")
        report = cli.summary(cli.read_ledger(self.root), cli.read_criteria(self.root))
        self.assertTrue(report["CLI_FUNCTIONAL_E2E_PASS"] and report["EXECUTABLE_SCOPE_COMPLETE"])
        self.assertFalse(companion.summary(self.root)["ALL_CLI_USER_JOURNEYS_PASS"])

    def test_runs_without_the_new_receipts_keep_their_rules(self):
        old = self.root / "old"
        old.mkdir(mode=0o700)
        companion.initialize(old, HEAD, host_inventory=ESTATE)
        (old / "note.txt").write_text("as before")
        life.begin(old, "S-014", ["server", "rocky"], "old-names")
        cli.record_criterion(old, "S-014.01", result="PASS", installed_head=HEAD, target="rocky", command="x", evidence="note.txt", reason="")
        self.assertFalse(proofs.required(old))
        with self.assertRaisesRegex(ValueError, "without proof receipts"):
            companion.apply(old, "note.txt", [])


FAKE = r'''
import sys
line = " ".join(sys.argv[1:])
ROLE, READS = "agent", ("show status", "help show status", "show status ?", "show status --json")
if line.startswith("set ") or line.startswith("unset "):
    print("Managed on the DRLink Server.\nRun this command on the DRLink Server."); sys.exit(1)
if line == "system version": print("Source HEAD: " + "a" * 40); sys.exit(0)
def answer(code): return '{"schema": "drlink.cli/v1", "exit_code": %d, "ok": %s, "data": %s, "error": %s}' % (
    (0, "true", "{}", "null") if code == 0 else (code, "false", "null", '{"code": "USAGE", "message": "m"}'))
if line in READS: print(answer(0) if "--json" in line else "answer Token: abc123"); sys.exit(0)
if not line:
    sys.stdout.write("drlink> "); sys.stdout.flush()
    for row in sys.stdin:
        if row.strip().endswith("exit"): break
        sys.stdout.write("show status\ndrlink> "); sys.stdout.flush()
    sys.exit(0)
print(answer(2) if "--json" in line else "unexpected argument"); sys.exit(2)
'''


class ProbeTest(Run):
    """The mechanical forms, typed on a stand-in for the installed CLI."""
    def test_probe_records_only_what_behaved(self):
        script = self.root / "fake.py"
        script.write_text(FAKE)
        only = {k: v for k, v in companion.variants().items() if v["path"] in ("show status", "set server")}
        life.begin(self.root, "U-013", ["server", "ubuntu"], "forms")
        book = companion.read(self.root)
        rest = [k for k in book["plan"]["commands"] if k not in only]
        for k in rest:
            for cell in book["results"][k].values():
                cell["result"] = "BLOCKED_TOOLING"
        cli.write_json_atomic(companion.ledger(self.root), book)

        def local(row, typed):
            return [sys.executable, str(script), *proofs.words(typed)]
        with patch.object(proofs, "transport", local), patch.object(proofs, "tab_steps", return_value=[]):
            out = companion.probe(self.root, "U-013", "ubuntu", "probe.json", HEAD)
        by = {v["form"]: k + "@linux" for k, v in only.items()}
        self.assertIn(by["show status ?, help and Tab show the form and change nothing"], out["review"])  # Tab was not pressed
        state = companion.read(self.root)["results"]
        self.assertEqual(state[by["set server on the wrong role: exit code 1 and where to run it"][:-6]]["linux"]["result"], "PASS")
        self.assertEqual(state[by["show status --json: answer, and refusal with the same form"][:-6]]["linux"]["result"], "PASS")
        with patch.object(proofs, "transport", local), self.assertRaisesRegex(ValueError, "another Source HEAD"):
            companion.probe(self.root, "U-013", "ubuntu", "other.json", "b" * 40, again=True)
        with patch.object(proofs, "transport", local), patch.object(proofs, "tab_steps", return_value=[]):
            # A form listed for review is not typed again in every later part, and it stays visible.
            self.assertEqual(companion.probe(self.root, "U-013", "ubuntu", "next.json", HEAD), {"open": 0, "review": out["review"]})
            self.assertGreater(companion.probe(self.root, "U-013", "ubuntu", "again.json", HEAD, again=True)["commands"], 1)
        text = "".join(p.read_text() for p in (self.root / "probe").iterdir())
        self.assertNotIn("abc123", text)

    def test_probes_only_read_or_must_be_refused(self):
        rows = companion.variants()
        for row in rows.values():
            for line in proofs.probe_lines(row, rows):
                self.assertTrue(row["kind"] in {"help", "json"} or "wrong role" in row["form"] or proofs.UNKNOWN in line, line)
                if row["kind"] == "refuse":  # the refusal of another command proves nothing about this one
                    self.assertEqual(proofs.words(line)[:len(row["path"].split())], row["path"].split())
                if row["kind"] == "json":
                    self.assertTrue(row["path"].startswith("show ") or row["path"] in companion.JSON_PATHS)

    def test_tab_is_pressed_in_a_terminal_and_not_submitted(self):
        script = self.root / "fake.py"
        script.write_text(FAKE)

        def local(row, typed):
            return ["env", sys.executable, str(script)] if not typed else [sys.executable, str(script), *proofs.words(typed)]
        real = subprocess.Popen
        with patch.object(proofs, "transport", local), patch.object(proofs.subprocess, "Popen", lambda c, **k: real([x for x in c if x != "-tt"], **k)):
            steps = proofs.tab_steps(self.root, "ubuntu", ["show status"], "tab", 1)
        self.assertEqual((steps[0]["key"], steps[0]["typed"]), ("tab", "show status"))
        self.assertTrue((self.root / steps[0]["output"]).stat().st_size)


if __name__ == "__main__":
    unittest.main()
