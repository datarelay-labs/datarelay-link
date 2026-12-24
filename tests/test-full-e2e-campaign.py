#!/usr/bin/env python3
"""Unified controller tests with synthetic local ledgers only; no host contact."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import full_e2e_campaign as joint
import cli_only_e2e_inventory as cli
import cli_e2e_companion as companion
import e2e_scenario_lifecycle as life
import e2e_execution_plan as execution

HEAD=subprocess.check_output(["git","-C",str(ROOT),"rev-parse","HEAD"],text=True).strip()
BLOCK="cause=authorized test fixture dependency absent; attempted=actual fixture action; error=fixture not available; alternative=no permitted alternate fixture"
def agent(alias,profile,kind="linux"):
    return {"ssh_alias":alias,"role":"agent" if kind=="linux" else "native-agent",
            "profile":profile,"disposable":True,"expected_hostname":alias,"tunnel_user":"aella","platform_kind":kind}
def inventory():
    return {"version":1,"hosts":[
        {"ssh_alias":"server","role":"server","disposable":True},
        {"ssh_alias":"mcp-test","role":"mcp-server","disposable":True,"server_ip":"192.0.2.2","public_hostname":"mcp.example.test","server_purpose":"mcp-only"},
        agent("ubuntu","ubuntu-24.04"),agent("rocky","rocky-linux-9"),agent("windows","windows-10","windows"),agent("macos","macos-arm64","macos")]}

class Unified(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=Path.home());self.addCleanup(self.tmp.cleanup)
        base=Path(self.tmp.name);self.root=base/"full-pass1";self.root.mkdir(mode=0o700)
        p=patch.dict(os.environ,{"DRLINK_E2E_COORDINATION_DIR":str(base/"coord")});p.start();self.addCleanup(p.stop)
        p=patch("os.fsync");p.start();self.addCleanup(p.stop)
        joint.init(self.root,HEAD,"PASS1",inventory())
        (self.root/"fixture.txt").write_text("Synthetic test fixture only; no product result.")
    def test_one_full_root_and_direct_sidecar(self):
        self.assertEqual(len(joint.read_tsv(self.root)),116)
        self.assertEqual(len(cli.read_ledger(self.root)),116)
        self.assertEqual(cli.ledger_path(self.root).name,"direct-results.tsv")
        self.assertEqual(joint.canonical(self.root).name,"scenario-results.tsv")
        s=json.loads(life.path(self.root).read_text())
        self.assertEqual(len(s["plan"]),126)
        self.assertEqual(s["mode"],"full")
        self.assertTrue(s["unified_full"])
        self.assertIn("U-003.AI",s["plan"]["U-003"]["criteria"])
        self.assertEqual(s["plan"]["DA-02"]["server_lane"],"mcp")
        self.assertEqual(s["plan"]["DA-09"]["server_lane"],"functional")
        self.assertFalse(joint.status(self.root)["FULL_USER_E2E_PASS"])
        self.assertEqual(len(companion.read(self.root)["plan"]["commands"]),1007)
        self.assertEqual(sum(len(v) for k,v in companion.read(self.root)["results"].items() if k not in companion.ai_cells()),1655)
        self.assertTrue(any(x["scenario_id"]=="U-007" for x in execution.next_work(self.root)))
    def test_standalone_full_and_da_guard(self):
        life.begin(self.root,"U-001",["server","ubuntu"],"lease")
        with self.assertRaisesRegex(ValueError,"unified Full closure"):
            life.close(self.root,"U-001","FAIL","DONE","fixture.txt","synthetic failure")
        life.begin(self.root,"DA-02",["mcp-test"],"da-lease")
        with self.assertRaisesRegex(ValueError,"must use companion"):
            life.close(self.root,"DA-02","FAIL","DONE","fixture.txt","synthetic failure")
    def test_direct_blocked_role_checkpoint_and_full_close_without_repeat(self):
        sid="U-001"; targets="server;ubuntu;windows;macos"
        life.begin(self.root,sid,targets.split(";"),"owned")
        for cid in cli.criteria_catalog():
            if cid.startswith(sid+"."):
                cli.record_criterion(self.root,cid,result="BLOCKED_ENVIRONMENT",installed_head=HEAD,
                    target=targets,command="fixture actual attempted step",evidence="fixture.txt",reason=BLOCK)
        cli.record(self.root,sid,result="BLOCKED_ENVIRONMENT",target=targets,installed_head=HEAD,
                   command="fixture attempted",cleanup="DONE",evidence="fixture.txt",skip_reason=BLOCK,notes="",cleanup_evidence="fixture.txt")
        # Direct bookkeeping does not close a Full run.
        self.assertIsNotNone(life.active(self.root,sid))
        joint.checkpoint(self.root)
        row=next(x for x in joint.read_tsv(self.root) if x["SCENARIO_ID"]==sid)
        self.assertEqual(row["DIRECT_RESULT"],"BLOCKED_ENVIRONMENT")
        self.assertEqual(row["FINAL_RESULT"],"IN_PROGRESS")
        result=joint.finish(self.root,sid,"UC-test-001","DONE","fixture.txt",BLOCK)
        self.assertEqual(result["result"],"BLOCKED_ENVIRONMENT")
        self.assertIsNone(life.active(self.root,sid))
        row=next(x for x in joint.read_tsv(self.root) if x["SCENARIO_ID"]==sid)
        self.assertEqual(row["FINAL_RESULT"],"BLOCKED_ENVIRONMENT")
        self.assertEqual(row["RETAINED_AI_MCP_RESULT"],"NOT_APPLICABLE")
        self.assertFalse(joint.status(self.root)["full_ready_for_existing_audit"])
    def test_no_migration_no_auto_ai(self):
        with self.assertRaises(ValueError):joint.init(self.root,HEAD,"PASS2",inventory())
        life.begin(self.root,"U-007",["mcp-test"],"mcp-owned")
        with self.assertRaisesRegex(ValueError,"actual Direct setup"):
            joint.finish(self.root,"U-007","UC-mcp","DONE","fixture.txt")
        self.assertEqual(next(r for r in joint.read_tsv(self.root) if r["SCENARIO_ID"]=="U-007")["FINAL_RESULT"],"NOT_RUN")
    def test_conditional_scope_not_applied_to_mandatory_and_not_requeued(self):
        notice={"run_id":self.root.name,"source_head":HEAD,"scenario_id":"X-001",
                "owner_decision_reference":"synthetic reviewed conditional fixture",
                "reason":"synthetic optional plugin scope fixture",
                "product_scope_evidence":"fixture.txt"}
        (self.root/"notice.json").write_text(json.dumps(notice))
        with self.assertRaises(ValueError):
            joint.scope_out(self.root,"U-007","UC-mandatory","notice.json")
        result=joint.scope_out(self.root,"X-001","UC-conditional","notice.json")
        self.assertEqual(result["scope"],"NOT_APPLICABLE")
        self.assertNotIn("X-001",{x["scenario_id"] for x in execution.next_work(self.root)})
        self.assertNotIn("X-001",joint.status(self.root)["unfinished_leases"])
    def test_trace_is_only_review_input(self):
        draft=joint.trace_draft(self.root)
        self.assertEqual(len(draft["forms"]),1655)
        self.assertTrue(all(x["direct_result"]=="NOT_RUN" for x in draft["forms"]))
        self.assertTrue(all(x["discovery_source"]=="REVIEW_REQUIRED" for x in draft["forms"]))
    def test_cross_run_provenance_is_not_accepted(self):
        meta=joint.read_campaign(self.root)
        f=self.root/"wrong.json";f.write_text(json.dumps({"scenario_id":"U-007","role":"ai","run_id":"other-run","source_head":HEAD}))
        with self.assertRaisesRegex(ValueError,"wrong role, scenario, RUN or source"):
            joint.read_role(self.root,"wrong.json","U-007","ai",["U-007.AI"],meta,True)

if __name__=="__main__":unittest.main()
