#!/usr/bin/env python3
"""Static coverage and synthetic ledger tests only; never contact a test host."""
from pathlib import Path
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import cli_e2e_mission_plan as mission
import cli_only_e2e_inventory as cli
import cli_e2e_companion as companion
import e2e_scenario_lifecycle as life
import e2e_execution_plan as execution

HEAD="a"*40
def host(alias,profile,kind="linux"):
    return {"ssh_alias":alias,"role":"agent" if kind=="linux" else "native-agent",
            "disposable":True,"profile":profile,"platform_kind":kind,
            "expected_hostname":alias,"tunnel_user":"aella","test_roles":["native-agent"]}
def inventory():
    return {"version":1,"hosts":[
        {"ssh_alias":"server","role":"server","disposable":True,"test_roles":["functional-server"]},
        host("ubuntu","ubuntu-24.04"),host("rocky","rocky-linux-9"),
        host("windows","windows-10","windows"),host("macos","macos-arm64","macos")]}

class StaticTest(unittest.TestCase):
    def test_all_original_ids_groups_forms_cells_and_da_preserved(self):
        plan=mission.build()
        self.assertEqual(plan["counts"],dict(scenarios=116,cli_scenarios=102,criteria=359,
                             paths=135,forms=1007,form_cells=1655,da=10,steps=51))
        self.assertEqual(set(plan["scenario_owner"]),set(execution.PLAN))
        for name,catalog in (("criteria",plan["criteria"]),("forms",plan["forms"]),("da",plan["da"])):
            assigned=[key for step in plan["steps"].values() for key in step[name]]
            self.assertEqual(len(assigned),len(set(assigned)))
            self.assertEqual(set(assigned),set(catalog))
        self.assertEqual(set(plan["full_only"]),life.MCP_ONLY)
        self.assertEqual(set(plan["mixed_ai"]),life.MIXED)
        self.assertIn("J3.02",plan["criteria"]["S-001.02"]["additional_proof_from"])
        self.assertIn("3600",plan["steps"]["J7.09"]["oracle"])
        self.assertEqual(execution.CASE_MIN,16)
    def test_wrong_role_forms_use_actual_opposite_platforms(self):
        variants=companion.variants()
        catalog={" ".join(r["path"]):r["roles"] for r in json.loads(companion.CATALOG.read_text()) if not r.get("hidden")}
        wrong=[v for v in variants.values() if "on the wrong role:" in v["form"]]
        self.assertEqual(len(wrong),118)
        for v in wrong:
            self.assertEqual(v["cells"],["linux","windows","macos"] if catalog[v["path"]]=="server" else ["server"])
    def test_generated_artifacts_exact(self):
        p=mission.build()
        self.assertEqual(mission.OUTPUT.read_text(),mission.render(p))
        self.assertEqual(json.loads(mission.JSON_OUTPUT.read_text()),p)
    def test_every_form_keeps_existing_definition(self):
        plan=mission.build()
        for fid,old in companion.variants().items():
            self.assertEqual({k:plan["forms"][fid][k] for k in old},old)
            self.assertIn(plan["forms"][fid]["primary_scenario"],plan["forms"][fid]["permitted_owner_candidates"])

class BatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=Path.home())
        self.root=Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        for ctx in (patch.dict(os.environ,{"DRLINK_E2E_COORDINATION_DIR":str(self.root/"coord")}),
                    patch.object(cli,"bound_installed_head"),patch.object(companion,"bound_installed_head"),
                    patch("os.fsync")):
            ctx.start(); self.addCleanup(ctx.stop)
        companion.initialize(self.root,HEAD,host_inventory=inventory())
        (self.root/"receipt.txt").write_text("synthetic unit-test evidence, not a real E2E attempt")
        life.begin(self.root,"U-001",["server","ubuntu","windows","macos"],"owned-u001")
    def criterion(self,cid,target="ubuntu",evidence="receipt.txt",result="PASS",reason=""):
        return {"cid":cid,"target":target,"installed_head":HEAD,"command":"fixture action",
                "evidence":evidence,"result":result,"reason":reason}
    def form(self,fid,target="server",result="PASS",reason="",scenario="O-001"):
        return {"form_id":fid,"scenario":scenario,"target":target,"installed_head":HEAD,
                "command":"show status","evidence":"receipt.txt","result":result,"reason":reason}
    def open_o001(self,observe_only=False):
        life.begin(self.root,"O-001",["server"],"owned-o001",observe_only=observe_only)
        return next(k for k,v in companion.variants().items() if v["path"]=="show status" and v["kind"]=="use")
    def test_criteria_batch_validation_and_single_publish(self):
        with patch.object(cli,"write_json_atomic",wraps=cli.write_json_atomic) as write:
            self.assertEqual(cli.record_criteria_batch(self.root,[self.criterion("U-001.01"),self.criterion("U-001.02")]),2)
            self.assertEqual(write.call_count,1)
        a=cli.read_criteria(self.root)["results"]["U-001.01"]
        self.assertEqual(a["cells"]["linux"]["result"],"PASS")
        self.assertEqual(a["cells"]["windows"]["result"],"NOT_RUN")
    def test_invalid_second_criterion_atomic(self):
        before=cli.criterion_path(self.root).read_bytes()
        with self.assertRaises(ValueError):
            cli.record_criteria_batch(self.root,[self.criterion("U-001.01"),self.criterion("U-001.02",evidence="missing")])
        self.assertEqual(cli.criterion_path(self.root).read_bytes(),before)
    def test_fail_retained_and_outside_lease_refused(self):
        cli.record_criteria_batch(self.root,[self.criterion("U-001.01",result="FAIL",reason="real test expectation failed")])
        with self.assertRaises(ValueError):cli.record_criteria_batch(self.root,[self.criterion("U-001.01")])
        with self.assertRaises(ValueError):cli.record_criteria_batch(self.root,[self.criterion("U-001.02",target="rocky")])
    def test_batch_requires_exact_form_and_single_actual_host(self):
        fid=self.open_o001()
        b=companion.ledger(self.root).read_bytes()
        with self.assertRaises(ValueError):companion.record_forms_batch(self.root,[self.form(fid),self.form("show.status#*")])
        self.assertEqual(companion.ledger(self.root).read_bytes(),b)
        with self.assertRaises(ValueError):companion.record_forms_batch(self.root,[self.form(fid,target="server;ubuntu")])
        with patch.object(cli,"write_json_atomic",wraps=cli.write_json_atomic) as write:
            self.assertEqual(companion.record_forms_batch(self.root,[self.form(fid)]),[fid+"@server"])
            self.assertEqual(write.call_count,1)
    def test_observation_only_cannot_qualify_form(self):
        fid=self.open_o001(observe_only=True)
        with self.assertRaisesRegex(ValueError,"observation-only"):
            companion.record_forms_batch(self.root,[self.form(fid)])
    def test_remaining_reports_forms_platforms_parent_close_and_no_optional(self):
        p=mission.build()
        report=mission.remaining(self.root,p)
        self.assertTrue(any(s["step"]=="J2.01" and s["active"]==["U-001"] for s in report["steps"]))
        self.assertTrue(any(any("#" in x["id"] for x in s["pending"]) for s in report["steps"]))
        self.assertFalse(any(s["step"].startswith(("OPT.","M.")) for s in report["steps"]))
        self.assertTrue(any(s["step"]=="J3.04" and "DA-01" in s["needs_parent_close"] for s in report["steps"]))
    def test_unassigned_form_platforms_remain_visible(self):
        other=self.root/"missing-platforms"; other.mkdir(mode=0o700)
        inv=inventory(); inv["hosts"]=[h for h in inv["hosts"] if h["ssh_alias"] not in ("windows","macos")]
        companion.initialize(other,HEAD,host_inventory=inv)
        report=companion.summary(other)
        self.assertFalse(report["ALL_CLI_USER_JOURNEYS_PASS"])
        self.assertTrue(any("windows" in v for v in report["form_platforms_not_assigned"].values()))
        self.assertTrue(mission.remaining(other,mission.build())["unassigned_form_cells"])
    def test_legacy_no_match_reports_value_error(self):
        with self.assertRaises(ValueError):companion.record(self.root,"unknown#*","U-001",result="PASS",
            target="server",installed_head=HEAD,command="fixture",evidence="receipt.txt")

if __name__=="__main__":unittest.main()
