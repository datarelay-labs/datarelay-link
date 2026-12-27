#!/usr/bin/env python3
"""Hermetic scenario scheduler/ledger tests, no SSH or product mutation."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import concurrent.futures

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import e2e_host_inventory as inventory
import e2e_scenario_lifecycle as life
import cli_only_e2e_inventory as cli
import generate_full_user_e2e_inventory as full

def data():
    return {'version':1,'hosts':[
      {'ssh_alias':'server','role':'server','disposable':True,'test_roles':['functional-server']},
      {'ssh_alias':'agent-a','role':'agent','disposable':True,'profile':'ubuntu-24.04','platform_kind':'linux','expected_hostname':'vm-a','tunnel_user':'aella','test_roles':['native-agent']},
      {'ssh_alias':'agent-b','role':'agent','disposable':True,'profile':'debian-13','platform_kind':'linux','expected_hostname':'vm-b','tunnel_user':'aella','test_roles':['native-agent']},
      {'ssh_alias':'mcp','role':'reserved','disposable':False,'reason':'candidate only','test_roles':['mcp-server-candidate']},
      {'ssh_alias':'hypervisor','role':'management','disposable':False,'reason':'shared infra','test_roles':['hypervisor']},
      {'ssh_alias':'alt','role':'management','disposable':False,'reason':'alternate','alias_of':'server','test_roles':['functional-server']}]}

class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=Path.home());self.root=Path(self.tmp.name)
        self.env=patch.dict(os.environ,{'DRLINK_E2E_COORDINATION_DIR':str(self.root/'coord')});self.env.start()
        cli.initialize(self.root,cli.CANONICAL.read_text(),'a'*40,host_inventory=data())
        (self.root/'action.txt').write_text('synthetic regression fixture only')
        (self.root/'cleanup.txt').write_text('synthetic cleanup fixture only')
    def tearDown(self):self.env.stop();self.tmp.cleanup()
    def start(self,sid='U-001',agent='agent-a',ns='run-one'):
        return life.begin(self.root,sid,['server',agent],ns)
    def criteria(self,sid,statuses):
        groups=[k for k in cli.criteria_catalog() if k.startswith(sid+'.')]
        self.assertEqual(len(groups),len(statuses))
        with patch.object(cli,'bound_installed_head'):
            for cid,status in zip(groups,statuses):
                cli.record_criterion(self.root,cid,result=status,installed_head='a'*40,target='agent-a',command='fixture action',evidence='action.txt',reason='' if status=='PASS' else 'cause=fixture dependency; attempted=fixture action; error=simulated refusal; alternative=none in the fixture')
    def record(self,sid,result,cleanup='DONE',**kwargs):
        args=dict(result=result,target='server;agent-a',installed_head='a'*40,command='fixture action',cleanup=cleanup,evidence='action.txt',skip_reason='observed fixture dependency',notes='',cleanup_evidence='cleanup.txt')
        args.update(kwargs)
        with patch.object(cli,'bound_installed_head'):
            return cli.record(self.root,sid,**args)
    def test_coverage_and_alias_roles(self):
        p=self.root/'config';p.write_text('Host server alt\n HostName fixture\nHost *\nHost agent-a agent-b mcp hypervisor\n')
        report=inventory.role_coverage(data(),p)
        self.assertEqual(report['mapped_alias_count'],6);self.assertEqual(report['unmapped'],[])
        self.assertEqual(report['without_test_roles'],[])
        p.write_text(p.read_text()+'Host unmapped\n')
        self.assertEqual(inventory.role_coverage(data(),p)['unmapped'],['unmapped'])
        with self.assertRaises(ValueError):life.begin(self.root,'U-001',['server','alt'],'alt-run')
    def test_independent_parallel_and_shared_state_conflicts(self):
        self.start()
        life.begin(self.root,'U-002',['server','agent-b'],'run-two')
        with self.assertRaisesRegex(ValueError,'unfinished scenario'):life.begin(self.root,'O-004',['server','agent-a'],'run-three')
        with self.assertRaisesRegex(ValueError,'unfinished scenario'):life.begin(self.root,'A-009',['server'],'restore')
        self.assertEqual(self.start()['scenario_id'],'U-001')
        with self.assertRaisesRegex(ValueError,'already active'):self.start(ns='other')
    def test_no_abandonment_partial_only_blockers_and_cleanup(self):
        with self.assertRaisesRegex(ValueError,'begin scenario'):self.record('U-001','PARTIAL')
        self.start()
        with self.assertRaisesRegex(ValueError,'finish every'):self.record('U-001','PARTIAL')
        self.criteria('U-001',['PASS','PASS','BLOCKED_ENVIRONMENT'])
        with self.assertRaisesRegex(ValueError,'missing or empty receipt'):self.record('U-001','PARTIAL',cleanup_evidence='missing.txt')
        with self.assertRaisesRegex(ValueError,'mixed PASS'):self.record('U-001','BLOCKED_ENVIRONMENT')
        self.record('U-001','PARTIAL')
        self.assertEqual(cli.summary(cli.read_ledger(self.root))['PARTIAL'],1)
        life.begin(self.root,'U-002',['server','agent-a'],'next')
    def test_failure_not_partial_and_quarantine(self):
        self.start();self.criteria('U-001',['PASS','FAIL','BLOCKED_ENVIRONMENT'])
        with self.assertRaisesRegex(ValueError,'observed product failure'):self.record('U-001','PARTIAL')
        self.record('U-001','FAIL',cleanup='FAILED')
        with self.assertRaisesRegex(ValueError,'verified cleanup'):life.begin(self.root,'U-002',['server','agent-a'],'next')
        (self.root/'recovery.txt').write_text('synthetic recovery')
        life.recover(self.root,'server','recovery.txt');life.recover(self.root,'agent-a','recovery.txt')
        life.begin(self.root,'U-002',['server','agent-a'],'next')
    def test_required_ledger_cannot_be_deleted(self):
        life.path(self.root).unlink()
        with self.assertRaisesRegex(ValueError,'required scenario lifecycle'):self.record('U-001','PARTIAL')
    def test_parallel_atomic_leases(self):
        def start(pair):
            try:life.begin(self.root,pair[0],['server','agent-a'],pair[1]);return True
            except ValueError:return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as p:
            results=list(p.map(start,[('U-001','one'),('U-002','two')]))
        self.assertEqual(sum(results),1)
    def test_cli_scope_retains_direct_one_resource_and_bundle(self):
        plan=json.loads(life.path(self.root).read_text())['plan']
        self.assertEqual(len(plan),102)
        for sid in ('O-013','O-014'):
            self.assertEqual(plan[sid]['server_lane'],'functional')
            self.assertTrue(plan[sid]['criteria'])
        life.begin(self.root,'O-013',['server','agent-a'],'direct-one')
        self.criteria('O-013',['PASS']*len(plan['O-013']['criteria']))
        self.record('O-013','PASS')
        life.begin(self.root,'O-014',['server','agent-a'],'direct-bundle')
        self.criteria('O-014',['PASS']*len(plan['O-014']['criteria']))
        self.record('O-014','PASS')
        self.assertEqual(cli.summary(cli.read_ledger(self.root))['PASS'],2)
    def test_full_scope_role_split_and_unfinished_receipt(self):
        root=self.root/'full';root.mkdir(mode=0o700)
        full.write_inventory(root=root,content=cli.CANONICAL.read_text(),repo_head='a'*40,host_inventory=data())
        plan=json.loads(life.path(root).read_text())['plan']
        self.assertEqual(len(plan),116)
        self.assertEqual(plan['O-013']['server_lane'],'functional')
        self.assertEqual(plan['U-007']['server_lane'],'mcp')
        self.assertNotIn('server',plan['U-007']['candidate_aliases'])
        self.assertIn('mcp',plan['U-007']['candidate_aliases'])
        life.begin(root,'U-001',['server','agent-a'],'direct-ai')
        (root/'action.txt').write_text('synthetic fixture')
        (root/'cleanup.txt').write_text('synthetic cleanup')
        for role,status in [('direct','PASS'),('ai','NOT_RUN')]:
            (root/(role+'.json')).write_text(json.dumps({'scenario_id':'U-001','role':role,'criteria':[{'id':cid,'result':status,'reason':'fixture','evidence':'action.txt','targets':['agent-a']} for cid in plan['U-001']['criteria']]}))
        with self.assertRaisesRegex(ValueError,'unfinished'):life.close(root,'U-001','PARTIAL','DONE','cleanup.txt','fixture',{'direct':'direct.json','ai':'ai.json'})
        (root/'ai.json').write_text(json.dumps({'scenario_id':'U-001','role':'ai','criteria':[{'id':plan['U-001']['criteria'][0],'result':'BLOCKED_ENVIRONMENT','reason':'fixture','evidence':'action.txt'}]}))
        with self.assertRaisesRegex(ValueError,'missing or duplicates'):life.close(root,'U-001','PARTIAL','DONE','cleanup.txt','fixture',{'direct':'direct.json','ai':'ai.json'})
        (root/'ai.json').write_text(json.dumps({'scenario_id':'U-001','role':'ai','criteria':[{'id':cid,'result':'BLOCKED_ENVIRONMENT','reason':'fixture','evidence':'action.txt'} for cid in plan['U-001']['criteria']]}))
        life.close(root,'U-001','PARTIAL','DONE','cleanup.txt','fixture',{'direct':'direct.json','ai':'ai.json'})
    def test_unconfigured_host_never_allocated(self):
        with self.assertRaisesRegex(ValueError,'canonical assigned candidates'):
            life.begin(self.root,'U-001',['server','unassigned-substitute'],'forbidden')
        self.start()
        self.criteria('U-001',['PASS','PASS','PASS'])
        self.record('U-001','PASS')
        # No backup/snapshot/new host required to reuse completed fixture.
        life.begin(self.root,'U-002',['server','agent-a'],'reuse')
    def test_owner_estate_contract(self):
        for name in ('FULL_USER_E2E_SCENARIOS','CLI_ONLY_E2E_SCENARIOS','E2E_EXECUTION_PROCEDURE'):
            doc=(ROOT/'docs'/ (name+'.md')).read_text().lower()
            for term in ('native','reuse','snapshot','backup'):
                self.assertIn(term,doc,name)
        full=(ROOT/'docs'/'FULL_USER_E2E_SCENARIOS.md').read_text().lower()
        self.assertIn('including existing owner-assigned kvm guests',full)
        self.assertIn('do not create new vms',full)
        self.assertIn('lxc/lxd or other containers',full)
        proc=(ROOT/'docs'/'E2E_EXECUTION_PROCEDURE.md').read_text().lower()
        self.assertIn('never touch the protected hosts',proc)
        self.assertIn('is refused for mutating e2e',proc)
        for name in ('FULL_USER_E2E_SCENARIOS','CLI_ONLY_E2E_SCENARIOS'):
            doc=(ROOT/'docs'/(name+'.md')).read_text().lower()
            self.assertIn('in_progress',doc)
            self.assertIn('partial',doc)

    def test_cross_run_conflict_and_reuse(self):
        self.start()
        other=self.root/'other';other.mkdir(mode=0o700)
        cli.initialize(other,cli.CANONICAL.read_text(),'a'*40,host_inventory=data())
        self.assertIn('agent-a',life.available(other,'U-002')['busy_or_cleanup'])
        self.assertIn('agent-b',life.available(other,'U-002')['free'])
        with self.assertRaisesRegex(ValueError,'RESOURCE_BUSY'):
            life.begin(other,'U-002',['server','agent-a'],'other-one')
        life.begin(other,'U-002',['server','agent-b'],'other-two')
        self.criteria('U-001',['PASS','PASS','PASS']);self.record('U-001','PASS')
        self.assertIn('agent-a',life.available(other,'U-004')['free'])
    def test_actual_cli_cleanup_option(self):
        root=self.root/'entry';root.mkdir(mode=0o700)
        head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
        cli.initialize(root,cli.CANONICAL.read_text(),head,host_inventory=data())
        (root/'action.txt').write_text('synthetic regression output')
        (root/'cleanup.txt').write_text('synthetic regression cleanup')
        life.begin(root,'U-001',['server','agent-a'],'entry-one')
        for cid in cli.criteria_catalog():
            if cid.startswith('U-001.'):
                cli.record_criterion(root,cid,result='PASS',installed_head=head,target='agent-a',command='fixture',evidence='action.txt',reason='')
        proc=subprocess.run([sys.executable,str(ROOT/'tools/cli_only_e2e_inventory.py'),'record','--run-root',str(root),'--scenario-id','U-001','--result','PASS','--target','server;agent-a','--installed-head',head,'--actual-command','fixture','--evidence','action.txt','--cleanup','DONE','--cleanup-evidence','cleanup.txt'],capture_output=True,text=True)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(json.loads(life.path(root).read_text())['sessions'],{})

    def test_shell_phase_failure_does_not_stop_independent_phase(self):
        script=(ROOT/'tests/run-real-e2e.sh').read_text()
        block=script[script.index('fail_stop() {'):script.index('cleanup_http_fixture() {')]
        result=subprocess.run(['bash','-c',block+r'''
note() { echo "$*"; }
finish() { exit 91; }
phase_fail() { false || { fail_stop; return 1; }; echo NEVER; }
phase_ok() { echo INDEPENDENT_RAN; }
run_profile_phase services MATRIX_SERVICE phase_fail || true
run_profile_phase dns MATRIX_DNS phase_ok
echo "SERVICE=$MATRIX_SERVICE"
'''],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('SERVICE=FAIL',result.stdout)
        self.assertIn('INDEPENDENT_RAN',result.stdout)
        self.assertNotIn('NEVER',result.stdout)
    def test_native_blocked_cannot_print_final_pass(self):
        script=(ROOT/'tests/run-real-e2e.sh').read_text()
        block=script[script.index('finish() {'):script.index('server_install_env() {')]
        result=subprocess.run(['bash','-c',block+r'''
note() { echo "$*"; }
cleanup_http_fixture() { return 0; }
write_matrix_row() { return 0; }
FAILED=0; ABORTED=0; PASSED=0; SKIPPED=1
MATRIX_INSTALL=BLOCKED; MATRIX_ENROLL=BLOCKED; MATRIX_SERVICE=BLOCKED
MATRIX_REBOOT=BLOCKED; MATRIX_UNINSTALL=BLOCKED; MATRIX_DNS=BLOCKED
finish 0
'''],capture_output=True,text=True)
        self.assertEqual(result.returncode,2,result.stderr)
        self.assertIn('FINAL=BLOCKED',result.stdout)
        self.assertNotIn('FINAL=PASS',result.stdout)

    def test_cleanup_receipt_frozen(self):
        self.start();self.criteria('U-001',['PASS','PASS','PASS'])
        self.record('U-001','PASS')
        (self.root/'cleanup.txt').write_text('changed')
        # An unrelated real action may proceed; final evidence audit must fail.
        life.begin(self.root,'U-002',['server','agent-b'],'next')
        with self.assertRaisesRegex(ValueError,'receipt changed'):
            with life.transaction(self.root,audit=True):pass

if __name__=='__main__':unittest.main()
