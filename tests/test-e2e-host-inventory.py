#!/usr/bin/env python3
"""No live hosts: inventory, contract and protected-host allocation regression."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import e2e_host_inventory as inventory
import cli_only_e2e_inventory as cli
import generate_full_user_e2e_inventory as full
import e2e_lab_readiness as readiness

PROFILES=('ubuntu-22.04','ubuntu-24.04','ubuntu-26.04','debian-12','debian-13','rocky-linux-8.10','rocky-linux-9','amazon-linux-2023')
def guest(profile):
    return {'ssh_alias':'test-'+profile,'role':'agent','disposable':True,'profile':profile,'platform_kind':'linux','expected_hostname':'vm-'+profile,'tunnel_user':'aella'}
def registry():
    return {'version':1,'hosts':[{'ssh_alias':'fixture-server','role':'server','disposable':True},*[guest(p) for p in PROFILES], {'ssh_alias':'hypervisor','role':'management','disposable':False,'reason':'shared management'}, {'ssh_alias':'proxmox','role':'compatibility-readonly','disposable':False,'reason':'management path uses installed product'}, {'ssh_alias':'old-rescue','role':'reserved','disposable':False,'reason':'not assigned'}]}

class HostInventoryTest(unittest.TestCase):
    def test_matrix_and_roles(self):
        data=inventory.validate(registry())
        self.assertEqual(inventory.matrix_profiles(data),list(PROFILES))
        self.assertEqual(inventory.profile_row(data,'rocky-linux-9.4')['profile'],'rocky-linux-9')
        self.assertEqual(inventory.profile_row(data,'baseline-linux')['profile'],'ubuntu-24.04')
        self.assertEqual(inventory.targets(data,'A'),'fixture-server')
        self.assertEqual(len(inventory.targets(data,'C').split(';')),9)
        for alias in ('hypervisor','proxmox','old-rescue'):
            self.assertNotIn(alias,inventory.targets(data,'C'))
        for p in ('macos-arm64','hypervisor','old-rescue'):
            with self.assertRaises(ValueError): inventory.profile_row(data,p)

    def test_invalid_and_protected_assignments(self):
        for mutate in (lambda x:x['hosts'].append(x['hosts'][1]), lambda x:x['hosts'][1].update(ssh_alias='-oProxyCommand=bad'),lambda x:x['hosts'][-2].update(disposable=True),lambda x:x['hosts'][-1].update(profile='ubuntu-22.04'),lambda x:x['hosts'][1].update(disposable=False)):
            data=registry(); mutate(data)
            with self.assertRaises(ValueError): inventory.validate(data)

    def test_private_file_and_cli_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/'registry.json'; p.write_text(json.dumps(registry())); p.chmod(0o600)
            self.assertEqual(inventory.load(p),registry())
            env=dict(os.environ,DRLINK_E2E_HOST_INVENTORY=str(p))
            def command(*args):
                return subprocess.run([sys.executable,str(ROOT/'tools/e2e_host_inventory.py'),*args],env=env,capture_output=True,text=True)
            self.assertEqual(command('profiles').stdout.strip(),','.join(PROFILES))
            self.assertEqual(command('allows-server','fixture-server').returncode,0)
            self.assertEqual(command('external-source').stdout.strip(),'')
            self.assertNotEqual(command('allows-server','test-ubuntu-24.04').returncode,0)
            self.assertNotEqual(command('allows','hypervisor').returncode,0)
            self.assertNotEqual(command('allows','proxmox').returncode,0)
            p.chmod(0o644)
            self.assertNotEqual(command('profiles').returncode,0)
            p.unlink()
            self.assertNotEqual(command('profiles').returncode,0)

    def test_release_helper_cannot_pass_omitted_platforms(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'registry.json'; path.write_text(json.dumps(registry())); path.chmod(0o600)
            matrix=Path(temp)/'matrix.tsv'; matrix.write_text('PLATFORM\tINSTALL\tENROLL\tSERVICE\tREBOOT\tUNINSTALL\tDNS\nubuntu-24.04\tPASS\tPASS\tPASS\tPASS\tPASS\tPASS\n')
            env=dict(os.environ,DRLINK_E2E_HOST_INVENTORY=str(path))
            proc=subprocess.run(['bash','-c','source tests/lib/prod-qual-common.sh; pq_matrix_platform_gate "$1"', '_',str(matrix)],cwd=ROOT,env=env,text=True,capture_output=True)
            self.assertNotEqual(proc.returncode,0,proc.stdout)
            for expected in ('PLATFORM_DEBIAN_13_REAL_E2E=BLOCKED','PLATFORM_MACOS_ARM64_REAL_E2E=BLOCKED','PLATFORM_WINDOWS_10_REAL_E2E=BLOCKED'):
                self.assertIn(expected,proc.stdout)

    def test_same_registry_frozen_for_both_contracts(self):
        data=inventory.validate(registry()); text=cli.CANONICAL.read_text()
        with tempfile.TemporaryDirectory(dir=Path.home()) as temp:
            root=Path(temp)/'cli'; root.mkdir(mode=0o700)
            cli.initialize(root,text,'a'*40,host_inventory=data)
            rows=cli.read_ledger(root); self.assertEqual(len(rows),116)
            self.assertEqual(sum(r['RESULT']=='NOT_RUN' for r in rows),100)
            c=next(r for r in rows if r['SCENARIO_ID']=='C-001')
            self.assertEqual(set(c['TARGET_HOSTS'].split(';')),set(inventory.targets(data,'C').split(';')))
            path=root/'ledger/host-inventory.json'; meta=json.loads((root/'ledger/contract-source.json').read_text())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),meta['host_inventory_sha256'])
            root2=Path(temp)/'full'; root2.mkdir(mode=0o700)
            out=full.write_inventory(root=root2,content=text,repo_head='a'*40,host_inventory=data)
            full_meta=json.loads((out.parent/'scenario-inventory-source.json').read_text())
            self.assertEqual(full_meta['host_inventory_sha256'],meta['host_inventory_sha256'])
            self.assertFalse(full_meta['actual_codex_persona_test_completed'])
            path.write_text('{}')
            with self.assertRaises(ValueError): cli.read_ledger(root)

    def test_readiness_uses_owner_roles(self):
        data=registry(); hosts=[{'ssh_alias':h['ssh_alias'],'role':h['role']} for h in inventory.assigned(data)]
        self.assertFalse(readiness.verify_manifest({'hosts':hosts},data))
        for alias in ('hypervisor','proxmox','old-rescue','unknown'):
            self.assertTrue(readiness.verify_manifest({'hosts':hosts+[{'ssh_alias':alias,'role':'agent'}]},data))
        self.assertTrue(readiness.verify_manifest({'hosts':hosts[1:]},data))

if __name__=='__main__': unittest.main()
