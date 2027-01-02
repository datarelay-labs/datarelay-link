#!/usr/bin/env python3
"""No live hosts: inventory, contract and protected-host allocation regression."""
import hashlib
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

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

    def test_report_does_not_disclose_inventory_mapping(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'registry.json'; path.write_text(json.dumps(registry())); path.chmod(0o600)
            env=dict(os.environ,DRLINK_E2E_HOST_INVENTORY=str(path))
            proc=subprocess.run([sys.executable,'-B',str(ROOT/'tools/e2e_host_inventory.py'),'report'],
                                env=env,capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            report=json.loads(proc.stdout)
            self.assertEqual(report,{'configured':True,'host_count':len(registry()['hosts']),
                'role_counts':{'agent':len(PROFILES),'management':1,'compatibility-readonly':1,
                               'reserved':1,'server':1}})
            for host in registry()['hosts']:
                self.assertNotIn(host['ssh_alias'],proc.stdout)
                if host.get('expected_hostname'):
                    self.assertNotIn(host['expected_hostname'],proc.stdout)

    def test_freeze_is_private_atomic_and_cleans_failed_write(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)/'good'
            path=inventory.freeze(root,registry())
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            self.assertEqual(json.loads(path.read_text()),registry())
            first_content=path.read_bytes()
            with self.assertRaises(FileExistsError):
                inventory.freeze(root,registry())
            self.assertEqual(path.read_bytes(),first_content)
            self.assertEqual(list(path.parent.iterdir()),[path])
            failed_root=Path(temp)/'failed'
            with patch.object(inventory.json,'dump',side_effect=OSError('injected write failure')):
                with self.assertRaisesRegex(OSError,'injected write failure'):
                    inventory.freeze(failed_root,registry())
            self.assertFalse((failed_root/'ledger/host-inventory.json').exists())
            self.assertEqual(list((failed_root/'ledger').iterdir()),[])

    def test_freeze_never_overwrites_concurrent_creator(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)/'race'
            target=root/'ledger/host-inventory.json'
            real_link=inventory.os.link
            raced_content=b'{"writer":"outside directory lock"}\n'
            def competing_create(src,dst):
                Path(dst).write_bytes(raced_content)
                Path(dst).chmod(0o600)
                return real_link(src,dst)
            with patch.object(inventory.os,'link',side_effect=competing_create):
                with self.assertRaises(FileExistsError):
                    inventory.freeze(root,registry())
            self.assertEqual(target.read_bytes(),raced_content)
            self.assertEqual(target.stat().st_mode & 0o777,0o600)
            self.assertEqual([p.name for p in target.parent.iterdir()],[target.name])

    def test_freeze_reports_unsupported_hardlinks_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)/'no-hardlinks'
            with patch.object(inventory.os,'link',side_effect=OSError(errno.EPERM,'denied')):
                with self.assertRaisesRegex(OSError,'no-overwrite inventory freeze requires hardlink support'):
                    inventory.freeze(root,registry())
            ledger=root/'ledger'
            self.assertFalse((ledger/'host-inventory.json').exists())
            self.assertEqual(list(ledger.iterdir()),[])

    def test_release_helper_cannot_pass_omitted_platforms(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'registry.json'; path.write_text(json.dumps(registry())); path.chmod(0o600)
            matrix=Path(temp)/'matrix.tsv'; matrix.write_text('PLATFORM\tINSTALL\tENROLL\tSERVICE\tREBOOT\tUNINSTALL\tDNS\nubuntu-24.04\tPASS\tPASS\tPASS\tPASS\tPASS\tPASS\n')
            env=dict(os.environ,DRLINK_E2E_HOST_INVENTORY=str(path))
            proc=subprocess.run(['bash','-c','source tests/lib/prod-qual-common.sh; pq_matrix_platform_gate "$1"', '_',str(matrix)],cwd=ROOT,env=env,text=True,capture_output=True)
            self.assertNotEqual(proc.returncode,0,proc.stdout)
            for expected in ('PLATFORM_DEBIAN_13_REAL_E2E=BLOCKED','PLATFORM_MACOS_ARM64_REAL_E2E=BLOCKED','PLATFORM_WINDOWS_10_REAL_E2E=BLOCKED'):
                self.assertIn(expected,proc.stdout)

    def test_matrix_protected_server_never_reaches_ssh(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            inv=root/'registry.json'; inv.write_text(json.dumps(registry())); inv.chmod(0o600)
            trace=root/'ssh.trace'
            for name, body in {
                'ssh':'if [[ "$1" == -G ]]; then echo "hostname 203.0.113.10"; exit 0; fi\nprintf "%s\\n" "$*" >> "$SSH_TRACE"; exit 1',
                'sleep':'exit 0',
                'dig':'exit 0',
            }.items():
                stub=root/name
                stub.write_text('#!/bin/bash\n'+body+'\n'); stub.chmod(0o700)
            env=dict(os.environ,PATH=str(root)+':'+os.environ['PATH'],
                     DRLINK_E2E_HOST_INVENTORY=str(inv), SSH_TRACE=str(trace),
                     FRP_E2E_SERVER_ALIAS='hypervisor', FRP_E2E_SERVER_IP='203.0.113.10',
                     FRP_E2E_PUBLIC_HOSTNAME='203.0.113.10', FRP_E2E_MATRIX_TARGETS='ubuntu-24.04',
                     FRP_E2E_MATRIX_OUT=str(root/'out'), FRP_E2E_MATRIX_FLEET='1',
                     FRP_E2E_MATRIX_IP_FALLBACK='0')
            proc=subprocess.run(['bash','tests/run-real-e2e-matrix.sh'],cwd=ROOT,env=env,
                                capture_output=True,text=True,timeout=30)
            self.assertNotEqual(proc.returncode,0)
            self.assertFalse(trace.exists(),trace.read_text() if trace.exists() else '')
            self.assertFalse((root/'out').exists())

    def test_windows_egress_assigned_alias_and_blocked_evidence(self):
        text=(ROOT/'tests/run-prod-qual-extended.sh').read_text()
        start=text.index('  # Windows via curl.exe')
        end=text.index('  # v2.4 Internet Access disable',start)
        block=text[start:end]
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); (root/'extended').mkdir()
            for alias, rc, http, expected, fails in [('custom-windows',0,'200','PASS',0),
                                                     ('custom-windows',0,'502','FAIL',1),
                                                     ('custom-windows',255,'200','BLOCKED',1),
                                                     ('',255,'200','BLOCKED',1)]:
                script=r"""
set -uo pipefail
OUT="$1"; PQ_WINDOWS="$2"; mock_rc="$3"; mock_http="$4"; SERVER=fixture-server
sleep() { :; }
SERVER_IP=203.0.113.10; EGRESS_PORT=8080; audit_snapshot_ok=1
audit_log_path_b64=mock; fails=0
pq_note() { printf '%s\n' "$*"; }
pq_ssh() {
  if [[ "$1" == "$SERVER" ]]; then
    cat >/dev/null
    echo 1
    return 0
  fi
  printf 'CALLED=%s\n' "$1" >> "$OUT/trace"
  if [[ "$mock_rc" == 0 ]]; then
    printf 'denied=403;http=%s;https=200;' "$mock_http"
  else
    echo 'SSH unavailable'
  fi
  return "$mock_rc"
}
PROD_QUAL_SSH_OPTS=(-o BatchMode=yes)
ssh() { shift 2; pq_ssh "$@"; }
run_case() {
"""+block+r"""
  echo "FAILS=$fails"
}
run_case
"""
                (root/'trace').write_text('')
                result=subprocess.run(['bash','-c',script,'_',str(root),alias,str(rc),http],
                                      capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('INTERNET_OS_windows='+expected,result.stdout)
                self.assertIn('FAILS='+str(fails),result.stdout)
                self.assertEqual((root/'trace').read_text(),('CALLED='+alias+'\n') if alias else '')

    def test_ssh_gate_failures_are_sticky_across_later_gates(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); data=registry()
            data['hosts'].append(dict(ssh_alias='custom-windows',role='native-agent',disposable=True,
                profile='windows-10',platform_kind='windows',expected_hostname='WIN-TEST',tunnel_user='aella'))
            inv=root/'registry.json'; inv.write_text(json.dumps(data)); inv.chmod(0o600)
            gates=root/'gates.env'
            gates.write_text('UBUNTU_24_04_SSH=FAIL\nPLATFORM_UBUNTU_24_04_REAL_E2E=PASS\nWINDOWS_10_SSH=FAIL\nPLATFORM_WINDOWS_10_REAL_E2E=BLOCKED\nDEBIAN_13_SSH=FAIL\nSERVER_SSH=FAIL\n')
            env=dict(os.environ,DRLINK_E2E_HOST_INVENTORY=str(inv))
            common=env.get('PROD_QUAL_COMMON',str(ROOT/'tests/lib/prod-qual-common.sh'))
            proc=subprocess.run(['bash','-c','source "$1"; PROD_QUAL_GATES="$2"; pq_gate PLATFORM_UBUNTU_24_04_REAL_E2E PASS; pq_failed_gates', '_',common,str(gates)],
                                cwd=ROOT,env=env,capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            current=gates.read_text()
            for x in ('UBUNTU_24_04_SSH=FAIL','WINDOWS_10_SSH=FAIL','DEBIAN_13_SSH=FAIL','SERVER_SSH=FAIL'):
                self.assertIn(x,current)
                self.assertIn(x,proc.stdout)
            same_key=subprocess.run(['bash','-c',
                'source "$1"; PROD_QUAL_GATES="$2"; '
                'pq_gate TEST_RETRY FAIL; pq_gate TEST_RETRY PASS; '
                'pq_gate TEST_BLOCKED BLOCKED; pq_gate TEST_BLOCKED PASS',
                '_',common,str(gates)],
                cwd=ROOT,env=env,capture_output=True,text=True)
            self.assertEqual(same_key.returncode,0,same_key.stderr)
            current=gates.read_text()
            self.assertEqual([line for line in current.splitlines() if line.startswith('TEST_RETRY=')],
                             ['TEST_RETRY=FAIL'])
            self.assertEqual([line for line in current.splitlines() if line.startswith('TEST_BLOCKED=')],
                             ['TEST_BLOCKED=BLOCKED'])
            self.assertIn('later PASS ignored; retaining prior FAIL',same_key.stdout)

    def test_same_registry_frozen_for_both_contracts(self):
        data=inventory.validate(registry()); text=cli.CANONICAL.read_text()
        # Full-user evidence requires a durable root, so keep this disposable
        # fixture under the user's state directory, outside /tmp and the repo.
        durable = Path(os.environ.get('XDG_STATE_HOME', Path.home() / '.local/state'))
        durable.mkdir(parents=True, exist_ok=True)
        self.assertFalse(durable == ROOT or ROOT in durable.parents)
        self.assertFalse(durable == Path('/tmp') or Path('/tmp') in durable.parents)
        with tempfile.TemporaryDirectory(prefix='drlink-inventory-contract-', dir=durable) as temp:
            root=Path(temp)/'cli'; root.mkdir(mode=0o700)
            cli.initialize(root,text,'a'*40,host_inventory=data)
            rows=cli.read_ledger(root); self.assertEqual(len(rows),116)
            self.assertEqual(sum(r['RESULT']=='NOT_RUN' for r in rows),102)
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
