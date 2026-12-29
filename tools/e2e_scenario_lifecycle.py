#!/usr/bin/env python3
"""Auditor-side scenario resource coordination; never executes product actions.

A short controller-local lock coordinates cooperating RUN_IDs; it is not a
lab readiness gate, an external executor lock or a product acceptance receipt.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import e2e_execution_plan as execution
import e2e_host_inventory as registry

# Lock modes come from the execution plan, so the document and the lease tool
# cannot disagree. '<alias>#<plane>' is a part of one Server that a shared lane
# can own alone (Internet Access policy, enrollment capacity).
ISOLATED = frozenset(s for s,r in execution.PLAN.items() if r['lock'] in {'S','L','IA','EN'})
AI_ONLY = frozenset({'U-007','U-011','O-013','O-014','A-006','C-006','P-011',
                     'X-001','X-002','X-003','X-004','X-005','X-007','X-008','X-009','X-010'})
MCP_ONLY = AI_ONLY-{'O-013','O-014'}
MIXED = frozenset({'U-003','U-009','U-013','A-004','A-007','A-009','A-011','A-012','A-016','S-017','S-024','C-015','P-023','P-024'})
# One Full campaign gives the AI part of a mixed scenario its own lease, so the
# Direct part keeps its lock on the functional Server and both run side by side.
AI_PARTS = {'AI-'+s:s for s in sorted(MIXED)}
# AI administration that prepares the MCP Server which the AI lane then uses.
MCP_DA = frozenset({'DA-01','DA-02','DA-03','DA-04','DA-05','DA-06','DA-08','DA-10'})
WITH_MCP = ('full','campaign')
BLOCKED = frozenset({'BLOCKED_ENVIRONMENT','BLOCKED_TOOLING','BLOCKED_PLATFORM_DENIAL','BLOCKED_MANAGEMENT_PATH'})
TERMINAL = BLOCKED | {'PASS','FAIL','PARTIAL','FAIL_PRECONDITION','MEASURED_NOT_QUALIFIED',
                     'FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED','NOT_APPLICABLE'}
CLEAN = {'DONE','NO_OWNED_RESOURCES'}

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')

def digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()

def atomic(path, data):
    with tempfile.NamedTemporaryFile(mode='w',encoding='utf-8',dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            os.chmod(tmp,0o600); f.write(json.dumps(data)+'\n'); f.flush(); os.fsync(f.fileno())
        except BaseException:
            tmp.unlink(missing_ok=True); raise
    os.replace(tmp,path)

def safe_root(root):
    root=Path(root)
    if root.is_symlink() or not root.is_dir() or root.stat().st_mode & 0o077 or root.stat().st_uid != os.getuid():
        raise ValueError('owner-private existing run directory required')
    return root.resolve()

def evidence(root, name):
    if not name or Path(name).is_absolute() or '..' in Path(name).parts:
        raise ValueError('relative in-run evidence required')
    p=safe_root(root)
    for part in Path(name).parts:
        p/=part
        if p.is_symlink(): raise ValueError('symlink evidence prohibited')
    if not p.is_file() or not p.stat().st_size: raise ValueError('missing or empty receipt: '+name)
    return {'path':name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}

def path(root):
    return safe_root(root)/'ledger/scenario-lifecycle.json'

def owned_by(resources, alias):
    """Lease keys of one host: the host itself and its planes."""
    return {k for k in resources if k==alias or k.startswith(alias+'#')}

def initialize(root, ids, data, mode, criteria=None):
    if data is None: return None
    root=safe_root(root)
    if mode not in ('cli','full','campaign'): raise ValueError('unknown mode')
    rows=registry.assigned(data)
    recovery=[r['ssh_alias'] for r in rows if r['role']=='server' and 'recovery-server' in r.get('test_roles',[])]
    func=[r['ssh_alias'] for r in rows if r['role']=='server' and r['ssh_alias'] not in recovery]
    agents=[r['ssh_alias'] for r in rows if r['role'] in ('agent','native-agent')]
    mcp=[r['ssh_alias'] for r in data['hosts'] if r['role']=='mcp-server' or 'mcp-server-candidate' in r.get('test_roles',[]) or 'mcp-server' in r.get('test_roles',[])]
    plan={}
    for sid in ids:
        if mode=='cli' and sid in MCP_ONLY: continue
        ai=mode in WITH_MCP and sid in MCP_ONLY or mode=='campaign' and (sid in AI_PARTS or bool(mcp) and sid in MCP_DA)
        mixed=mode=='full' and sid in MIXED
        # In a campaign each entry owns the criteria of its own role only.
        mine=[k for k in (criteria or {}) if k.startswith(AI_PARTS.get(sid,sid)+'.') and
              (mode!='campaign' or sid in MCP_ONLY or k.split('.')[1].startswith('A')==(sid in AI_PARTS))]
        # A scenario that rebuilds a Server may use the recovery Server instead,
        # so it does not stop every other lane of the functional Server.
        servers=func+(recovery if execution.rebuilds_server(sid) else [])
        candidates=(mcp+agents if ai else servers+agents+(mcp if mixed else []))
        # Discover existing fallback fixtures without granting new mutation rights.
        special={'A-019':{'prior-stable-server-candidate','prior-stable-target'},
                 'U-004':{'lan-target'},'S-008':{'lan-target','fault-recovery'},
                 'P-001':{'external-source','wan-baseline'},'U-006':{'protected-source'},
                 'U-012':{'protected-source'},'C-005':{'protected-source'}}
        tags={'native-agent'} | special.get(sid,set())
        if ai or mixed:tags.add('mcp-server-candidate')
        role_candidates={tag:sorted(r['ssh_alias'] for r in data['hosts']
                      if tag in r.get('test_roles',[]) and not r.get('alias_of')
                      and r['role']!='management') for tag in sorted(tags)}
        candidates+=list({a for aliases in role_candidates.values() for a in aliases})
        if not (ai or mixed):candidates=[a for a in candidates if a not in mcp]
        plan[sid]={'server_lane':'mcp' if ai else 'functional+mcp' if mixed else 'functional',
                   'candidate_aliases':sorted(set(candidates)),
                   'role_candidates':role_candidates,
                   'criteria':sorted(mine),
                   'cells':{k:execution.required_cells(k,[r for r in rows if r['role'] in ('agent','native-agent')])[0]
                            for k in mine if k.split('.')[1].isdigit()},
                   'functional_servers':[] if ai else servers,
                   'planes':execution.server_resources(sid)[1],
                   'mcp_servers':mcp if ai or mixed else [],
                   'server_access':'shared' if sid in ISOLATED and not mixed else 'exclusive'}
    state={'version':1,'mode':mode,'plan':plan,'plan_sha256':digest(plan),
           'inventory_sha256':digest(data),'sessions':{},'suspended':{},'history':[],'quarantine':{}}
    p=path(root)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f: json.dump(state,f,indent=2);f.write('\n')
    return p

@contextlib.contextmanager
def controller_index(register_root=None):
    directory=Path(os.environ.get('DRLINK_E2E_COORDINATION_DIR') or Path.home()/'.config/drlink/e2e-coordination')
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    if directory.is_symlink() or directory.stat().st_mode & 0o077 or directory.stat().st_uid!=os.getuid():
        raise ValueError('unsafe controller coordination directory')
    fd=os.open(directory/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        p=directory/'runs.json'
        if p.is_symlink():raise ValueError('unsafe controller run index')
        index=json.loads(p.read_text()) if p.exists() else {}
        # Discover the authoritative local ledger even if the process dies
        # between committing a local claim and updating the index mirror.
        if register_root is not None and str(register_root) not in index:
            index[str(register_root)]={'sessions':{},'quarantine':{}}
            atomic(p,index)
        yield index
        atomic(p,index)
    finally:
        os.close(fd)

def _live_ownership(other, retained):
    """Return a run's current ownership, or the last known one when its ledger is unavailable."""
    try:
        ledger=Path(other)/'ledger/scenario-lifecycle.json'
        if ledger.is_file() and not ledger.is_symlink():
            live=json.loads(ledger.read_text())
            return {k:live[k] for k in ('sessions','quarantine')}
    except (OSError,ValueError,KeyError,TypeError):
        return retained
    return retained

def conflicting_runs(index, root, resources):
    for other, state in index.items():
        if other==str(root):continue
        state=_live_ownership(other, state)
        for alias in resources:
            if alias in state.get('quarantine',{}):
                yield alias,other,'cleanup required'
        for entry in state.get('sessions',{}).values():
            for alias in set(resources)&set(entry['resources']):
                if resources[alias]=='exclusive' or entry['resources'][alias]=='exclusive':
                    yield alias,other,entry['scenario_id']

@contextlib.contextmanager
def local_transaction(root,audit=False):
    root=safe_root(root); p=path(root)
    fd=os.open(root/'.scenario-lifecycle.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid!=os.getuid():raise ValueError('unsafe lifecycle lock')
        if p.is_symlink() or not p.is_file() or p.stat().st_mode & 0o077 or p.stat().st_uid!=os.getuid():raise ValueError('unsafe lifecycle file')
        data=json.loads(p.read_text())
        frozen=registry.load(root/'ledger/host-inventory.json')
        if digest(frozen)!=data['inventory_sha256'] or digest(data['plan'])!=data['plan_sha256']:
            raise ValueError('frozen scenario plan/inventory changed')
        if audit:
            for entry in data['history']:
                for receipt in [entry['cleanup_receipt'],*entry.get('role_receipts',{}).values()]:
                    if evidence(root,receipt['path'])!=receipt:
                        raise ValueError('frozen scenario receipt changed: '+entry['scenario_id'])
        yield data,frozen
        atomic(p,data)
    finally:
        os.close(fd)

@contextlib.contextmanager
def transaction(root,audit=False):
    root=safe_root(root)
    with controller_index(register_root=root) as index:
        with local_transaction(root,audit=audit) as (data,frozen):
            yield data,frozen
            # A durable active claim is published only for active resources.
            # Closed and clean runs disappear from the index.
            if data['sessions'] or data['quarantine']:
                index[str(root)]={'sessions':data['sessions'],'quarantine':data['quarantine']}
            else:index.pop(str(root),None)

def held(entry,alias):
    """Times at which this lease held one host: [(from, to or None)]."""
    lanes=entry.get('lanes')
    if lanes is not None:return [(a,b or entry.get('ended_utc')) for a,b in lanes.get(alias,[])]
    return [(entry['started_utc'],entry.get('ended_utc'))] if alias in entry['targets'] else []

def alone(entry):
    """Times at which this lease had the Server alone: [(from, to or None)]."""
    if 'locks' in entry:return [(a,b or entry.get('ended_utc')) for a,b in entry['locks']]
    exclusive=any(m=='exclusive' and '#' not in a for a,m in entry['resources'].items() if a in entry.get('servers',[]))
    return [(entry['started_utc'],entry.get('ended_utc'))] if exclusive else []

def claim(data,frozen,index,root,sid,targets,observe_only,prepare=False,first=False):
    """Lock keys for these hosts, after every rule and every other owner was checked."""
    rule=data['plan'][sid]
    if not targets or len(set(targets))!=len(targets) or not set(targets)<=set(rule['candidate_aliases']):
        raise ValueError('targets must be actual canonical assigned candidates')
    allowed={r['ssh_alias'] for r in registry.assigned(frozen,registry.ACTIVE | (registry.FULL_ONLY if data['mode'] in WITH_MCP else set()))}
    if not set(targets)<=allowed and not observe_only:
        raise ValueError('candidate is mapped but not authorized for mutation; select explicit current-run assignment')
    if first and rule['functional_servers'] and not set(targets)&set(rule['functional_servers']):
        raise ValueError('select assigned functional Server for scenario resource coordination')
    if first and rule['server_lane']=='mcp' and not set(targets)&set(rule['mcp_servers']):
        raise ValueError('MCP-only scenario requires its assigned MCP Server')
    servers=[a for a in targets if a in rule['functional_servers']]
    resources={a:('shared' if a in servers and rule['server_access']=='shared' else 'exclusive') for a in targets if not (prepare and a in servers)}
    for a in servers:
        resources.update({a+'#'+plane:mode for plane,mode in rule.get('planes',{}).items() if not prepare})
    for a in [*resources,*servers]:
        if a in data['quarantine']:raise ValueError('resource requires verified cleanup/recovery: '+a)
    for other,active in data['sessions'].items():
        for a in set(resources)&set(active['resources']) if other!=sid else ():
            if resources[a]=='exclusive' or active['resources'][a]=='exclusive':
                raise ValueError('resource owned by unfinished scenario '+active['scenario_id']+': '+a)
    conflicts=list(conflicting_runs(index,root,resources))
    if conflicts:
        raise ValueError('RESOURCE_BUSY: '+repr(conflicts))
    return resources

@contextlib.contextmanager
def _change(root,sid):
    """One open lease under both locks; the index is published with the ledger."""
    root=safe_root(root)
    with controller_index(register_root=root) as index, local_transaction(root) as (data,frozen):
        entry=data['sessions'].get(sid)
        if not entry:raise ValueError('begin scenario lease first')
        entry.setdefault('lanes',{a:[[entry['started_utc'],None]] for a in entry['targets']})
        yield root,data,frozen,index,entry
        index[str(root)]={'sessions':data['sessions'],'quarantine':data['quarantine']}

def lock(root,sid):
    """Take the Server for the part of a prepared scenario that needs it alone."""
    with _change(root,sid) as (root,data,frozen,index,entry):
        if 'locks' not in entry:raise ValueError('this lease already holds the Server for its whole time')
        if entry['locks'] and entry['locks'][-1][1] is None:return entry
        servers=[a for a in entry['targets'] if a in data['plan'][sid]['functional_servers']]
        entry['resources'].update(claim(data,frozen,index,root,sid,servers,entry['observe_only']))
        entry['locks'].append([now(),None])
        return entry

def unlock(root,sid,restored_evidence):
    """Give the Server back after its state was read back; the hosts stay leased."""
    receipt=evidence(root,restored_evidence)
    with _change(root,sid) as (root,data,frozen,index,entry):
        rule=data['plan'][sid]
        if rule['server_access']!='exclusive':raise ValueError('only a scenario that holds the Server alone can give it back')
        entry.setdefault('locks',[[entry['started_utc'],None]])
        if not entry['locks'] or entry['locks'][-1][1] is not None:raise ValueError('the Server is not held')
        entry['locks'][-1][1]=now()
        entry.setdefault('restored',[]).append(receipt)
        for a in rule['functional_servers']:
            for key in owned_by(entry['resources'],a):del entry['resources'][key]
        return entry

def extend(root,sid,targets):
    """Add a platform lane to an open scenario as soon as its host is free."""
    with _change(root,sid) as (root,data,frozen,index,entry):
        fresh=[a for a in targets if a not in entry['resources']]
        if any(a in data['plan'][sid]['functional_servers'] for a in fresh):raise ValueError('the Server belongs to the first step of a scenario')
        entry['resources'].update(claim(data,frozen,index,root,sid,fresh,entry['observe_only']))
        for a in fresh:
            entry['lanes'].setdefault(a,[]).append([now(),None])
            if a not in entry['targets']:entry['targets'].append(a)
        return entry

def release(root,sid,targets,cleanup,cleanup_evidence):
    """Return hosts of an open scenario whose platform work is finished."""
    if cleanup not in CLEAN|{'FAILED','BLOCKED_HOST'}:raise ValueError('explicit cleanup disposition required')
    receipt=evidence(root,cleanup_evidence)
    with _change(root,sid) as (root,data,frozen,index,entry):
        if not targets or not set(targets)<=set(entry['resources']) or set(targets)&set(data['plan'][sid]['functional_servers']):
            raise ValueError('name leased Agent hosts of this scenario')
        if cleanup not in CLEAN:hold(data,entry,sid,receipt,targets)
        for a in targets:
            entry['lanes'][a][-1][1]=now(); del entry['resources'][a]
        entry.setdefault('released',[]).append({'targets':sorted(targets),'cleanup':cleanup,'receipt':receipt})
        return entry

def forget(root,lost,receipt):
    """Free the hosts of a run whose private directory no longer exists, after proven cleanup."""
    receipt=evidence(root,receipt)
    with controller_index(register_root=safe_root(root)) as index:
        if lost not in index:raise ValueError('no such run in the coordination index')
        if (Path(lost)/'ledger/scenario-lifecycle.json').exists():raise ValueError('that run still has its ledger; close or suspend it there')
        return {'forgotten':lost,'freed':index.pop(lost),'receipt':receipt}

def begin(root,sid,targets,namespace,observe_only=False,prepare=False):
    if not namespace or not registry.SAFE.fullmatch(namespace):
        raise ValueError('unique scenario namespace required')
    root=safe_root(root)
    with controller_index(register_root=root) as index, local_transaction(root) as (data,frozen):
        rule=data['plan'].get(sid)
        if not rule: raise ValueError('scenario not in current profile')
        if any(x['scenario_id']==sid and x['result'] in {'PASS','FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED','NOT_APPLICABLE'} for x in data['history']):
            raise ValueError('positive disposition frozen; use new RUN_ID')
        if sid in data['sessions']:
            entry=data['sessions'][sid]
            if entry['namespace']==namespace and set(entry['targets'])==set(targets) and entry.get('observe_only')==bool(observe_only):return entry
            raise ValueError('scenario already active; resume its existing lease')
        if any(x['namespace']==namespace and x['scenario_id']!=sid for x in data['history']+list(data['sessions'].values())):
            raise ValueError('namespace already used; resume existing scenario or use fresh state')
        if prepare and (rule['server_access']!='exclusive' or not rule['functional_servers']):
            raise ValueError('only a scenario that needs the Server alone is prepared without it')
        resources=claim(data,frozen,index,root,sid,targets,observe_only,prepare,first=True)
        entry={'scenario_id':sid,'namespace':namespace,'targets':targets,'resources':resources,'servers':[a for a in targets if a in rule['functional_servers']+rule['mcp_servers']],'observe_only':bool(observe_only),'started_utc':now()}
        entry['lanes']={a:[[entry['started_utc'],None]] for a in targets}
        if prepare:entry['locks']=[]
        previous=data.get('suspended',{}).pop(sid,None)
        if previous:entry['continues']=previous['continuation']
        data['sessions'][sid]=entry
        index[str(root)]={'sessions':data['sessions'],'quarantine':data['quarantine']}
        return entry

def available(root,sid):
    root=safe_root(root)
    with controller_index() as index, local_transaction(root) as (data,frozen):
        rule=data['plan'][sid]
        allowed={r['ssh_alias']:r for r in registry.assigned(frozen,registry.ACTIVE | (registry.FULL_ONLY if data['mode'] in WITH_MCP else set()))}
        free=[]; busy=[]; candidates=[]
        for alias in rule['candidate_aliases']:
            if alias not in allowed:
                candidates.append(alias);continue
            server=alias in rule['functional_servers']
            want={alias:'shared' if server and rule['server_access']=='shared' else 'exclusive'}
            if server:want.update({alias+'#'+plane:mode for plane,mode in rule.get('planes',{}).items()})
            conflict=alias in data['quarantine'] or any(key in x['resources'] and
                'exclusive' in (mode,x['resources'][key]) for x in data['sessions'].values() for key,mode in want.items())
            if conflict or list(conflicting_runs(index,root,want)):busy.append(alias)
            else:free.append(alias)
        return {'scenario_id':sid,'free':free,'busy_or_cleanup':busy,'mapped_not_assigned':candidates,
                'disposition':'SELECT_FREE_OR_QUEUE','readiness':'not-probed'}

def require_active_snapshot(data,sid,targets=None):
    """Validate under the caller-held lifecycle transaction, not a stale cache."""
    entry=data['sessions'].get(sid)
    if not entry:raise ValueError('begin scenario lease before recording actions')
    if targets and not set(targets)<=set(entry['targets']):raise ValueError('action target outside scenario lease')
    return entry.copy()

def require_active(root,sid,targets=None):
    if not path(root).exists():return None
    with transaction(root) as (data,_):
        return require_active_snapshot(data,sid,targets)

def hold(data,entry,sid,receipt,failed_targets):
    """Quarantine what was not cleaned: the named hosts, or the whole lease."""
    failed=set(failed_targets or [a for a in entry['targets'] if a in entry['resources']] or entry['targets'])
    if not failed<=set(entry['targets']):raise ValueError('failed cleanup target outside scenario lease')
    for a in sorted(failed):data['quarantine'][a]={'scenario_id':sid,'receipt':receipt}

def suspend(root,sid,continuation,cleanup,cleanup_evidence,failed_targets=None):
    """Release the hosts of an unfinished scenario and keep it open.

    A scenario that waits for a sleeping host or for a later wave must neither
    block the lab nor be closed as PARTIAL.
    """
    if not continuation or len(continuation.strip())<12:raise ValueError('state the next user goal of the continuation')
    if cleanup not in CLEAN|{'FAILED','BLOCKED_HOST'}:raise ValueError('explicit cleanup disposition required')
    receipt=evidence(root,cleanup_evidence)
    with transaction(root) as (data,_):
        entry=data['sessions'].get(sid)
        if not entry:raise ValueError('no active scenario to suspend')
        entry.update(result='SUSPENDED',cleanup=cleanup,cleanup_receipt=receipt,reason=continuation,ended_utc=now())
        data['history'].append(entry)
        if cleanup not in CLEAN:hold(data,entry,sid,receipt,failed_targets)
        data.setdefault('suspended',{})[sid]={'continuation':continuation,'last_namespace':entry['namespace'],'since_utc':entry['ended_utc']}
        del data['sessions'][sid]
        return entry

def active(root,sid):
    """The open lease of a scenario, or None."""
    if not path(root).exists():return None
    with transaction(root) as (data,_):
        entry=data['sessions'].get(sid)
        return entry.copy() if entry else None

def close(root,sid,result,cleanup,cleanup_evidence,reason='',role_receipts=None,commit_parent=None,failed_targets=None,owner='direct'):
    if result not in TERMINAL:raise ValueError('terminal disposition required')
    if cleanup not in CLEAN|{'FAILED','BLOCKED_HOST'}:raise ValueError('explicit cleanup disposition required')
    receipt=evidence(root,cleanup_evidence)
    if result in {'PASS','FUNCTIONAL_PASS_NUMERIC_UNQUALIFIED','NOT_APPLICABLE'} and cleanup not in CLEAN:
        raise ValueError('positive verdict requires clean handoff')
    if cleanup not in CLEAN and result not in BLOCKED|{'FAIL','FAIL_PRECONDITION','PARTIAL'}:
        raise ValueError('failed cleanup requires non-positive disposition')
    if result=='PARTIAL' and not reason:
        raise ValueError('PARTIAL requires demonstrated environment/tool/product dependency')
    with transaction(root) as (data,frozen):
        entry=data['sessions'].get(sid)
        if not entry:raise ValueError('no active scenario to close')
        if entry.get('observe_only') and result not in BLOCKED|{'PARTIAL','FAIL','FAIL_PRECONDITION'}:
            raise ValueError('observation-only lease cannot qualify product completion')
        if data['mode']=='campaign' and owner!=('ai' if sid in MCP_ONLY or sid in AI_PARTS else 'da' if sid.startswith('DA-') else 'direct'):
            raise ValueError('this entry is closed by its own ledger tool')
        if data['mode']=='full':
            # These are receipts for the separately evaluated personas, not a
            # replacement for the authoritative Full User acceptance validator.
            if not role_receipts or set(role_receipts)!={'direct','ai'}:
                raise ValueError('Full User requires distinct Direct and AI disposition receipts')
            entry['role_receipts']={k:evidence(root,v) for k,v in role_receipts.items()}
            if entry['role_receipts']['direct']['path']==entry['role_receipts']['ai']['path']:
                raise ValueError('distinct persona receipts required')
            outcomes=[]
            for k,v in role_receipts.items():
                report=json.loads((safe_root(root)/v).read_text())
                if report.get('scenario_id')!=sid or report.get('role')!=k or not report.get('criteria'):
                    raise ValueError('role receipt must identify scenario, role and actual criteria')
                expected=set(data['plan'][sid].get('criteria',[]))
                actual=[c.get('id') for c in report['criteria']]
                if len(actual)!=len(set(actual)) or (expected and set(actual)!=expected):
                    raise ValueError('persona receipt missing or duplicates frozen criterion groups')
                for c in report['criteria']:
                    status=c.get('result')
                    if not c.get('id') or status not in TERMINAL-{'PARTIAL'}:
                        raise ValueError('unfinished or unidentified persona criterion')
                    if status!='PASS' and not c.get('reason'):
                        raise ValueError('non-PASS criterion requires reason')
                    evidence(root,c.get('evidence'))
                    if k=='direct' and status=='PASS':
                        # The direct persona proves the same platforms as the CLI ledger.
                        proven=set().union(*[execution.host_cells(h) for h in frozen['hosts'] if h['ssh_alias'] in c.get('targets',[])])
                        missing=[x for x in data['plan'][sid].get('cells',{}).get(c['id'],[]) if x not in proven]
                        if missing:raise ValueError('direct criterion %s has no target for: %s'%(c['id'],', '.join(missing)))
                    outcomes.append(status)
            if any(x in {'FAIL','FAIL_PRECONDITION'} for x in outcomes) and result not in {'FAIL','FAIL_PRECONDITION'}:
                raise ValueError('observed persona failure cannot be hidden')
            if result=='PASS' and ('PASS' not in outcomes or any(x not in {'PASS','NOT_APPLICABLE'} for x in outcomes)):
                raise ValueError('all applicable Direct and AI criteria must pass')
            if result in BLOCKED and ('PASS' in outcomes or not any(x in BLOCKED for x in outcomes)):
                raise ValueError('pure BLOCKED requires demonstrated blocked criteria without completed PASS')
            if result=='PARTIAL' and not ('PASS' in outcomes and any(x in BLOCKED for x in outcomes)):
                raise ValueError('PARTIAL requires completed and concretely blocked criteria')
        entry.update(result=result,cleanup=cleanup,cleanup_receipt=receipt,reason=reason,ended_utc=now())
        data['history'].append(entry)
        if cleanup not in CLEAN:hold(data,entry,sid,receipt,failed_targets)
        if commit_parent is not None:commit_parent()
        del data['sessions'][sid]
        return entry

def recover(root,target,receipt):
    receipt=evidence(root,receipt)
    with transaction(root) as (data,_):
        if target not in data['quarantine']:raise ValueError('resource is not quarantined')
        if any(owned_by(e['resources'],target) for e in data['sessions'].values()):raise ValueError('active resource')
        data['quarantine'].pop(target)
        data.setdefault('recoveries',[]).append({'target':target,'receipt':receipt,'utc':now()})

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['begin','lock','unlock','extend','release','forget','suspend','status','finish-full','recover','available','audit','owners'])
    p.add_argument('--run-root',required=True,type=Path)
    p.add_argument('--scenario-id');p.add_argument('--targets',default='');p.add_argument('--namespace');p.add_argument('--observe-only',action='store_true')
    p.add_argument('--prepare',action='store_true',help='lease the hosts now and take the Server later with lock');p.add_argument('--lost-run',default='')
    p.add_argument('--result');p.add_argument('--cleanup');p.add_argument('--cleanup-evidence')
    p.add_argument('--reason',default='');p.add_argument('--direct-receipt');p.add_argument('--ai-receipt');p.add_argument('--target')
    p.add_argument('--continuation',default='');p.add_argument('--failed-targets',default='')
    a=p.parse_args()
    try:
        if a.action=='begin': out=begin(a.run_root,a.scenario_id,a.targets.split(';') if a.targets else [],a.namespace,a.observe_only,a.prepare)
        elif a.action=='lock':out=lock(a.run_root,a.scenario_id)
        elif a.action=='unlock':out=unlock(a.run_root,a.scenario_id,a.cleanup_evidence)
        elif a.action=='extend':out=extend(a.run_root,a.scenario_id,[x for x in a.targets.split(';') if x])
        elif a.action=='release':out=release(a.run_root,a.scenario_id,[x for x in a.targets.split(';') if x],a.cleanup,a.cleanup_evidence)
        elif a.action=='forget':out=forget(a.run_root,a.lost_run,a.cleanup_evidence)
        elif a.action=='available':out=available(a.run_root,a.scenario_id)
        elif a.action=='recover':out=recover(a.run_root,a.target,a.cleanup_evidence)
        elif a.action=='suspend':
            with transaction(a.run_root) as (data,_):
                if data['mode']!='full' and a.scenario_id not in {**dict.fromkeys(MCP_ONLY),**AI_PARTS} and not a.scenario_id.startswith('DA-'):
                    raise ValueError('use CLI inventory suspend, which also marks the scenario row')
            out=suspend(a.run_root,a.scenario_id,a.continuation,a.cleanup,a.cleanup_evidence,
                        [x for x in a.failed_targets.split(';') if x])
        elif a.action=='owners':
            with controller_index() as index:
                out={run:{'sessions':{s:sorted(e['resources']) for s,e in state.get('sessions',{}).items()},
                          'quarantine':sorted(state.get('quarantine',{}))}
                     for run,state in ((r,_live_ownership(r,s)) for r,s in index.items())}
        elif a.action=='finish-full':
            # CLI verdicts must close through the criterion-aware CLI ledger.
            with transaction(a.run_root) as (data,_):
                if data['mode']!='full':raise ValueError('use CLI inventory record for CLI closure')
            out=close(a.run_root,a.scenario_id,a.result,a.cleanup,a.cleanup_evidence,a.reason,
                      {'direct':a.direct_receipt,'ai':a.ai_receipt})
        else:
            with transaction(a.run_root,audit=a.action=='audit') as (data,_):out=data
        print(json.dumps(out,indent=2))
    except (ValueError,OSError,KeyError,TypeError) as exc:
        p.exit(2,'SCENARIO_LIFECYCLE_ERROR: '+str(exc)+'\n')
    return 0
if __name__=='__main__':raise SystemExit(main())
