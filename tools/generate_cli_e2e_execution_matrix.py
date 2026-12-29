#!/usr/bin/env python3
"""Generate the finish-first audit matrix from canonical scenario/CLI catalogs.

No product effects, no access to private test inventory. A new scenario or
unmapped public path is a generation failure; do not silently default it.
"""
import argparse, json, re
from pathlib import Path
import full_e2e_campaign as joint
import e2e_execution_plan as plan
ROOT=Path(__file__).resolve().parents[1]
DOC=ROOT/'docs'
CRITERIA_TOTAL=359
# Current 2.4 functions and the criteria that prove them. A removed criterion
# or a function without a criterion stops the generation.
FEATURES=(
('Install, first screen, roles, help','A-015.01 O-001.01 O-001.02 O-001.03 U-013.02'),
('Zero-Touch on Linux, Windows, macOS; SSH account, RDP readiness','O-002.01 O-002.02 O-002.04 U-009.03 U-009.05 S-023.03'),
('Manual and bulk enrollment, ticket limits and expiry','O-003.01 O-003.02 O-003.03 A-012.01 A-012.03'),
('Port publication: SSH, HTTP, HTTPS, TCP, Fixed TCP, LAN target','U-001.01 U-002.01 U-002.02 U-004.02 U-005.02'),
('Publication by hostname: domain, automatic and manual names','A-018.04 A-018.05 U-002.04'),
('Move from Port to hostname: start, finish, cancel','S-017.07'),
('Wildcard certificate by DNS-01 with Cloudflare','S-017.05'),
('Certificate import, issue, renew, rollback, revoke; origin trust','S-017.06'),
('Remote Service managed from the Server','O-004.05'),
('Remote Access: BLACKLIST, WHITELIST, expiry, reset','U-003.01 U-003.02 U-003.04 A-004.01 A-004.02 S-001.01'),
('Internet Access: allow, deny, expiry, NAT source, packages','U-006.02 U-006.03 A-005.01 A-005.02 A-005.05 S-001.02'),
('Agent behind a customer proxy, without and with login','U-012.05 O-002.04'),
('Managed Host Groups and AI rules that follow membership','A-001.04 DA-05'),
('AI identities, permissions, rules, path scopes, expiry, job timeout','DA-02 DA-03 DA-04 DA-08'),
('AI identity after a restore: nothing returns by itself, rotate returns a revoked one, a disabled one stays disabled','DA-02 DA-09 A-009.06'),
('Service isolation: one Agent, name or certificate changes, other sessions continue','C-004.03 C-014.02 P-024.09'),
('Execution accounts: approval on the host, withdrawal, exception','A-011.04 DA-06 DA-07'),
('Configuration Bundle on Server and Agent','O-007.02 O-014.01 A-010.02 S-018.02'),
('Revisions, audit, rollback of configuration','A-008.01 A-008.02 A-017.03'),
('Backup, encrypted backup, restore, withdrawn execution','A-009.01 A-009.05 A-009.06 S-010.01 DA-09'),
('Update, failed update, software rollback, engine update','A-019.02 A-020.01 A-020.05 O-009.02 O-009.03'),
('Pause, restart, synchronize, autostart, reboot, uninstall','O-006.01 O-006.02 O-005.02 O-010.01 O-011.01'),
('Enterprise single-443 mode','A-015.04'),
('Automation: --json, --yes, exit codes','O-013.06'),
('Diagnostics, support bundle, truthful health','O-008.01 O-008.02 O-004.04 S-008.03'),
('Concurrent administrators and stale edits','A-014.02 A-017.01 S-024.08'),
('Whole fleet: traffic, races, reboot, update','C-001.03 C-004.01 C-011.02 C-012.03 C-013.01'),
('Real AI clients: ChatGPT Web, Claude Web, Claude Code, Codex; consent, reconnect, revoke','U-007.A01 U-007.A02 U-007.A06 U-007.A08'),
('AI operations: read, write, transfer, command; path scope, accounts, platforms','U-011.A03 U-011.A04 U-011.A05 U-011.A06 U-011.A07 U-011.A09 U-011.A15'),
('AI rules by host and group, expiry, policy change, log, two identities at once','U-011.A08 U-003.A01 U-011.A14 U-007.A10 C-006.A01 C-006.A04'),
('AI work in plain language, in a new chat, without account or path','U-011.A10 A-006.A08'),
('AI and MCP under load, during mistakes, after restore and with a wrong certificate','P-011.A01 P-024.A01 C-015.A01 A-009.A01 S-017.A01'),
('Load, isolation of one flooded port, one-hour soak','P-004.01 P-021.04 P-024.09 P-013.01'),
)
# Each path assigns an actual scenario owning its command and effect. Cross-cutting
# role/flag/variant checks also belong to A-016 and U-013, never replace main effect.
def command_owner(p,cat):
    if p in ('menu','help','exit'): return 'O-001'
    if p in ('show status','show agent','system status','system info','system version'): return 'O-001'
    if cat=='AI Access': return 'A-006 / DA-01..DA-10'
    if cat=='Remote Access': return 'A-004 / U-003'
    if cat=='Internet Access': return 'A-005 / U-006'
    if cat=='Network Objects': return 'A-002 / A-007'
    if cat=='Service Objects': return 'A-003 / A-007'
    if cat in ('Inventory','Managed Hosts'): return 'A-001 / O-004'
    if cat=='Onboarding': return 'O-002 / O-003 / A-012'
    if cat=='Server': return 'A-018 / U-009'
    if cat=='Remote Services': return 'O-004 / U-002'
    if cat=='Agent Proxy': return 'U-006 / U-012'
    if p.startswith('system certificate remote-service'): return 'A-018 / S-017'
    if p.startswith('system certificate'): return 'U-009 / S-017'
    if p.startswith('system update rollback') or p=='system update check-rollback': return 'A-019 / A-020'
    if p.startswith('system update'): return 'O-009 / A-019'
    if p.startswith('system backup') or p=='system restore': return 'A-009 / S-010'
    if p in ('system revisions','system revision','system diff','system rollback','system audit'): return 'A-008 / A-017'
    if 'configuration' in p: return 'O-007 / O-014 / A-010'
    if p in ('system diagnostics','system support-bundle'): return 'O-008 / S-008'
    if p in ('system pause','system resume','system restart','system synchronize') or p.startswith('system autostart'): return 'O-006 / O-005 / O-010'
    if p=='system execution': return 'A-011 / A-019 / DA-06 / DA-07'
    if p=='system uninstall': return 'O-011 / A-015'
    if p in ('system history','system clear'): return 'A-011 / U-013'
    raise ValueError('unmapped public command '+p+' category='+cat)
# One scenario owns each form: the user task in which the command is really used.
FORM_OWNERS=[(re.compile(a),b) for a,b in (
 (r'^(show status|show agent|system (status|info|version)|menu|help|exit)\b','O-001'),
 (r'\bmove\b|\bmoves\b|certificate remote-service','S-017'),
 (r'^(set|unset) server\b','A-018'),
 (r'managed-host-group|^(set|unset) managed-host \S+ group','A-001'),
 (r'managed-host .*remote-service|show managed-services','O-004'),
 (r'managed-host','A-001'),
 (r'^set enrollment bulk','O-003'),(r'^set enrollment','O-002'),(r'enrollment','A-012'),
 (r'remote-access.*expires','U-003'),(r'remote-access','A-004'),(r'internet-access','A-005'),
 (r'^unset (mcp-server|ai-access policy|ai-identity|permission)','DA-10'),
 (r'mcp-server','DA-01'),(r'ai-identit','DA-02'),(r'permission-','DA-03'),(r'ai-access-log','DA-08'),(r'ai-access','DA-04'),
 (r'network-','A-002'),(r'service-(object|group)','A-003'),
 (r'remote-service .*(publication|hostname|application|public-scheme|tls|origin)','U-002'),(r'remote-service','O-004'),
 (r'proxy','U-012'),(r'^system certificate','A-011'),
 (r'^system update (check-)?rollback','A-020'),(r'^system update product','A-019'),(r'^system update','O-009'),
 (r'^system (backup|restore)','A-009'),(r'^system (revisions?|rollback|audit)\b|^system diff(?! configuration)','A-008'),
 (r'configuration','O-007'),(r'^system (diagnostics|support-bundle)','O-008'),
 (r'^system (pause|resume|restart|autostart)','O-006'),(r'^system synchronize','O-005'),
 (r'^system execution .*exception','DA-07'),(r'^system execution','DA-06'),
 (r'^system uninstall','O-011'),(r'^system (history|clear)','A-011'))]
def form_owner(path,text):
    line=text if text.startswith(path) else path
    for rule,sid in FORM_OWNERS:
        if rule.search(line):return sid
    raise ValueError('no owner for form: '+text)
PLATFORM_TEXT={'l':'Linux','a':'apt family','r':'rpm family','w':'Windows','m':'macOS','P':'every platform','-':'Server only'}
LOCK_TEXT={'S':'shared','IA':'shared, alone on Internet Access','EN':'shared, alone on enrollment','X':'Server alone','L':'shared with read-only work','D':'Server alone, may use the recovery Server','M':'MCP Server'}
def hours(m):return f'{m/60:.0f} h'
def schedule_text(groups):
    """Planned time, bottleneck and lane layout, computed from the plan."""
    hosts=plan.estate_hosts(); ids=plan.cli_ids()
    old=dict(share=False,off=False,waits=False)
    steps=[('Every scenario alone, three windows for each load case (plan of 24 December)',dict(old,windows=3)),
           ('One 300 s window for each load case, as the contract says',old),
           ('Shared proof where the plan names it',dict(old,share=True)),
           ('Host work and recording outside the Server lock',dict(old,share=True,off=True)),
           ('Waiting for people and DNS added',{}),
           ('Command forms added',dict(forms=True))]
    runs=[(name,plan.simulate(ids,hosts,**o),plan.simulate(ids,hosts,recovery_server=True,**o)) for name,o in steps]
    one=runs[-1][1]; est=plan.estimate(hosts)
    out=['## Time and lanes','',
     f'These are planning estimates for {len(ids)} work items ({sum(1 for s in ids if not s.startswith("DA-"))} scenarios and 10 AI administration cells) without the optional P-019. No complete run has been measured. A longer run is not stopped, and a shorter one proves nothing by its length. `e2e_execution_plan.py pace` replaces the estimates by class while a run goes on.','',
     '| What the plan contains | One Server | With a recovery Server |','|---|---|---|']
    out+=[f"| {name} | {a['minutes']/60:.1f} h | {b['minutes']/60:.1f} h |" for name,a,b in runs]
    out+=['',f'The last row still leaves out {plan.SETUP_MIN} minutes to clean the hosts and install the candidate. The next table includes them. The reserve of {plan.RESERVE:.0%} is an assumption for failed steps, reinstalls and sleeping hosts.','',
     '| Result | Recovery Server | One pass | One pass with reserve | Two passes | Two passes with reserve |','|---|---|---|---|---|---|']
    for name,rows in est.items():
        for r in rows:
            out.append(f"| `{name}` | {'yes' if r['recovery_server'] else 'no'} | {hours(r['one_pass'])} | {hours(r['with_reserve'])} | {hours(r['two_passes'])} | {hours(r['two_with_reserve'])} |")
    out+=['',f'A release needs two passes of `FULL_USER_E2E` on one Source HEAD and nothing else from this table; its Direct part already holds the CLI work. {MIXED_NOTE}','',
     f"Two things set the length. The functional Server is held alone for {hours(one['server_alone_minutes'])} of the {hours(one['minutes'])} CLI schedule; more Agent hosts do not shorten that part. The longest chain of work that must follow each other takes {hours(one['chain_minutes'])}, with any number of hosts: {' → '.join(one['chain'])}.",'',
     '### Assumptions behind the numbers','',
     '| Item | Value | Basis |','|---|---|---|',
     '| Minutes of each scenario and platform | see the assignment table | estimate |',
     f'| Load case | {plan.WARMUP_MIN} + {plan.STEADY_MIN} min, soak {plan.SOAK_MIN["P-013"]} min | contract sections 1.3.2 and 12 |',
     f'| Own work saved by a shared proof | {plan.SHARED_SAVING:.0%} of the share of the criterion | estimate; platform minutes are not reduced |',
     '| Host preparation and recording outside the lock | by class, at most 40% of the core minutes | estimate |',
     f'| Waiting for people and DNS | {sum(v for k,v in plan.WAITS.items() if k in ids)} min in the CLI scope | estimate |',
     f'| One mechanical command (help, refusal, JSON) | {plan.PROBE_SECONDS} s | {plan.PROBE_SESSIONS} at a time. Measured on 24 December 2026 on frp-e2e-rocky9 with 569a5a5b, not the candidate: 176 commands in 225 s |',
     f'| Typed form that no scenario step shows | {plan.TYPED_FORM_MIN:.0f} min for {1-plan.TYPED_IN_SCENARIOS:.0%} of them | estimate |','',
     '| Wave | Purpose | Items | Server alone | Load cases |','|---|---|---|---|---|']
    alone={}
    for t in one['log']:
        if t['mode']=='exclusive':alone[t['sid']]=alone.get(t['sid'],0)+t['end']-t['start']
    for w,goal in plan.WAVES.items():
        mine=[s for s in ids if plan.PLAN[s]['wave']==w]
        out.append(f"| {w} | {goal} | {len(mine)} | {sum(alone.get(s,0) for s in mine)/60:.1f} h | {sum(plan.PLAN[s]['cases'] for s in mine)} |")
    use={}
    for t in one['log']:
        for h in t['hosts']:use[h]=use.get(h,0)+t['before']+t['min']
    out+=['','| Host | Platform | Planned use in one pass | Platform cells only this host can prove |','|---|---|---|---|']
    for h in hosts:
        alias=h['ssh_alias']
        only=[c for c in sorted(plan.host_cells(h)) if sum(c in plan.host_cells(o) for o in hosts)==1]
        out.append(f"| {alias} | {h['profile']} | {hours(use.get(alias,0))} | {', '.join(only) or '—'} |")
    return out+['']+order_text(hosts)
def order_text(hosts):
    """One planned order of a Full pass: what starts when, on which hosts."""
    ids=plan.cli_ids()+[s for s in plan.PLAN if plan.PLAN[s]['lock']=='M']
    log=plan.simulate(ids,hosts,forms=True,full=True)['log']
    lane={'F':'functional','M':'MCP','R':'recovery'}
    lines=[]
    def line(name,mine,kind):
        mine=sorted(mine,key=lambda t:t['start'])
        if mine:
            busy=sum(t['end']-t['start'] for t in mine)/60
            alone=sum(t['end']-t['start'] for t in mine if t['mode']=='exclusive')/60
            lines.append(f"| {name} | {kind} | {mine[0]['start']/60:.1f} | {max(t['end'] for t in mine)/60:.1f} | {busy:.0f} h | {alone:.0f} h | {len(mine)} |")
    line('Functional Server',[t for t in log if t['server']=='F'],'Server')
    line('MCP Server',[t for t in log if t['server']=='M'],'Server')
    for h in hosts:
        line(h['ssh_alias'],[t for t in log if h['ssh_alias'] in t['hosts']],h['profile'])
    out=['## Reservation of the hosts for one Full pass','','Reserve every host from its first to its last hour and for both passes. Work of the functional Server that shares it runs side by side, so its hours can be more than the time that passed. "Alone" is the time in which nothing else may use that Server.','',
         '| Host | Kind | First hour | Last hour | Work | of it with the Server alone | Entries |','|---|---|---|---|---|---|---|',*lines,'',
         '## Planned order of one Full pass','','One functional Server, the MCP Server beside it, no recovery Server. Hours count from the end of the setup. `next` gives the real order during a run; a busy or sleeping host only moves its own work. Forms are the command forms that no scenario step shows.','',
         '| Start | End | Entry | Server | Lock | Hosts |','|---|---|---|---|---|---|']
    for t in sorted(log,key=lambda t:(t['start'],t['server'],t['sid'])):
        names=', '.join(h.replace('frp-e2e-','') for h in t['hosts']) if len(t['hosts'])<len(hosts) else 'all Agents'
        out.append(f"| {t['start']/60:.1f} | {t['end']/60:.1f} | {t['sid']}{' ('+', '.join(t['cells'])+')' if t['mode']=='shared' and t['server']=='F' and t['cells'] and len(t['cells'])<4 else ''} | {lane[t['server']]} | {'alone' if t['mode']=='exclusive' else 'shared'} | {names or '—'} |")
    return out+['']
MIXED_NOTE='Real AI clients, consent pages and the optional Plugin stack are outside the control of the plan.'
def fixture_text(groups):
    where={}
    for cid in [c for g in groups.values() for c in g]+[s for s in plan.PLAN if s not in groups]:
        for n in plan.needs(cid):where.setdefault(n,[]).append(cid)
    out=['## Fixtures that a host reset cannot create','','| Fixture | Provided by | Needed for |','|---|---|---|']
    for n,text in plan.FIXTURE.items():
        out.append(f"| {text} | {'owner' if n in plan.OWNER_FIXTURES else 'test estate'} | {', '.join(where.get(n,[]))} |")
    return out+['','Without a fixture only the listed criteria wait. Every other criterion runs.','']
def esc(s):return str(s).replace('|','\\|').replace('\n',' ')
def render():
    full=(DOC/'FULL_USER_E2E_SCENARIOS.md').read_text()
    ids=re.findall(r'(?m)^## ([UOASCPX]-\d{3}) [—:-] (.+)$',full)
    assert len(ids)==len(set(s for s,_ in ids))==116
    criteria=re.findall(r'(?m)^\| ([UOASCP]-\d{3}\.\d{2}) \| (.*?) \|$',(DOC/'CLI_ONLY_E2E_CRITERIA.md').read_text())
    assert len(criteria)==len(set(x for x,_ in criteria))==CRITERIA_TOTAL
    groups={}
    for cid,label in criteria: groups.setdefault(cid.split('.')[0],[]).append(cid)
    assert len(groups)==102
    plan.validate([s for s,_ in ids],{c for c,_ in criteria})
    known={c for c,_ in criteria}|set(plan.PLAN)|set(joint.catalog())
    for name,proof in FEATURES:
        assert set(proof.split())<=known,(name,sorted(set(proof.split())-known))
    rows=json.loads((ROOT/'lib/frp_cli_final_commands.json').read_text())
    pub=[x for x in rows if not x.get('hidden')]
    paths=[' '.join(x['path']) for x in pub]
    assert len(set(paths))==len(paths)
    out=['# Full User E2E — complete execution matrix','',
    'Generated by `tools/generate_cli_e2e_execution_matrix.py` from the contract, the criterion catalog, the execution plan and the public CLI catalog. It is an assignment index, not PASS evidence. The [runbook](FULL_USER_E2E_RUNBOOK.md) says how to run it. The [original scenario bodies](FULL_USER_E2E_SCENARIOS.md) stay authoritative.','']
    out+=schedule_text(groups)+fixture_text(groups)
    out+=['## Current 2.4 functions and their proof','','| Function | Criteria |','|---|---|']
    out+=[f"| {name} | {', '.join(proof.split())} |" for name,proof in FEATURES]
    out+=['','## Preconditions, completion and resumption by scenario class','','| Class | Before the first action | Complete when | After an interruption |','|---|---|---|---|']
    out+=[f'| {k} | {b1} | {d} | {r} |' for k,(b1,d,r) in plan.CLASS.items()]
    out+=['','## 116 original scenario assignments','',
    'Platforms are the minimum that the ledger enforces for each criterion. `W0→W8` starts in the first wave and closes in the last. Minutes are the main lane plus each further platform, before any shared proof.','',
    'Counted repetitions and named load cases are checked by the ledger before a PASS. Proofs of other scenarios count when the [mission matrix](CLI_E2E_INTEGRATED_MISSION_MATRIX.md) names them for the criterion.','',
    '| Original ID | Wave | Class | Scenario goal | Criteria | Platforms | Server | After | Fixtures | Repetitions and load cases | Minutes |','|---|---|---|---|---|---|---|---|---|---|---|']
    for sid,title in ids+[(s,'AI administration, see runbook') for s in plan.PLAN if s.startswith('DA-')]+[(s,'AI part of '+s[3:]) for s in plan.PLAN if s.startswith('AI-')]:
        r=plan.PLAN[sid]; mine=groups.get(sid,[])
        roles=[c for c in joint.catalog() if joint.entry_of(c)==sid]
        detail=', '.join(c.split('.')[1] for c in roles) if roles else f"{mine[0]}–{mine[-1].split('.')[1]}" if mine else ('one cell' if sid.startswith('DA-') else 'full profile')
        fixtures=sorted({n for c in (mine or [sid]) for n in plan.needs(c)})
        main,cell=plan.minutes(sid)
        out.append('| '+' | '.join([sid,r['wave']+('→'+r['close'] if r['close']!=r['wave'] else ''),r['class'],esc(title),detail,
            ', '.join(PLATFORM_TEXT[c] for c in r['cells'].split(',')),LOCK_TEXT[r['lock']],', '.join(r['after']) or '—',
            ', '.join(fixtures) or '—',' '.join([f'{k}×{v}' for k,v in plan.repeats(sid).items()]+plan.CASES.get(sid,[])) or '—',f"{main}{'+'+str(cell) if cell else ''}"])+' |')
    out+=['','## Public paths: command, role, confirmation, owning user journey','',
    'Every path and form needs its own receipt in the companion ledger (`tools/cli_e2e_companion.py`). A help screen alone is not use of a command. The acting user finds the path in the installed CLI, not here.','',
    '| CLI path | Role | Public flags from catalog | Confirmation | Owning scenario(s) |','|---|---|---|---|---|']
    for x,p in zip(pub,paths):
        flags=', '.join(f['name'] for f in x.get('flags',[]) if not f.get('hidden')) or '—'
        out.append(f"| `{p}` | {x['roles']} | {esc(flags)} | {esc(x.get('confirmation','none'))} | {command_owner(p,x['category'])} |")
    out+=['','## Public argument and example variants (auditor reconciliation)','',
    'Each catalog example is a static seed, not a command to execute literally. Replace sample resource names, paths and endpoints with assigned owned fixtures. The acting user discovers the path from installed CLI. Record each distinct valid variant and applicable role; wrong role, malformed/omitted/extra arguments, invalid enum, wrong selector, —help, completion and default confirmations are separate negative/discovery evidence. Inspect runtime tail grammar and UX for variants absent from examples; no source-only command counts as accessible.','',
    '| Path | Required/optional argument names; enumerated values | Public example variants |','|---|---|---|']
    ex_count=0
    for x,p in zip(pub,paths):
        aa=[]
        for arg in x.get('args',[]):
            val=arg.get('complete')
            name=arg['name']+(' (required)' if arg.get('required') else ' (optional)')
            if isinstance(val,list):name+=': '+', '.join(val)
            aa.append(name)
        if x.get('tail'):aa.append('tail='+str(x['tail'])+'; enumerate from installed help')
        examples=x.get('examples',[])
        ex_count+=len(examples)
        out.append(f"| `{p}` | {esc('; '.join(aa) or 'none')} | {esc(' ; '.join(examples) or 'discover actual help/valid invocation')} |")
    out+=['',f'**Static inventory:** {len(ids)} original IDs, {len(groups)} CLI-only retained IDs, {len(criteria)} criterion groups, {len(pub)} public command paths and {ex_count} catalog example entries. All 10 Direct AI administration companion cells are additional requirements for the combined CLI campaign. Actual executed coverage remains NOT_RUN until installed-host receipts exist.','']
    return '\n'.join(out)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    g=parser.add_mutually_exclusive_group(required=True);g.add_argument('--write',action='store_true');g.add_argument('--check',action='store_true')
    a=parser.parse_args(); target=DOC/'CLI_E2E_EXECUTION_MATRIX.md'; text=render()
    if a.write:target.write_text(text)
    elif target.read_text()!=text:raise SystemExit('execution matrix stale; regenerate and review coverage')
    print('CLI_E2E_EXECUTION_MATRIX=PASS (static mapping only)')
if __name__=='__main__':main()
