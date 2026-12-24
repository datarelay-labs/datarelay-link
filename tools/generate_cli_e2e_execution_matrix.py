#!/usr/bin/env python3
"""Generate the finish-first audit matrix from canonical scenario/CLI catalogs.

No product effects, no access to private test inventory. A new scenario or
unmapped public path is a generation failure; do not silently default it.
"""
import argparse, json, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
DOC=ROOT/'docs'
WAVES={
'W0':'U-013 O-001 O-012 A-016 S-006',
'W1':'U-001 U-009 O-002 O-003 A-001 A-012 S-023 C-001 C-002',
'W2':'U-002 U-004 U-005 U-010 O-004 O-007 O-013 O-014 O-015 A-010 A-013 S-002 S-013 S-014 S-018 S-020 C-003 C-010',
'W3':'U-003 U-006 U-007 U-011 U-012 A-002 A-003 A-004 A-005 A-006 A-007 S-001 C-005 C-006 C-007',
'W4':'A-018 S-017',
'W5':'U-008 O-005 O-006 S-007 S-008 S-009 S-011 S-012 S-015 S-021 S-022 S-024 S-025 C-004 C-008 C-009 C-011 C-014 C-015',
'W6':'O-008 O-009 O-010 O-011 A-008 A-009 A-011 A-014 A-015 A-017 A-019 A-020 S-010 C-012 C-013',
'W7':'P-001 P-002 P-003 P-004 P-005 P-006 P-007 P-008 P-009 P-010 P-011 P-012 P-013 P-014 P-015 P-016 P-017 P-018 P-019 P-020 P-021 P-022 P-023 P-024',
'W8':'X-001 X-002 X-003 X-004 X-005 X-007 X-008 X-009 X-010'}
ASSIGN={sid:w for w,ss in WAVES.items() for sid in ss.split()}
assert len(ASSIGN)==sum(len(x.split()) for x in WAVES.values())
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
def topology(sid,w):
    if sid.startswith('X-'): return 'M + allocated Agent/client; external conditional'
    if sid in ('U-007','U-011','A-006','C-006','P-011'):return 'F direct admin; M+Agent actual client separately'
    if sid.startswith('C-'):return 'F exclusive + all applicable assigned Agents/targets'
    if sid.startswith('P-'):return 'F measured campaign + E/assigned load hosts; G for egress'
    if sid in ('U-006','U-012','A-005','S-001'):return 'F/G + assigned protected source + independent sink'
    if sid in ('A-018','S-017','U-009'):return 'F + L/N + E; exclusive for DNS/TLS/global setting'
    if sid in ('O-002','O-003','O-004','O-006','O-007','O-009','O-010','O-011','O-012','O-015','A-019','A-020'):return 'F + each applicable L/N platform; serialize Server mutation'
    if sid in ('U-004','S-008','S-015','S-022'):return 'F + separately assigned Agent and actual LAN target/source'
    if w in ('W3','W5','W6'):return 'F exclusive for policy/global/outage; actual assigned L/N as needed'
    return 'F + independent assigned L/N; shared only if lease permits'
def esc(s):return str(s).replace('|','\\|').replace('\n',' ')
def render():
    full=(DOC/'FULL_USER_E2E_SCENARIOS.md').read_text()
    ids=re.findall(r'(?m)^## ([UOASCPX]-\d{3}) [—:-] (.+)$',full)
    assert len(ids)==len(set(s for s,_ in ids))==116
    assert set(ASSIGN)==set(s for s,_ in ids), (set(ASSIGN)^set(s for s,_ in ids))
    criteria=re.findall(r'(?m)^\| ([UOASCP]-\d{3}\.\d{2}) \| (.*?) \|$',(DOC/'CLI_ONLY_E2E_CRITERIA.md').read_text())
    assert len(criteria)==len(set(x for x,_ in criteria))==354
    groups={}
    for cid,label in criteria: groups.setdefault(cid.split('.')[0],[]).append(cid)
    assert len(groups)==102
    rows=json.loads((ROOT/'lib/frp_cli_final_commands.json').read_text())
    pub=[x for x in rows if not x.get('hidden')]
    paths=[' '.join(x['path']) for x in pub]
    assert len(set(paths))==len(paths)
    out=['# CLI Full User E2E — complete execution matrix','',
    'Generated from canonical scenarios, updated criterion catalog and public CLI metadata. This is the run-controlling assignment index, not PASS evidence. Read the [finish-first runbook](CLI_E2E_FINISH_FIRST_RUNBOOK.md) and original full scenario bodies; the latter are retained without deleting any assertion. Native L/N variants, exact active role, repeats and actual receiver proof apply for every applicable original assertion. Mapping to one owning wave does not remove later verification or dependency cells. An actual external client remains mandatory where applicable. Private host registry stays outside Git.','',
    '## 116 original scenario assignments','',
    '| Original ID | Wave | Scenario goal | Required CLI group IDs | Resource / host role |','|---|---|---|---|---|']
    for sid,title in ids:
        w=ASSIGN[sid]
        detail=', '.join(groups.get(sid,[])) or ('external full profile only' if sid.startswith('X-') else 'direct AI companion + actual full client receipt')
        out.append(f'| {sid} | {w} | {esc(title)} | {detail} | {topology(sid,w)} |')
    out+=['','## Public paths: command, role, confirmation, owning user journey','',
    'Every path is mandatory for Direct CLI evidence in ALL_CLI_USER_JOURNEYS. For each path freeze valid subcommands, selectors, documented public flags, argument/default/boundary variants and wizard/REPL/direct forms from the runtime; use actual live help/completion before source reconciliation. A path with no effect argument must not be counted by help alone. Capture wrong-role and invalid input, cancellation and actual allowed effect; read-only at idle+load, state mutation 3 times per contract. Public --json/--yes are cross-cutting where supported; explicit exceptions remain TTY. Hidden legacy options are not public requirements. No private fixture values in the source catalog.','',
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
