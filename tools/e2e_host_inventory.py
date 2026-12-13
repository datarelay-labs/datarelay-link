#!/usr/bin/env python3
"""Owner-local E2E assignment registry; no network activity or product mutations.

SSH config remains authoritative for routes and authentication. The registry is
not a grant of authority: select only owner-assigned disposable test fixtures.
"""
from __future__ import annotations
import argparse
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import tempfile

DEFAULT_PATH = Path.home() / '.config/drlink/e2e-hosts.json'
ACTIVE = {'server', 'agent', 'native-agent'}
FULL_ONLY = {'mcp-server'}
PROTECTED = {'management', 'compatibility-readonly', 'reserved'}
SAFE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')
PROFILE_ALIASES = {'baseline-linux':'ubuntu-24.04','linux':'ubuntu-24.04','ubuntu':'ubuntu-24.04',
 'ubuntu22':'ubuntu-22.04','ubuntu24':'ubuntu-24.04','ubuntu26':'ubuntu-26.04',
 'debian12':'debian-12','debian13':'debian-13','rocky':'rocky-linux-8.10','rocky8':'rocky-linux-8.10',
 'rocky9':'rocky-linux-9','rocky-linux-9.4':'rocky-linux-9','rocky-linux-9.9':'rocky-linux-9',
 'al2023':'amazon-linux-2023','aws':'amazon-linux-2023','macos':'macos-arm64','windows':'windows-10'}
# Compatibility with existing callers that have no owner-local assignment file.
LEGACY_PROFILES = ('ubuntu-24.04','amazon-linux-2023','rocky-linux-8.10','rocky-linux-9.4','macos-arm64','windows-10')
LEGACY_READINESS = frozenset({'frp-e2e-server','frp-e2e-client','frp-e2e-aws','frp-e2e-rocky8','frp-e2e-rocky9','frp-e2e-rocky9-rescue','frp-e2e-linux114','frp-e2e-windows'})
LEGACY_EXCLUDED = frozenset({'frp-e2e-macos'})


def validate(data):
    if not isinstance(data,dict) or data.get('version') != 1 or not isinstance(data.get('hosts'),list) or not data['hosts']:
        raise ValueError('invalid E2E host inventory version or hosts')
    seen, profiles = set(), set()
    for row in data['hosts']:
        if not isinstance(row,dict): raise ValueError('invalid host row')
        alias, role = row.get('ssh_alias'), row.get('role')
        if not isinstance(alias,str) or not SAFE.fullmatch(alias) or alias in seen:
            raise ValueError('invalid or duplicate SSH alias')
        seen.add(alias)
        if 'test_roles' in row and (not isinstance(row['test_roles'],list) or not row['test_roles'] or
            any(not isinstance(x,str) or not SAFE.fullmatch(x) for x in row['test_roles'])):
            raise ValueError('invalid test roles: '+alias)
        if 'alias_of' in row and (not isinstance(row['alias_of'],str) or not SAFE.fullmatch(row['alias_of']) or
            row['alias_of']==alias or role not in PROTECTED):
            raise ValueError('invalid alternate alias: '+alias)
        if role not in ACTIVE | PROTECTED | FULL_ONLY: raise ValueError('invalid host role: '+alias)
        if role in PROTECTED:
            if row.get('disposable') is not False or not row.get('reason'):
                raise ValueError('protected host requires disposable=false and reason: '+alias)
            if row.get('profile'): raise ValueError('protected host cannot have destructive profile: '+alias)
            continue
        if row.get('disposable') is not True:
            raise ValueError('test host needs explicit disposable assignment: '+alias)
        if role in {'server','mcp-server'}:
            if row.get('profile'): raise ValueError('server cannot be an agent profile: '+alias)
            fields=('server_ip','public_hostname','server_purpose')
            if any(k in row for k in fields):
                if not all(isinstance(row.get(k),str) and row[k] for k in fields):
                    raise ValueError('incomplete server target tuple: '+alias)
                if row['server_purpose'] != ('mcp-only' if role=='mcp-server' else 'functional-performance'):
                    raise ValueError('invalid functional server purpose: '+alias)
                if str(ipaddress.IPv4Address(row['server_ip'])) != row['server_ip']:
                    raise ValueError('invalid server IPv4: '+alias)
                if not SAFE.fullmatch(row['public_hostname']) or '.' not in row['public_hostname']:
                    raise ValueError('invalid public hostname: '+alias)
            if role=='mcp-server' and not all(k in row for k in fields):
                raise ValueError('MCP Server requires explicit owner-assigned target tuple')
            continue
        profile = row.get('profile')
        if not isinstance(profile,str) or not SAFE.fullmatch(profile) or profile in profiles or profile in PROFILE_ALIASES:
            raise ValueError('invalid or duplicate canonical profile: '+alias)
        profiles.add(profile)
        if row.get('network_scope','local') not in ('local','independent-external'):
            raise ValueError('invalid network scope: '+alias)
        if row.get('platform_kind') not in ('linux','macos','windows'):
            raise ValueError('invalid platform kind: '+alias)
        if (role == 'agent') != (row['platform_kind']=='linux'):
            raise ValueError('role/platform mismatch: '+alias)
        for key in ('expected_hostname','tunnel_user'):
            if key=='expected_hostname' and row['platform_kind']=='windows' and row.get(key)=='':
                # Historical Windows route is explicit; observe current hostname
                # in the actual scenario, not from an unrelated unit fixture.
                continue
            if not isinstance(row.get(key),str) or not SAFE.fullmatch(row[key]):
                raise ValueError('missing or invalid '+key+': '+alias)
    by_alias={r['ssh_alias']:r for r in data['hosts']}
    for row in data['hosts']:
        if 'alias_of' in row and (row['alias_of'] not in by_alias or 'alias_of' in by_alias[row['alias_of']]):
            raise ValueError('alias_of must refer to canonical inventory row')
    return data


def config_aliases(path):
    # Explicit Host names only. Wildcards/negations are SSH policy, not hosts.
    names=set()
    for line in Path(path).read_text().splitlines():
        tokens=shlex.split(line,comments=True)
        if tokens and tokens[0].lower()=='host':
            names.update(a for a in tokens[1:] if not any(c in a for c in '*?!') )
    return names


def role_coverage(data, path):
    rows={h['ssh_alias']:h for h in data['hosts']} if data else {}
    aliases=config_aliases(path)
    return {'configured_alias_count':len(aliases),'mapped_alias_count':len(aliases & rows.keys()),
            'unmapped':sorted(aliases-rows.keys()),'without_test_roles':sorted(a for a in aliases & rows.keys() if not rows[a].get('test_roles')),
            'hosts':[rows[a] for a in sorted(aliases & rows.keys())],
            'readiness':'not-probed'}


def load(path=None):
    explicit = path is not None or bool(os.environ.get('DRLINK_E2E_HOST_INVENTORY'))
    path = Path(path or os.environ.get('DRLINK_E2E_HOST_INVENTORY') or DEFAULT_PATH)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        if explicit: raise
        return None
    with os.fdopen(fd, encoding='utf-8') as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
            raise ValueError('inventory must be owner-owned private regular file (0600)')
        return validate(json.load(f))


def assigned(data, roles=ACTIVE):
    return [h for h in data['hosts'] if h['role'] in roles] if data else []


def profile_row(data, name):
    if name=='aws' and any(h.get('profile')=='amazon-linux-2023-external' for h in assigned(data)):
        name='amazon-linux-2023-external'
    name=PROFILE_ALIASES.get(name,name)
    for row in assigned(data,{'agent','native-agent'}):
        if row['profile']==name: return row
    raise ValueError('no owner-assigned disposable profile: '+name)


def matrix_profiles(data):
    if data is None: return list(LEGACY_PROFILES)
    return [h['profile'] for h in assigned(data,{'agent','native-agent'})]


def targets(data, group):
    if data is None: return 'frp-e2e-server' if group=='A' else 'frp-e2e-server;owner-assigned-applicable-native-hosts'
    rows=assigned(data,{'server'} if group=='A' else ACTIVE)
    # No implicit server selection; canonical per-run Server assignment still required.
    aliases=[h['ssh_alias'] for h in rows]
    if not assigned(data,{'server'}): aliases.insert(0,'owner-assigned-functional-server')
    return ';'.join(aliases)


def freeze(root, data):
    if data is None: return None
    validate(data)
    path=Path(root)/'ledger/host-inventory.json'
    if path.parent.is_symlink(): raise ValueError('unsafe ledger directory')
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    dir_fd=os.open(path.parent,os.O_RDONLY|getattr(os,'O_DIRECTORY',0))
    temp_path=None
    try:
        # Serialize competing initializers while retaining the no-overwrite
        # invariant for an already frozen run inventory.
        fcntl.flock(dir_fd,fcntl.LOCK_EX)
        if path.exists() or path.is_symlink():
            raise FileExistsError(path)
        fd,name=tempfile.mkstemp(prefix='.'+path.name+'.',suffix='.tmp',dir=path.parent)
        temp_path=Path(name)
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            json.dump(data,f,indent=2,sort_keys=True); f.write('\n')
            f.flush(); os.fsync(f.fileno())
        # A writer that does not honor this directory flock must not be able
        # to win the exists-check race and have its frozen evidence replaced.
        try:
            os.link(temp_path,path)
        except OSError as exc:
            unsupported = {errno.EXDEV, errno.EPERM, errno.EOPNOTSUPP}
            if hasattr(errno, 'ENOTSUP'):
                unsupported.add(errno.ENOTSUP)
            if exc.errno in unsupported:
                raise OSError('no-overwrite inventory freeze requires hardlink support') from exc
            raise
        temp_path.unlink()
        temp_path=None
        os.fsync(dir_fd)
    finally:
        if temp_path is not None:
            try: temp_path.unlink()
            except FileNotFoundError: pass
        os.close(dir_fd)
    return path


def verify_frozen(root, receipt):
    expected=receipt.get('host_inventory_sha256')
    if expected is None: return
    path=Path(root)/'ledger/host-inventory.json'
    data=load(path)
    if data is None or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:
        raise ValueError('frozen host inventory changed or missing')


PROTECTED_ALIAS_RE = re.compile(r'^(frp-e2e-(proxmox.*|linux114|rocky9-rescue|client|aws|windows)|drl-a019-.*)$')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['configured','profiles','profile','agents','linux-agents','report','allows','allows-server','entries','plan','external-source','server-target','coverage','functional-target','mcp-endpoint'])
    p.add_argument('value',nargs='?'); p.add_argument('--inventory',type=Path)
    p.add_argument('--server-ip'); p.add_argument('--public-hostname')
    args=p.parse_args()
    try:
        data=load(args.inventory)
        if args.action=='configured': print('yes' if data else 'no')
        elif args.action=='profiles': print(','.join(matrix_profiles(data)))
        elif args.action=='profile':
            row=profile_row(data,args.value)
            print('\t'.join(row[k] or '-' for k in ('profile','ssh_alias','expected_hostname','tunnel_user','platform_kind')))
        elif args.action in ('agents','linux-agents'):
            roles={'agent'} if args.action=='linux-agents' else {'agent','native-agent'}
            print('\n'.join(h['ssh_alias'] for h in assigned(data,roles)))
        elif args.action=='entries':
            for h in assigned(data,{'agent','native-agent'}): print(':'.join(h[k] for k in ('profile','ssh_alias','tunnel_user')))
        elif args.action in ('allows','allows-server'):
            roles={'server'} if args.action=='allows-server' else ACTIVE
            if PROTECTED_ALIAS_RE.match(str(args.value)):
                raise ValueError('protected host is never a product mutation target: '+str(args.value))
            if not data or any(h['ssh_alias']==args.value for h in assigned(data,roles)): return 0
            raise ValueError('host not assigned for product mutation: '+str(args.value))
        elif args.action=='functional-target':
            choices=[h for h in assigned(data,{'server'}) if h.get('server_purpose')=='functional-performance'
                     and (not args.value or h['ssh_alias']==args.value)]
            if len(choices)!=1:raise ValueError('select the configured functional server role')
            row=choices[0]
            print('\t'.join(row[k] for k in ('ssh_alias','server_ip','public_hostname')))
        elif args.action=='mcp-endpoint':
            choices=assigned(data,FULL_ONLY)
            if len(choices)!=1:raise ValueError('MCP endpoint not uniquely assigned')
            print('https://'+choices[0]['public_hostname']+'/mcp')
        elif args.action=='server-target':
            if data is None:
                raise ValueError('explicit owner-private server target required')
            if not any(h['ssh_alias']==args.value and h.get('server_purpose')=='functional-performance'
                       and h.get('server_ip')==args.server_ip and h.get('public_hostname')==args.public_hostname
                       for h in assigned(data,{'server'})):
                raise ValueError('functional server target does not match owner-private assignment')
        elif args.action=='coverage':
            report=role_coverage(data,Path(args.value) if args.value else Path.home()/'.ssh/config')
            print(json.dumps(report,indent=2,sort_keys=True))
            return 2 if report['unmapped'] or report['without_test_roles'] else 0
        elif args.action=='external-source':
            candidates=[h for h in assigned(data,{'agent'}) if h.get('network_scope')=='independent-external']
            if candidates: print(candidates[0]['ssh_alias'])
        elif args.action=='plan':
            print(json.dumps({'server_candidates':assigned(data,{'server'}), 'independent_agent_lanes':assigned(data,{'agent','native-agent'}), 'protected':[h for h in data['hosts'] if h['role'] in PROTECTED] if data else [], 'shared_server_mutations':'serialize', 'qualification':'not-executed'},indent=2))
        elif args.action=='report':
            hosts=data['hosts'] if data else []
            roles={}
            for host in hosts: roles[host['role']]=roles.get(host['role'],0)+1
            print(json.dumps({'configured':data is not None,'host_count':len(hosts),
                              'role_counts':dict(sorted(roles.items()))},sort_keys=True))
        else: print(json.dumps(data,indent=2,sort_keys=True))
    except (OSError,ValueError,KeyError,TypeError) as exc:
        print('E2E_HOST_INVENTORY_ERROR: '+str(exc),file=sys.stderr); return 2
    return 0

if __name__=='__main__': raise SystemExit(main())
