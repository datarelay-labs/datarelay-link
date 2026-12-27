#!/usr/bin/env python3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
import frp_client_registry as creg  # noqa: E402


def pass_(name):
    print('PASS %s' % name)


def fail(name, detail=''):
    print('FAIL %s %s' % (name, detail), file=sys.stderr)
    raise SystemExit(1)


def test_source_ip():
    if creg.request_source_ip('203.0.113.10', {'X-Forwarded-For': '1.2.3.4'}) != '203.0.113.10':
        fail('direct ignores XFF')
    if creg.request_source_ip('127.0.0.1', {'X-Forwarded-For': '198.51.100.9'}) != '198.51.100.9':
        fail('loopback trusts XFF')
    if creg.request_source_ip('::1', {'X-Forwarded-For': '2001:db8::1'}) != '2001:db8::1':
        fail('v6 loopback trusts XFF')
    if creg.request_source_ip('127.0.0.1', {'X-Forwarded-For': 'not-an-ip'}) != '127.0.0.1':
        fail('malformed XFF ignored')
    if creg.request_source_ip('::ffff:127.0.0.1', {'X-Forwarded-For': '203.0.113.8'}) != '203.0.113.8':
        fail('mapped loopback')
    pass_('SOURCE_IP_TRUST_BOUNDARY')


def test_display_and_match():
    state = {
        'schema_version': 2,
        'clients': {
            'aabbccdd00112233': {
                'hostname': 'ubuntu',
                'label': 'seoul-web01',
                'note': 'office',
            },
            'ddeeff0011223344': {
                'hostname': 'ubuntu',
                'label': 'busan-backup',
            },
            '0303cedf99999999': {
                'hostname': 'aella',
            },
        },
    }
    if creg.display_name(state['clients']['0303cedf99999999'], '0303cedf99999999') != 'aella':
        fail('fallback hostname')
    mid, client = creg.resolve_client(state, 'seoul-web01')
    if mid != 'aabbccdd00112233':
        fail('label lookup', mid)
    try:
        creg.resolve_client(state, 'ubuntu')
        fail('duplicate hostname should be ambiguous')
    except creg.ClientLookupError as exc:
        if len(exc.matches) != 2:
            fail('ambiguous candidates', exc.matches)
    mid, client = creg.resolve_client(state, '0303cedf')
    if mid != '0303cedf99999999':
        fail('prefix lookup', mid)
    mid, client = creg.resolve_client(state, 'SEOUL-WEB01')
    if mid != 'aabbccdd00112233':
        fail('case-insensitive label shortcut', mid)
    mid, client = creg.resolve_client(state, 'AELLA')
    if mid != '0303cedf99999999':
        fail('case-insensitive hostname shortcut', mid)
    try:
        creg.resolve_client(state, 'UBUNTU')
        fail('case-insensitive duplicate hostname should be ambiguous')
    except creg.ClientLookupError as exc:
        if len(exc.matches) != 2:
            fail('case-insensitive ambiguous hostname', exc.matches)
    groups = {
        'schema_version': 2,
        'clients': {},
        'groups': {
            'grp_aaaaaaaa': {'name': 'Edge-Sites'},
            'grp_bbbbbbbb': {'name': 'other'},
        },
    }
    if creg.find_group_id_by_name(groups, 'edge-sites') != 'grp_aaaaaaaa':
        fail('group name case-insensitive uniqueness')
    gid, group = creg.resolve_group(groups, 'EDGE-SITES')
    if gid != 'grp_aaaaaaaa':
        fail('group resolve case-insensitive', gid)
    pass_('CASE_INSENSITIVE_SHORTCUTS')
    # A name that is also the beginning of another ID names no single Host.
    collision = {
        'schema_version': 2,
        'clients': {
            'abcdef1200112233': {
                'hostname': 'host-a',
                'label': 'other-label',
            },
            'ffffffffffff0001': {
                'hostname': 'host-b',
                'label': 'abcdef12',
            },
        },
    }
    try:
        creg.resolve_client(collision, 'abcdef12')
        fail('a name and an ID of two Hosts matched')
    except creg.ClientLookupError as exc:
        if len(exc.matches) != 2:
            fail('candidates of a name and an ID', exc.matches)
    host_collision = {
        'schema_version': 2,
        'clients': {
            '1122334455667788': {
                'hostname': 'edge-01',
                'label': 'label-a',
            },
            '99aabbccddeeff00': {
                'hostname': '11223344',
                'label': 'label-b',
            },
        },
    }
    try:
        creg.resolve_client(host_collision, '11223344')
        fail('a name and an ID of two Hosts matched')
    except creg.ClientLookupError as exc:
        if len(exc.matches) != 2:
            fail('candidates of a name and an ID', exc.matches)
    short = {'schema_version': 2, 'clients': {
        'db11111111111111': {'hostname': 'web', 'label': 'web-server'},
        'f022222222222222': {'hostname': 'database', 'label': 'db'},
    }}
    if creg.resolve_client(short, 'db')[0] != 'f022222222222222':
        fail('a short name must not select a Host by the beginning of its ID')
    try:
        creg.resolve_client(short, 'f022')
        fail('fewer than 8 characters of an ID must not select a Host')
    except creg.ClientLookupError:
        pass
    amb = {
        'schema_version': 2,
        'clients': {
            'abcdabcd11112222': {'hostname': 'amb-one'},
            'abcdabcd99998888': {'hostname': 'amb-two'},
        },
    }
    try:
        creg.resolve_client(amb, 'abcdabcd')
        fail('ambiguous prefix should fail closed')
    except creg.ClientLookupError as exc:
        if len(exc.matches) != 2:
            fail('ambiguous prefix candidates', exc.matches)
        shown = creg.format_candidate_table(exc.matches)
        if any(mid not in shown for mid in amb['clients']):
            fail('the table must show complete IDs', shown)
    groups = {'groups': {'grp_1a2b3c4d': {'name': 'edge'}, 'grp_99999999': {'name': 'grp'}}}
    for text in ('g', 'gr', 'grp_', 'grp_1'):
        try:
            fail('part of the common beginning of all IDs selected a group', creg.resolve_group(groups, text))
        except creg.GroupLookupError:
            pass
    if [creg.resolve_group(groups, text)[0] for text in ('grp', 'grp_1a2b', 'EDGE')] != ['grp_99999999'] + ['grp_1a2b3c4d'] * 2:
        fail('group by name or by a distinctive beginning of its ID')
    pass_('LABEL_HOSTNAME_PREFIX_LOOKUP')


def test_seed_does_not_overwrite():
    client = {
        'label': 'keep-me',
        'note': 'keep-note',
        'tags': {'customer': 'lotte', 'site': 'seoul'},
    }
    creg.seed_admin_metadata(client, label='new', note='new-note')
    if client['label'] != 'keep-me' or client['note'] != 'keep-note':
        fail('overwrite', client)
    if client['tags'] != {'customer': 'lotte', 'site': 'seoul'}:
        fail('tags overwritten', client)
    empty = {}
    creg.seed_admin_metadata(empty, label='seoul-groupware', note='desc')
    if empty.get('label') != 'seoul-groupware':
        fail('seed label')
    pass_('SEED_ADMIN_METADATA')


def test_source_ip_rightmost_hop():
    # attacker-controlled leading hops must not choose the source
    cases = [
        ('127.0.0.1', {'X-Forwarded-For': '127.0.0.1, 203.0.113.9'}, '203.0.113.9'),
        ('127.0.0.1', {'X-Forwarded-For': '198.51.100.1, 203.0.113.9'}, '203.0.113.9'),
        ('::1', {'X-Forwarded-For': '198.51.100.7, 203.0.113.9, ::ffff:127.0.0.1'}, '203.0.113.9'),
        ('127.0.0.1', {'X-Forwarded-For': '203.0.113.9, garbage'}, '127.0.0.1'),
        ('127.0.0.1', {'X-Forwarded-For': '127.0.0.1, ::1'}, '127.0.0.1'),
        ('198.51.100.23', {'X-Forwarded-For': '127.0.0.1'}, '198.51.100.23'),
    ]
    for peer, headers, want in cases:
        got = creg.request_source_ip(peer, headers)
        if got != want:
            fail('rightmost hop', '%r %r -> %r want %r' % (peer, headers, got, want))
    pass_('SOURCE_IP_RIGHTMOST_HOP')


def main():
    test_source_ip()
    test_source_ip_rightmost_hop()
    test_display_and_match()
    test_seed_does_not_overwrite()
    print('CLIENT_REGISTRY_HELPERS=PASS')


if __name__ == '__main__':
    main()
