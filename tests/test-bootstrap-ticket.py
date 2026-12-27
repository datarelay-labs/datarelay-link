#!/usr/bin/env python3
"""Bootstrap ticket issue/redeem tests. Isolated fixtures only."""
import hashlib
import hmac
import io
import json
import re
import subprocess
import os
import stat
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'server'))
sys.path.insert(0, str(ROOT / 'lib'))

import importlib.util
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "lib"))
import entry_command  # noqa: E402

spec = importlib.util.spec_from_file_location(
    'frp_port_allocator', ROOT / 'server' / 'frp-port-allocator.py'
)
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)

FAILED = 0


RECORD_IDS = {}


def record_id(locator):
    return RECORD_IDS[locator]


def pass_(name):
    print('PASS', name)


def fail(name, detail=''):
    global FAILED
    FAILED += 1
    print('FAIL', name, detail)


class Env:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.key_lock = threading.Lock()
        self.root = Path(self.tmp.name)
        self.registry = self.root / 'registry.json'
        self.token = self.root / 'server_token'
        self.enrollments = self.root / 'enrollments'
        self.enrollments.mkdir()
        self.token.write_text('test-frp-token-do-not-use\n')
        self.token.chmod(0o600)
        self.cfg = self.root / 'config.json'
        cfg = {
            'public_host': '203.0.113.10',
            'public_ip': '203.0.113.10',
            'frp_control_public_port': 8443,
            'control_port': 443,
            'port_start': 19000,
            'port_end': 19020,
            'listen_host': '127.0.0.1',
            'listen_port': 6099,
            'registry_file': str(self.registry),
            'enrollments_dir': str(self.enrollments),
            'token_file': str(self.token),
            'control_plane_root': str(self.root),
        }
        self.cfg.write_text(json.dumps(cfg, indent=2) + '\n')
        MOD.atomic_write_json(self.registry, MOD.empty_registry())
        self.allocator = MOD.Allocator(str(self.cfg))
        MOD.port_is_available = lambda port: True

    def cleanup(self):
        self.tmp.cleanup()

    def ssh_services(self, port=22):
        return MOD.normalize_services([{
            'id': 'ssh',
            'name': 'SSH',
            'protocol': 'tcp',
            'local_ip': '127.0.0.1',
            'local_port': port,
            'preset': 'ssh',
        }])

    def issue(self, ttl=600, note='fixture', services=None):
        """One Linux command: its locator and the two records behind it."""
        services = services if services is not None else self.ssh_services()
        # Keep capacity available for multi-issue unit tests.
        try:
            enroll, record = self.allocator.issue_bootstrap_ticket(services, ttl, note, entry_platform='linux')
        except MOD.ZeroTouchCapacityError:
            self._force_release_capacity()
            enroll, record = self.allocator.issue_bootstrap_ticket(services, ttl, note, entry_platform='linux')
        locator = record['_entry_locator']
        RECORD_IDS[locator] = record['id']
        return locator, enroll, record

    def _force_release_capacity(self):
        now_iso = MOD.utc_now_iso()
        for path in self.allocator.bootstrap_dir.glob('*.json'):
            try:
                rec = json.loads(path.read_text())
            except Exception:
                continue
            if rec.get('completed_at') or rec.get('revoked_at'):
                continue
            rec['revoked_at'] = now_iso
            path.write_text(json.dumps(rec, indent=2) + '\n')

    def identity(self, machine_id):
        """The management key of one machine; its public part in canonical form."""
        name = hashlib.sha256(machine_id.encode()).hexdigest()[:16]
        key, pub = self.root / (name + '.key'), self.root / (name + '.pub')
        with self.key_lock:
            if not key.exists():
                MOD.MGMT.generate_keypair(key, pub)
        return key, pub.read_text()

    def claim(self, action, locator, machine_id, hostname, nonce):
        key, pem = self.identity(machine_id)
        payload = {'locator': locator, 'machine_id': machine_id, 'hostname': hostname, 'public_key': pem,
                   'nonce': nonce, 'timestamp': int(time.time())}
        payload['signature'] = MOD.MGMT.sign_message(key, MOD.ZT.entry_claim_message(action, payload))
        return payload

    def redeem(self, locator, machine_id='machine-a', hostname='host-a'):
        """What the installer does with a command: register the key, then ask for the enrollment."""
        code, answer = self.allocator.request_entry_registration(
            self.claim('request', locator, machine_id, hostname, MOD.MGMT.new_nonce()))
        if code != 200:
            return code, answer
        return self.allocator.redeem_entry_registration(
            self.claim('redeem', locator, machine_id, hostname, answer['challenge']))

    def enroll(self, enroll, payload, identity=None):
        """Send one enrollment request with the proof of the machine's key; identity=False sends none."""
        payload = dict(payload)
        headers = {}
        if identity is not False:
            key, pem = identity or self.identity(payload['machine_id'])
            payload.update(mgmt_pubkey=pem, mgmt_alg=MOD.MGMT.MGMT_ALG)
        body = json.dumps(payload, separators=(',', ':')).encode()
        ts = str(int(time.time()))
        if identity is not False:
            headers['X-Entry-Key-Proof'] = MOD.MGMT.sign_message(key, MOD.ZT.entry_enroll_message(enroll['id'], ts, body))
        sig = hmac.new(enroll['secret'].encode(), (ts + '\n' + body.decode()).encode(), hashlib.sha256).hexdigest()
        return self.allocator.enroll(enroll['id'], ts, sig, body, headers)


def test_issue_stores_no_credential():
    env = Env()
    try:
        locator, enroll, record = env.issue()
        path = env.allocator.bootstrap_path(record['id'])
        stored = json.loads(path.read_text())
        raw = json.dumps(stored)
        if locator in raw or enroll['secret'] in raw or any(key.startswith('_') for key in stored):
            fail('raw locator or secret stored', raw)
            return
        if stored.get('entry_locator_hash') != hashlib.sha256(locator.encode()).hexdigest():
            fail('locator hash mismatch')
            return
        if MOD.count_active_unused_bootstrap_tickets(env.allocator.bootstrap_dir) != 1:
            fail('locator index changed active ticket count')
            return
        enroll_path = env.allocator.enrollment_path(enroll['id'])
        enroll_stored = json.loads(enroll_path.read_text())
        if enroll_stored.get('secret') != enroll['secret']:
            fail('enrollment secret missing')
            return
        state = env.allocator.load_registry()
        if state.get('clients'):
            fail('create allocated a client')
            return
        if state.get('reserved'):
            fail('create reserved a port')
            return
        mode = oct(path.stat().st_mode & 0o777)
        if mode != '0o600':
            fail('ticket mode', mode)
            return
        pass_('BOOTSTRAP_TICKET_HASHED_AT_REST')
        pass_('SERVER_CREATION_NO_PORT_RESERVATION')
    finally:
        env.cleanup()


def test_redeem_bind_and_retry():
    env = Env()
    try:
        ticket, enroll, _record = env.issue()
        code, result = env.redeem(ticket, 'machine-a')
        if code != 200:
            fail('first redeem', result)
            return
        if result.get('enrollment_code') != '%s.%s' % (enroll['id'], enroll['secret']):
            fail('enrollment code mismatch')
            return
        if not result.get('services'):
            fail('services missing')
            return
        bound = json.loads(env.allocator.bootstrap_path(record_id(ticket)).read_text())
        if bound.get('bound_machine_id') != 'machine-a':
            fail('not bound', bound)
            return
        code2, result2 = env.redeem(ticket, 'machine-a')
        if code2 != 200:
            fail('same machine retry', result2)
            return
        if result2.get('enrollment_code') != result.get('enrollment_code'):
            fail('retry enrollment changed')
            return
        code3, result3 = env.redeem(ticket, 'machine-b')
        if code3 != 403 or result3.get('error_class') != 'BOOTSTRAP_TICKET_INVALID':
            fail('second machine', '%s %s' % (code3, result3))
            return
        pass_('BOOTSTRAP_TICKET_FIRST_MACHINE_BINDING')
        pass_('BOOTSTRAP_TICKET_SAME_MACHINE_RETRY')
        pass_('BOOTSTRAP_TICKET_SECOND_MACHINE_REJECTED')
    finally:
        env.cleanup()


def test_expired_and_invalid():
    env = Env()
    try:
        ticket, _enroll, _record = env.issue(ttl=1)
        path = env.allocator.bootstrap_path(record_id(ticket))
        rec = json.loads(path.read_text())
        rec['expires_at'] = int(time.time()) - 5
        path.write_text(json.dumps(rec, indent=2) + '\n')
        enroll_path = env.allocator.enrollment_path(json.loads(path.read_text())['enrollment_id'])
        en = json.loads(enroll_path.read_text())
        en['expires_at'] = rec['expires_at']
        enroll_path.write_text(json.dumps(en, indent=2) + '\n')
        code, result = env.redeem(ticket)
        if code != 403 or result.get('error_class') != 'BOOTSTRAP_TICKET_INVALID':
            fail('expired', '%s %s' % (code, result))
            return
        state = env.allocator.load_registry()
        if state.get('clients') or state.get('reserved'):
            fail('expired ticket reserved a port')
            return
        pass_('BOOTSTRAP_TICKET_EXPIRED_REJECTED')
        pass_('UNUSED_TICKET_NO_RESERVATION')

        good, _e, _r = env.issue()
        other = 'A' if good[0] != 'A' else 'B'
        cases = ['', good[:-1], good + 'A', other + good[1:], good + '/', 'bt1.' + 'a' * 16 + '.' + 'b' * 64, 'A' * 22]
        for raw in cases:
            code, result = env.redeem(raw)
            if code not in (400, 403) or result.get('error_class') not in (
                'BOOTSTRAP_TICKET_INVALID', 'ZERO_TOUCH_INPUT_INVALID'
            ):
                fail('invalid ticket %r' % raw, '%s %s' % (code, result))
                return
        pass_('BOOTSTRAP_TICKET_INVALID')
    finally:
        env.cleanup()


def test_malformed_claims_do_not_bind():
    env = Env()
    try:
        locator, _e, _r = env.issue()
        good = env.claim('request', locator, 'machine-a', 'host-a', MOD.MGMT.new_nonce())
        cases = [None, [], 'x', {}, dict(good, extra=1), dict(good, signature='x'), dict(good, machine_id='machine-b'),
                 dict(good, timestamp=good['timestamp'] - 3600), {k: v for k, v in good.items() if k != 'nonce'}]
        cases += [env.claim('request', locator, mid, 'h', MOD.MGMT.new_nonce())
                  for mid in ('../etc/passwd', 'a/b', 'x' * 200, 'has\nnewline')]
        for payload in cases:
            code, result = env.allocator.request_entry_registration(payload)
            if code != 403 or result.get('error_class') != 'BOOTSTRAP_TICKET_INVALID':
                fail('malformed claim', '%s %s %s' % (payload, code, result))
                return
        record = json.loads(env.allocator.bootstrap_path(record_id(locator)).read_text())
        if record.get('bound_machine_id') or record['entry_approval'].get('candidates'):
            fail('malformed claim bound the ticket', record)
            return
        pass_('MALFORMED_CLAIM_NO_BIND')
        pass_('MACHINE_ID_VALIDATION')
    finally:
        env.cleanup()


def test_corrupt_registry_is_not_reported_as_invalid_ticket():
    env = Env()
    try:
        locator, _enrollment, _record = env.issue()
        env.registry.write_text('{"schema_version": 999, "clients": {}}\n')
        payload = env.claim('request', locator, 'machine-a', 'host-a', MOD.MGMT.new_nonce())
        code, result = env.allocator.request_entry_registration(payload)
        if code != 500 or result.get('error_class') != 'REGISTRY_INVALID':
            fail('corrupt registry reported as ticket input failure', '%s %s' % (code, result))
            return
        pass_('CORRUPT_REGISTRY_REPORTED_AS_SERVER_INVENTORY_FAILURE')
    finally:
        env.cleanup()


def test_bind_race():
    env = Env()
    try:
        wins = {'a': 0, 'b': 0, 'other': 0}
        for _i in range(20):
            ticket, _e, _r = env.issue()

            def go(mid):
                return env.redeem(ticket, mid)

            with ThreadPoolExecutor(max_workers=2) as pool:
                futs = [pool.submit(go, 'machine-a'), pool.submit(go, 'machine-b')]
                results = [fut.result() for fut in as_completed(futs)]
            ok = [r for r in results if r[0] == 200]
            bad = [r for r in results if r[0] != 200]
            if len(ok) != 1 or len(bad) != 1:
                fail('bind race counts', results)
                return
            if bad[0][0] != 403 or bad[0][1].get('error_class') != 'BOOTSTRAP_TICKET_INVALID':
                fail('bind race reject', bad[0])
                return
            bound = json.loads(env.allocator.bootstrap_path(record_id(ticket)).read_text())
            winner = bound.get('bound_machine_id')
            if winner in wins:
                wins[winner.split('-')[-1] if False else ('a' if winner == 'machine-a' else 'b' if winner == 'machine-b' else 'other')] += 1
            else:
                wins['other'] += 1
        pass_('BOOTSTRAP_TICKET_RACE_SAFE')
    finally:
        env.cleanup()


def test_create_race():
    env = Env()
    try:
        seen = set()
        lock = threading.Lock()

        def go():
            ticket, enroll, record = env.issue()
            with lock:
                seen.add((ticket, enroll['id'], record['id']))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(go) for _ in range(10)]
            for fut in as_completed(futs):
                fut.result()
        if len(seen) != 10:
            fail('create race unique', len(seen))
            return
        files = list(env.allocator.bootstrap_dir.glob('*.json'))
        if len(files) != 10:
            fail('create race files', len(files))
            return
        for path in files:
            json.loads(path.read_text())
        pass_('TICKET_CREATION_RACE')
    finally:
        env.cleanup()


def test_cleanup_expired():
    env = Env()
    try:
        ticket, _e, _r = env.issue(ttl=1)
        path = env.allocator.bootstrap_path(record_id(ticket))
        rec = json.loads(path.read_text())
        rec['expires_at'] = int(time.time()) - 5
        path.write_text(json.dumps(rec, indent=2) + '\n')
        env.allocator.cleanup_expired_bootstrap_tickets()
        path = env.allocator.bootstrap_path(record_id(ticket))
        if not path.exists():
            fail('expired ticket metadata removed')
            return
        pass_('BOOTSTRAP_TICKET_EXPIRY_RETAINED')
    finally:
        env.cleanup()


def test_enroll_reuses_existing_and_note():
    env = Env()
    try:
        ticket, enroll, _r = env.issue(note='customer-01')
        code, result = env.redeem(ticket, 'machine-a')
        if code != 200:
            fail('redeem before enroll', result)
            return

        pub1_pem = env.identity('machine-a')[1]
        body_obj = {
            'machine_id': 'machine-a',
            'hostname': 'host-a',
            'services': env.ssh_services(),
            'operation_id': '1234567890abcdef1234567890abcdef',
        }
        ecode, eresult = env.enroll(enroll, body_obj)
        if ecode != 200:
            fail('enroll after redeem', eresult)
            return
        state = env.allocator.load_registry()
        client = state['clients']['machine-a']
        if client.get('note') != 'customer-01':
            fail('note not copied', client)
            return
        port1 = client['services']['ssh']['remote_port']

        # Exact lost-response recovery keeps the same management identity and
        # request semantics, so the already-consumed code may replay once or
        # many times without reallocating authority/state.
        ecode2, eresult2 = env.enroll(enroll, body_obj)
        if ecode2 != 200:
            fail('enroll retry', eresult2)
            return
        state2 = env.allocator.load_registry()
        port2 = state2['clients']['machine-a']['services']['ssh']['remote_port']
        if port1 != port2:
            fail('duplicate port', '%s %s' % (port1, port2))
            return
        if len(state2['clients']) != 1:
            fail('duplicate client')
            return
        pass_('NORMAL_ENROLLMENT_REUSED')
        pass_('NO_DUPLICATE_PORT_ALLOCATION')
        pass_('LOST_RESPONSE_RETRY_SAFE')

        # Same machine/key/services but a *new* install/apply operation is not
        # the original lost response and must not reuse the consumed code.
        ocode, oresult = env.enroll(enroll, dict(body_obj, operation_id='2' * 32))
        if ocode != 403 or 'already used' not in str(oresult.get('error') or ''):
            fail('consumed code accepted for a new operation', oresult)
            return
        pass_('CONSUMED_CODE_NEW_OPERATION_REJECTED')

        # Public uninstall removes the local management identity. A reinstall
        # therefore either presents no identity yet or a newly generated key;
        # neither may reuse the consumed Enrollment Code.
        ncode, nresult = env.enroll(enroll, body_obj, identity=False)
        if ncode != 403 or 'key proof required' not in str(nresult.get('error') or ''):
            fail('consumed code accepted without identity after uninstall', nresult)
            return

        rcode, rresult = env.enroll(enroll, body_obj, identity=env.identity('machine-a-reinstall'))
        if rcode != 403 or 'key proof required' not in str(rresult.get('error') or ''):
            fail('consumed code accepted with replacement identity after uninstall', rresult)
            return

        final_client = env.allocator.load_registry()['clients']['machine-a']
        if MOD.MGMT.canonicalize_pubkey_pem(final_client.get('mgmt_pubkey')) != MOD.MGMT.canonicalize_pubkey_pem(pub1_pem):
            fail('rejected reinstall changed management identity')
            return
        if final_client['services']['ssh']['remote_port'] != port1:
            fail('rejected reinstall changed endpoint')
            return
        pass_('CONSUMED_CODE_POST_UNINSTALL_REJECTED')
    finally:
        env.cleanup()


def test_redeem_retry_before_and_after_enroll():
    env = Env()
    try:
        ticket, enroll, _r = env.issue()
        code, result = env.redeem(ticket, 'machine-a')
        if code != 200:
            fail('first redeem', result)
            return
        code2, result2 = env.redeem(ticket, 'machine-a')
        if code2 != 200:
            fail('same-machine retry before enroll', result2)
            return
        if result2.get('enrollment_code') != result.get('enrollment_code'):
            fail('retry enrollment changed before enroll')
            return
        pass_('REDEEM_RETRY_BEFORE_ENROLL=PASS')

        code_other, result_other = env.redeem(ticket, 'machine-b')
        if code_other != 403 or result_other.get('error_class') != 'BOOTSTRAP_TICKET_INVALID':
            fail('second machine before enroll', '%s %s' % (code_other, result_other))
            return
        pass_('SECOND_MACHINE_REJECTED=PASS')

        request = {'machine_id': 'machine-a', 'hostname': 'host-a', 'services': env.ssh_services()}
        ecode, eresult = env.enroll(enroll, request)
        if ecode != 200:
            fail('enroll for ticket completion', eresult)
            return
        path = env.allocator.bootstrap_path(record_id(ticket))
        stored = json.loads(path.read_text())
        if not stored.get('completed_at'):
            fail('ticket not marked completed', stored)
            return

        code3, result3 = env.redeem(ticket, 'machine-a')
        if code3 != 403 or result3.get('error_class') != 'BOOTSTRAP_TICKET_INVALID':
            fail('post-success redeem', '%s %s' % (code3, result3))
            return
        pass_('REDEEM_AFTER_SUCCESS_REJECTED=PASS')
    finally:
        env.cleanup()


def test_bootstrap_completion_fail_closed():
    """Enrollment must not succeed if bootstrap ticket completion cannot persist."""
    env = Env()
    try:
        ticket, enroll, _r = env.issue()
        code, result = env.redeem(ticket, 'machine-fail')
        if code != 200:
            fail('redeem before fail-closed enroll', result)
            return

        original = env.allocator.save_bootstrap

        def boom(path, record):
            raise OSError('injected bootstrap save failure')

        env.allocator.save_bootstrap = boom
        request = {'machine_id': 'machine-fail', 'hostname': 'host-fail', 'services': env.ssh_services()}
        ecode, eresult = env.enroll(enroll, request)
        env.allocator.save_bootstrap = original
        if ecode == 200:
            fail('enroll succeeded despite bootstrap save failure', eresult)
            return
        if eresult.get('error_class') != 'RECOVERY_REQUIRED':
            fail('unexpected enroll error class', eresult)
            return

        state = env.allocator.load_registry()
        if 'machine-fail' not in (state.get('clients') or {}):
            fail('committed registry generation missing after ticket completion failure')
            return

        # The machine repeats its enrollment request while the durable
        # transaction journal owns the pending ticket completion.
        ecode2, eresult2 = env.enroll(enroll, request)
        if ecode2 != 200:
            fail('retry enroll after injected failure', eresult2)
            return
        if env.allocator.enrollment_transaction_path(enroll['id']).exists():
            fail('journal remained after successful ticket recovery')
            return
        state2 = env.allocator.load_registry()
        clients = state2.get('clients') or {}
        if list(clients.keys()).count('machine-fail') != 1 and 'machine-fail' not in clients:
            fail('missing client after retry')
            return
        if len([k for k in clients if k == 'machine-fail']) != 1:
            fail('duplicate client after retry')
            return
        pass_('BOOTSTRAP_COMPLETION_FAIL_CLOSED')
    finally:
        env.cleanup()


def _enroll_as(env, enroll, machine_id, services, hostname='host-a'):
    return env.enroll(enroll, {'machine_id': machine_id, 'hostname': hostname, 'services': services})


def test_enroll_enforces_ticket_scope():
    """F27: the Enrollment Code proves possession, not authority to widen scope."""
    env = Env()
    try:
        rdp = [{
            'id': 'rdp',
            'name': 'RDP',
            'protocol': 'tcp',
            'local_ip': '127.0.0.1',
            'local_port': 3389,
            'preset': 'custom',
        }]

        # Management-only ticket: no service may be added at /enroll.
        ticket, enroll, _r = env.issue(services=[])
        code, _res = env.redeem(ticket, 'machine-mgmt')
        if code != 200:
            fail('redeem management-only ticket', code)
            return
        code, result = _enroll_as(env, enroll, 'machine-mgmt', env.ssh_services())
        if code != 403 or result.get('error_class') != 'SERVICE_SCOPE_VIOLATION':
            fail('management-only ticket accepted ssh', '%s %s' % (code, result))
            return
        state = env.allocator.load_registry()
        if 'machine-mgmt' in (state.get('clients') or {}) or env.allocator.used_ports(state):
            fail('rejected scope violation still mutated registry', state)
            return
        pass_('SCOPE_MANAGEMENT_ONLY_REJECTS_SSH')

        # SSH-only ticket: a different service is out of scope.
        ticket, enroll, _r = env.issue()
        code, _res = env.redeem(ticket, 'machine-ssh')
        if code != 200:
            fail('redeem ssh ticket', code)
            return
        for label, attempt in (
            ('rdp', rdp),
            ('ssh+rdp', env.ssh_services() + rdp),
            ('ssh-port', env.ssh_services(port=2222)),
            ('ssh-host', [{**svc, 'local_ip':'127.0.0.2'} for svc in env.ssh_services()]),
            ('empty', []),
        ):
            code, result = _enroll_as(env, enroll, 'machine-ssh', attempt)
            if code != 403 or result.get('error_class') != 'SERVICE_SCOPE_VIOLATION':
                fail('out-of-scope %s accepted' % label, '%s %s' % (code, result))
                return
        pass_('SCOPE_SSH_TICKET_REJECTS_OTHER_SERVICES')

        # The exact authorized set enrolls, and an exact lost-response replay
        # (same machine, same request, same management identity) still recovers
        # the committed response.
        code, result = _enroll_as(
            env, enroll, 'machine-ssh', env.ssh_services(),
        )
        if code != 200:
            fail('authorized services rejected', '%s %s' % (code, result))
            return
        allocated = result.get('services')
        code, replay = _enroll_as(
            env, enroll, 'machine-ssh', env.ssh_services(),
        )
        if code != 200 or replay.get('services') != allocated:
            fail('exact replay rejected', '%s %s' % (code, replay))
            return
        pass_('SCOPE_EXACT_SERVICES_ENROLL')
        pass_('SCOPE_EXACT_REPLAY_SAFE')

        # A changed service on replay stays rejected by scope, not silently applied.
        code, result = _enroll_as(env, enroll, 'machine-ssh', rdp)
        if code != 403 or result.get('error_class') != 'SERVICE_SCOPE_VIOLATION':
            fail('changed replay accepted', '%s %s' % (code, result))
            return
        state = env.allocator.load_registry()
        services = state['clients']['machine-ssh']['services']
        if set(services) != {'ssh'}:
            fail('changed replay mutated services', services)
            return
        pass_('SCOPE_CHANGED_REPLAY_REJECTED')

        # Order differences within the authorized set are not a violation.
        ticket, enroll, _r = env.issue(
            services=MOD.normalize_services(env.ssh_services() + rdp)
        )
        code, _res = env.redeem(ticket, 'machine-multi')
        if code != 200:
            fail('redeem multi ticket', code)
            return
        code, result = _enroll_as(
            env, enroll, 'machine-multi', rdp + env.ssh_services(),
            hostname='host-multi',
        )
        if code != 200:
            fail('reordered authorized services rejected', '%s %s' % (code, result))
            return
        pass_('SCOPE_ORDER_INDEPENDENT')
    finally:
        env.cleanup()


def test_manual_enrollment_without_scope_unrestricted():
    """Enrollment records with no ticket scope keep the pre-F27 behavior."""
    env = Env()
    try:
        ticket, enroll, _r = env.issue(services=[])
        code, _res = env.redeem(ticket, 'machine-manual')
        if code != 200:
            fail('redeem for manual downgrade', code)
            return
        path = env.allocator.enrollment_path(enroll['id'])
        record = json.loads(path.read_text())
        record.pop('authorized_services', None)
        env.allocator.save_enrollment(path, record)
        code, result = _enroll_as(env, enroll, 'machine-manual', env.ssh_services())
        if code != 200:
            fail('manual enrollment rejected', '%s %s' % (code, result))
            return
        pass_('MANUAL_ENROLLMENT_UNSCOPED_ALLOWED')
    finally:
        env.cleanup()


def test_ticket_of_an_earlier_version_is_unusable():
    """Its record stays until retention, and neither its secret nor its handle opens anything."""
    env = Env()
    try:
        ticket_id = 'abcdef0123456789'
        secret = 'ab' * 32
        raw = 'bt1.%s.%s' % (ticket_id, secret)
        enrollment_id = '0123456789abcdef'
        now = int(time.time())
        enroll = {
            'id': enrollment_id,
            'secret': 'cd' * 32,
            'created_at': MOD.utc_now_iso(),
            'expires_at': now + 600,
            'bound_machine_id': None,
            'used_at': None,
            'note': 'legacy',
            'label': '',
            'authorized_services': env.ssh_services(),
        }
        record = {
            'schema': 1,
            'id': ticket_id,
            'secret_hash': hashlib.sha256(secret.encode()).hexdigest(),
            'short_handle_hash': hashlib.sha256(b'A' * 22).hexdigest(),
            'enrollment_id': enrollment_id,
            'created_at': MOD.utc_now_iso(),
            'expires_at': now + 600,
            'bound_machine_id': None,
            'completed_at': None,
            'note': 'legacy',
            'label': '',
            'services': env.ssh_services(),
            'use_count_max': 1,
        }
        env.allocator.save_enrollment(env.allocator.enrollment_path(enrollment_id), enroll)
        env.allocator.save_bootstrap(env.allocator.bootstrap_path(ticket_id), record)
        for presented in (raw, 'A' * 22, ticket_id[:8]):
            if env.allocator.build_entry_script(presented) is not None:
                fail('a script was served for %r' % presented)
                return
            code, result = env.redeem(presented, 'machine-legacy')
            if code != 403:
                fail('an old ticket was accepted', '%s %s' % (code, result))
                return
        pass_('OLD_TICKET_REJECTED')
    finally:
        env.cleanup()


def test_compact_redaction_and_command_length():
    spec = importlib.util.spec_from_file_location('frp_zero_touch', ROOT / 'lib' / 'frp_zero_touch.py')
    zt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(zt)
    doctor_spec = importlib.util.spec_from_file_location('frp_doctor', ROOT / 'lib' / 'frp_doctor.py')
    doctor = importlib.util.module_from_spec(doctor_spec)
    doctor_spec.loader.exec_module(doctor)
    audit_spec = importlib.util.spec_from_file_location('frp_audit', ROOT / 'lib' / 'frp_audit.py')
    audit = importlib.util.module_from_spec(audit_spec)
    audit_spec.loader.exec_module(audit)
    compact = 'AbcdEFghij1234_-KLMNOP'
    if len(compact) != 22:
        fail('fixture length', len(compact))
        return
    locator='A3xK9mP2'
    cmd=zt.render_entry_command('remote.xdr.ooo',locator,'linux',digest='0'*64)
    if (entry_command.parse(cmd) or {}).get('locator')!=locator:
        fail('fixed entry fields',cmd)
        return
    try:
        zt.render_entry_command('bad host.example',locator,'linux',digest='0'*64)
    except ValueError:
        pass
    else:
        fail('unsafe authority accepted')
        return
    sb_spec = importlib.util.spec_from_file_location(
        'frp_support_bundle', ROOT / 'lib' / 'frp_support_bundle.py'
    )
    support = importlib.util.module_from_spec(sb_spec)
    sb_spec.loader.exec_module(support)
    win_script = zt.render_short_url_windows_bootstrap_script(
        'https://203.0.113.10/enroll',
        'ab' * 32,
        'https://example.test/artifacts/agent/bootstrap-client.ps1',
        entry_locator=locator, ca_pem='public CA',
    )
    samples = [
        doctor.redact('FRP_BOOTSTRAP_TICKET=%s' % compact),
        doctor.redact("FRP_BOOTSTRAP_TICKET='%s'" % compact),
        doctor.redact('$env:FRP_BOOTSTRAP_TICKET = \'%s\'' % compact),
        doctor.redact('GET /i/%s HTTP/1.1' % compact),
        zt.redact_text('FRP_BOOTSTRAP_TICKET=%s' % compact),
        zt.redact_text('$env:FRP_BOOTSTRAP_TICKET = \'%s\'' % compact),
        zt.redact_text('https://remote.xdr.ooo/i/%s' % compact),
        zt.redact_text(win_script),
        support.redact_text('FRP_BOOTSTRAP_TICKET=%s' % compact),
        support.redact_text('GET /i/%s HTTP/1.1' % compact),
        json.dumps(support.sanitize_json_value({
            'bootstrap_ticket': compact,
            'message': 'GET /i/%s done' % compact,
            'label': 'web01',
        })),
        json.dumps(audit._redact({'ticket': compact, 'bootstrap': compact, 'note': 'ok'})),
        json.dumps(audit._redact({'message': 'GET /i/%s done' % compact})),
        json.dumps(audit._redact({'message': 'FRP_BOOTSTRAP_TICKET=%s' % compact})),
        json.dumps(audit._redact({'message': "$env:FRP_BOOTSTRAP_TICKET = '%s'" % compact})),
    ]
    for sample in samples:
        if compact in sample or (sample is samples[7] and locator in sample):
            fail('compact leaked', sample)
            return
    plain = audit._redact({'note': 'status ok', 'label': 'web01'})
    if plain.get('note') != 'status ok' or plain.get('label') != 'web01':
        fail('non-secret field rewritten', plain)
        return
    issue_env = Env()
    try:
        ticket, _enroll, record = issue_env.issue(note='customer-note')
        stored = json.loads(issue_env.allocator.bootstrap_path(record['id']).read_text())
        if ticket in json.dumps(stored):
            fail('raw locator persisted')
            return
    finally:
        issue_env.cleanup()
    emitted = {
        'label': record.get('label'),
        'note': record.get('note'),
        'ticket_id': record.get('id'),
        'message': 'enrollment created',
    }
    if ticket in json.dumps(emitted):
        fail('naked credential emitted in non-secret record', emitted)
        return
    redacted = audit._redact(emitted)
    if ticket in json.dumps(redacted):
        fail('naked credential survived audit redact', redacted)
        return
    if redacted.get('note') != 'customer-note' or redacted.get('message') != 'enrollment created':
        fail('generic message rewritten', redacted)
        return
    if redacted.get('ticket_id') != '[REDACTED]':
        fail('ticket key not redacted', redacted)
        return
    pass_('COMPACT_REDACTION_AND_ENTRY_FIELDS')


def test_shell_safety_floor():
    alphabet = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-')
    unsafe = set(" \t\n;|&$" + chr(96) + "'\"\\<>()*?[]{}~!")
    spec = importlib.util.spec_from_file_location('frp_zero_touch', ROOT / 'lib' / 'frp_zero_touch.py')
    zt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(zt)
    for _ in range(1000):
        locator=zt.new_bootstrap_locator()
        if len(locator)!=8 or set(locator)-alphabet:
            fail('locator alphabet',locator)
            return
        url='https://remote.xdr.ooo/'+locator
        if set(url)&unsafe or (entry_command.parse(zt.render_entry_command('remote.xdr.ooo',locator,'linux',digest='0'*64)) or {}).get('locator')!=locator:
            fail('fixed entry syntax')
            return
    pass_('SHELL_SAFETY_COMPACT_FAIL_CLOSED')


def test_routing_index_removed_with_retention():
    env = Env()
    try:
        elc = MOD.ELC
        base = env.allocator.bootstrap_dir
        now = int(time.time())
        def purge():
            elc.run_retention_cleanup_locked(env.allocator.enrollments_dir, base, env.allocator.registry_file, 1, now=now)
        kept, _enroll, _record = env.issue()
        locator, enroll, record = env.issue()
        index = MOD.entry_locator_index_path(base, locator)
        old = base / 'handles' / (hashlib.sha256(b'old').hexdigest()[:16] + '.json')
        old.parent.mkdir(exist_ok=True)
        old.write_text('{}')
        for path in (env.allocator.bootstrap_path(record['id']), env.allocator.enrollment_path(enroll['id'])):
            rec = json.loads(path.read_text())
            rec['revoked_at'] = now - 3 * 86400
            path.write_text(json.dumps(rec))
        # a ticket of an earlier version, whose handle goes with it
        legacy_ticket, legacy_enroll = 'ab' * 8, 'cd' * 8
        common = {'created_at': MOD.utc_now_iso(), 'expires_at': now - 5 * 86400, 'revoked_at': now - 4 * 86400}
        env.allocator.save_bootstrap(env.allocator.bootstrap_path(legacy_ticket), dict(
            common, id=legacy_ticket, enrollment_id=legacy_enroll, short_handle_hash=hashlib.sha256(b'old').hexdigest()))
        env.allocator.save_enrollment(env.allocator.enrollment_path(legacy_enroll), dict(common, id=legacy_enroll, secret='00' * 32))
        # a locator that lost its ticket before this version, and the key nothing reads any more
        orphan = base / 'entry-locators' / ('0' * 64 + '.json')
        orphan.write_text(json.dumps({'schema': 1, 'ticket_id': 'ef' * 8, 'platform': 'linux', 'expires_at': now - 1}))
        key = base / 'bt1-wrap.key'
        key.write_text('old')
        purge()
        left = [str(p) for p in (index, old, orphan, key, env.allocator.bootstrap_path(record['id']),
                                 env.allocator.enrollment_path(enroll['id']), env.allocator.bootstrap_path(legacy_ticket)) if p.exists()]
        if left:
            fail('retention left files', left)
            return
        if not MOD.entry_locator_index_path(base, kept).is_file() or env.redeem(kept)[0] != 200:
            fail('retention removed the locator of a live command')
            return
        pass_('ROUTING_INDEX_RETENTION_PURGE')
    finally:
        env.cleanup()


def test_secret_directory_mode_failure_blocks_use():
    with tempfile.TemporaryDirectory() as tmp:
        original_fchmod = os.fchmod
        for name in ('bootstrap', 'enrollments'):
            target = Path(tmp) / name

            def fail_target_fchmod(fd, mode):
                raise PermissionError('injected private-directory chmod failure')

            os.fchmod = fail_target_fchmod
            try:
                try:
                    MOD.ensure_secret_dir(target, 0o700)
                except PermissionError:
                    pass_('SECRET_DIRECTORY_CHMOD_FAILURE_BLOCKS_' + name.upper())
                else:
                    fail('secret directory accepted without private mode', name)
            finally:
                os.fchmod = original_fchmod


def test_allocator_startup_enforces_private_enrollment_directory():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        enrollments = root / 'enrollments'
        enrollments.mkdir(mode=0o755)
        os.chmod(enrollments, 0o755)
        registry = root / 'registry.json'
        token = root / 'server_token'
        token.write_text('fixture-token\n', encoding='utf-8')
        cfg_path = root / 'config.json'
        cfg = {
            'registry_file': str(registry),
            'enrollments_dir': str(enrollments),
            'bootstrap_dir': str(root / 'bootstrap'),
            'token_file': str(token),
        }
        cfg_path.write_text(json.dumps(cfg), encoding='utf-8')
        MOD.atomic_write_json(registry, MOD.empty_registry())
        original_chmod = os.chmod
        os.chmod = lambda *_args, **_kwargs: None
        try:
            allocator = MOD.Allocator(str(cfg_path))
            actual = stat.S_IMODE(enrollments.stat().st_mode)
            if actual != 0o700:
                fail('allocator startup left enrollment directory insufficiently private', oct(actual))
                return
            pass_('ALLOCATOR_STARTUP_ENFORCES_PRIVATE_ENROLLMENT_DIRECTORY')
        finally:
            os.chmod = original_chmod


def test_retention_cleanup_failure_is_logged_without_changing_best_effort_result():
    original_cleanup = MOD.ELC.maybe_run_retention_cleanup

    def fail_cleanup(*_args, **_kwargs):
        raise PermissionError('fixture includes no user data')

    MOD.ELC.maybe_run_retention_cleanup = fail_cleanup
    output = io.StringIO()
    try:
        with redirect_stdout(output):
            result = MOD.cleanup_expired_bootstrap_tickets(
                '/unused/bootstrap', cfg={'enrollments_dir': '/unused/enrollments'}, force=True
            )
    finally:
        MOD.ELC.maybe_run_retention_cleanup = original_cleanup
    if result is not None:
        fail('retention cleanup failure changed best-effort result', repr(result))
        return
    if 'allocator enrollment retention cleanup failed (PermissionError)' not in output.getvalue():
        fail('retention cleanup failure was not observable', output.getvalue())
        return
    if 'fixture includes no user data' in output.getvalue():
        fail('retention cleanup logged raw exception text')
        return
    pass_('RETENTION_CLEANUP_FAILURE_LOGGED_WITHOUT_RECORD_DETAILS')


def test_ticket_completion_read_failure_log_excludes_path_and_raw_error():
    env = Env()
    original_load_json = MOD.load_json
    output = io.StringIO()

    def fail_ticket_read(path, *args, **kwargs):
        if Path(path).parent == env.allocator.bootstrap_dir:
            raise PermissionError('fixture sensitive path ' + str(path))
        return original_load_json(path, *args, **kwargs)

    try:
        _ticket, _enrollment, record = env.issue()
        MOD.load_json = fail_ticket_read
        named = {'entry_ticket_id': record.get('id') or record.get('ticket_id') or 'a' * 16}
        env.allocator.load_enrollment = lambda enrollment_id: (
            (named if enrollment_id == record['enrollment_id'] else {}), None)
        with redirect_stdout(output):
            completed = env.allocator.complete_bootstrap_for_enrollment(
                record['enrollment_id'], 'fixture-machine'
            )
        if completed:
            fail('ticket completion accepted unreadable ticket state')
            return
        # A ticket that nobody named must not keep other hosts out.
        if not env.allocator.complete_bootstrap_for_enrollment('0' * 16, 'fixture-machine'):
            fail('an unreadable foreign ticket stops an enrollment')
            return
        message = output.getvalue()
        if 'PermissionError' not in message or 'fixture sensitive path' in message:
            fail('ticket completion log was not sanitized', message)
            return
        pass_('TICKET_COMPLETION_READ_FAILURE_LOG_SANITIZED')
    finally:
        MOD.load_json = original_load_json
        env.cleanup()


def test_secret_directory_symlink_is_rejected_without_changing_target():
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / 'outside'
        target.mkdir()
        os.chmod(target, 0o755)
        alias = Path(tmp) / 'bootstrap'
        alias.symlink_to(target, target_is_directory=True)
        try:
            MOD.ensure_secret_dir(alias, 0o700)
        except OSError:
            if stat.S_IMODE(target.stat().st_mode) != 0o755:
                fail('secret directory symlink changed target permissions')
                return
            pass_('SECRET_DIRECTORY_SYMLINK_REJECTED_WITHOUT_TARGET_CHANGE')
        else:
            fail('secret directory symlink was accepted')


def test_ticket_persistence_reports_incomplete_compensation():
    env = Env()
    original_atomic_write = MOD.atomic_write_json
    original_unlink = Path.unlink
    writes = 0

    def fail_after_ticket_write(path, data, mode=0o600, *, compact=False):
        nonlocal writes
        writes += 1
        result = original_atomic_write(path, data, mode=mode, compact=compact)
        if writes == 2:
            raise OSError('injected failure after ticket record write')
        return result

    def fail_enrollment_unlink(path, *args, **kwargs):
        if path.parent == env.enrollments and path.suffix == '.json':
            raise PermissionError('injected enrollment rollback failure')
        return original_unlink(path, *args, **kwargs)

    MOD.atomic_write_json = fail_after_ticket_write
    Path.unlink = fail_enrollment_unlink
    try:
        try:
            env.allocator.issue_bootstrap_ticket(env.ssh_services(), 600, entry_platform='linux')
        except Exception as exc:
            if 'ROLLBACK_INCOMPLETE' not in str(exc) or 'PermissionError' not in str(exc):
                fail('incomplete ticket rollback was hidden', str(exc))
                return
            leftovers = list(env.enrollments.glob('*.json'))
            if len(leftovers) != 1:
                fail('unexpected enrollment residue after injected rollback failure', str(leftovers))
                return
            pass_('TICKET_PERSISTENCE_REPORTS_INCOMPLETE_COMPENSATION')
        else:
            fail('ticket persistence failure was not reported')
    finally:
        MOD.atomic_write_json = original_atomic_write
        Path.unlink = original_unlink
        for path in env.enrollments.glob('*.json'):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        env.cleanup()


def test_batch_ticket_issue_blocks_insecure_enrollment_directory():
    env = Env()
    original_fchmod = os.fchmod
    chmod_calls = 0

    def fail_enrollment_fchmod(fd, mode):
        nonlocal chmod_calls
        chmod_calls += 1
        if chmod_calls == 2:
            raise PermissionError('injected batch enrollment chmod failure')
        return original_fchmod(fd, mode)

    os.fchmod = fail_enrollment_fchmod
    try:
        try:
            MOD.issue_bootstrap_ticket_batch(
                env.enrollments,
                env.allocator.bootstrap_dir,
                [{'services': env.ssh_services()}],
                600,
                cfg=json.loads(env.cfg.read_text(encoding='utf-8')),
                entry_platform='linux',
            )
        except PermissionError:
            if list(env.enrollments.glob('*.json')) or list(env.allocator.bootstrap_dir.glob('*.json')):
                fail('batch issuance left credentials after mode failure')
                return
            pass_('BATCH_TICKET_ISSUE_BLOCKS_INSECURE_ENROLLMENT_DIRECTORY')
        else:
            fail('batch issuance accepted insecure enrollment directory')
    finally:
        os.fchmod = original_fchmod
        env.cleanup()


def test_initial_enrollment_recovery_rebuilds_web_results():
    from types import SimpleNamespace
    from unittest import mock
    env = Env()
    try:
        _locator, _enroll, issued = env.issue()
        enrollment_id = issued.get('enrollment_id') or issued['id']
        machine_id = 'a' * 32
        services = env.ssh_services()
        state = MOD.empty_registry()
        state['clients'][machine_id] = {'hostname': 'host-a', 'services': {
            service['id']: dict(service, remote_port=19000 + index)
            for index, service in enumerate(services)
        }}
        env.allocator.save_registry(state)
        record, record_path = env.allocator.load_enrollment(enrollment_id)
        record['web_services'] = [{
            'name': 'docs', 'application': 'http', 'public_scheme': 'http',
            'hostname': 'docs.example.test', 'hostname_intent': 'explicit',
            'local_ip': '127.0.0.1', 'local_port': 8080,
        }]
        env.allocator.save_enrollment(record_path, record)
        journal = {
            'schema_version': 1, 'phase': 'sqlite_committed',
            'machine_id': machine_id, 'enrollment_id': enrollment_id,
            'operation_id': None, 'request_sha256': 'a' * 64,
            'services_sha256': hashlib.sha256(
                MOD.canonical_json(state['clients'][machine_id]['services']).encode('utf-8')
            ).hexdigest(), 'sqlite_prior_client': False,
            'committed_at': MOD.utc_now_iso(),
        }
        env.allocator.write_enrollment_transaction(
            env.allocator.enrollment_transaction_path(enrollment_id), journal)
        results = [{'name': 'docs', 'scheme': 'http', 'hostname': 'docs.example.test'}]
        fake_web = SimpleNamespace(publish=lambda *args, **kwargs: results)
        with mock.patch.object(MOD, 'verify_sqlite_apply_authority'), \
                mock.patch.object(env.allocator, 'enrollment_control_plane_client_exists', return_value=True), \
                mock.patch.object(env.allocator, 'complete_bootstrap_for_enrollment', return_value=True), \
                mock.patch.object(MOD.RP, 'open_plane', return_value=object()), \
                mock.patch.object(MOD, '_close_control_plane'), \
                mock.patch.dict(sys.modules, {'drlink_web_enrollment': fake_web}):
            recovered = env.allocator.recover_initial_enrollment_transaction(machine_id, enrollment_id)
        if not isinstance(recovered, dict) or recovered.get('recovered') is not True:
            fail('initial enrollment web recovery result', recovered)
            return
        stored, _ = env.allocator.load_enrollment(enrollment_id)
        if stored.get('web_results') != results:
            fail('initial enrollment recovery omitted web results', stored.get('web_results'))
            return
        pass_('initial enrollment recovery rebuilds web publication results')
    finally:
        env.cleanup()


def main():
    test_issue_stores_no_credential()
    test_secret_directory_mode_failure_blocks_use()
    test_allocator_startup_enforces_private_enrollment_directory()
    test_retention_cleanup_failure_is_logged_without_changing_best_effort_result()
    test_ticket_completion_read_failure_log_excludes_path_and_raw_error()
    test_secret_directory_symlink_is_rejected_without_changing_target()
    test_ticket_persistence_reports_incomplete_compensation()
    test_batch_ticket_issue_blocks_insecure_enrollment_directory()
    test_initial_enrollment_recovery_rebuilds_web_results()
    test_ticket_of_an_earlier_version_is_unusable()
    test_compact_redaction_and_command_length()
    test_shell_safety_floor()
    test_routing_index_removed_with_retention()
    test_redeem_bind_and_retry()
    test_expired_and_invalid()
    test_malformed_claims_do_not_bind()
    test_corrupt_registry_is_not_reported_as_invalid_ticket()
    test_bind_race()
    test_create_race()
    test_cleanup_expired()
    test_enroll_reuses_existing_and_note()
    test_redeem_retry_before_and_after_enroll()
    test_bootstrap_completion_fail_closed()
    test_enroll_enforces_ticket_scope()
    test_manual_enrollment_without_scope_unrestricted()
    if FAILED:
        print('BOOTSTRAP_TICKET_TEST=FAIL')
        return 1
    print('BOOTSTRAP_TICKET_TEST=PASS')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
