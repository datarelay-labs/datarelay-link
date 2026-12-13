#!/usr/bin/env python3
"""IA-34/AUD-21: ConfigurationBundle input is typed, bounded and fails closed.

Each rejected input below was previously accepted and silently coerced (a
boolean section planned as NO_CHANGE, port 443.9 applied as 443, an unknown
state treated as present) or crashed with a raw TypeError/RecursionError. The
contract: a malformed Bundle is refused with the canonical "No changes were
applied." error, never partially interpreted, and leaves the revision alone.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
import drlink_v24 as v24
import drlink_v24_bundle as bundle
from drlink_configuration_bundle import BundleError, MAX_BUNDLE_BYTES
from drlink_control_plane import ControlPlane

HEAD = 'configurationBundle:\n  context: server\n'


def service(port, state=None):
    extra = '' if state is None else '\n    state: %s' % state
    return HEAD + (
        '  serviceObjects:\n  - name: web\n    type: tcp\n    port: %s%s\n' % (port, extra))


class StrictBundleSchema(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='drlink-bundle-strict-')
        root = Path(self.tmp.name)
        (root / 'etc/drlink').mkdir(parents=True)
        (root / 'etc/drlink/config.json').write_text('{"role":"server"}\n')
        self.env = patch.dict(os.environ, {'FRP_DEPLOY_TEST_ROOT': str(root),
                                           'DRLINK_CONFIRM': 'yes',
                                           'DRLINK_SKIP_ACTIVATION': '1'})
        self.env.start()
        self.plane = ControlPlane(str(root))
        v24.ensure_v2_schema(self.plane.conn)

    def tearDown(self):
        self.plane.close()
        self.env.stop()
        self.tmp.cleanup()

    def refused(self, text, needle, role='server'):
        before = self.plane.current_revision()
        with self.assertRaises(BundleError) as ctx:
            bundle.prepare_v24_plan(self.plane, text, role=role)
        message = str(ctx.exception)
        self.assertIn(needle, message)
        self.assertIn('No changes were applied.', message)
        self.assertEqual(self.plane.current_revision(), before)
        return message

    def test_section_must_be_a_list(self):
        for value in ('true', 'false', '0', '"web"', '{}', '{name: web}'):
            with self.subTest(serviceObjects=value):
                self.refused(HEAD + '  serviceObjects: %s\n' % value, 'serviceObjects must be a list')

    def test_access_section_must_be_a_mapping(self):
        for value in ('true', 'false', '[]', '"x"'):
            with self.subTest(remoteAccess=value):
                self.refused(HEAD + '  remoteAccess: %s\n' % value, 'remoteAccess must be a mapping')

    def test_agent_section_must_be_a_list(self):
        self.refused('configurationBundle:\n  context: agent\n  remoteServices: true\n',
                     'remoteServices must be a list', role='agent')

    def test_null_section_is_an_omitted_section(self):
        for section in ('serviceObjects', 'networkObjects', 'remoteAccess'):
            with self.subTest(section=section):
                plan = bundle.prepare_v24_plan(self.plane, HEAD + '  %s: null\n' % section, role='server')
                self.assertTrue(plan.no_change, plan.changes)

    def test_port_must_be_an_integer_not_coerced(self):
        for port in ('443.9', '8443.8', 'true', 'false', '"443.9"', '[]', 'null', '0', '65536', '-1'):
            with self.subTest(port=port):
                self.refused(service(port), 'port')

    def test_integer_port_forms_are_still_accepted(self):
        for port, expected in (('8443', 8443), ('"8443"', 8443)):
            with self.subTest(port=port):
                plan = bundle.prepare_v24_plan(self.plane, service(port), role='server')
                change = [c for c in plan.changes if c['kind'] == 'service-object'][0]
                self.assertEqual(change['item']['port'], expected)

    def test_network_object_value_rejects_booleans(self):
        text = HEAD + '  networkObjects:\n  - {name: n, type: ip, value: true}\n'
        self.refused(text, 'value')

    def test_state_is_an_enum(self):
        for state in ('absnet', '"ABSENT "', '" absent"', 'true', '1', '""', '[absent]'):
            with self.subTest(state=state):
                self.refused(service(8443, state), 'state')

    def test_state_enum_applies_to_every_resource_kind(self):
        bodies = {
            'networkObjects': '  networkObjects:\n  - {name: n, type: ip, value: 10.0.0.1, state: absnet}\n',
            'networkGroups': '  networkGroups:\n  - {name: g, members: [a], state: absnet}\n',
            'serviceGroups': '  serviceGroups:\n  - {name: g, members: [a], state: absnet}\n',
            'permissionObjects': '  permissionObjects:\n  - {name: p, permissions: [read], state: absnet}\n',
            'permissionGroups': '  permissionGroups:\n  - {name: g, members: [a], state: absnet}\n',
            'remoteAccess section': '  remoteAccess:\n    state: absnet\n',
            'remoteAccess rule': ('  remoteAccess:\n    rules:\n    - {name: r, source: a, destination: b,'
                                  ' service: c, state: absnet}\n'),
        }
        for label, body in bodies.items():
            with self.subTest(kind=label):
                self.refused(HEAD + body, 'state')

    def test_remote_service_state_is_an_enum(self):
        with self.assertRaises(BundleError) as ctx:
            bundle._validate_remote_service_item(
                {'name': 'r', 'destination': 'd', 'service': 's', 'state': 'absnet'})
        self.assertIn('state', str(ctx.exception))

    def test_valid_states_are_accepted_case_insensitively(self):
        for state in ('present', 'PRESENT'):
            with self.subTest(state=state):
                bundle.prepare_v24_plan(self.plane, service(8443, state), role='server')
        plan = bundle.prepare_v24_plan(
            self.plane, HEAD + '  serviceObjects:\n  - {name: web, state: Absent}\n', role='server')
        self.assertTrue(plan.no_change, plan.changes)

    def test_non_string_keys_get_a_canonical_error(self):
        cases = {
            'item key': HEAD + '  serviceObjects:\n  - {name: web, type: tcp, port: 80, 1: x}\n',
            'section key': HEAD + '  1: []\n',
            'mixed section keys': HEAD + '  1: []\n  serviceObjects: []\n',
            'access section key': HEAD + '  remoteAccess:\n    1: x\n',
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                self.refused(text, 'field')

    def test_null_enforcement_never_changes_policy(self):
        v24.ensure_policy_mode(self.plane, 'remote', 'whitelist', oneshot=True)
        v24.set_policy_enforcement(self.plane, 'remote', False, confirm=True)
        before = self.plane.current_revision()
        plan = bundle.prepare_v24_plan(
            self.plane, HEAD + '  remoteAccess:\n    enforcement: null\n', role='server')
        self.assertTrue(plan.no_change, plan.changes)
        self.assertEqual(bundle.apply_v24_plan(self.plane, plan)['status'], 'NO_CHANGE')
        self.assertEqual(self.plane.current_revision(), before)
        self.assertEqual(str(v24.get_access_policy(self.plane, 'remote')['enforcement']).lower(),
                         'disabled')

    def test_oversized_input_is_refused_before_parsing(self):
        text = HEAD + '  serviceObjects: []\n# ' + 'x' * (MAX_BUNDLE_BYTES + 1) + '\n'
        message = self.refused(text, 'too large')
        self.assertIn(str(MAX_BUNDLE_BYTES), message)

    def test_oversized_stdin_stops_reading(self):
        import io
        with patch('sys.stdin', io.StringIO('x' * (MAX_BUNDLE_BYTES + 10) + '\n:end\n')), \
                patch('sys.stdout', io.StringIO()):
            with self.assertRaises(BundleError) as ctx:
                bundle.read_bundle_stdin_with_end()
        self.assertIn('too large', str(ctx.exception))

    def test_oversized_file_is_refused(self):
        from drlink_configuration_bundle import read_bundle_from_path_or_stdin
        path = Path(self.tmp.name) / 'big.yaml'
        path.write_text('#' * (MAX_BUNDLE_BYTES + 1), encoding='utf-8')
        with self.assertRaises(BundleError) as ctx:
            read_bundle_from_path_or_stdin(str(path))
        self.assertIn('too large', str(ctx.exception))

    def test_deeply_nested_input_gets_a_canonical_error(self):
        text = HEAD + '  serviceObjects: ' + '[' * 20000 + ']' * 20000 + '\n'
        self.refused(text, 'nested')


if __name__ == '__main__':
    unittest.main(verbosity=1)
