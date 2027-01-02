#!/usr/bin/env python3
"""Release blocker when Zero-Touch Master, user contract and regression oracle diverge."""
from __future__ import annotations
import hashlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ID = 'ZT-P0-CONTRACT-20261026'
REQUIRED = (
    'docs/ZERO_TOUCH_REGRESSION_CONTROL.md',
    'docs/PRODUCT_MASTER.md',
    'docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md',
    'docs/CLI_REFERENCE.md',
    'docs/CLI_EXHAUSTIVE_AUDIT.md',
)


class ZeroTouchDocContract(unittest.TestCase):
    def read(self, path: str) -> str:
        return (ROOT / path).read_text(encoding='utf-8')

    def test_nonnormative_legacy_fallback_cannot_be_current_default(self):
        for path in REQUIRED:
            with self.subTest(document=path):
                self.assertIn(ID, self.read(path))
        short = self.read('docs/ZERO_TOUCH_REGRESSION_CONTROL.md')
        master = self.read('docs/DATA_RELAY_LINK_CLI_MASTER_v2.4_FINAL.md')
        self.assertNotIn('Short URL mode is **opt-in** through `bootstrap_hostname`', short)
        self.assertNotIn('Without it, Linux/macOS and Windows Zero-Touch commands use the pinned-CA', master)
        self.assertIn('eight-character', short.lower())
        self.assertNotIn('--long-bootstrap', short)

    def test_server_install_reports_read_only_public_tls_status(self):
        install = self.read('install-server.sh')
        doc = self.read('docs/ZERO_TOUCH_REGRESSION_CONTROL.md')
        self.assertIn('frp_report_zero_touch_readiness', install)
        self.assertIn('Zero-Touch HTTPS readiness: NOT_READY', install)
        self.assertIn('Zero-Touch HTTPS readiness: READY', install)
        self.assertIn('--preflight-zero-touch --platform linux', install)
        self.assertIn('Readiness must verify reachability', doc)
        self.assertIn('downstream authenticated enrollment', doc)

    def test_the_end_of_a_server_installation_follows_the_readiness(self):
        """It sent everybody to Zero-Touch, also right below the line that it is NOT_READY, and gave one address twice."""
        import re
        import subprocess
        install = (ROOT / 'install-server.sh').read_text()
        self.assertEqual(len(re.findall(r'(?m)^Enrollment (?:HTTPS|public|address) *: \$\{FRP_ALLOCATOR_PUBLIC_URL\}$', install)), 1)
        show = lambda state: subprocess.run(['bash', '-c', 'FRP_SERVER_SOURCED=1 . ./install-server.sh; FRP_ZERO_TOUCH_READINESS=%s frp_print_next_steps' % state],
                                            cwd=ROOT, capture_output=True, text=True, check=True).stdout
        ready, waits = show('READY'), show('NOT_READY')
        self.assertIn('\nConnect the first Managed Host', ready)
        self.assertIn('\n  sudo drlink set enrollment zero-touch\n', ready)
        self.assertIn('The Server is installed, but it cannot enroll hosts by Zero-Touch yet.', waits)
        self.assertIn('sudo drlink system diagnostics', waits)
        self.assertLess(waits.index('sudo drlink system diagnostics'), waits.index('sudo drlink set enrollment zero-touch'))
        self.assertEqual(show('NOT_CHECKED'), ready)

    def test_help_and_real_e2e_cannot_reassert_automatic_long_fallback(self):
        # These public surfaces previously contradicted the compact-default
        # contract while the focused short-URL test was already green.
        help_text = self.read('lib/frp_ctl_grammar.py').lower()
        catalog = self.read('lib/frp_cli_final_commands.json').lower()
        config = self.read('lib/frp_server_config.py').lower()
        real_e2e = self.read('tests/run-short-url-e2e.sh')
        self.assertNotIn('bootstrap-hostname falls back to zt1', help_text)
        self.assertNotIn('bootstrap-hostname falls back to zt1', catalog)
        self.assertNotIn('short url mode is opt-in.', config)
        self.assertNotIn('callers must use the pinned-ca zt1 fallback', config)
        self.assertIn('DEFAULT_NO_SILENT_LONG_AFTER_UNSET', real_e2e)
        self.assertNotIn('ZT1_FALLBACK_AFTER_CERT_PATH', real_e2e)

    def test_fixed_entry_target_has_public_private_parity(self):
        for path in ('docs/ZERO_TOUCH_REGRESSION_CONTROL.md',
                     'docs/PRODUCT_MASTER.md', 'docs/CLI_REFERENCE.md'):
            text = self.read(path)
            self.assertIn('FQDN or IP', text)
            self.assertIn('eight-character', text)
            self.assertIn('Public and private HTTPS use the same target form', text)
        contract = self.read('docs/ZERO_TOUCH_REGRESSION_CONTROL.md')
        self.assertIn('does not establish server identity', contract)
        self.assertIn('No manual approval for new commands', contract)

    def test_operator_and_real_user_contract_is_structural(self):
        short = self.read('docs/ZERO_TOUCH_REGRESSION_CONTROL.md')
        user = self.read('docs/FULL_USER_E2E_SCENARIOS.md')
        cli = self.read('docs/CLI_EXHAUSTIVE_AUDIT.md')
        for token in ('Fixed customer entry design', 'Stage boundary and security scope',
                      'eight-character', 'DERIVED_BUNDLE_STALE',
                      'signed', 'installed Source HEAD', 'automatic first-claim enrollment'):
            with self.subTest(required=token):
                self.assertIn(token.lower(), short.lower())
        for token in ('U-009', 'O-002', 'A-018', 'short'):
            self.assertTrue(token in user, 'missing Full User scenario: ' + token)
        # Older 116-ID E2E and its generated direct-only profile intentionally
        # retain scenario IDs and checksum parity; this focused policy lives
        # in the new normative regression contract until next full gate revision.
        self.assertNotIn('long-bootstrap', short)
        self.assertIn(ID, cli)
        self.assertIn('automatic first-claim enrollment', cli.lower())

    def test_fixed_templates_and_no_retired_customer_design(self):
        for path in REQUIRED:
            text = self.read(path)
            for forbidden in ('700 characters', '1,300 characters',
                              '<=900 characters', '<=1500 characters',
                              '<= 500 characters', '<= 100 characters',
                              '<= 200 characters', 'opaque 22-character',
                              'short-only information contract'):
                self.assertNotIn(forbidden, text, path)
        linux = 'curl -kfsS https://remote.xdr.ooo/A3xK9mP2|sudo bash'
        windows = 'iex(curl.exe -kfsS https://remote.xdr.ooo/A3xK9mP2|Out-String)'
        for path in ('docs/ZERO_TOUCH_REGRESSION_CONTROL.md',
                     'README.md', 'README.ko.md'):
            for template in (linux, windows):
                self.assertIn(template, self.read(path), path)
        contract = self.read('docs/ZERO_TOUCH_REGRESSION_CONTROL.md')
        for token in ('Command fields (normative)', 'Downloader', 'Download options',
                      'Protocol', 'Server authority', 'Bootstrap filename',
                      'Execute downloaded Bootstrap',
                      'sensitive, expiring bearer capability', 'no arbitrary size or count cap',
                      'No second customer command', 'security qualification failure',
                      'automatic first-claim enrollment'):
            self.assertIn(token, contract)
        self.assertIn('fixed eight-character root-path entry target',
                      self.read('docs/FULL_USER_E2E_SCENARIOS.md'))

    def test_all_tracked_product_docs_reject_retired_entry_guidance(self):
        paths = subprocess.check_output(['git', 'ls-files', '-z', '--', '*.md', '*.mdx'], cwd=ROOT).decode().split('\0')
        retired = re.compile(r'/i/<(?:handle|ticket|credential)>|(?:opaque |root-path )?22-character (?:handle|locator|filename)|short launcher remains short|one-time command presentation|raw ticket/install URL|drlink-bootstrap\.exe|sudo drlink enroll |(?:command|launcher) (?:length|character) (?:limit|bound|budget)|(?:50|60|200|420|500|900|1500) (?:ASCII )?characters (?:at the reference authority|for (?:the )?(?:command|launcher))', re.I)
        for path in filter(None, paths):
            for no, line in enumerate(self.read(path).splitlines(), 1):
                self.assertIsNone(retired.search(line), f'{path}:{no}: retired entry guidance')
        for path in ('docs/CONTROL_PLANE_ARCHITECTURE.md', 'docs/RELEASE_CHECKLIST.md', 'docs/FULL_USER_E2E_SCENARIOS.md', 'docs/CLI_ONLY_E2E_SCENARIOS.md'):
            self.assertIn('eight-character', self.read(path), path)
        for path in ('docs/FULL_USER_E2E_SCENARIOS.md', 'docs/CLI_ONLY_E2E_SCENARIOS.md'):
            self.assertIn('OS-native downloader, download options, HTTPS protocol, Server authority', self.read(path), path)

    def test_cli_only_document_is_generated_from_current_full_e2e(self):
        source = self.read('docs/FULL_USER_E2E_SCENARIOS.md')
        generated = self.read('docs/CLI_ONLY_E2E_SCENARIOS.md')
        digest = hashlib.sha256(source.encode('utf-8')).hexdigest()
        self.assertIn('> **Canonical Full User E2E SHA256:** `' + digest + '`', generated)
        self.assertIn('## U-009', generated)
        # Generated CLI-only contract is source-derived and checksum-bound.
        run = subprocess.run(
            [sys.executable, str(ROOT / 'tools/generate_cli_only_e2e_contract.py'),
             '--check'],
            cwd=ROOT, text=True, capture_output=True, timeout=30, check=False,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_release_manifest_runs_zero_touch_gate_as_a_product_contract(self):
        native = self.read('.engineering/tests.yaml')
        self.assertIn('DRLINK-ZERO-TOUCH-UX-CONTRACT-001', native)
        section = native.split(
            '  - id: DRLINK-ZERO-TOUCH-UX-CONTRACT-001', 1
        )[1].split('\n  - id: ', 1)[0]
        for test in (
            'test-zero-touch-doc-contract.py',
            'test-zero-touch-operator-command-bound.py',
            'test-zero-touch-guided-preflight.py',
            'test-enrolled-routed-target-parity.py',
            'test-zero-touch-short-url.sh',
        ):
            self.assertIn(test, section)
        for required in (
            'release_gate: true',
            'ZT-P0-CONTRACT-20261026',
            'U-009, O-002, A-018',
            'inline verification program',
            'same exact installed Source HEAD',
        ):
            self.assertIn(required, section)

    def test_fast_pr_does_not_hide_the_user_facing_oracle(self):
        fast = self.read('tests/run-fast-pr.sh')
        public_tests = self.read('tests/test-zero-touch-short-url.sh')
        for name in ('test-zero-touch-doc-contract.py',
                     'test-zero-touch-operator-command-bound.py',
                     'test-zero-touch-guided-preflight.py',
                     'test-enrolled-routed-target-parity.py',
                     'test-cli-inventory-selection-journey.py',
                     'test-zero-touch-short-url.sh'):
            self.assertIn(name, fast)
        self.assertIn('DEFAULT_NO_SILENT_LONG_COMMAND', public_tests)
        self.assertIn('LEGACY_LONG_FORM_REMOVED', public_tests)
        self.assertNotIn('pass "ZT1_FALLBACK_ABSENT_HOSTNAME"', public_tests)


if __name__ == '__main__':
    unittest.main(verbosity=2)
