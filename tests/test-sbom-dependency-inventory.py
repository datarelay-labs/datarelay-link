#!/usr/bin/env python3
"""IA-33/AUD-19: the generated SBOM inventories every shipped, runtime
OS-provided and build-time component the repository itself declares.

Before this change the only DEPENDS_ON edge was the pinned FRP release: both
native Rust libraries' locked crates (libc) and the OS-provided commands and
Python modules the installers require were absent, while the SBOM integrity
tests still passed because they only checked artifact/source binding.

Expectations are derived here with independent, deliberately simple parsing of
the repository's own declarations (Cargo.lock, lib/frp-common.sh,
scripts/build-native-runtime-assets.sh). No third-party advisory data is used.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('generate_sbom', ROOT / 'scripts' / 'generate-sbom.py')
GEN = importlib.util.module_from_spec(_spec)
sys.modules['generate_sbom'] = GEN
_spec.loader.exec_module(GEN)

COMMIT = '0' * 40


def lock_packages(lock):
    """Independent (name, version, checksum-or-None) reader for Cargo.lock."""
    text = Path(lock).read_text(encoding='utf-8')
    out = []
    for block in text.split('[[package]]')[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M).group(1)
        version = re.search(r'^version = "([^"]+)"', block, re.M).group(1)
        checksum = re.search(r'^checksum = "([0-9a-f]{64})"', block, re.M)
        out.append((name, version, checksum.group(1) if checksum else None))
    return out


def by_name(doc):
    return {p['name']: p for p in doc['packages']}


class SbomDependencyInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = GEN.build_sbom(ROOT, source_commit=COMMIT)
        cls.pkgs = by_name(cls.doc)
        cargo = [p for p in cls.doc['packages'] if p['SPDXID'].startswith('SPDXRef-Package-Cargo-')]
        cls.cargo = {(p['name'], p['versionInfo']): p for p in cargo}
        if len(cls.cargo) != len(cargo):
            raise AssertionError("duplicate Cargo package identity")
        cls.rels = {(r['spdxElementId'], r['relationshipType'], r['relatedSpdxElement'])
                    for r in cls.doc['relationships']}

    def test_every_locked_native_crate_is_inventoried_with_its_checksum(self):
        locks = sorted((ROOT / 'native').glob('*/Cargo.lock'))
        self.assertTrue(locks)
        for lock in locks:
            for name, version, checksum in lock_packages(lock):
                with self.subTest(lock=lock.parent.name, crate=name):
                    key = (name, version)
                    self.assertIn(key, self.cargo)
                    pkg = self.cargo[key]
                    if checksum:
                        self.assertEqual(
                            [c['checksumValue'] for c in pkg['checksums']], [checksum])
                        self.assertIn(
                            'pkg:cargo/%s@%s' % (name, version),
                            [r['referenceLocator'] for r in pkg['externalRefs']])
                    self.assertTrue(pkg['comment'].startswith('scope=shipped'))

    def test_native_dependency_edges_come_from_the_lock_graph(self):
        locks = sorted((ROOT / 'native').glob('*/Cargo.lock'))
        self.assertTrue(locks)
        root_count = 0
        edge_count = 0
        for lock in locks:
            keys = {(name, version) for name, version, _ in lock_packages(lock)}
            for block in lock.read_text(encoding='utf-8').split('[[package]]')[1:]:
                name = re.search(r'^name = "([^"]+)"', block, re.M).group(1)
                version = re.search(r'^version = "([^"]+)"', block, re.M).group(1)
                key = (name, version)
                self.assertIn(key, self.cargo)
                source = self.cargo[key]['SPDXID']
                if not re.search(r'^source = ', block, re.M):
                    root_count += 1
                    self.assertIn(('SPDXRef-Package-DataRelayLink', 'CONTAINS', source), self.rels)
                deps = re.search(r'^dependencies = \[(.*?)^\]', block, re.M | re.S)
                for dep in re.findall(r'"([^"]+)"', deps.group(1)) if deps else ():
                    parts = dep.split()
                    candidates = {k for k in keys if k[0] == parts[0]
                                  and (len(parts) == 1 or k[1] == parts[1])}
                    self.assertEqual(len(candidates), 1, (lock, dep))
                    target = candidates.pop()
                    self.assertIn(target, self.cargo)
                    self.assertIn((source, 'DEPENDS_ON', self.cargo[target]['SPDXID']), self.rels)
                    edge_count += 1
        self.assertGreaterEqual(root_count, len(locks))
        self.assertGreater(edge_count, 0)

    def test_runtime_os_requirements_are_inventoried_from_the_installer(self):
        text = (ROOT / 'lib' / 'frp-common.sh').read_text(encoding='utf-8')
        major = re.search(r'^FRP_PYTHON_MIN_MAJOR=(\d+)', text, re.M).group(1)
        minor = re.search(r'^FRP_PYTHON_MIN_MINOR=(\d+)', text, re.M).group(1)
        for cmd in ('curl', 'openssl', 'python3', 'tar', 'sha256sum', 'timeout',
                    'hostname', 'install', 'flock', 'ss'):
            with self.subTest(command=cmd):
                self.assertIn(cmd, self.pkgs)
                self.assertTrue(self.pkgs[cmd]['comment'].startswith('scope=runtime-os-provided'))
                self.assertIn((self.pkgs[cmd]['SPDXID'], 'RUNTIME_DEPENDENCY_OF',
                               'SPDXRef-Package-DataRelayLink'), self.rels)
        self.assertIn('>=%s.%s' % (major, minor), self.pkgs['python3']['comment'])
        self.assertIn('role=server', self.pkgs['ss']['comment'])
        for module in ('yaml', 'acme', 'josepy', 'cryptography'):
            with self.subTest(python_module=module):
                self.assertIn('python module %s' % module, self.pkgs)
                self.assertTrue(self.pkgs['python module %s' % module]['comment']
                                .startswith('scope=runtime-os-provided'))
        self.assertIn('role=server', self.pkgs['python module acme']['comment'])

    def test_pinned_build_toolchain_is_a_build_scoped_dependency(self):
        script = (ROOT / 'scripts' / 'build-native-runtime-assets.sh').read_text(encoding='utf-8')
        pin = re.search(r'rustc \+(\d+\.\d+\.\d+)', script).group(1)
        rustc = self.pkgs['rustc']
        self.assertEqual(rustc['versionInfo'], pin)
        self.assertTrue(rustc['comment'].startswith('scope=build'))
        self.assertIn((rustc['SPDXID'], 'BUILD_DEPENDENCY_OF', 'SPDXRef-Package-DataRelayLink'),
                      self.rels)

    def test_frp_release_pin_is_still_inventoried(self):
        self.assertIn('frp', self.pkgs)
        self.assertIn(('SPDXRef-Package-DataRelayLink', 'DEPENDS_ON',
                       self.pkgs['frp']['SPDXID']), self.rels)


class InventoryFollowsDeclarations(unittest.TestCase):
    """The inventory is derived, not hard-coded, and fails closed."""

    def _fixture(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / 'lib').mkdir()
        (root / 'scripts').mkdir()
        shutil.copy(ROOT / 'lib' / 'frp-common.sh', root / 'lib' / 'frp-common.sh')
        shutil.copy(ROOT / 'scripts' / 'build-native-runtime-assets.sh',
                    root / 'scripts' / 'build-native-runtime-assets.sh')
        (root / 'native' / 'demo').mkdir(parents=True)
        (root / 'native' / 'demo' / 'Cargo.lock').write_text(
            'version = 3\n\n[[package]]\nname = "demo-native"\nversion = "9.9.9"\n'
            'dependencies = [\n "serde",\n]\n\n[[package]]\nname = "serde"\nversion = "1.0.1"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            'checksum = "%s"\n' % ('ab' * 32), encoding='utf-8')
        return root

    def test_new_locked_crate_appears_without_generator_changes(self):
        root = self._fixture()
        packages, relationships = GEN.dependency_inventory(root)
        names = {p['name']: p for p in packages}
        self.assertEqual(names['serde']['versionInfo'], '1.0.1')
        self.assertEqual(names['serde']['checksums'][0]['checksumValue'], 'ab' * 32)
        self.assertIn({'spdxElementId': names['demo-native']['SPDXID'],
                       'relationshipType': 'DEPENDS_ON',
                       'relatedSpdxElement': names['serde']['SPDXID']}, relationships)

    def test_unparsable_declaration_fails_closed(self):
        root = self._fixture()
        (root / 'lib' / 'frp-common.sh').write_text('# required commands removed\n', encoding='utf-8')
        with self.assertRaises(GEN.SbomInventoryError):
            GEN.dependency_inventory(root)

    def test_verifier_reports_a_missing_dependency(self):
        doc = GEN.build_sbom(ROOT, source_commit=COMMIT)
        self.assertEqual(GEN.dependency_inventory_errors(doc, ROOT), [])
        doc['packages'] = [p for p in doc['packages'] if p['name'] != 'libc']
        errors = GEN.dependency_inventory_errors(doc, ROOT)
        self.assertTrue(any('libc' in e for e in errors), errors)


class VerifierGate(unittest.TestCase):
    """scripts/verify-sbom.sh rejects an SBOM that drops a declared dependency."""

    def _verify(self, sbom_path, head):
        env = dict(os.environ, SBOM_PATH=str(sbom_path), SBOM_EXPECTED_COMMIT=head)
        return subprocess.run(['bash', str(ROOT / 'scripts' / 'verify-sbom.sh')],
                              cwd=ROOT, env=env, capture_output=True, text=True)

    def test_gate_passes_complete_and_rejects_incomplete_inventory(self):
        head = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'],
                              capture_output=True, text=True, check=True).stdout.strip()
        with tempfile.TemporaryDirectory() as tmp:
            sbom = Path(tmp) / 'sbom.spdx.json'
            subprocess.run([sys.executable, str(ROOT / 'scripts' / 'generate-sbom.py'),
                            '--root', str(ROOT), '--source-commit', head,
                            '--output', str(sbom)],
                           check=True, capture_output=True, text=True)
            ok = self._verify(sbom, head)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn('SBOM_DECLARED_DEPENDENCIES=', ok.stdout)

            doc = json.loads(sbom.read_text(encoding='utf-8'))
            doc['packages'] = [p for p in doc['packages'] if p['name'] != 'libc']
            sbom.write_text(json.dumps(doc), encoding='utf-8')
            bad = self._verify(sbom, head)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn('libc', bad.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=1)
