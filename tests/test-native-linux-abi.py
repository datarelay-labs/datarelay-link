#!/usr/bin/env python3
"""Exercise the read-only Linux ELF ABI auditor without executing artifacts."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "native_linux_abi", ROOT / "scripts/check-native-linux-abi.py")
ABI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ABI)

HEADER = """ELF Header:
  Class: ELF64
  Machine: Advanced Micro Devices X86-64
Version symbols section '.gnu.version' contains 1 entries:
  000: (GLIBC_9.99)
Version definition section '.gnu.version_d' contains 1 entries:
  000: Name: GLIBC_9.99
Version needs section '.gnu.version_r' contains 1 entries:
  000: Version: 1 File: libc.so.6 Cnt: 2
  010: Name: GLIBC_2.9 Flags: none Version: 2
  020: Name: GLIBC_2.28 Flags: none Version: 3
"""


class LinuxAbiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "drlink-egress-worker"
        self.path.write_bytes(b"test-only ELF fixture")
        self.target = "x86_64-unknown-linux-gnu"

    def inspect(self, output, limit="2.28"):
        with mock.patch.object(ABI.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, output, "")):
            return ABI.inspect_elf(self.path, self.target, limit)

    def test_import_versions_not_definitions_and_numeric_order(self):
        result = self.inspect(HEADER)
        self.assertEqual(result["max_required_glibc"], "2.28")
        self.assertEqual(result["status"], "ABI_BASELINE_PASS")
        self.assertEqual(result["above_baseline"], [])

    def test_excessive_and_unknown_imports_fail(self):
        output = HEADER + "  030: Name: GLIBC_2.34 Flags: none Version: 4\n"
        result = self.inspect(output)
        self.assertEqual(result["above_baseline"], ["2.34"])
        self.assertEqual(result["status"], "INCOMPATIBLE")
        result = self.inspect(HEADER + "  030: Name: GLIBC_PRIVATE Flags: none Version: 4\n")
        self.assertEqual(result["unclassified_glibc_imports"], ["GLIBC_PRIVATE"])
        self.assertEqual(result["status"], "INCOMPATIBLE")

    def test_missing_import_data_and_wrong_machine_are_errors(self):
        for output in (HEADER.replace("Version needs section", "no import section"),
                       HEADER.replace(ABI.TARGETS[self.target], "AArch64"),
                       HEADER.replace("ELF64", "ELF32")):
            with self.subTest(output=output), self.assertRaises(ValueError):
                self.inspect(output)

    def test_symlink_is_rejected_before_readelf(self):
        other = self.path.with_name("real-file")
        self.path.rename(other)
        self.path.symlink_to(other)
        with mock.patch.object(ABI.subprocess, "run") as readelf:
            with self.assertRaises(ValueError):
                ABI.inspect_elf(self.path, self.target, "2.28")
            readelf.assert_not_called()

    def test_explicit_native_fixture_library_cannot_silently_skip(self):
        for name, variable in (
            ("test-egress-rust-relay.py", "DRLINK_EGRESS_NATIVE_LIBRARY"),
            ("test-mcp-rust-runtime.py", "DRLINK_MCP_NATIVE_LIBRARY"),
        ):
            with self.subTest(test=name):
                env = dict(os.environ, **{variable: str(self.path.with_name("missing.so"))})
                proc = subprocess.run([sys.executable, "-B", str(ROOT / "tests" / name)],
                                      env=env, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("explicit native", proc.stderr)
                self.assertIn("test library does not exist", proc.stderr)

    def test_linux_linker_build_dependency_is_in_sbom(self):
        spec = importlib.util.spec_from_file_location(
            "linux_build_sbom", ROOT / "scripts/generate-sbom.py")
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        policy = json.loads((ROOT / "scripts/native-linux-build-policy.json").read_text())
        packages, edges = generator.dependency_inventory(ROOT)
        zig = next(p for p in packages if p["name"] == "zig")
        self.assertEqual(zig["versionInfo"], policy["zig"])
        self.assertTrue(zig["comment"].startswith("scope=build"))
        self.assertIn({"spdxElementId": zig["SPDXID"],
                       "relationshipType": "BUILD_DEPENDENCY_OF",
                       "relatedSpdxElement": "SPDXRef-Package-DataRelayLink"}, edges)

    def test_cli_status_codes_and_exact_inventory(self):
        for status, expected in (("ABI_BASELINE_PASS", 0), ("INCOMPATIBLE", 1)):
            row = {"status": status}
            with mock.patch.object(ABI, "inspect_elf", return_value=row) as check, \
                    mock.patch.object(sys, "argv", ["check-native-linux-abi.py", "--json"]), \
                    mock.patch("builtins.print") as emit:
                self.assertEqual(ABI.main(), expected)
                report = json.loads(emit.call_args.args[0])
                self.assertEqual(len(report["assets"]), 10)
                self.assertEqual(check.call_count, 10)
        with mock.patch.object(ABI, "inspect_elf", side_effect=ValueError("bad ELF")), \
                mock.patch.object(sys, "argv", ["check-native-linux-abi.py"]), \
                mock.patch("builtins.print"):
            self.assertEqual(ABI.main(), 2)


if __name__ == "__main__":
    unittest.main()
