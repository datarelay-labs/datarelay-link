#!/usr/bin/env python3
"""Root-facing CLI imports must not leave bytecode in writable payloads."""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PYTHON_ENTRYPOINTS = (
    "frp-backup", "frp-clients", "frp-restore", "frp-create-client",
    "frp-client-info", "frp-client-set", "frp-enroll-bulk",
    "frp-enrollment-purge", "frp-enrollment-revoke", "frp-enrollments",
    "frp-group-set", "frp-groups", "frp-release-client",
    "frp-release-service", "frp-revoke-client", "frp-server-set",
    "frp-services", "frp-set-client-installer-url", "frp-support-bundle",
)


class RootEntrypointBytecodeTest(unittest.TestCase):
    @staticmethod
    def assert_suppression_before_product_import(tree, filename):
        assignments = [node.lineno for node in ast.walk(tree)
                       if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Attribute)
                               and isinstance(target.value, ast.Name)
                               and target.value.id == "sys"
                               and target.attr == "dont_write_bytecode"
                               for target in node.targets)
                       and isinstance(node.value, ast.Constant) and node.value.value is True]
        imports = [node.lineno for node in ast.walk(tree)
                   if isinstance(node, (ast.Import, ast.ImportFrom))
                   and any((alias.name if isinstance(node, ast.Import) else node.module or "")
                           .startswith(("frp_", "drlink_", "lib.")) for alias in
                           (node.names if isinstance(node, ast.Import) else [None]))]
        loader_calls = [node.lineno for node in ast.walk(tree)
                        if isinstance(node, ast.Call)
                        and ((isinstance(node.func, ast.Attribute)
                              and node.func.attr in ("spec_from_file_location", "exec_module",
                                                     "SourceFileLoader"))
                             or (isinstance(node.func, ast.Name)
                                 and node.func.id == "SourceFileLoader"))]
        imports.extend(loader_calls)
        if imports:
            if not assignments or min(assignments) >= min(imports):
                raise AssertionError(filename + " imports product lib before bytecode suppression")

    def test_every_tools_frp_python_entrypoint_has_early_suppression(self):
        discovered = set()
        for path in (ROOT / "tools").glob("frp-*"):
            if path.read_text(errors="replace").splitlines()[0:1] != ["#!/usr/bin/env python3"]:
                continue
            discovered.add(path.name)
            tree = ast.parse(path.read_text(), filename=str(path))
            assignments = [node for node in ast.walk(tree)
                           if isinstance(node, ast.Assign)
                           and any(isinstance(target, ast.Attribute)
                                   and isinstance(target.value, ast.Name)
                                   and target.value.id == "sys"
                                   and target.attr == "dont_write_bytecode"
                                   for target in node.targets)
                           and isinstance(node.value, ast.Constant) and node.value.value is True]
            self.assertTrue(assignments, path.name + " lacks sys.dont_write_bytecode = True")
            first_call = min((node.lineno for node in tree.body
                              if isinstance(node, (ast.Assign, ast.Expr))
                              for child in ast.walk(node)
                              if isinstance(child, ast.Call)), default=10**9)
            self.assertLess(min(node.lineno for node in assignments), first_call,
                            path.name + " must suppress bytecode before module-level calls")
            self.assert_suppression_before_product_import(tree, path.name)
        self.assertTrue(set(PYTHON_ENTRYPOINTS) <= discovered,
                        "expected entrypoints not discovered: " + repr(set(PYTHON_ENTRYPOINTS) - discovered))
        late_import = ast.parse("import frp_client_registry\nimport sys\nsys.dont_write_bytecode = True\n")
        with self.assertRaisesRegex(AssertionError, "before bytecode suppression"):
            self.assert_suppression_before_product_import(late_import, "negative-control")
        late_dotted_loader = ast.parse(
            "import importlib.machinery\nimport sys\n"
            "loader = importlib.machinery.SourceFileLoader('x', 'x.py')\n"
            "sys.dont_write_bytecode = True\n")
        with self.assertRaisesRegex(AssertionError, "before bytecode suppression"):
            self.assert_suppression_before_product_import(late_dotted_loader,
                                                          "dotted-loader-negative-control")
        late_spec_loader = ast.parse(
            "import importlib.util\nimport sys\n"
            "spec = importlib.util.spec_from_file_location('x', 'x.py')\n"
            "sys.dont_write_bytecode = True\n")
        with self.assertRaisesRegex(AssertionError, "before bytecode suppression"):
            self.assert_suppression_before_product_import(late_spec_loader,
                                                          "spec-loader-negative-control")
        for name in ("tools/frp-server-status", "tools/frp-upstream"):
            source = (ROOT / name).read_text()
            self.assertIn("export PYTHONDONTWRITEBYTECODE=1", source, name)
            self.assertLess(source.index("export PYTHONDONTWRITEBYTECODE=1"), source.index("python3"),
                            name + " must suppress bytecode before Python children")

    def test_cli_import_paths_create_no_lib_bytecode(self):
        with tempfile.TemporaryDirectory(prefix="drlink-bytecode-") as temp:
            root = Path(temp)
            tools = root / "tools"
            tools.mkdir()
            lib = root / "lib"
            shutil.copytree(ROOT / "lib", lib, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            for path in [lib, *lib.rglob("*")]:
                path.chmod((path.stat().st_mode & 0o777) | (0o700 if path.is_dir() else 0o600))
            for name in PYTHON_ENTRYPOINTS:
                shutil.copy2(ROOT / "tools" / name, tools / name)

            deploy = root / "deploy"
            (deploy / "etc/drlink").mkdir(parents=True)
            (deploy / "etc/drlink/version").write_text(
                "PROJECT_VERSION=2.4.0\nRELEASE_CHANNEL=development\n"
                "SOURCE_REF=0123456789abcdef0123456789abcdef01234567\n"
                "SOURCE_HEAD=0123456789abcdef0123456789abcdef01234567\n")
            bin_dir = root / "bin"
            bin_dir.mkdir()
            curl = bin_dir / "curl"
            curl.write_text("#!/bin/sh\nexit 7\n")
            curl.chmod(0o700)
            env = dict(os.environ)
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            env.pop("PYTHONPYCACHEPREFIX", None)
            env.update({"HOME": str(root / "home"),
                        "FRP_DEPLOY_TEST_ROOT": str(deploy),
                        "FRP_SOURCE_ROOT": str(root),
                        "FRP_UPDATE_HOOK_SKIP_SYSTEMD": "1",
                        "PATH": str(bin_dir) + os.pathsep + env.get("PATH", "/usr/bin:/bin")})
            (root / "home").mkdir()

            no_args = {"frp-client-info", "frp-services"}
            for name in PYTHON_ENTRYPOINTS:
                args = [] if name in no_args else ["--help"]
                with self.subTest(entrypoint=name):
                    proc = subprocess.run([sys.executable, str(tools / name), *args],
                                          cwd=root, env=env, capture_output=True,
                                          text=True, timeout=15)
                    self.assertIn(proc.returncode, (0, 1, 2),
                                  name + ": " + proc.stdout + proc.stderr)
                    bytecode = list(lib.rglob("*.pyc"))
                    self.assertEqual(bytecode, [], name + " wrote bytecode: " + repr(bytecode))

            # Prove the behavioral guard detects the original failure mode.
            unprotected = tools / "frp-backup-unprotected"
            original = (tools / "frp-backup").read_text()
            self.assertIn("sys.dont_write_bytecode = True", original)
            unprotected.write_text(original.replace("sys.dont_write_bytecode = True",
                                                   "sys.dont_write_bytecode = False", 1))
            regression = subprocess.run([sys.executable, str(unprotected), "--help"],
                                        cwd=root, env=env, capture_output=True,
                                        text=True, timeout=15)
            self.assertEqual(regression.returncode, 0, regression.stdout + regression.stderr)
            self.assertTrue(list(lib.rglob("*.pyc")),
                            "unprotected control did not reproduce local bytecode writes")

            # Exercise the multi-call shell entrypoint with a writable copy of
            # the same lib payload and a stub curl; no host service is used.
            shell_tree = root / "shell-tree"
            (shell_tree / "tools").mkdir(parents=True)
            shutil.copy2(ROOT / "tools/frp-server-status", shell_tree / "tools/frp-server-status")
            shutil.copy2(ROOT / "tools/frp-upstream", shell_tree / "tools/frp-upstream")
            shutil.copytree(ROOT / "lib", shell_tree / "lib",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            for path in [shell_tree / "lib", *(shell_tree / "lib").rglob("*")]:
                path.chmod((path.stat().st_mode & 0o777) | (0o700 if path.is_dir() else 0o600))
            probe_bin = shell_tree / "probe-bin"
            probe_bin.mkdir()
            python_probe = probe_bin / "python3"
            # The probe forwards the entrypoint's own python3 arguments and
            # heredoc unchanged, so the real Python steps run against the
            # writable lib copy; it only pins the interpreter under test.
            python_probe.write_text("#!/bin/sh\nexec " + sys.executable + ' "$@"\n')
            python_probe.chmod(0o700)
            shell_env = dict(env, PYTHONPATH=str(shell_tree / "lib"),
                             PATH=str(probe_bin) + os.pathsep + env["PATH"])
            env["FRP_DEPLOY_TEST_ROOT"] = str(deploy)
            status = subprocess.run(["bash", str(shell_tree / "tools/frp-server-status")],
                                    cwd=root, env=shell_env, capture_output=True, text=True, timeout=15)
            self.assertIn(status.returncode, (0, 1), status.stdout + status.stderr)
            upstream = subprocess.run(["bash", str(shell_tree / "tools/frp-upstream")],
                                       cwd=root, env=shell_env, capture_output=True, text=True, timeout=15)
            self.assertIn(upstream.returncode, (0, 1), upstream.stdout + upstream.stderr)
            bytecode = list((shell_tree / "lib").rglob("*.pyc"))
            self.assertEqual(bytecode, [], "shell entrypoints wrote bytecode: " + repr(bytecode))

            # Only frp-server-status imports product modules from lib (its
            # version-identity step). frp-upstream's only Python step parses
            # JSON with the standard library, so removing its export cannot
            # write lib bytecode and there is no failure mode to reproduce;
            # its export stays covered by the static check below.
            upstream_text = (shell_tree / "tools" / "frp-upstream").read_text()
            self.assertIn("export PYTHONDONTWRITEBYTECODE=1", upstream_text)
            for name, command in (("frp-server-status", ["bash", "{script}"]),):
                script = shell_tree / "tools" / (name + "-unprotected")
                original = (shell_tree / "tools" / name).read_text()
                self.assertIn("export PYTHONDONTWRITEBYTECODE=1", original)
                script.write_text(original.replace("export PYTHONDONTWRITEBYTECODE=1\n", "", 1))
                proc = subprocess.run([part.format(script=str(script)) for part in command],
                                      cwd=root, env=shell_env, capture_output=True, text=True, timeout=15)
                self.assertIn(proc.returncode, (0, 1), proc.stdout + proc.stderr)
                self.assertTrue(list((shell_tree / "lib").rglob("*.pyc")),
                                name + " negative control did not reproduce bytecode writes")
                for pyc in (shell_tree / "lib").rglob("*.pyc"):
                    pyc.unlink()


if __name__ == "__main__":
    unittest.main()
