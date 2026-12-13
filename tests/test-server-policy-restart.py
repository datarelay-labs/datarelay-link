#!/usr/bin/env python3
"""A Server upgrade must restart every service that has loaded a changed policy module.

The access plugin and both egress gateways are long-running Python processes
that import the policy modules once. Regression found on a real Server: a
re-install that changed only drlink_control_plane.py left drlink-egress running
the previous code, so a corrected grant-expiry rule was not enforced until the
next unrelated restart. The restart lists are shell, so this checks the actual
scripts instead of a copy of their logic.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPGRADE = (ROOT / "lib/frp-server-upgrade.sh").read_text(encoding="utf-8")
INSTALL = (ROOT / "install-server.sh").read_text(encoding="utf-8")
EGRESS_TEST = (ROOT / "tests/test-egress-runtime-no-list-permission.py").read_text(encoding="utf-8")


def policy_modules() -> list[str]:
    match = re.search(r"FRP_POLICY_RUNTIME_MODULES=\(\n(.*?)\n\)", UPGRADE, re.S)
    assert match, "FRP_POLICY_RUNTIME_MODULES is not defined"
    return match.group(1).split()


class PolicyModuleRestart(unittest.TestCase):
    def test_every_policy_module_the_egress_gateway_imports_is_tracked(self):
        files = re.search(r"FILES = \((.*?)\n\)", EGRESS_TEST, re.S).group(1)
        imported = set(re.findall(r'"([a-z0-9_]+\.py)"', files))
        # Gateway and runtime files have their own restart rules.
        policy = imported - {"frp_egress_runtime.py", "frp_egress_control.py"}
        self.assertTrue(policy)
        self.assertLessEqual(policy, set(policy_modules()),
                             "an imported policy module would not trigger a restart")

    def test_the_upgrade_restarts_access_and_both_egress_gateways(self):
        loop = re.search(
            r'for rel in "\$\{FRP_POLICY_RUNTIME_MODULES\[@\]\}"; do\n(.*?)\n  done', UPGRADE, re.S)
        self.assertIsNotNone(loop)
        body = loop.group(1)
        for flag in ("restart_access=1", "restart_egress=1", "restart_tcp_egress=1"):
            self.assertIn(flag, body)

    def test_the_installer_restarts_the_same_services_for_the_same_modules(self):
        self.assertIn('hash_policy_modules_before+=("$(frp_file_sha256 "${lib_dir}/${policy_module_rel}")")',
                      INSTALL)
        loop = re.search(
            r'for policy_module_rel in "\$\{FRP_POLICY_RUNTIME_MODULES\[@\]\}"; do\n      if .*?\n(.*?)\n      fi',
            INSTALL, re.S)
        self.assertIsNotNone(loop)
        for flag in ("need_access_restart=1", "need_egress_restart=1", "need_tcp_egress_restart=1"):
            self.assertIn(flag, loop.group(1))

    def test_the_policy_module_list_is_not_defined_twice(self):
        self.assertEqual(INSTALL.count("FRP_POLICY_RUNTIME_MODULES=("), 0)
        self.assertEqual(UPGRADE.count("FRP_POLICY_RUNTIME_MODULES=("), 1)


if __name__ == "__main__":
    unittest.main()
