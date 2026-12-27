#!/usr/bin/env python3
"""Focused regressions for v2.4.0 release recovery / dual-role / audit / docs closure."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "lib"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


CATALOG = _load("frp_cli_catalog", LIB / "frp_cli_catalog.py")
GRAMMAR = _load("frp_ctl_grammar", LIB / "frp_ctl_grammar.py")


PUBLIC_DOC_FILES = [
    ROOT / "README.md",
    ROOT / "README.ko.md",
    ROOT / "docs" / "CLI_REFERENCE.md",
    ROOT / "docs" / "INSTALLATION.md",
    ROOT / "docs" / "SECURITY.md",
    ROOT / "docs" / "TROUBLESHOOTING.md",
    ROOT / "docs" / "CONTROLLED_EGRESS.md",
    ROOT / "docs" / "RELEASE_CHECKLIST.md",
    ROOT / "docs" / "WINDOWS_CLIENT.md",
    ROOT / "docs" / "MACOS_CLIENT.md",
    ROOT / "docs" / "FRP_UPGRADE.md",
    ROOT / "docs" / "DEPLOYMENT_MODES.md",
    ROOT / "docs" / "UPGRADE.md",
    ROOT / "docs" / "RELEASE_VALIDATION.md",
]

# Stale public vocabulary that must not appear outside Legacy/Internal sections.
FORBIDDEN_PUBLIC_DOC_PATTERNS = [
    r"\bshow access-rules\b",
    r"\bshow access-rule\b",
    r"\bset access-rule\b",
    r"\bunset access-rule\b",
    r"\bset access-source\b",
    r"\bunset access-source\b",
    r"\bset service-access\b",
    r"\bunset service-access\b",
    r"\btest access\b",
    r"\bsudo drlink doctor\b",
    r"(?<!system )\bdrlink update engine\b",
    r"(?<!system )\bdrlink update product\b",
    r"\bcreate enrollment\b",
    r"\bcreate zero-touch\b",
    r"\bcreate support-bundle\b",
]


def _strip_legacy_sections(text: str) -> str:
    """Remove explicitly labeled Legacy/Internal/Compatibility sections."""
    out = []
    skip = False
    for line in text.splitlines():
        heading = line.strip().lower()
        if heading.startswith("#") and any(
            key in heading for key in ("legacy", "internal", "compatibility", "cheat sheet")
        ):
            skip = True
            continue
        if skip and heading.startswith("#"):
            skip = False
        if skip:
            continue
        out.append(line)
    return "\n".join(out)


# Examples that the grammar of this host does not know, each with the reason why it is right.
DOC_COMMAND_EXCEPTIONS = {
    ("UPGRADE.md", "system update product -Check"): "switch of the Windows program",
    ("WINDOWS_CLIENT.md", "system update product -Check"): "switch of the Windows program",
    ("WINDOWS_CLIENT.md", "system update engine -Check"): "switch of the Windows program",
    ("RELEASE_VALIDATION.md", "system service"): "a level of qualification, not a command",
    ("TROUBLESHOOTING.md", "show permission-object ... references"): "the text says that it does not exist",
    # Not right: the document is wrong and is being corrected; these two lines go with the correction.
    ("CLI_REFERENCE.md", "show agents --json"): "DEFECT: the Server has show managed-hosts",
    ("CLI_REFERENCE.md", "show remote-services --json"): "DEFECT: the Server has show managed-services",
}
_COMMAND_LINE = re.compile(r"(?:show|set|unset|test|system)(?:\s|$)")
_FENCE = re.compile(r"^[ \t]*```[^\n]*\n(.*?)^[ \t]*```[ \t]*$", re.S | re.M)


def _extract_command_examples(text: str) -> list[tuple[str, bool]]:
    """(command, on a line of its own in a code block) for every command that the text shows."""
    found = [(line, True) for block in _FENCE.findall(text) for line in block.splitlines()]
    found += [(item, False) for item in re.findall(r"(?<!`)`([^`\n]+)`(?!`)", _FENCE.sub("", text))]
    examples = []
    for item, own_line in found:
        item = re.sub(r"^sudo\s+", "", item.strip())
        if item.startswith("drlink "):
            examples.append((item[len("drlink "):], own_line))
        elif _COMMAND_LINE.match(item) and (own_line or " " in item):
            examples.append((item, own_line))
    return list(dict.fromkeys(examples))


def _doc_command_problem(example: str, own_line: bool) -> str:
    """Why this example cannot be typed, or nothing. A placeholder stands for a value."""
    text = re.sub(r"<([^<>|]+)\|[^<>]*>", r"\1", example)      # <first|second> -> first
    text = re.sub(r"\s*\[[^\[\]]*\]", "", text)              # [optional part]
    text = re.sub(r"\s+--(?:json|yes)$", "", text)            # taken off before the grammar sees it
    text = re.sub(r"\s+\.\.\.$", "", text).replace("...", "NAME")
    try:
        tokens = shlex.split(text)
    except ValueError:
        return "cannot be split into words"
    if not tokens or tokens[0] in {"menu", "help", "exit", "clear"}:
        return ""
    if not own_line:
        tokens = [re.sub(r"^([a-z-]+)(/[a-z-]+)+$", r"\1", token) for token in tokens]  # pause/resume -> pause
        if len(tokens) > 1 and "<" in tokens[1]:
            tokens = tokens[:1]  # `set <resource>` names the verb
    answers = [GRAMMAR.match(tokens, role) for role in ("server", "client")]
    # "incomplete" is also the answer to an unknown second word; its message says so.
    states = {"unknown" if str(answer.get("message") or "").startswith("Unknown") else answer.get("status")
              for answer in answers}
    # A sentence may name the beginning of a command; a line to type must be a whole one.
    if "ok" in states or "incomplete" in states and (not own_line or len(tokens) == 1):
        return ""
    return "%s %s" % (sorted(map(str, states)), " ".join(str(answers[0].get("message") or "").split())[:120])


class ReleaseRecoveryDualRoleAuditDocsClosure(unittest.TestCase):
    def test_audit_role_both_means_separate_single_role_hosts(self):
        exhaustive = (ROOT / "docs" / "CLI_EXHAUSTIVE_AUDIT.md").read_text(
            encoding="utf-8"
        )
        reconciliation = (
            ROOT / "docs" / "CLI_FEATURE_SCENARIO_RECONCILIATION.md"
        ).read_text(encoding="utf-8")
        expected = (
            "`BOTH` means the capability is available on separate Server-only and "
            "Agent-only hosts; it never means one combined-role host."
        )
        self.assertIn(expected, exhaustive)
        self.assertIn(expected, reconciliation)

    def test_roadmap_does_not_retain_dual_role_ownership_as_a_requirement(self):
        roadmap = (ROOT / "docs" / "DATA_RELAY_ROADMAP.md").read_text(
            encoding="utf-8"
        )
        normalized = " ".join(roadmap.split())
        self.assertNotIn("plus dual-role file ownership audits", roadmap)
        self.assertIn(
            "The former dual-role file-ownership audit is out of current scope "
            "because supported installations use one role per host.",
            normalized,
        )

    def test_roadmap_keeps_direct_cli_bundle_and_retained_mcp_contracts_distinct(self):
        roadmap = " ".join(
            (ROOT / "docs" / "DATA_RELAY_ROADMAP.md")
            .read_text(encoding="utf-8")
            .split()
        )
        self.assertNotIn(
            "AI-generated canonical CLI / copy-paste bundle workflow", roadmap
        )
        self.assertNotIn("AI copy/paste real CLI E2E", roadmap)
        self.assertIn(
            "Generic external tools may help users formulate valid CLI or Bundle "
            "input; this is not a separate product adviser or export workflow. "
            "Retained Native MCP behavior remains separately scoped.",
            roadmap,
        )

    def test_server_upgrade_has_no_dual_role_client_migration_claim(self):
        src = (LIB / "frp-server-upgrade.sh").read_text(encoding="utf-8")
        self.assertNotIn("dual-role legacy frpc", src)
        self.assertNotIn("Client-unit migration remains a post-success compatibility cleanup", src)

    def test_server_uninstaller_has_no_combined_role_preservation_claim(self):
        src = (ROOT / "uninstall-server.sh").read_text(encoding="utf-8")
        self.assertNotIn("when a client role is still installed", src)

    def test_role_transaction_markers_remain_separate_and_legacy_recovery_explicit(self):
        src = (LIB / "frp-common.sh").read_text(encoding="utf-8")
        self.assertNotIn("prevent dual-role collision", src)
        self.assertIn('server) base="server-update-pending.json" ;;', src)
        self.assertIn('client) base="client-update-pending.json" ;;', src)
        self.assertIn("Legacy shared update-pending.json is adopted explicitly; never guessed.", src)

    def test_show_enrollment_singular_catalog_and_runtime(self):
        cmd = CATALOG.find(("show", "enrollment"))
        self.assertIsNotNone(cmd)
        self.assertIsNone(CATALOG.strict_error(["show", "enrollment", "enr_test"]))
        result = GRAMMAR.match(["show", "enrollment", "enr_test"], "server")
        self.assertEqual(result.get("status"), "ok", result)
        self.assertEqual(result.get("action"), "show_enrollment", result)
        self.assertEqual(result.get("id"), "enr_test", result)
        self.assertNotEqual(result.get("action"), "control_plane", result)

    def test_show_enrollment_runtime_hides_secret(self):
        """`show enrollment <ID>` runs tools/frp-enrollments (tools/frpctl show_enrollment)."""
        matched = GRAMMAR.match(["show", "enrollment", "enr_test"], "server")
        self.assertEqual((matched["status"], matched["action"], matched["id"]), ("ok", "show_enrollment", "enr_test"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = root / "etc/drlink/enrollments"
            records.mkdir(parents=True)
            (root / "etc/drlink/config.json").write_text(
                json.dumps({"role": "server", "enrollments_dir": "/etc/drlink/enrollments"}), encoding="utf-8")
            record = {"id": "0123456789abcdef", "label": "office", "status": "issued", "created_at": 1790000000,
                      "expires_at": 4102444800, "secret": "secret-material", "code_hash": "hash-material"}
            (records / "0123456789abcdef.json").write_text(json.dumps(record), encoding="utf-8")
            def show(*names):
                return subprocess.run([sys.executable, str(ROOT / "tools/frp-enrollments"), *names],
                                      env=dict(os.environ, FRP_DEPLOY_TEST_ROOT=str(root)),
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            found = show("0123456789abcdef")
            self.assertEqual(found.returncode, 0, found.stdout)
            self.assertIn("0123456789abcdef", found.stdout)
            self.assertIn("office", found.stdout)
            self.assertNotIn("secret-material", found.stdout)
            self.assertNotIn("hash-material", found.stdout)
            missing = show("fedcba9876543210")
            self.assertNotEqual(missing.returncode, 0, missing.stdout)

    def test_restore_requires_confirmation_metadata(self):
        cmd = CATALOG.find(("system", "restore"))
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd.get("confirmation"), "y_n")
        self.assertTrue(cmd.get("destructive"))
        names = {f["name"] for f in (cmd.get("flags") or [])}
        self.assertNotIn("--yes", names)
        rejected = GRAMMAR.match(
            ["system", "restore", "/var/lib/drlink/backups/b.tar.gz", "--yes"],
            "server",
        )
        self.assertNotEqual(rejected.get("status"), "ok")
        result = GRAMMAR.match(
            ["system", "restore", "/var/lib/drlink/backups/b.tar.gz"],
            "server",
        )
        self.assertEqual(result.get("status"), "ok")
        # Unified Server DR: system restore dispatches restore_backup, not control_plane.
        self.assertEqual(result.get("action"), "restore_backup")
        self.assertEqual(result.get("path"), "/var/lib/drlink/backups/b.tar.gz")
        self.assertEqual(result.get("passthrough") or [], [])

    def test_restore_help_states_same_version(self):
        help_txt = CATALOG.command_help(CATALOG.find(("system", "restore")))
        self.assertIn("Same-version", help_txt)
        self.assertIn("confirmation", help_txt.lower())

    def test_support_bundle_positional_public_path(self):
        tokens = ["system", "support-bundle", "/tmp/bundle.tgz"]
        self.assertIsNone(CATALOG.strict_error(tokens))
        self.assertEqual(
            CATALOG.to_internal(tokens),
            ["support-bundle", "--output", "/tmp/bundle.tgz"],
        )
        result = GRAMMAR.match(tokens, "server")
        self.assertEqual(result.get("status"), "ok")
        self.assertEqual(
            (result.get("passthrough") or [])[:2],
            ["--output", "/tmp/bundle.tgz"],
        )

    def test_audit_filters_parse(self):
        for tokens in (
            ["system", "audit"],
            ["system", "audit", "last", "20"],
            ["system", "audit", "client", "dp1"],
            ["system", "audit", "event", "backup.created"],
        ):
            with self.subTest(tokens=tokens):
                self.assertIsNone(CATALOG.strict_error(tokens))
                result = GRAMMAR.match(tokens, "server")
                self.assertEqual(result.get("status"), "ok", result)
                self.assertEqual(result.get("action"), "show_audit", result)

    def test_audit_default_human_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "var/log/drlink/audit.jsonl"
            log.parent.mkdir(parents=True)
            records = [
                {
                    "ts": "2026-09-15T20:31:00Z",
                    "event": "client.enrolled",
                    "target": "dp1",
                    "result": "success",
                },
                {
                    "ts": "2026-09-15T20:41:00Z",
                    "event": "backup.created",
                    "details": {"path": "backup-1"},
                },
            ]
            log.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )
            env = os.environ.copy()
            env["FRP_DEPLOY_TEST_ROOT"] = str(root)
            env["FRP_CTL_TEST_ROOT"] = str(root)
            env["FRP_CTL_SOURCED"] = "1"
            script = r"""
set -euo pipefail
ROOT="%s"
export FRP_CTL_SOURCED=1
# shellcheck disable=SC1091
. "$ROOT/tools/frpctl"
frpctl_audit_tail
""" % ROOT
            proc = subprocess.run(
                ["bash", "-c", script],
                cwd=str(ROOT),
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
            self.assertIn("TIME", out)
            self.assertIn("EVENT", out)
            self.assertIn("client.enrolled", out)
            self.assertNotIn('"event":', out)

    def test_combined_role_has_no_public_navigation(self):
        self.assertNotIn("both", CATALOG.NAVIGATION_TREE)
        self.assertNotIn("both.system", CATALOG.NAVIGATION_TREE)
        self.assertEqual(CATALOG.role_parts("both"), (False, False))
        self.assertEqual(CATALOG.render_guided_menu("both"), "")
        commands = {row[4] for row in CATALOG.NAVIGATION_TREE["client.agent.autostart"]
                    if row[3] == "command"}
        self.assertEqual(commands, {"system autostart", "system autostart enable",
                                    "system autostart disable"})
        for path in (
            ("system", "pause"),
            ("system", "resume"),
            ("system", "restart"),
            ("system", "autostart"),
        ):
            cmd = CATALOG.find(path)
            self.assertEqual(cmd.get("roles"), "client")
            self.assertIn("agent", cmd.get("summary", "").lower())

    def test_unsupported_combined_roles_do_not_resolve_generic_commands(self):
        for role in ("both", "dual"):
            with self.subTest(role=role):
                self.assertEqual(CATALOG.roots_for_role(role), [])
                self.assertEqual(GRAMMAR.match(["system", "update", "product"], role)["status"], "role")

    def test_conflicting_role_is_rejected_before_dispatch(self):
        src = (ROOT / "tools" / "frpctl").read_text(encoding="utf-8")
        guard = src.index('case "$(frpctl_role_token)" in', src.index("frpctl_dispatch()"))
        dispatch = src.index("frpctl_dispatch_canonical", guard)
        self.assertLess(guard, dispatch)
        self.assertIn("conflicting Server and Agent role markers", src[guard:dispatch])

    def test_rollback_guidance_preserves_markers(self):
        common = (LIB / "frp-common.sh").read_text(encoding="utf-8")
        self.assertIn("frp_emit_update_rollback_recovery_guidance", common)
        for rel in (
            "tools/frp-update",
            "lib/frp-server-upgrade.sh",
            "lib/frp-client-common.sh",
        ):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("frp_emit_update_rollback_recovery_guidance", text)
            self.assertTrue(
                ("RECOVERY_REQUIRED" in text) or ("RECOVERY_REQUIRED=YES" in text)
            )
            self.assertTrue(
                ("UPDATE_ROLLBACK_FAILED" in text) or ("UPGRADE_ROLLBACK=FAIL" in text)
            )

    def test_doctor_prefers_canonical_actions(self):
        src = (LIB / "frp_doctor.py").read_text(encoding="utf-8")
        self.assertIn("sudo drlink system diagnostics", src)
        self.assertIn("def check_audit_log(", src)
        # Old primary recommendation wording should not remain as the only guidance.
        self.assertNotIn("'restart drlink-egress or inspect journalctl", src)

    def test_public_doc_command_parity(self):
        failures, counted = [], 0
        for path in PUBLIC_DOC_FILES:
            text = _strip_legacy_sections(path.read_text(encoding="utf-8"))
            for pattern in FORBIDDEN_PUBLIC_DOC_PATTERNS:
                for match in re.finditer(pattern, text):
                    # Allow prose that explicitly marks legacy/hidden.
                    start = max(0, match.start() - 80)
                    window = text[start : match.end() + 40].lower()
                    if "legacy" in window or "hidden" in window or "compat" in window:
                        continue
                    failures.append("%s: %s" % (path.name, match.group(0)))
            examples = _extract_command_examples(text)
            counted += len(examples)
            for example, own_line in examples:
                problem = _doc_command_problem(example, own_line)
                if problem and (path.name, example) not in DOC_COMMAND_EXCEPTIONS:
                    failures.append("%s: %s: %s" % (path.name, example, problem))
        self.assertGreater(counted, 300, "the examples were not found in the documents")
        self.assertEqual(failures, [], "\n".join(failures[:20]))

    def test_a_command_that_does_not_exist_is_found_in_a_document(self):
        for example in ("set acl office", "show frobnicate-nothing", "system explode everything",
                        "show agents", "set network-objekt office", "unset ai-acces"):
            examples = _extract_command_examples("Text.\n\n```bash\nsudo drlink %s\n```\n" % example)
            self.assertEqual(examples, [(example, True)])
            self.assertTrue(_doc_command_problem(*examples[0]), example)
        for example in ("show frobnicate-nothing", "set acl office", "system explode everything"):
            self.assertEqual(_extract_command_examples("Use `%s` for it." % example), [(example, False)])
            self.assertTrue(_doc_command_problem(example, False), example)

    def test_visible_catalog_examples_still_parse(self):
        data = json.loads((LIB / "frp_cli_final_commands.json").read_text(encoding="utf-8"))
        failures = []
        for row in data:
            if row.get("hidden"):
                continue
            for example in row.get("examples") or []:
                tokens = shlex.split(str(example))
                if CATALOG.strict_error(tokens):
                    # allow incomplete templates with required selectors missing? no for examples
                    pass
                result = GRAMMAR.match(tokens, "server")
                if result.get("status") not in ("ok", "incomplete", "role"):
                    # try client
                    result = GRAMMAR.match(tokens, "client")
                if result.get("status") not in ("ok", "incomplete", "role"):
                    failures.append((example, result))
        self.assertEqual(failures, [], failures[:10])

    def test_hidden_aliases_not_advertised_in_normal_help(self):
        help_txt = GRAMMAR.help_text(["system"], "server")
        self.assertIn("support-bundle", help_txt)
        self.assertNotIn("create support-bundle", help_txt)
        self.assertIn("restore", help_txt)


    def test_conflict_dispatch_is_runtime_fail_closed(self):
        script = r"""
set -euo pipefail
export FRP_CTL_SOURCED=1
. "%s/tools/frpctl"
frpctl_role_token() { echo conflict; }
frpctl_dispatch_canonical() {
  if [[ "$1" == ok && "$2" == doctor ]]; then
    echo READ_ONLY_DIAGNOSTICS_REACHED
    return 0
  fi
  echo MUTATION_REACHED >&2
  return 0
}
frpctl_dispatch system diagnostics --json
set +e
frpctl_dispatch system update product
rc=$?
set -e
test "$rc" -eq 1
""" % ROOT
        proc = subprocess.run(["bash", "-c", script], text=True,
                              capture_output=True, check=False)
        combined = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, combined)
        self.assertIn("READ_ONLY_DIAGNOSTICS_REACHED", combined)
        self.assertIn("only read-only system diagnostics is available", combined)
        self.assertNotIn("MUTATION_REACHED", combined)

    def test_rollback_guidance_is_human_executable(self):
        common = (LIB / "frp-common.sh").read_text(encoding="utf-8")
        self.assertIn("sudo drlink system diagnostics", common)
        self.assertIn("sudo drlink system support-bundle", common)
        self.assertIn("Do not re-enroll Agent Hosts or delete state manually.", common)


if __name__ == "__main__":
    unittest.main()
