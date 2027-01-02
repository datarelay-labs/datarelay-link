#!/usr/bin/env bash
# CLI catalog discovery parity + packaging parity for shared modules.
# New non-hidden catalog commands must appear in help/Tab/menu discovery.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

python3 - <<'PY' || fail "CLI catalog parity"
import sys
from pathlib import Path

sys.path.insert(0, str(Path("lib").resolve()))
import frp_cli_catalog as catalog
import frp_ctl_grammar as grammar

def discovery_blob(role):
    chunks = [
        catalog.root_help(role),
        catalog.workflow_help(role),
        "\n".join(catalog.shell_usage_lines(role)),
        grammar.help_text([], role),
    ]
    for root, _summary in catalog.root_rows(role):
        text = catalog.resource_help(root, role)
        if text:
            chunks.append(text)
        for action, _desc in catalog.subcommands(root, role):
            chunks.append(action)
            hits = grammar.completion_candidates("%s " % root, role, [], {}, [])
            if action not in hits:
                raise AssertionError(
                    "Tab missing %r under %r for role=%s (got %r)"
                    % (action, root, role, hits)
                )
    return "\n".join(chunks)

for role in ("server", "client"):
    blob = discovery_blob(role)
    for path in [" ".join(cmd["path"]) for cmd in catalog.COMMANDS
             if catalog.role_allows(cmd["roles"], role) and not cmd.get("hidden")]:
        parts = path.split()
        root = parts[0]
        action = parts[1] if len(parts) > 1 else ""
        if action:
            if action not in blob and path not in blob:
                raise AssertionError(
                    "role=%s catalog path %r not discoverable in help/Tab/menu"
                    % (role, path)
                )
        elif root not in blob:
            raise AssertionError("role=%s catalog root %r not discoverable" % (role, path))

# Canonical Network Group surface.
assert "network-groups" in [a for a, _ in catalog.subcommands("show", "server")]
assert "network-group" in [a for a, _ in catalog.subcommands("set", "server")]
assert "network-group" in [a for a, _ in catalog.subcommands("unset", "server")]
set_cmd = catalog.find(["set", "network-group"])
assert set_cmd is not None
assert set_cmd["path"] == ("set", "network-group")

# Obsolete profile/ACL surfaces must be absent from the current catalog.
assert catalog.find(["set", "internet-profile"]) is None
assert catalog.find(["set", "service-profile"]) is None
assert catalog.find(["set", "acl"]) is None
assert catalog.find(["access", "list"]) is None
assert len(catalog.HIDDEN_COMPAT_ALIASES) == 0

# Canonical control-plane resources remain discoverable.
assert catalog.find(["set", "internet-access"]) is not None
assert catalog.find(["set", "remote-access"]) is not None
assert catalog.find(["set", "remote-service"]) is not None or catalog.find(["show", "remote-services"]) is not None
assert catalog.find(["set", "service-object"]) is not None
assert catalog.find(["show", "managed-hosts"]) is not None

# Public export help describes direct operator editing, not an AI configuration
# adviser product surface.
export_command = catalog.find(["system", "export", "configuration"])
assert export_command is not None
assert "direct operator editing" in export_command["detail"].lower()
assert "ai-assisted editing" not in export_command["detail"].lower()

assert catalog.strict_error(["system", "diagnostics", "--json", "true"]) == "flag --json does not take a value"

# Grammar rejects obsolete commands instead of rewriting them.
rejected = grammar.match(["set", "internet-profile", "x"], role="server")
assert rejected.get("status") == "error", rejected
rejected = grammar.match(["help", "legacy"], role="server")
assert rejected.get("status") == "error", rejected
print("CLI_CATALOG_PARITY=PASS")

# Guided menu must be generated from NAVIGATION_TREE / COMMANDS, not hard-coded.
assert hasattr(catalog, "NAVIGATION_TREE")
assert hasattr(catalog, "GUIDED_MENU")
assert hasattr(catalog, "render_guided_menu")
for role in ("server", "client"):
    text = catalog.render_guided_menu(role)
    assert text
assert catalog.render_guided_menu("both") == ""
# Server guided menu follows product-domain IA (not parser verbs / old roots).
server_menu = catalog.render_guided_menu("server")
for label in ("Managed Hosts", "Network Objects", "Service Objects", "Remote Access", "Internet Access", "AI Access", "System"):
    assert label in server_menu, label
for label in ("Controlled Egress", "Organize", "Operate"):
    assert label not in server_menu, label
# Fixed TCP is a Service Object subtype, not a top-level menu domain.
assert "9) Fixed TCP" not in server_menu and "\nFixed TCP\n" not in server_menu
frpctl = Path("tools/frpctl").read_text(encoding="utf-8")
assert "frpctl_render_nav_menu" in frpctl or "frpctl_render_guided_menu" in frpctl
assert 'echo "17) Exit"' not in frpctl
print("CLI_MENU_CATALOG_PARITY=PASS")

# Strict no-arg commands reject trailing tokens (CLI-AUDIT-001).
for tokens, needle in (
    (["show", "status", "foo"], "unexpected argument"),
    (["system", "version", "abc"], "unexpected argument"),
    (["menu", "x"], "unexpected argument"),
):
    err = catalog.strict_error(tokens)
    assert err and needle in err, (tokens, err)

# Lifecycle confirmation / risk metadata on Managed Host removal.
unset_host = catalog.find(["unset", "managed-host"])
assert unset_host is not None
assert unset_host["destructive"] is True
assert unset_host["confirmation"] == "y_n", unset_host["confirmation"]

# Canonical internet/remote test surfaces remain present when catalogued.
ra = catalog.find(["test", "remote-access"], include_aliases=True)
ia = catalog.find(["test", "internet-access"], include_aliases=True)
assert ra is not None or ia is not None
print("CLI_STRICT_AND_METADATA=PASS")
PY
pass "CLI_CATALOG_PARITY"
pass "CLI_MENU_CATALOG_PARITY"
pass "CLI_STRICT_AND_METADATA"

python3 - <<'PY' || fail "packaging parity"
from pathlib import Path
root = Path(".").resolve()
manifest = (root / "lib/server-project-files.manifest").read_text(encoding="utf-8")
for name in (
    "frp_cli_catalog.py",
    "frp_machine_id.py",
    "frp_bounded_server.py",
    "frp_public_suffix.py",
    "frp_policy_fingerprint.py",
    "frp_egress_runtime.py",
    "drlink-tcp-egress.py",
    "drlink_runtime_policy.py",
    "drlink_upgrade_reconcile.py",
    "public_suffix_list.dat",
):
    if name not in manifest:
        raise SystemExit("server manifest missing %s" % name)
bundles = (root / "scripts/build-bundles.py").read_text(encoding="utf-8")
for name in (
    "lib/frp_cli_catalog.py",
    "lib/frp_machine_id.py",
    "lib/frp_bounded_server.py",
    "lib/frp_public_suffix.py",
    "lib/frp_policy_fingerprint.py",
    "lib/frp_egress_runtime.py",
    "lib/drlink_runtime_policy.py",
    "lib/drlink_upgrade_reconcile.py",
    "lib/data/public_suffix_list.dat",
    "server/drlink-tcp-egress.py",
    "server/drlink-tcp-egress.service",
):
    if name not in bundles:
        raise SystemExit("build-bundles missing %s" % name)
install = (root / "install-server.sh").read_text(encoding="utf-8")
for name in (
    "frp_cli_catalog.py",
    "frp_machine_id.py",
    "frp_bounded_server.py",
    "frp_public_suffix.py",
    "frp_policy_fingerprint.py",
    "public_suffix_list.dat",
):
    if name not in install:
        raise SystemExit("install-server.sh missing %s" % name)
client = (root / "lib/frp-client-common.sh").read_text(encoding="utf-8")
if "frp_cli_catalog.py" not in client:
    raise SystemExit("client packaging missing frp_cli_catalog.py")
manifest_line = [
    line for line in manifest.splitlines() if "frp-egress-gateway.py" in line
]
if not manifest_line or " 0644 " not in manifest_line[0]:
    raise SystemExit("frp-egress-gateway.py must be mode 0644 for User=drlink-egress")
# PSL / machine_id / bounded server are server-side; Windows client is PowerShell-first.
print("PACKAGING_PARITY=PASS")
PY
pass "PACKAGING_PARITY"

# Post-install teaching must advertise action-first forms only.
python3 - <<'PY' || fail "post-install teaching parity"
from pathlib import Path

root = Path(".").resolve()
banned = (
    "client list",
    "enrollment create",
    "zero-touch create",
    "backup create",
    "update project",
    "client info",
)
files = {
    "install-server.sh": root / "install-server.sh",
    "install-client.sh": root / "install-client.sh",
}
# Focus on post-install / useful-commands blocks, not historical comments.
server_text = files["install-server.sh"].read_text(encoding="utf-8")
client_text = files["install-client.sh"].read_text(encoding="utf-8")

def extract_post_install(text, markers):
    for start, end in markers:
        i = text.find(start)
        if i < 0:
            continue
        j = text.find(end, i + len(start)) if end else len(text)
        if j < 0:
            j = len(text)
        return text[i:j]
    return ""

server_block = extract_post_install(
    server_text,
    [
        ("Everyday management (start here):", "EOF2"),
        ("Useful checks:", "EOF2"),
    ],
)
client_block = extract_post_install(
    client_text,
    [
        ("\nprint_complete() {", "\n}\n"),
    ],
)
if not server_block:
    raise SystemExit("install-server.sh post-install block not found")
if not client_block:
    raise SystemExit("install-client.sh completion screen not found")
for label, block in (("install-server.sh", server_block), ("install-client.sh", client_block)):
    lower = block.lower()
    for needle in banned:
        if needle in lower:
            raise SystemExit("%s post-install teaches banned form: %r" % (label, needle))
# Positive sanity: current canonical onboarding/inventory remain present.
for needle in ("set enrollment zero-touch", "set enrollment manual", "show managed-hosts"):
    if needle not in server_block:
        raise SystemExit("install-server.sh post-install missing canonical %r" % needle)
# An Agent is managed on the Server: its completion screen names how to stop and remove it, and nothing else.
for needle in ("sudo drlink system pause", "sudo drlink system resume", "sudo drlink system uninstall"):
    if needle not in client_block:
        raise SystemExit("install-client.sh completion screen missing canonical %r" % needle)
print("POST_INSTALL_TEACHING_PARITY=PASS")
PY
pass "POST_INSTALL_TEACHING_PARITY"

echo "ALL CLI CATALOG / PACKAGING PARITY TESTS PASSED"
