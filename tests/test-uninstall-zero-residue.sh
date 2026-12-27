#!/usr/bin/env bash
# Complete uninstall must leave zero product-owned local residue, including
# empty directory trees. Default uninstall equals --purge --yes.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

install_class() {
  if frp_client_has_existing_install; then echo complete; elif frp_client_has_partial_install; then echo partial; else echo none; fi
}
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }

assert_absent() {
  local path="$1" label="$2"
  if [[ -e "$path" || -L "$path" ]]; then
    fail "$label still present: $path"
  fi
}

assert_server_zero_residue() {
  local tree="$1" label="$2"
  local p
  for p in \
    /usr/local/bin/drlink \
    /usr/local/bin/frps \
    /usr/local/bin/frpctl \
    /usr/local/sbin/frpctl \
    /usr/local/lib/drlink \
    /etc/frp \
    /etc/drlink \
    /var/lib/drlink \
    /var/lib/drlink-mcp \
    /var/log/drlink \
    /etc/systemd/system/drlink-server.service \
    /etc/systemd/system/drlink-allocator.service \
    /etc/systemd/system/drlink-access.service \
    /etc/systemd/system/drlink-egress.service \
    /etc/systemd/system/drlink-tcp-egress.service \
    /etc/systemd/system/drlink-mcp-bridge.service \
    /etc/systemd/system/drlink-frontend.service \
    /etc/systemd/system/frp-port-allocator.service \
    /etc/systemd/system/frp-access-plugin.service \
    /etc/systemd/system/frp-egress-gateway.service \
    /etc/systemd/system/frp-frontend.service
  do
    assert_absent "${tree}${p}" "$label $p"
  done
  # Empty nested trees must not survive; checking files alone is insufficient.
  if [[ -d "${tree}/usr/local/lib/drlink" ]]; then
    fail "$label leftover library directory"
  fi
}

client_programs() {
  grep -oE '"usr/local/s?bin/[^:"]+' "$ROOT/lib/frp-client-common.sh" | tr -d '"' | sort -u
}

assert_client_zero_residue() {
  local tree="$1" label="$2"
  local p
  for p in \
    /usr/local/bin/drlink \
    /usr/bin/drlink \
    /usr/local/bin/frpc \
    /usr/local/bin/frp-client \
    /usr/local/bin/frpctl \
    /usr/local/lib/drlink \
    /etc/frp \
    /etc/drlink \
    /var/lib/drlink \
    /etc/systemd/system/drlink-client.service \
    /etc/systemd/system/drlink-ai-agent.service \
    /etc/systemd/system/drlink-lifecycle.service \
    /etc/systemd/system/frpc.service
  do
    assert_absent "${tree}${p}" "$label $p"
  done
}

seed_server() {
  local tree="$1"
  mkdir -p \
    "$tree/etc/drlink/pki" \
    "$tree/etc/frp" \
    "$tree/var/lib/drlink/enrollments" \
    "$tree/var/lib/drlink/bootstrap" \
    "$tree/var/lib/drlink/backups" \
    "$tree/var/lib/drlink-mcp" \
    "$tree/var/log/drlink/egress" \
    "$tree/usr/local/bin" \
    "$tree/usr/local/sbin" \
    "$tree/usr/local/lib/drlink/data/egress-recipes" \
    "$tree/etc/systemd/system"
  printf '{"deployment_mode":"direct"}\n' >"$tree/etc/drlink/config.json"
  printf 'token-secret\n' >"$tree/etc/frp/server_token"
  printf 'bindPort = 443\n' >"$tree/etc/frp/frps.toml"
  printf '{"schema_version":2,"clients":{},"reserved":[6001]}\n' \
    >"$tree/var/lib/drlink/registry.json"
  printf '{}\n' >"$tree/var/lib/drlink/access-control.json"
  printf '{}\n' >"$tree/var/lib/drlink/egress-control.json"
  printf '{}\n' >"$tree/var/lib/drlink/service-profiles.json"
  printf 'ca-key\n' >"$tree/etc/drlink/pki/ca.key"
  printf 'ca-crt\n' >"$tree/etc/drlink/pki/ca.crt"
  printf 'PROJECT_VERSION=2.4.0\n' >"$tree/etc/drlink/version"
  printf '{}\n' >"$tree/usr/local/lib/drlink/data/egress-recipes/https-api.json"
  printf 'suffix\n' >"$tree/usr/local/lib/drlink/data/public_suffix_list.dat"
  printf '#!/bin/true\n' >"$tree/usr/local/bin/frps"
  printf '#!/bin/true\n' >"$tree/usr/local/bin/drlink"
  printf '#!/bin/true\n' >"$tree/usr/local/sbin/frpctl"
  printf '#!/bin/true\n' >"$tree/usr/local/bin/frpctl"
  chmod +x "$tree/usr/local/bin/frps" "$tree/usr/local/bin/drlink" \
    "$tree/usr/local/sbin/frpctl" "$tree/usr/local/bin/frpctl"
  cp "$ROOT/lib/frp_project_files.py" "$tree/usr/local/lib/drlink/"
  cp "$ROOT/lib/server-project-files.manifest" "$tree/usr/local/lib/drlink/"
  for unit in drlink-server drlink-allocator drlink-access drlink-egress \
    drlink-tcp-egress drlink-frontend; do
    printf '[Unit]\nDescription=%s\n' "$unit" >"$tree/etc/systemd/system/${unit}.service"
  done
}

seed_client() {
  local tree="$1"
  mkdir -p \
    "$tree/etc/frp/backups" \
    "$tree/etc/drlink" \
    "$tree/var/lib/drlink/client-upgrades/x" \
    "$tree/usr/local/bin" \
    "$tree/usr/bin" \
    "$tree/usr/local/sbin" \
    "$tree/usr/local/lib/drlink/data/empty-nested" \
    "$tree/etc/systemd/system"
  printf '{"schema_version":1,"machine_id":"aabbccddeeff00112233445566778899"}\n' \
    >"$tree/etc/frp/client-state.json"
  printf 'serverAddr = "203.0.113.10"\n' >"$tree/etc/frp/frpc.toml"
  printf 'key\n' >"$tree/etc/frp/client-identity.key"
  printf 'pub\n' >"$tree/etc/frp/client-identity.pub"
  printf 'mac\n' >"$tree/etc/frp/client-identity.mac"
  printf '{}\n' >"$tree/etc/frp/apply-pending.json"
  printf '{}\n' >"$tree/etc/frp/enroll-pending.json"
  printf 'ca\n' >"$tree/etc/drlink/allocator-ca.crt"
  printf 'PROJECT_VERSION=2.4.0\n' >"$tree/etc/drlink/version"
  printf 'draft\n' >"$tree/var/lib/drlink/client-draft.json"
  printf '{"intent":"running"}\n' >"$tree/var/lib/drlink/agent-lifecycle.json"
  printf '{}\n' >"$tree/var/lib/drlink/client-update-pending.json"
  printf 'log\n' >"$tree/var/lib/drlink/update-actions.log"
  printf '#!/bin/true\n' >"$tree/usr/local/bin/frpc"
  printf '#!/bin/true\n' >"$tree/usr/local/bin/frp-client"
  printf '#!/bin/true\n' >"$tree/usr/local/sbin/frp-client"
  printf '#!/bin/true\n' >"$tree/usr/local/bin/drlink"
  printf '#!/bin/true\n' >"$tree/usr/bin/drlink"
  printf '#!/bin/true\n' >"$tree/usr/local/bin/frpctl"
  chmod +x "$tree/usr/local/bin/frpc" "$tree/usr/local/bin/frp-client" \
    "$tree/usr/local/sbin/frp-client" "$tree/usr/local/bin/drlink" \
    "$tree/usr/bin/drlink" "$tree/usr/local/bin/frpctl"
  echo 'common' >"$tree/usr/local/lib/drlink/frp-client-common.sh"
  # Says when the Server is told: the worker that reports "connected" must be gone by then.
  cat >"$tree/usr/local/lib/drlink/drlink_agent_lifecycle.py" <<'EOF'
import os, sys
unit = os.path.join(sys.argv[sys.argv.index("--root") + 1], "etc/systemd/system/drlink-lifecycle.service")
with open(os.environ["LIFECYCLE_SEEN"], "a") as seen:
    seen.write("%s worker=%s\n" % (sys.argv[1], "present" if os.path.exists(unit) else "stopped"))
EOF
  # Every program that the Agent installer puts on the path.
  local program
  while read -r program; do
    mkdir -p "$(dirname "$tree/$program")"
    printf '#!/bin/true\n' >"$tree/$program"
  done < <(client_programs)
  cp "$ROOT/lib/frp_doctor.py" "$tree/usr/local/lib/drlink/frp_doctor.py"
  cat >"$tree/etc/systemd/system/drlink-client.service" <<'EOF'
[Unit]
Description=Data Relay Link Client
[Service]
ExecStart=/usr/local/bin/frpc -c /etc/frp/frpc.toml
EOF
  cat >"$tree/etc/systemd/system/drlink-ai-agent.service" <<'EOF'
[Unit]
Description=Data Relay Link AI Agent Worker
EOF
  cat >"$tree/etc/systemd/system/drlink-lifecycle.service" <<'EOF'
[Unit]
Description=Data Relay Link Agent Lifecycle Worker
EOF
  cat >"$tree/etc/systemd/system/frpc.service" <<'EOF'
[Unit]
Description=Data Relay Link Client (legacy unit name; use drlink-client)
[Service]
ExecStart=/usr/local/bin/frpc -c /etc/frp/frpc.toml
EOF
}

export FRP_CLIENT_SOURCED=1
export FRP_SKIP_SYSTEMD=1
# shellcheck source=../install-client.sh
. "$ROOT/install-client.sh"

# ---------------------------------------------------------------------------
# Dedicated server: default uninstall removes empty recipe dirs
# ---------------------------------------------------------------------------
TREE="$WORKDIR/server-default"
seed_server "$TREE"
export FRP_UNINSTALL_TEST_ROOT="$TREE"
if ! "$ROOT/uninstall-server.sh" >"$WORKDIR/s-def.out" 2>"$WORKDIR/s-def.err"; then
  cat "$WORKDIR/s-def.out" "$WORKDIR/s-def.err" >&2
  fail "default server uninstall"
fi
assert_server_zero_residue "$TREE" "default server"
assert_absent "$TREE/usr/local/lib/drlink/data/egress-recipes" "empty egress-recipes"
pass "SERVER_UNINSTALL_ZERO_RESIDUE"

if ! "$ROOT/uninstall-server.sh" >"$WORKDIR/s-def2.out" 2>"$WORKDIR/s-def2.err"; then
  fail "second server uninstall: $(cat "$WORKDIR/s-def2.err")"
fi
assert_server_zero_residue "$TREE" "second server"
pass "UNINSTALL_IDEMPOTENT"

# Compatibility alias
TREE="$WORKDIR/server-purge"
seed_server "$TREE"
export FRP_UNINSTALL_TEST_ROOT="$TREE"
if ! "$ROOT/uninstall-server.sh" --purge --yes >"$WORKDIR/s-purge.out" 2>"$WORKDIR/s-purge.err"; then
  fail "purge alias: $(cat "$WORKDIR/s-purge.err")"
fi
assert_server_zero_residue "$TREE" "purge alias"
pass "LEGACY_PURGE_COMPATIBILITY"

# Empty leftover tree only (the Manual E2E residue shape)
TREE="$WORKDIR/empty-libdir"
mkdir -p "$TREE/usr/local/lib/drlink/data/egress-recipes"
export FRP_UNINSTALL_TEST_ROOT="$TREE"
if ! "$ROOT/uninstall-server.sh" --purge --yes >"$WORKDIR/s-empty.out" 2>"$WORKDIR/s-empty.err"; then
  fail "empty-libdir uninstall: $(cat "$WORKDIR/s-empty.err")"
fi
assert_absent "$TREE/usr/local/lib/drlink" "empty leftover library tree"
assert_absent "$TREE/var/lib/drlink" "empty leftover var/lib"
pass "SERVER_EMPTY_DIRECTORY_RESIDUE_FIXED"

# ---------------------------------------------------------------------------
# Dedicated client
# ---------------------------------------------------------------------------
TREE="$WORKDIR/client"
seed_client "$TREE"
export FRP_UNINSTALL_TEST_ROOT="$TREE"
export FRP_CLIENT_TEST_ROOT="$TREE"
export LIFECYCLE_SEEN="$WORKDIR/lifecycle-seen"; : >"$LIFECYCLE_SEEN"
if ! "$ROOT/uninstall-client.sh" >"$WORKDIR/c.out" 2>"$WORKDIR/c.err"; then
  fail "client uninstall: $(cat "$WORKDIR/c.err")"
fi
assert_client_zero_residue "$TREE" "client"
[[ "$(client_programs | wc -l)" -ge 3 ]] || fail "the list of installed Agent programs was not found"
while read -r program; do
  assert_absent "$TREE/$program" "Agent program"
done < <(client_programs)
[[ "$(cat "$LIFECYCLE_SEEN")" == "disconnect worker=stopped" ]] \
  || fail "the Server is told of the removal while the lifecycle worker still reports: $(cat "$LIFECYCLE_SEEN")"
[[ "$(install_class)" == "none" ]] || fail "post-uninstall class=$(install_class)"
pass "CLIENT_UNINSTALL_ZERO_RESIDUE"
pass "POST_UNINSTALL_CLASSIFICATION"

if ! "$ROOT/uninstall-client.sh" >"$WORKDIR/c2.out" 2>"$WORKDIR/c2.err"; then
  fail "second client uninstall: $(cat "$WORKDIR/c2.err")"
fi
assert_client_zero_residue "$TREE" "second client"
[[ "$(install_class)" == "none" ]] || fail "second uninstall class=$(install_class)"

# ---------------------------------------------------------------------------
# Conflicting role state refuses either role uninstall before mutation.
# ---------------------------------------------------------------------------
TREE="$WORKDIR/conflict"
seed_server "$TREE"
seed_client "$TREE"
export FRP_UNINSTALL_TEST_ROOT="$TREE"
export FRP_CLIENT_TEST_ROOT="$TREE"
before="$(find "$TREE" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)"
if "$ROOT/uninstall-server.sh" >"$WORKDIR/conflict-server.out" 2>"$WORKDIR/conflict-server.err"; then
  fail "conflicting Server/Agent state accepted by server uninstall"
fi
grep -q 'detected conflict. Refusing mutation' "$WORKDIR/conflict-server.err" || fail "server conflict reason"
after="$(find "$TREE" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)"
[[ "$before" == "$after" ]] || fail "server conflict refusal changed files"
if "$ROOT/uninstall-client.sh" >"$WORKDIR/conflict-client.out" 2>"$WORKDIR/conflict-client.err"; then
  fail "conflicting Server/Agent state accepted by Agent uninstall"
fi
grep -q 'detected conflict. Refusing mutation' "$WORKDIR/conflict-client.err" || fail "Agent conflict reason"
after_client="$(find "$TREE" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum)"
[[ "$before" == "$after_client" ]] || fail "Agent conflict refusal changed files"
pass "CONFLICTING_ROLE_UNINSTALL_NO_MUTATION"

# ---------------------------------------------------------------------------
# macOS dedicated client zero-residue
# ---------------------------------------------------------------------------
TREE="$WORKDIR/macos"
export FRP_TEST_UNAME_S=Darwin
export FRP_MACOS_STATE_ROOT='/Library/Application Support/drlink'
export FRP_MACOS_PREFIX='/opt/homebrew'
STATE="$TREE/Library/Application Support/drlink"
mkdir -p \
  "$STATE/bin" \
  "$STATE/lib" \
  "$STATE/state/client-upgrades" \
  "$STATE/logs" \
  "$TREE/opt/homebrew/bin" \
  "$TREE/Library/LaunchDaemons"
printf '{"schema_version":1,"machine_id":"macidmacidmacidmacidmacidmacid"}\n' \
  >"$STATE/client-state.json"
printf 'serverAddr = "203.0.113.10"\n' >"$STATE/frpc.toml"
printf 'key\n' >"$STATE/client-identity.key"
printf 'pub\n' >"$STATE/client-identity.pub"
printf 'mac\n' >"$STATE/client-identity.mac"
printf '{}\n' >"$STATE/enroll-pending.json"
printf 'ca\n' >"$STATE/allocator-ca.crt"
printf 'draft\n' >"$STATE/state/client-draft.json"
printf '#!/bin/true\n' >"$STATE/bin/frpc"
printf '#!/bin/true\n' >"$TREE/opt/homebrew/bin/drlink"
printf '#!/bin/true\n' >"$TREE/opt/homebrew/bin/frp-client"
printf '#!/bin/true\n' >"$TREE/opt/homebrew/bin/frpctl"
chmod +x "$STATE/bin/frpc" "$TREE/opt/homebrew/bin/drlink" \
  "$TREE/opt/homebrew/bin/frp-client" "$TREE/opt/homebrew/bin/frpctl"
echo 'common' >"$STATE/lib/frp-client-common.sh"
echo 'lifecycle' >"$STATE/lib/drlink_agent_lifecycle.py"
echo 'plist' >"$TREE/Library/LaunchDaemons/com.datarelay.drlink.frpc.plist"
echo 'lifecycle plist' >"$TREE/Library/LaunchDaemons/com.datarelay.drlink.lifecycle.plist"
export FRP_UNINSTALL_TEST_ROOT="$TREE"
export FRP_CLIENT_TEST_ROOT="$TREE"
if ! "$ROOT/uninstall-client.sh" >"$WORKDIR/mac.out" 2>"$WORKDIR/mac.err"; then
  fail "macos uninstall: $(cat "$WORKDIR/mac.err")"
fi
assert_absent "$STATE" "macos Application Support payload"
assert_absent "$STATE/client-state.json" "macos client state"
assert_absent "$STATE/client-identity.key" "macos identity"
assert_absent "$TREE/Library/LaunchDaemons/com.datarelay.drlink.frpc.plist" "macos plist"
assert_absent "$TREE/Library/LaunchDaemons/com.datarelay.drlink.lifecycle.plist" "macos lifecycle plist"
assert_absent "$TREE/opt/homebrew/bin/drlink" "macos drlink"
assert_absent "$TREE/opt/homebrew/bin/frp-client" "macos frp-client"
assert_absent "$TREE/opt/homebrew/bin/frpctl" "macos frpctl"
assert_absent "$STATE/bin/frpc" "macos frpc"
pass "MACOS_UNINSTALL"

unset FRP_TEST_UNAME_S FRP_MACOS_STATE_ROOT FRP_MACOS_PREFIX
unset FRP_UNINSTALL_TEST_ROOT FRP_CLIENT_TEST_ROOT

echo
echo "SERVER_UNINSTALL_ZERO_RESIDUE=PASS"
echo "CLIENT_UNINSTALL_ZERO_RESIDUE=PASS"
echo "UNINSTALL_ZERO_RESIDUE_TEST=PASS"
