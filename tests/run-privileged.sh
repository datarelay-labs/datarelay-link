#!/usr/bin/env bash
# Tests that need root, systemd, nginx and the real relay and frp binaries. In the other runs they
# are skipped, and a skipped test is not a result. Here every skip is a failure.
#
# Creates accounts and system units. Only for a disposable host without an installed Data Relay Link.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ "${GITHUB_ACTIONS:-}" == true || "${DRLINK_DISPOSABLE_HOST:-}" == 1 ]] || {
  echo "ERROR: run this on a disposable host only (DRLINK_DISPOSABLE_HOST=1)." >&2; exit 2; }
[[ "$(id -u)" == 0 && "$(uname -s)" == Linux && ! -e /usr/local/lib/drlink ]] || {
  echo "ERROR: needs root on a Linux host without an installed Data Relay Link." >&2; exit 2; }
umask 022

work="$(mktemp -d)"
made=()
joined=0
cleanup() {
  local name
  rm -rf "$work"
  # Exactly what this script added. An account or a membership that the host had before stays.
  if [[ "$joined" == 1 ]]; then gpasswd -d drlink-egress drlink-run >/dev/null 2>&1 || true; fi
  for name in ${made[@]+"${made[@]}"}; do userdel "$name" 2>/dev/null || true; done
  for name in ${made[@]+"${made[@]}"}; do groupdel "$name" 2>/dev/null || true; done
}
trap cleanup EXIT
chmod 0755 "$work"

# An installed product belongs to root, and root refuses to run files that another account can change.
mkdir "$work/product"
tar --exclude=./.git --exclude='./native/*/target/*/build' --exclude='./native/*/target/*/deps' \
  --exclude='./native/*/target/*/incremental' -cf - . | tar --no-same-owner -xf - -C "$work/product"
ROOT="$work/product"
cd "$ROOT"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "ERROR: no relay binaries for $(uname -m)" >&2; exit 2 ;;
esac
tar -xzf "third_party/frp/v0.72.1/binaries/frp_0.72.1_linux_${arch}.tar.gz" -C "$work" --strip-components=1
export DRLINK_TEST_FRPS="$work/frps" DRLINK_TEST_FRPC="$work/frpc"
export DRLINK_TEST_RELAY="$ROOT/lib/native/$(uname -m)-unknown-linux-gnu/drlink-relay"
export DRLINK_REQUIRE_LIVE_ACCOUNT_TEST=1 PYTHONDONTWRITEBYTECODE=1

# The egress tests need this service account. They check the rights of drlink-egress itself,
# so the shared groups drlink-state and drlink-run are not made here.
if ! id drlink-egress >/dev/null 2>&1; then
  made+=(drlink-egress)
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin drlink-egress
fi
if ! getent group drlink-run >/dev/null 2>&1; then
  made+=(drlink-run)
  groupadd --system drlink-run
fi
if ! id -nG drlink-egress | tr ' ' '\n' | grep -qx drlink-run; then
  joined=1
  usermod -a -G drlink-run drlink-egress
fi

failed=0
for name in web-relay-dataplane mcp-server-full-control v24-managed-host-long-jobs v24-real-managed-host-executor \
    execution-approval-migration restore-corrupt-current umcp-rust-server approval-account-drift \
    egress-runtime-permissions egress-runtime-no-list-permission native-runtime-package-selection \
    native-egress-library-and-enrollment-help; do
  # From here on the tests run the installer. In test mode it leaves out its first step, the accounts of a Server.
  # What it adds is removed at the end, so that the tests after this script find the host as before.
  if [[ "$name" == native-egress-library-and-enrollment-help ]]; then
    for account in $(cd lib && python3 -c 'import frp_service_accounts as a; print(*a.SERVER, *a.SERVER_GROUPS)'); do
      getent passwd "$account" >/dev/null || getent group "$account" >/dev/null || made+=("$account")
    done
    python3 lib/frp_service_accounts.py ensure server
  fi
  echo "=== test-$name (root) ==="
  python3 "tests/test-$name.py" -v >"$work/log" 2>&1 && rc=0 || rc=$?
  skipped="$(grep -E '\.\.\. skipped ' "$work/log" || true)"
  if [[ "$rc" != 0 || -n "$skipped" ]]; then
    failed=1
    if [[ "$rc" != 0 ]]; then cat "$work/log"; else printf 'NOT_RUN:\n%s\n' "$skipped"; fi
  fi
  tail -n 3 "$work/log"
done
echo "=== test-install-egress-db-readable.sh (root) ==="
bash tests/test-install-egress-db-readable.sh >"$work/log" 2>&1 && rc=0 || rc=$?
if [[ "$rc" != 0 ]] || grep -q '^SKIP ' "$work/log"; then
  failed=1
  cat "$work/log"
fi
tail -n 3 "$work/log"
[[ "$failed" == 0 ]] && echo "PRIVILEGED_TESTS=PASS" || { echo "PRIVILEGED_TESTS=FAIL"; exit 1; }
