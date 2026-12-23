#!/usr/bin/env bash
# The optional Web package on a real systemd host: accounts, sockets, services,
# upgrade, failed upgrade and removal. It installs into / and therefore runs
# only on a disposable host: a hosted CI runner, or a VM where the operator sets
# DRLINK_DISPOSABLE_HOST=1. It refuses a host that already has Data Relay Link.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${DRLINK_DISPOSABLE_HOST:-}" != "1" && "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]]; then
  echo "WEB_HOST_LIFECYCLE=NOT_RUN (needs a disposable systemd host)"
  exit 0
fi
if [[ ! -d /run/systemd/system ]] || ! sudo -n true 2>/dev/null; then
  echo "WEB_HOST_LIFECYCLE=NOT_RUN (no systemd or no passwordless sudo)"
  exit 0
fi
for path in /var/lib/drlink /usr/local/lib/drlink /usr/local/share/drlink-web /etc/drlink; do
  if sudo test -e "$path"; then
    echo "FAIL $path already exists; this host is not disposable" >&2
    exit 1
  fi
done

TMP="$(mktemp -d)"
cleanup() {
  local rc=$?
  if [[ $rc -ne 0 ]]; then
    sudo journalctl --no-pager -n 60 -u drlink-web.service -u drlink-console-core.service >&2 || true
  fi
  sudo systemctl disable --now drlink-web.service drlink-console-core.socket drlink-console-core.service >/dev/null 2>&1 || true
  sudo rm -rf /var/lib/drlink /var/lib/drlink-console /usr/local/lib/drlink /usr/local/share/drlink-web /etc/drlink
  sudo rm -f /etc/systemd/system/drlink-web.service /etc/systemd/system/drlink-console-core.* /usr/local/bin/drlink-web-*
  sudo systemctl daemon-reload || true
  sudo userdel drlink-console >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

pass() { echo "PASS $1"; }
fail() { echo "FAIL $1" >&2; exit 1; }
code() { curl -s -o /dev/null -m 10 -w '%{http_code}' "http://127.0.0.1:8741$1" || true; }
owner() { ps -o user= -p "$(systemctl show -p MainPID --value "$1")" | tr -d ' '; }
package() {
  local dir="$TMP/$1" src
  mkdir -p "$dir"
  cp "$ROOT"/{VERSION,install-web.sh,uninstall-web.sh} "$dir/"
  while read -r src _ _ _; do
    [[ -z "${src:-}" || "$src" == \#* ]] && continue
    install -D "$ROOT/$src" "$dir/$src"
  done < "$ROOT/lib/web-project-files.manifest"
  install -D "$ROOT/lib/web-project-files.manifest" "$dir/lib/web-project-files.manifest"
}
web() {
  local dir="$1" action="$2"
  sudo env DRLINK_WEB_SOURCE_HEAD="$(printf 'a%.0s' {1..40})" DRLINK_WEB_SOURCE_REF=host-test "$TMP/$dir/$action-web.sh"
}

python3 "$ROOT/scripts/stage-core-fixture.py" "$TMP/core"
sudo cp -r "$TMP/core/usr" "$TMP/core/var" /
sudo mkdir -p /etc/drlink
echo '{"role":"server"}' | sudo tee /etc/drlink/config.json >/dev/null
echo 'PROJECT_VERSION=3.0.0' | sudo tee /etc/drlink/version >/dev/null
sudo chown -R root:root /var/lib/drlink /usr/local/lib/drlink /etc/drlink
sudo chmod 700 /var/lib/drlink /etc/drlink

package one
web one install
[[ "$(code /healthz)" == 200 ]] || fail "console does not answer after install"
[[ "$(code /)" == 200 ]] || fail "console page is not served"
[[ "$(code /api/v1/session)" == 401 ]] || fail "session without sign-in is not refused"
systemctl is-enabled --quiet drlink-web.service || fail "console is not enabled"
pass WEB_INSTALL

[[ "$(owner drlink-web.service)" == drlink-console ]] || fail "network process does not run as drlink-console"
[[ "$(owner drlink-console-core.service)" == root ]] || fail "Core process account changed"
[[ "$(sudo stat -c '%U:%G %a' /run/drlink-console/core.sock)" == "root:drlink-console 660" ]] || fail "Core socket is not private"
if curl -s -m 5 --unix-socket /run/drlink-console/core.sock http://x/healthz; then fail "another account reached the Core socket"; fi
if sudo -u drlink-console cat /var/lib/drlink/drlink.db >/dev/null 2>&1; then fail "network account can read the Core database"; fi
sudo ss -ltnp | grep 8741 | grep -q "pid=$(systemctl show -p MainPID --value drlink-web.service)," || fail "listener belongs to another process"
pass WEB_PRIVILEGE_BOUNDARY

sudo systemctl kill -s KILL drlink-console-core.service
sleep 1
for _ in $(seq 20); do [[ "$(code /healthz)" == 200 ]] && break; sleep 1; done
[[ "$(code /healthz)" == 200 ]] || fail "console did not recover from a Core process crash"
pass WEB_CORE_PROCESS_RECOVERY

package two
echo '/* second build */' >> "$TMP/two/web/dist/styles.css"
before="$(systemctl show -p MainPID --value drlink-web.service)"
web two install
[[ "$(systemctl show -p MainPID --value drlink-web.service)" != "$before" ]] || fail "upgrade did not restart the console"
curl -s http://127.0.0.1:8741/styles.css | grep -q 'second build' || fail "upgraded assets are not served"
pass WEB_UPGRADE

package broken
echo 'raise SystemExit(1)' > "$TMP/broken/server/drlink-console-core.py"
if web broken install 2>"$TMP/broken.log"; then fail "an unhealthy upgrade reported success"; fi
grep -q 'Previous Web state was restored' "$TMP/broken.log" || { cat "$TMP/broken.log" >&2; fail "failed upgrade did not report restoration"; }
for _ in $(seq 20); do [[ "$(code /healthz)" == 200 ]] && break; sleep 1; done
curl -s http://127.0.0.1:8741/styles.css | grep -q 'second build' || fail "previous console is not serving after a failed upgrade"
pass WEB_UPGRADE_ROLLBACK

sudo systemctl stop drlink-web.service
systemctl is-active --quiet drlink-console-core.service && fail "Core process survived a console stop"
sudo test -e /run/drlink-console/core.sock && fail "Core socket survived a console stop"
web two install
systemctl is-active --quiet drlink-web.service && fail "an upgrade started a stopped console"
sudo systemctl start drlink-web.service
for _ in $(seq 20); do [[ "$(code /healthz)" == 200 ]] && break; sleep 1; done
[[ "$(code /healthz)" == 200 ]] || fail "console did not start again"
pass WEB_STOP_START

web two uninstall
[[ "$(code /healthz)" == 000 ]] || fail "console still answers after removal"
getent passwd drlink-console >/dev/null && fail "console account survived removal"
[[ -z "$(sudo find /etc/systemd/system /usr/local /var/lib -name 'drlink-web*.service' -o -name 'drlink_web_*' -o -name 'drlink-web.py' -o -name 'drlink*console*' -o -name 'drlink-web')" ]] || fail "Web files survived removal"
sudo test -f /var/lib/drlink/drlink.db || fail "removal touched the Core database"
sudo env PYTHONPATH=/usr/local/lib/drlink python3 -c 'from drlink_control_plane import ControlPlane; ControlPlane().status()' || fail "Core does not work without Web"
pass WEB_UNINSTALL
echo "WEB_HOST_LIFECYCLE=PASS"
