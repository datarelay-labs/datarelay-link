#!/usr/bin/env bash
# Stages 1 and 2 of docs/V30_ACCEPTANCE_PLAN.md that need no person: native install,
# service accounts, optional Web, service failure, power loss, removal, reinstall.
#
# It installs and removes Data Relay Link and resets the host. Use it only on a
# disposable 3.0 host. It needs, and never guesses:
#   FRP_E2E_SERVER_ALIAS, FRP_E2E_PUBLIC_HOSTNAME, FRP_E2E_SERVER_IP   one host
#   FRP_E2E_SERVER_HOSTNAME       what `hostname` prints on that host, checked first
#   FRP_E2E_INSTALL_DISPOSABLE=YES                                     your consent
# Optional: DRLINK_WEB_PACKAGE_DIR, an unpacked Web package of the candidate. Without
# it the package is staged from the source tree. FRP_E2E_SKIP_POWER_LOSS=YES leaves out the
# reset, for a host that cannot come back from one: R-05 is then NOT_RUN and the result is
# never PASS but PARTIAL (exit 3). FRP_E2E_CONTROL_PORT replaces port 443 of the Server.
# FRP_E2E_UMASK is the umask of the installers (022).
set -uo pipefail
V30_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$V30_ROOT/tests/lib/prod-qual-common.sh"
source "$V30_ROOT/tests/lib/require-release-target.sh"
source "$V30_ROOT/tests/lib/v30-host-common.sh"
OUT="${FRP_E2E_OUT_DIR:-$V30_ROOT/e2e-reports/v30-native-install-$(date -u +%Y%m%dT%H%M%SZ)}"
HOST="${FRP_E2E_SERVER_ALIAS:-}"

[[ "${FRP_E2E_INSTALL_DISPOSABLE:-}" == YES ]] || {
  echo "V30_NATIVE_INSTALL=NOT_RUN (set FRP_E2E_INSTALL_DISPOSABLE=YES for a disposable 3.0 host)"; exit 2; }
frp_require_release_target || { echo "V30_NATIVE_INSTALL=NOT_RUN (no approved test host)"; exit 2; }
v30_confirm_host "$HOST" "${FRP_E2E_SERVER_HOSTNAME:-}" FRP_E2E_SERVER_HOSTNAME || {
  echo "V30_NATIVE_INSTALL=NOT_RUN (the test host is not confirmed)"; exit 2; }
pq_ssh "$HOST" 'sudo -n true' || { echo "V30_NATIVE_INSTALL=NOT_RUN ($HOST is not reachable with sudo)"; exit 2; }
if pq_ssh "$HOST" 'sudo test -e /etc/drlink -o -e /var/lib/drlink -o -e /etc/frp'; then
  echo "V30_NATIVE_INSTALL=NOT_RUN ($HOST already has Data Relay Link)"; exit 2
fi
mkdir -p "$OUT"
PROD_QUAL_SUMMARY="$OUT/summary.txt"; PROD_QUAL_GATES="$OUT/gates.env"; PROD_QUAL_FAILS=0
: >"$PROD_QUAL_SUMMARY"; : >"$PROD_QUAL_GATES"
HEAD="$(pq_head_sha)"
[[ -z "$(git -C "$V30_ROOT" status --porcelain --untracked-files=no)" ]] || {
  echo "V30_NATIVE_INSTALL=NOT_RUN (the source tree has changes; test one commit)"; exit 2; }
pq_note "COMMIT=$HEAD"

# gate ID COMMAND...: PASS when the command succeeds, FAIL when not
gate() { local id="$1"; shift; if "$@"; then pq_gate "$id" PASS; else pq_gate "$id" FAIL; fi; }
finish() {
  if [[ "$PROD_QUAL_FAILS" == 0 ]] && ! grep -q '=NOT_RUN$' "$PROD_QUAL_GATES"; then
    pq_note "V30_NATIVE_INSTALL=PASS"; exit 0
  fi
  if [[ "$PROD_QUAL_FAILS" == 0 && "$(grep '=NOT_RUN$' "$PROD_QUAL_GATES")" == "R-05=NOT_RUN" ]]; then
    pq_note "V30_NATIVE_INSTALL=PARTIAL (R-05 NOT_RUN; logs in $OUT)"; exit 3
  fi
  pq_note "V30_NATIVE_INSTALL=FAIL ($PROD_QUAL_FAILS failed; logs in $OUT)"; exit 1
}
stop() { pq_note "Stopped: $1"; finish; }

install_core() {
  v30_run_script "$HOST" "$V30_ROOT/dist/bootstrap-server.sh" "$1" \
    "FRP_NONINTERACTIVE=1 FRP_PUBLIC_IP='$FRP_E2E_SERVER_IP' FRP_PUBLIC_HOST='$FRP_E2E_PUBLIC_HOSTNAME' FRP_PUBLIC_HOSTNAME='$FRP_E2E_PUBLIC_HOSTNAME' FRP_RELEASE_CHANNEL=development${FRP_E2E_CONTROL_PORT:+ FRP_CONTROL_PORT=$FRP_E2E_CONTROL_PORT}"
}
core_healthy() {
  v30_wait_running "$HOST" "$OUT/$1-running.json" &&
    pq_ssh "$HOST" 'sudo drlink system diagnostics && sudo drlink system version && curl -fsS -m 10 http://127.0.0.1:6103/healthz' >"$OUT/$1-health.txt" 2>&1
}
pids_of() { python3 -c 'import json,sys; p=json.load(open(sys.argv[1]))["pids"]; print(sorted((k,v) for k,v in p.items() if "web" not in k and "console" not in k))' "$1"; }
same_core() { [[ -s "$1" && -s "$2" && "$(pids_of "$1")" == "$(pids_of "$2")" ]]; }
EXPECTED="$(python3 "$V30_ROOT/tests/lib/v30_host_check.py" expected-units "$V30_ROOT/server")"

# --- Core alone ---------------------------------------------------------------
install_core "$OUT/install.log" || { pq_gate I-01 FAIL; stop "Core did not install"; }
core_only() { core_healthy core && v30_check "$HOST" "$OUT/core-no-web.json" web-absent; }
gate I-01 core_only
gate I-03_CORE v30_check "$HOST" "$OUT/core-units.json" units "$EXPECTED"
gate I-04_CORE v30_check "$HOST" "$OUT/core-files.json" files

# --- Optional Web -------------------------------------------------------------
WEB="$OUT/web-package"
if [[ -n "${DRLINK_WEB_PACKAGE_DIR:-}" ]]; then
  cp -r "$DRLINK_WEB_PACKAGE_DIR" "$WEB"; pq_note "WEB_PACKAGE=candidate"
else
  mkdir -p "$WEB/lib"; cp "$V30_ROOT"/{VERSION,install-web.sh,uninstall-web.sh} "$WEB/"
  cp "$V30_ROOT/lib/web-project-files.manifest" "$WEB/lib/"
  while read -r src _; do
    [[ -z "${src:-}" || "$src" == \#* ]] || install -D "$V30_ROOT/$src" "$WEB/$src"
  done <"$V30_ROOT/lib/web-project-files.manifest"
  pq_note "WEB_PACKAGE=staged from source; repeat with the candidate package"
fi
web_action() {
  tar -C "$WEB" -cf - . | pq_ssh "$HOST" "rm -rf /var/tmp/drlink-qual-web && mkdir -m 700 /var/tmp/drlink-qual-web && tar -C /var/tmp/drlink-qual-web -xf - &&
    sudo env DRLINK_WEB_SOURCE_HEAD=$HEAD DRLINK_WEB_SOURCE_REF=$HEAD bash /var/tmp/drlink-qual-web/$1-web.sh; rc=\$?; rm -rf /var/tmp/drlink-qual-web; exit \$rc" >"$OUT/web-$1.log" 2>&1
}
web_answers() {
  for _ in $(seq 1 30); do
    [[ "$(pq_ssh "$HOST" "curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1:8741/healthz" 2>/dev/null)" == 200 ]] && return 0
    sleep 2
  done
  return 1
}
web_installs() {
  web_action install && web_answers && v30_wait_running "$HOST" "$OUT/web-running.json" &&
    same_core "$OUT/core-running.json" "$OUT/web-running.json"
}
gate I-02 web_installs
gate I-03_WEB v30_check "$HOST" "$OUT/web-units.json" units "$EXPECTED"
gate I-04_WEB v30_check "$HOST" "$OUT/web-files.json" files
web_recovers() {
  local unit
  for unit in drlink-web.service drlink-console-core.service; do
    pq_ssh "$HOST" "sudo systemctl kill -s KILL $unit" || return 1
    web_answers || return 1
  done
  v30_wait_running "$HOST" "$OUT/web-killed.json" && same_core "$OUT/core-running.json" "$OUT/web-killed.json"
}
gate I-05 web_recovers

v30_observe "$HOST" "$OUT/before-web-removal.json"
web_removed() {
  web_action uninstall && v30_check "$HOST" "$OUT/web-removed.json" web-absent && core_healthy after-web &&
    v30_observe "$HOST" "$OUT/after-web-removal.json" && cmp -s "$OUT/before-web-removal.json" "$OUT/after-web-removal.json" &&
    same_core "$OUT/core-running.json" "$OUT/after-web-running.json"
}
gate I-07 web_removed

# --- Power loss during changes --------------------------------------------------
power_loss() {
  local before
  before="$(v30_boot_id "$HOST")" || return 1
  [[ -n "$before" ]] || return 1
  # The reset skips every shutdown step, as a power cut does.
  pq_ssh "$HOST" "sudo bash -c 'for i in \$(seq 1 400); do drlink set network-object crash-\$i type ip value 192.0.2.\$((i % 254 + 1)); done >/dev/null 2>&1 & sleep 12; echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger'" >/dev/null 2>&1
  v30_wait_reboot "$HOST" "$before" >"$OUT/boot-after-power-loss.txt" || return 1
  core_healthy after-power-loss && v30_check "$HOST" "$OUT/after-power-loss-database.json" database &&
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if 0 < d["saved"] < 400 else 1)' "$OUT/after-power-loss-database.json"
}
if [[ "${FRP_E2E_SKIP_POWER_LOSS:-}" == YES ]]; then pq_gate R-05 NOT_RUN; else gate R-05 power_loss; fi

# --- Start from nothing -----------------------------------------------------------
# Every service stopped, the database closed by its last user, then the services that may
# only read it start first.
cold_start() {
  pq_ssh "$HOST" 'sudo bash -s' >"$OUT/cold-start.txt" 2>&1 <<'SH' || return 1
set -eu
units="$(systemctl list-units --plain --no-legend --state=active "drlink-*" | awk '{print $1}')"
systemctl stop $units
drlink show network-objects >/dev/null
echo "side files: $(ls /var/lib/drlink | grep -c 'drlink.db-' || true)"
systemctl start drlink-egress.service drlink-tcp-egress.service
sleep 4
systemctl is-active drlink-egress.service drlink-tcp-egress.service
systemctl start $units
SH
  core_healthy cold-start
}
gate I-10 cold_start

# --- Removal --------------------------------------------------------------------
# One installation has one role: a Server refuses to become an Agent as well.
agent_refused() {
  ! v30_enroll_agent "$HOST" "$HOST" qual-same-host "$OUT/agent-enroll.log" &&
    grep -q "this host is a Data Relay Link Server" "$OUT/agent-enroll.log" &&
    pq_ssh "$HOST" 'for f in /etc/frp/client-id /etc/frp/frpc.toml /etc/frp/client-state.json /usr/local/bin/frpc /etc/systemd/system/drlink-client.service; do ! sudo test -e "$f" || { echo "$f"; exit 1; }; done' >"$OUT/agent-refused.txt" 2>&1 &&
    core_healthy after-agent-refused
}
gate I-08 agent_refused
removed_and_clean() {
  v30_run_script "$HOST" "$V30_ROOT/dist/uninstall-server.sh" "$OUT/uninstall-server-1.log" "" --yes &&
    v30_check "$HOST" "$OUT/removed-all.json" removed &&
    install_core "$OUT/reinstall.log" && core_healthy reinstall &&
    [[ "$(pq_ssh "$HOST" "sudo python3 - database /var/lib/drlink/drlink.db" <"$V30_ROOT/tests/lib/v30_host_check.py" | python3 -c 'import json,sys; print(json.load(sys.stdin)["saved"])')" == 0 ]] &&
    v30_run_script "$HOST" "$V30_ROOT/dist/uninstall-server.sh" "$OUT/uninstall-server-2.log" "" --yes &&
    v30_check "$HOST" "$OUT/removed-again.json" removed
}
gate I-09 removed_and_clean
[[ "$(pq_head_sha)" == "$HEAD" ]] || { pq_gate HEAD_UNCHANGED FAIL; finish; }
pq_gate HEAD_UNCHANGED PASS
finish
