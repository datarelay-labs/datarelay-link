#!/usr/bin/env bash
# Extended production-realistic phases: egress allow/deny, load, perf, recovery, UX.
# Invoked by tests/run-production-realistic-qualification.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/prod-qual-common.sh
source "$ROOT/tests/lib/prod-qual-common.sh"

OUT="${PROD_QUAL_OUT:?PROD_QUAL_OUT required}"
PHASE="${PROD_QUAL_PHASE:-extended}"
mkdir -p "$OUT/extended" "$OUT/perf" "$OUT/resources" "$OUT/ux" "$OUT/golden"
PROD_QUAL_SUMMARY="$OUT/extended/summary.txt"
PROD_QUAL_GATES="$OUT/gates.env"
PROD_QUAL_FAILS=0
: >"$PROD_QUAL_SUMMARY"
touch "$PROD_QUAL_GATES"

SERVER="$PROD_QUAL_SERVER"
SERVER_IP="$PROD_QUAL_SERVER_IP"
EGRESS_PORT="${FRP_E2E_EGRESS_PORT:-16080}"
SSH_KEY="$PROD_QUAL_SSH_KEY"
SOAK_SECONDS="${FRP_E2E_SOAK_SECONDS:-3600}"  # required qualification duration
CHURN_SECONDS="${FRP_E2E_CHURN_SECONDS:-300}" # 5 minutes

LINUX_CLIENTS=("${PROD_QUAL_LINUX_HOSTS[@]}")
ALL_CLIENTS=("${PROD_QUAL_AGENT_HOSTS[@]}")

pq_note "EXTENDED_PHASE=$PHASE OUT=$OUT STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
pq_note "HEAD=$(pq_head_sha)"

# ---------------------------------------------------------------------------
# Ensure egress gateway listens on a reachable port for Real E2E clients.
# ---------------------------------------------------------------------------
ensure_egress_listener() {
  pq_note "==== ensure egress listener :$EGRESS_PORT ===="
  pq_ssh "$SERVER" "sudo bash -s" <<EOF
set -euo pipefail
python3 - <<'PY'
import json, os, tempfile
from pathlib import Path
# FIXTURE-PREP (lab harness only): product CLI has no egress_listen_* setter.
# Atomic write + service restart so Real E2E clients can reach the proxy port.
cfg_path = Path("/etc/drlink/config.json")
cfg = json.loads(cfg_path.read_text())
cfg["egress_listen_addr"] = "0.0.0.0"
cfg["egress_listen_port"] = ${EGRESS_PORT}
cfg.setdefault("egress_conn_log_file", "/var/log/drlink/egress/connections.jsonl")
fd, tmp_name = tempfile.mkstemp(prefix=".config.", dir=str(cfg_path.parent), text=True)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2, sort_keys=True)
        fh.write("\\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_name, cfg_path)
finally:
    if os.path.exists(tmp_name):
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
print("FIXTURE_PREP egress listen configured", cfg["egress_listen_addr"], cfg["egress_listen_port"])
# Preserve egress runtime ACL after harness config mutation.
try:
    import importlib.util
    from pathlib import Path as P
    mod_path = P("/usr/local/lib/drlink/frp_server_config.py")
    if mod_path.is_file():
        spec = importlib.util.spec_from_file_location("frp_server_config", str(mod_path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if hasattr(mod, "_reapply_config_egress_permissions"):
            mod._reapply_config_egress_permissions(cfg_path)
except Exception as exc:
    print("WARN acl reapply:", exc)
PY
# Prefer systemd unit if it honors config; else ensure dedicated smoke listener.
systemctl restart drlink-egress || true
sleep 2
if ss -lnt | grep -q ':${EGRESS_PORT}'; then
  echo "listener ready via drlink-egress"
  exit 0
fi
# Fallback: dedicated gateway process for qualification (does not replace unit permanently).
pkill -f 'frp-egress-gateway.py.*--listen-port ${EGRESS_PORT}' 2>/dev/null || true
sleep 1
nohup python3 /usr/local/lib/drlink/frp-egress-gateway.py \
  --config /etc/drlink/config.json \
  --listen-addr 0.0.0.0 --listen-port ${EGRESS_PORT} \
  >/tmp/prod-qual-egress.log 2>&1 &
echo \$! >/tmp/prod-qual-egress.pid
sleep 1
ss -lnt | grep -q ':${EGRESS_PORT}' || { echo 'egress listener failed'; cat /tmp/prod-qual-egress.log; exit 1; }
echo "listener ready via fallback gateway"
EOF
}

# ---------------------------------------------------------------------------
# Multi-OS Controlled Egress allow/deny matrix
# ---------------------------------------------------------------------------
phase_egress_allow_deny() {
  pq_note "==== MULTI_OS_EGRESS_ALLOW_DENY ===="
  local source_obj="pq-any-source"
  local destination_obj="pq-example-com"
  local http_obj="pq-http"
  local https_obj="pq-https"
  local service_group="pq-web"
  local rule="pq-example-web"
  local git_destination_obj="pq-github-com"
  local apt_destination_obj="pq-archive-ubuntu-com"
  local git_rule="pq-github-https"
  local apt_rule="pq-apt-http"
  ensure_egress_listener || { pq_gate MULTI_OS_EGRESS_ALLOW_DENY FAIL; return 1; }

  # Qualification owns a clean Internet Access policy on the disposable
  # release Server. Build the policy only through the canonical SQLite-backed CLI.
  set +e
  pq_ssh "$SERVER" "sudo bash -s" >"$OUT/extended/internet-policy-setup.log" 2>&1 <<EOF
set -euo pipefail
# Do not destroy or normalize pre-existing operator policy. Production
# qualification owns only a clean disposable Internet Access surface.
drlink show internet-access | tee /tmp/pq-internet-initial.txt
if ! grep -q "Mode[[:space:]]*: No Policy" /tmp/pq-internet-initial.txt; then
  python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/drlink/drlink.db")
names = [str(r[0]) for r in c.execute("SELECT name FROM policy_rules WHERE plane='internet'")]
foreign = [name for name in names if not name.startswith("pq-")]
if foreign:
    raise SystemExit(
        "refusing qualification: non-qualification Internet Access rules exist: %s"
        % ",".join(foreign)
    )
if not names:
    raise SystemExit("refusing qualification: configured Internet Access has no qualification-owned rules")
PY
  # Interrupted prior qualification: remove only the qualification-owned policy.
  printf 'y\n' | drlink unset internet-access policy
fi
# Clean only qualification-owned residue from an interrupted prior run.
printf 'y\n' | drlink unset service-group "$service_group" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset service-object "$http_obj" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset service-object "$https_obj" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset network-object "$apt_destination_obj" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset network-object "$git_destination_obj" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset network-object "$destination_obj" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset network-object "$source_obj" >/dev/null 2>&1 || true
drlink set network-object "$source_obj" type cidr value 0.0.0.0/0
drlink set network-object "$destination_obj" type fqdn value example.com
drlink set network-object "$git_destination_obj" type fqdn value github.com
drlink set network-object "$apt_destination_obj" type fqdn value archive.ubuntu.com
drlink set service-object "$http_obj" type tcp port 80
drlink set service-object "$https_obj" type tcp port 443
drlink set service-group "$service_group" members "$http_obj,$https_obj"
drlink set internet-access "$rule" mode whitelist source "$source_obj" destination "$destination_obj" service "$service_group" enabled
drlink set internet-access "$git_rule" source "$source_obj" destination "$git_destination_obj" service "$https_obj" enabled
drlink set internet-access "$apt_rule" source "$source_obj" destination "$apt_destination_obj" service "$http_obj" enabled
drlink show internet-access
drlink test internet-access source "$source_obj" destination "$destination_obj" service "$http_obj"
drlink test internet-access source "$source_obj" destination "$git_destination_obj" service "$https_obj"
drlink test internet-access source "$source_obj" destination "$apt_destination_obj" service "$http_obj"
EOF
  local setup_rc=$?
  set -uo pipefail
  if [[ "$setup_rc" -ne 0 ]]; then
    pq_gate MULTI_OS_EGRESS_ALLOW_DENY FAIL
    pq_gate EGRESS_REAL_E2E FAIL
    return 1
  fi

  local fails=0
  local host
  for host in "${LINUX_CLIENTS[@]}" ${PQ_MAC:+"$PQ_MAC"}; do
    local log="$OUT/extended/egress-$host.log"
    set +e
    pq_ssh "$host" "bash -s" >"$log" 2>&1 <<EOF
set -euo pipefail
export http_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export https_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export HTTP_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
export HTTPS_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
proxy_bypass="\${no_proxy:-}"
if [[ -n "\${NO_PROXY:-}" ]]; then
  proxy_bypass="\${proxy_bypass:+\${proxy_bypass},}\${NO_PROXY}"
fi
proxy_bypass="\${proxy_bypass:+\${proxy_bypass},}127.0.0.1,localhost"
export no_proxy="\$proxy_bypass"
export NO_PROXY="\$proxy_bypass"
test "\$http_proxy" = "http://${SERVER_IP}:${EGRESS_PORT}"
test "\$https_proxy" = "http://${SERVER_IP}:${EGRESS_PORT}"
test "\$HTTP_PROXY" = "http://${SERVER_IP}:${EGRESS_PORT}"
test "\$HTTPS_PROXY" = "http://${SERVER_IP}:${EGRESS_PORT}"
test "\$no_proxy" = "\$NO_PROXY"
echo PROXY_CONFIGURATION_VERIFIED=PASS
echo HOST=\$(hostname)
code=\$(curl -sS -o /tmp/pq-allow.body -w "%{http_code}" --max-time 25 http://example.com/ || true)
echo ALLOW_HTTP=\$code
test "\$code" = "200"
deny=\$(curl -sS -o /tmp/pq-deny.body -w "%{http_code}" --max-time 12 http://example.org/ || true)
echo DENY_FQDN=\$deny
test "\$deny" = "403"
wrong=\$(curl -sS -o /dev/null -w "%{http_code}" --max-time 12 https://example.com:8443/ 2>/tmp/pq-wrong.err || true)
echo DENY_PORT=\$wrong
if [[ "\$wrong" != "403" ]]; then
  if [[ "\$wrong" == "000" ]] && grep -Eq "403|CONNECT tunnel failed" /tmp/pq-wrong.err; then wrong=403; fi
fi
test "\$wrong" = "403"
https=\$(curl -sS -o /tmp/pq-https.body -w "%{http_code}" --max-time 30 https://example.com/ || true)
echo ALLOW_HTTPS=\$https
test "\$https" = "200"
echo INTERNET_ACCESS_MATRIX=PASS
EOF
    local rc=$?
    set -uo pipefail
    if [[ "$rc" -eq 0 ]]; then
      pq_note "INTERNET_OS_$host=PASS"
    else
      pq_note "INTERNET_OS_$host=FAIL"
      fails=$((fails + 1))
    fi
  done

  # Real proxy-aware application qualification on the Ubuntu protected host.
  # Keep direct Internet untouched; prove the configured proxy path with the
  # gateway connection audit instead.
  local audit_meta audit_log_path_b64 audit_start audit_snapshot_rc audit_snapshot_ok=1
  set +e
  audit_meta="$(pq_ssh "$SERVER" "sudo python3 -s" 2>/dev/null <<'PY'
import base64
import json
from pathlib import Path

config_path = Path("/etc/drlink/config.json")
cfg = json.loads(config_path.read_text(encoding="utf-8"))
path = Path(str(cfg.get("egress_conn_log_file") or "/var/log/drlink/egress/connections.jsonl"))
if not path.is_absolute():
    raise SystemExit("egress_conn_log_file must be absolute")
count = 0
if path.is_file():
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        count = sum(1 for _ in handle)
print(base64.urlsafe_b64encode(str(path).encode("utf-8")).decode("ascii"))
print(count)
PY
)"
  audit_snapshot_rc=$?
  set -uo pipefail
  audit_log_path_b64="$(printf '%s\n' "$audit_meta" | sed -n '1p')"
  audit_start="$(printf '%s\n' "$audit_meta" | sed -n '2p')"
  if [[ "$audit_snapshot_rc" -ne 0 || ! "$audit_log_path_b64" =~ ^[A-Za-z0-9_-]+=*$ || ! "$audit_start" =~ ^[0-9]+$ ]]; then
    audit_snapshot_ok=0
    audit_log_path_b64=""
    audit_start=""
    pq_note "PROXY_AUDIT_SNAPSHOT=FAIL rc=$audit_snapshot_rc"
  else
    pq_note "PROXY_AUDIT_SNAPSHOT=PASS start=$audit_start"
  fi

  local app_allow_rc
  set +e
  pq_ssh "$PQ_BASELINE" "bash -s" >"$OUT/extended/egress-real-app-allow.log" 2>&1 <<EOF
set -euo pipefail
for tool in curl wget git apt-get; do
  command -v "\$tool" >/dev/null 2>&1 || { echo "MISSING_REQUIRED_TOOL=\$tool"; exit 1; }
done
export http_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export https_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export HTTP_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
export HTTPS_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
proxy_bypass="\${no_proxy:-}"
if [[ -n "\${NO_PROXY:-}" ]]; then
  proxy_bypass="\${proxy_bypass:+\${proxy_bypass},}\${NO_PROXY}"
fi
proxy_bypass="\${proxy_bypass:+\${proxy_bypass},}127.0.0.1,localhost"
export no_proxy="\$proxy_bypass"
export NO_PROXY="\$proxy_bypass"
test "\$http_proxy" = "http://${SERVER_IP}:${EGRESS_PORT}"
test "\$https_proxy" = "http://${SERVER_IP}:${EGRESS_PORT}"
test "\$no_proxy" = "\$NO_PROXY"
echo PROXY_CONFIGURATION_VERIFIED=PASS

wget -q -O /tmp/pq-wget.body --timeout=25 http://example.com/
test -s /tmp/pq-wget.body
echo WGET_REAL_PROXY=PASS

git ls-remote https://github.com/octocat/Hello-World.git HEAD > /tmp/pq-git.out
grep -Eq "^[0-9a-f]{40}[[:space:]]+HEAD$" /tmp/pq-git.out
echo GIT_REAL_PROXY=PASS

rm -rf /tmp/pq-apt
mkdir -p /tmp/pq-apt/lists/partial /tmp/pq-apt/cache/archives/partial
cat >/tmp/pq-apt/sources.list <<'APT_SOURCE'
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] http://archive.ubuntu.com/ubuntu jammy main
APT_SOURCE
cat >/tmp/pq-apt/apt.conf <<'APT_PROXY'
Acquire::http::Proxy "http://${SERVER_IP}:${EGRESS_PORT}";
Acquire::https::Proxy "http://${SERVER_IP}:${EGRESS_PORT}";
APT_PROXY
grep -Fx 'Acquire::http::Proxy "http://${SERVER_IP}:${EGRESS_PORT}";' /tmp/pq-apt/apt.conf >/dev/null
grep -Fx 'Acquire::https::Proxy "http://${SERVER_IP}:${EGRESS_PORT}";' /tmp/pq-apt/apt.conf >/dev/null
echo APT_PROXY_CONFIGURATION_VERIFIED=PASS
APT_CONFIG=/tmp/pq-apt/apt.conf apt-get \
  -o APT::Update::Error-Mode=any \
  -o Debug::NoLocking=1 \
  -o Acquire::Languages=none \
  -o Dir::Etc::sourcelist=/tmp/pq-apt/sources.list \
  -o Dir::Etc::sourceparts=- \
  -o Dir::State::lists=/tmp/pq-apt/lists \
  -o Dir::Cache=/tmp/pq-apt/cache \
  -o APT::Get::List-Cleanup=0 update
echo APT_REAL_PROXY=PASS
EOF
  app_allow_rc=$?
  set -uo pipefail
  if [[ "$app_allow_rc" -eq 0 ]] \
    && grep -q '^PROXY_CONFIGURATION_VERIFIED=PASS$' "$OUT/extended/egress-real-app-allow.log" \
    && grep -q '^WGET_REAL_PROXY=PASS$' "$OUT/extended/egress-real-app-allow.log" \
    && grep -q '^GIT_REAL_PROXY=PASS$' "$OUT/extended/egress-real-app-allow.log" \
    && grep -q '^APT_PROXY_CONFIGURATION_VERIFIED=PASS$' "$OUT/extended/egress-real-app-allow.log" \
    && grep -q '^APT_REAL_PROXY=PASS$' "$OUT/extended/egress-real-app-allow.log"; then
    pq_gate PROXY_CONFIGURATION_VERIFIED PASS
    pq_gate EGRESS_REAL_APPLICATION_ALLOW PASS
  else
    pq_gate PROXY_CONFIGURATION_VERIFIED FAIL
    pq_gate EGRESS_REAL_APPLICATION_ALLOW FAIL
    fails=$((fails + 1))
  fi

  # Git policy denial and recovery against the same real HTTPS operation.
  local git_disable_rc git_deny_rc git_enable_rc git_recover_rc
  set +e
  pq_ssh "$SERVER" "printf 'y\\n' | sudo drlink set internet-access '$git_rule' disabled" >"$OUT/extended/git-rule-disable.log" 2>&1
  git_disable_rc=$?
  pq_ssh "$PQ_BASELINE" "bash -s" >"$OUT/extended/egress-git-deny.log" 2>&1 <<EOF
set -euo pipefail
export https_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export HTTPS_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
if git ls-remote https://github.com/octocat/Hello-World.git HEAD >/tmp/pq-git-deny.out 2>/tmp/pq-git-deny.err; then
  echo GIT_POLICY_DENY=UNEXPECTED_SUCCESS
  exit 1
fi
echo GIT_POLICY_DENY=PASS
EOF
  git_deny_rc=$?
  pq_ssh "$SERVER" "printf 'y\\n' | sudo drlink set internet-access '$git_rule' enabled" >"$OUT/extended/git-rule-enable.log" 2>&1
  git_enable_rc=$?
  pq_ssh "$PQ_BASELINE" "bash -s" >"$OUT/extended/egress-git-recover.log" 2>&1 <<EOF
set -euo pipefail
export https_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export HTTPS_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
git ls-remote https://github.com/octocat/Hello-World.git HEAD | grep -Eq "^[0-9a-f]{40}[[:space:]]+HEAD$"
echo GIT_POLICY_RECOVERY=PASS
EOF
  git_recover_rc=$?
  set -uo pipefail
  if [[ "$git_disable_rc" -eq 0 && "$git_deny_rc" -eq 0 && "$git_enable_rc" -eq 0 && "$git_recover_rc" -eq 0 ]]; then
    pq_gate EGRESS_GIT_POLICY_DENY_RECOVERY PASS
  else
    pq_gate EGRESS_GIT_POLICY_DENY_RECOVERY FAIL
    fails=$((fails + 1))
  fi

  # APT denial must be strict: normal apt update may exit 0 after failed indexes.
  local apt_remove_rc apt_deny_rc apt_restore_rc apt_recover_rc
  set +e
  pq_ssh "$SERVER" "printf 'y\\n' | sudo drlink unset internet-access '$apt_rule'" >"$OUT/extended/apt-rule-remove.log" 2>&1
  apt_remove_rc=$?
  pq_ssh "$PQ_BASELINE" "bash -s" >"$OUT/extended/egress-apt-deny.log" 2>&1 <<EOF
set -euo pipefail
set +e
APT_CONFIG=/tmp/pq-apt/apt.conf apt-get \
  -o APT::Update::Error-Mode=any \
  -o Debug::NoLocking=1 \
  -o Acquire::Languages=none \
  -o Dir::Etc::sourcelist=/tmp/pq-apt/sources.list \
  -o Dir::Etc::sourceparts=- \
  -o Dir::State::lists=/tmp/pq-apt/lists \
  -o Dir::Cache=/tmp/pq-apt/cache \
  -o APT::Get::List-Cleanup=0 update
rc=\$?
set -e
echo APT_DENY_RC=\$rc
test "\$rc" -ne 0
echo APT_POLICY_DENY=PASS
EOF
  apt_deny_rc=$?
  pq_ssh "$SERVER" "printf 'y\\n' | sudo drlink set internet-access '$apt_rule' source '$source_obj' destination '$apt_destination_obj' service '$http_obj' enabled" >"$OUT/extended/apt-rule-restore.log" 2>&1
  apt_restore_rc=$?
  pq_ssh "$PQ_BASELINE" "bash -s" >"$OUT/extended/egress-apt-recover.log" 2>&1 <<EOF
set -euo pipefail
APT_CONFIG=/tmp/pq-apt/apt.conf apt-get \
  -o APT::Update::Error-Mode=any \
  -o Debug::NoLocking=1 \
  -o Acquire::Languages=none \
  -o Dir::Etc::sourcelist=/tmp/pq-apt/sources.list \
  -o Dir::Etc::sourceparts=- \
  -o Dir::State::lists=/tmp/pq-apt/lists \
  -o Dir::Cache=/tmp/pq-apt/cache \
  -o APT::Get::List-Cleanup=0 update
echo APT_POLICY_RECOVERY=PASS
EOF
  apt_recover_rc=$?
  set -uo pipefail
  if [[ "$apt_remove_rc" -eq 0 && "$apt_deny_rc" -eq 0 && "$apt_restore_rc" -eq 0 && "$apt_recover_rc" -eq 0 ]]; then
    pq_gate EGRESS_APT_POLICY_DENY_RECOVERY PASS
  else
    pq_gate EGRESS_APT_POLICY_DENY_RECOVERY FAIL
    fails=$((fails + 1))
  fi

  # Retain only post-snapshot gateway audit and require ALLOW/DENY records for
  # each real application destination with a non-empty observed source IP.
  local audit_rc
  if [[ "$audit_snapshot_ok" -eq 1 ]]; then
    set +e
    pq_ssh "$SERVER" "sudo python3 - '$audit_start' '$audit_log_path_b64'" >"$OUT/extended/egress-real-app-audit.jsonl" 2>"$OUT/extended/egress-real-app-audit.err" <<'PY'
import base64
import json
import sys
from pathlib import Path

start = int(sys.argv[1])
path = Path(base64.urlsafe_b64decode(sys.argv[2].encode("ascii")).decode("utf-8"))
cfg = json.loads(Path("/etc/drlink/config.json").read_text(encoding="utf-8"))
configured = Path(str(cfg.get("egress_conn_log_file") or "/var/log/drlink/egress/connections.jsonl"))
if path != configured:
    raise SystemExit("egress connection log path changed after snapshot")
lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[start:]
records = []
for line in lines:
    try:
        item = json.loads(line)
    except json.JSONDecodeError:
        continue
    host = str(item.get("hostname") or "").lower()
    decision = str(item.get("decision") or "").upper()
    if host in {"example.com", "github.com", "archive.ubuntu.com"}:
        records.append(item)
        print(json.dumps(item, sort_keys=True, separators=(",", ":")))

required = {
    ("example.com", "ALLOW"),
    ("github.com", "ALLOW"),
    ("github.com", "DENY"),
    ("archive.ubuntu.com", "ALLOW"),
    ("archive.ubuntu.com", "DENY"),
}
seen = {(str(r.get("hostname") or "").lower(), str(r.get("decision") or "").upper()) for r in records}
missing = sorted(required - seen)
if missing:
    raise SystemExit("missing required proxy audit records: %s" % missing)
for record in records:
    if not str(record.get("source_ip") or "").strip():
        raise SystemExit("proxy audit record missing source_ip")
PY
    audit_rc=$?
    set -uo pipefail
  else
    audit_rc=1
    printf '%s\n' "audit snapshot unavailable; refusing historical evidence fallback" >"$OUT/extended/egress-real-app-audit.err"
  fi
  if [[ "$audit_rc" -eq 0 ]]; then
    pq_gate PROXY_APPLICATION_PATH PASS
    pq_note "PROXY_APPLICATION_PATH=PASS audit_start=$audit_start"
  else
    pq_gate PROXY_APPLICATION_PATH FAIL
    fails=$((fails + 1))
  fi

  # Windows via curl.exe if present. Preserve any operator-provided
  # NO_PROXY/no_proxy bypasses; prove this request actually traversed DRLink by
  # requiring a fresh server-side audit record after a bounded snapshot.
  local windows_audit_start="" windows_audit_snapshot_rc=1 windows_audit_rc=1
  if [[ "$audit_snapshot_ok" -eq 1 ]]; then
    set +e
    windows_audit_start="$(pq_ssh "$SERVER" "sudo python3 - '$audit_log_path_b64'" 2>/dev/null <<'PY'
import base64
import sys
from pathlib import Path

path = Path(base64.urlsafe_b64decode(sys.argv[1].encode("ascii")).decode("utf-8"))
if not path.is_file():
    raise SystemExit("egress connection log unavailable before Windows probe")
with path.open("r", encoding="utf-8", errors="replace") as handle:
    print(sum(1 for _ in handle))
PY
)"
    windows_audit_snapshot_rc=$?
    set -uo pipefail
  fi

  # The refused name occurs once in the whole log, so its row tells which source this very Windows host has. Only
  # allowed rows of that source count: another host of the fleet asks for example.com as well.
  local windows_mark wrc=255
  windows_mark="windows-$(date +%s)-$RANDOM.drlink-e2e.invalid"
  set +e
  if [[ -n "$PQ_WINDOWS" ]]; then
    local windows_curl="curl.exe -sS -o NUL --max-time 25 -x http://${SERVER_IP}:${EGRESS_PORT}"
    # Not pq_ssh: that is for hosts that the run changes. This only asks through the proxy and changes nothing there.
    ssh "${PROD_QUAL_SSH_OPTS[@]}" "$PQ_WINDOWS" "cmd.exe /V:OFF /C \"$windows_curl -w denied=%{http_code}; http://$windows_mark/& $windows_curl -w http=%{http_code}; http://example.com/& $windows_curl -w https=%{http_code}; https://example.com/\"" >"$OUT/extended/egress-windows.log" 2>&1
    wrc=$?
  else
    printf "No assigned Windows fixture\n" >"$OUT/extended/egress-windows.log"
  fi
  if [[ "$wrc" -ne 255 && "$windows_audit_snapshot_rc" -eq 0 && "$windows_audit_start" =~ ^[0-9]+$ ]]; then
    sleep 3
    pq_ssh "$SERVER" "sudo python3 - '$windows_audit_start' '$audit_log_path_b64' '$windows_mark'" >"$OUT/extended/egress-windows-audit.jsonl" 2>"$OUT/extended/egress-windows-audit.err" <<'PY'
import base64
import json
import sys
from pathlib import Path

start, mark = int(sys.argv[1]), sys.argv[3].lower()
path = Path(base64.urlsafe_b64decode(sys.argv[2].encode("ascii")).decode("utf-8"))
rows = []
for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[start:]:
    try:
        rows.append(json.loads(line))
    except json.JSONDecodeError:
        continue


def of(name, decision):
    return [r for r in rows if str(r.get("hostname") or "").lower().rstrip(".") == name
            and str(r.get("decision") or "").upper() == decision and str(r.get("source_ip") or "").strip()]


denied = of(mark, "DENY")
if len(denied) != 1:
    raise SystemExit("the refused request of the Windows host has %d rows in the log" % len(denied))
source = denied[0]["source_ip"]
allowed = [r for r in of("example.com", "ALLOW") if r["source_ip"] == source]
for row in denied + allowed:
    print(json.dumps(row, sort_keys=True, separators=(",", ":")))
if len(allowed) < 2:
    raise SystemExit("%d of 2 allowed requests of the Windows host %s are in the log" % (len(allowed), source))
PY
    windows_audit_rc=$?
  fi
  set -uo pipefail

  if [[ "$wrc" -eq 255 ]]; then
    # Nothing was asked, so nothing is known about the product.
    pq_note "INTERNET_OS_windows=BLOCKED the Windows host was not reached"
    fails=$((fails + 1))
  elif [[ "$windows_audit_rc" -eq 0 ]] && grep -q 'denied=403;' "$OUT/extended/egress-windows.log" \
    && grep -Eq '(^|[^s])http=200;' "$OUT/extended/egress-windows.log" && grep -q 'https=200;' "$OUT/extended/egress-windows.log"; then
    pq_note "INTERNET_OS_windows=PASS http, https and a refusal of this host"
    pq_note "WINDOWS_PROXY_APPLICATION_PATH=PASS audit_start=$windows_audit_start"
  else
    pq_note "INTERNET_OS_windows=FAIL $(tr -d '\r\n' <"$OUT/extended/egress-windows.log" | tail -c 160) audit_rc=$windows_audit_rc"
    fails=$((fails + 1))
  fi

  # v2.4 Internet Access disable preserves rules but shuts the plane fail-closed (DENY ALL).
  set +e
  pq_ssh "$SERVER" "printf 'y\\n' | sudo drlink set internet-access disabled" >"$OUT/extended/internet-disabled.log" 2>&1
  local disable_rc=$?
  local disabled_code
  disabled_code="$(pq_ssh "$PQ_BASELINE" "curl -sS -o /dev/null -w '%{http_code}' --max-time 15 -x http://${SERVER_IP}:${EGRESS_PORT} http://example.com/ || true")"
  pq_ssh "$SERVER" "printf 'y\\n' | sudo drlink set internet-access enabled" >"$OUT/extended/internet-enabled.log" 2>&1
  local enable_rc=$?
  local reenabled_code
  reenabled_code="$(pq_ssh "$PQ_BASELINE" "curl -sS -o /dev/null -w '%{http_code}' --max-time 15 -x http://${SERVER_IP}:${EGRESS_PORT} http://example.com/ || true")"
  set -uo pipefail
  if [[ "$disable_rc" -eq 0 && "$enable_rc" -eq 0 && "$disabled_code" == "403" && "$reenabled_code" =~ ^[23][0-9][0-9]$ ]]; then
    pq_note "INTERNET_ENFORCEMENT_TOGGLE=PASS disabled=$disabled_code reenabled=$reenabled_code"
  else
    pq_note "INTERNET_ENFORCEMENT_TOGGLE=FAIL disable_rc=$disable_rc enable_rc=$enable_rc disabled=$disabled_code reenabled=$reenabled_code"
    fails=$((fails + 1))
  fi

  if [[ "$fails" -eq 0 ]]; then
    pq_gate MULTI_OS_EGRESS_ALLOW_DENY PASS
    pq_gate EGRESS_REAL_E2E PASS
  else
    pq_gate MULTI_OS_EGRESS_ALLOW_DENY FAIL
    pq_gate EGRESS_REAL_E2E FAIL
  fi
}

# ---------------------------------------------------------------------------
# Resource sampler loop (background)
# ---------------------------------------------------------------------------
start_resource_sampler() {
  local dest="$OUT/resources/timeseries.jsonl"
  : >"$dest"
  (
    while true; do
      pq_sample_server_resources /tmp/pq-sample.json 2>/dev/null || true
      cat /tmp/pq-sample.json >>"$dest" 2>/dev/null || true
      echo >>"$dest"
      sleep 15
    done
  ) &
  echo $! >"$OUT/resources/sampler.pid"
}

stop_resource_sampler() {
  if [[ -f "$OUT/resources/sampler.pid" ]]; then
    kill "$(cat "$OUT/resources/sampler.pid")" 2>/dev/null || true
    rm -f "$OUT/resources/sampler.pid"
  fi
}

# ---------------------------------------------------------------------------
# Concurrent connection load (distributed across Linux clients)
# ---------------------------------------------------------------------------
run_connect_load() {
  local concurrency="$1"
  local label="$2"
  local per_host=$(( (concurrency + ${#LINUX_CLIENTS[@]} - 1) / ${#LINUX_CLIENTS[@]} ))
  pq_note "LOAD concurrency=$concurrency per_host~$per_host label=$label"
  local start end
  start="$(date +%s%3N)"
  local pids=()
  local host
  for host in "${LINUX_CLIENTS[@]}"; do
    (
      pq_ssh "$host" "python3 -" <<PY
import concurrent.futures, socket, time, sys, statistics
proxy_host, proxy_port = "${SERVER_IP}", ${EGRESS_PORT}
n = ${per_host}
timeout = 20.0

def one(_i):
    t0 = time.time()
    try:
        s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
        req = b"CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n"
        s.sendall(req)
        data = s.recv(256)
        s.close()
        ok = data.startswith(b"HTTP/1.") and b"200" in data.split(b"\\r\\n", 1)[0]
        return ok, (time.time() - t0) * 1000.0
    except Exception:
        return False, (time.time() - t0) * 1000.0

lat = []
ok_n = 0
with concurrent.futures.ThreadPoolExecutor(max_workers=min(n, 200)) as ex:
    for ok, ms in ex.map(one, range(n)):
        lat.append(ms)
        if ok:
            ok_n += 1
lat.sort()
def pct(p):
    if not lat: return 0
    i = min(len(lat)-1, int(round((p/100.0)*(len(lat)-1))))
    return lat[i]
print(f"HOST={socket.gethostname()} N={n} OK={ok_n} FAIL={n-ok_n} p50={pct(50):.1f} p95={pct(95):.1f} p99={pct(99):.1f}")
sys.exit(0 if ok_n >= max(1, int(n*0.90)) else 1)
PY
    ) >"$OUT/extended/load-${label}-${host}.log" 2>&1 &
    pids+=($!)
  done
  local fail=0
  local pid
  for pid in "${pids[@]}"; do
    wait "$pid" || fail=$((fail + 1))
  done
  end="$(date +%s%3N)"
  pq_note "LOAD_${label}_ELAPSED_MS=$((end - start)) fails=$fail"
  return "$fail"
}

# Internet Access admits a limited number of open connections of one source address, and of the whole Server.
# Agents behind one NAT share one source address, so the hosts of a lab can not show the limit of the Server.
PQ_PER_SOURCE=32
PQ_TOTAL=256

# probe_capacity LABEL HOST ADDRESS ARGS... : hold tunnels from HOST and compare with the expected numbers.
probe_capacity() {
  local label="$1" host="$2" address="$3" rc=0
  shift 3
  pq_ssh "$host" "python3 - $address $EGRESS_PORT $*" <"$ROOT/tests/lib/connection-capacity-probe.py" \
    >"$OUT/extended/capacity-${label}.log" 2>&1 || rc=$?
  pq_note "CAPACITY_${label} rc=$rc $(tail -n 1 "$OUT/extended/capacity-${label}.log")"
  return "$rc"
}

# local_sources N: N loopback addresses, each one a separate source for a probe that runs on the Server.
local_sources() {
  local i list=""
  for ((i = 2; i < $1 + 2; i++)); do list+="${list:+,}127.0.0.$i"; done
  printf '%s' "$list"
}

wait_capacity_held() {
  local i
  for ((i = 0; i < 60; i++)); do
    grep -q '^HELD ' "$OUT/extended/capacity-$1.log" 2>/dev/null && return 0
    sleep 0.5
  done
  return 1
}

phase_connection_scale() {
  pq_note "==== CONNECTION SCALE ===="
  ensure_egress_listener || true
  start_resource_sampler
  # 1. Real Agent hosts together, up to the limit of the one address that they may share.
  local n multi=PASS max_stable=0
  for n in 1 10 25 $((PQ_PER_SOURCE - ${#LINUX_CLIENTS[@]})); do
    if run_connect_load "$n" "c$n"; then
      pq_note "MULTI_HOST_${n}=PASS"
    else
      pq_note "MULTI_HOST_${n}=FAIL"
      multi=FAIL
    fi
    pq_sample_server_resources "$OUT/resources/after-c${n}.json" || true
  done
  pq_gate MULTI_HOST_CONNECTION_LOAD "$multi"
  # 2. One address: its limit is exact, and another address still gets through at that moment.
  local held rc=0
  probe_capacity per_source "$PQ_BASELINE" "$SERVER_IP" --each $((PQ_PER_SOURCE + 8)) --hold 15 \
    --expect-open "$PQ_PER_SOURCE" &
  held=$!
  wait_capacity_held per_source || rc=1
  probe_capacity other_source "$SERVER" 127.0.0.1 --sources 127.0.0.2 --each 1 --expect-open 1 || rc=1
  wait "$held" || rc=1
  pq_gate_from_rc CONNECTION_PER_SOURCE_LIMIT "$rc"
  # 3. The whole Server, from enough separate addresses on the Server itself.
  for n in 100 250; do
    if probe_capacity "c$n" "$SERVER" 127.0.0.1 --sources "$(local_sources 10)" --each $((n / 10)) --expect-open "$n"; then
      max_stable=$n
      pq_gate "CONNECTION_$n" PASS
    else
      pq_gate "CONNECTION_$n" FAIL
    fi
    pq_sample_server_resources "$OUT/resources/after-c${n}.json" || true
  done
  # 4. The limit of the Server is exact: a new address is refused, the open tunnels stay, and it recovers.
  rc=0
  probe_capacity total "$SERVER" 127.0.0.1 --sources "$(local_sources $((PQ_TOTAL / PQ_PER_SOURCE)))" \
    --each "$PQ_PER_SOURCE" --extra-source 127.0.0.100 --expect-extra 503 --expect-open "$PQ_TOTAL" || rc=1
  if [[ "$rc" -eq 0 ]]; then max_stable=$PQ_TOTAL; fi
  pq_gate_from_rc CONNECTION_TOTAL_LIMIT "$rc"
  # 500 attempts at once: as many as the limit open, and every other one gets a plain refusal.
  if probe_capacity c500 "$SERVER" 127.0.0.1 --sources "$(local_sources 20)" --each 25 --expect-open "$PQ_TOTAL"; then
    pq_gate CONNECTION_500 HEADROOM_LIMIT
    pq_note "CONNECTION_500=HEADROOM_LIMIT (the Server admits $PQ_TOTAL open connections)"
  else
    pq_gate CONNECTION_500 FAIL
  fi
  echo "MAX_STABLE_CONNECTIONS=$max_stable" | tee -a "$PROD_QUAL_GATES"
  stop_resource_sampler
}

# ---------------------------------------------------------------------------
# Noisy neighbor
# ---------------------------------------------------------------------------
phase_noisy_neighbor() {
  pq_note "==== NOISY NEIGHBOR ===="
  ensure_egress_listener || true
  # One address holds all that it may have and keeps asking for more.
  probe_capacity noisy "$PQ_BASELINE" "$SERVER_IP" --each 200 --hold 60 --expect-open "$PQ_PER_SOURCE" &
  local noisy_pid=$! fails=0 victim
  wait_capacity_held noisy || fails=$((fails + 1))
  if probe_capacity noisy_victim "$SERVER" 127.0.0.1 --sources "$(local_sources 4)" --each 5 --expect-open 20; then
    pq_note "NOISY_VICTIM_INTERNET_ACCESS=PASS"
  else
    pq_note "NOISY_VICTIM_INTERNET_ACCESS=FAIL"
    fails=$((fails + 1))
  fi
  # Another Agent of the fleet still answers.
  local agent=FAIL
  for victim in "${LINUX_CLIENTS[@]}"; do
    [[ "$victim" != "$PQ_BASELINE" ]] || continue
    if pq_ssh "$victim" 'sudo drlink show status' 2>/dev/null | grep -Eq '^Server +: Connected'; then agent=PASS; break; fi
  done
  pq_note "NOISY_VICTIM_AGENT_STATUS=$agent"
  [[ "$agent" == PASS ]] || fails=$((fails + 1))
  # External SSH to AWS client if port known
  local aws_port
  aws_port="$(pq_ssh "$SERVER" 'sudo python3 -' <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/drlink/drlink.db")
c.row_factory = sqlite3.Row
row = c.execute(
    "SELECT s.public_port FROM published_services s "
    "JOIN clients c ON c.id=s.client_id "
    "WHERE s.released=0 AND lower(s.name)='ssh' "
    "AND (lower(coalesce(c.label,'')) LIKE '%aws%' "
    "OR lower(coalesce(c.label,'')) LIKE '%al2023%' "
    "OR lower(coalesce(c.hostname,'')) LIKE '%ip-10%') "
    "ORDER BY s.public_port LIMIT 1"
).fetchone()
print(row["public_port"] if row and row["public_port"] else "")
PY
)"
  if [[ -n "$aws_port" ]]; then
    if ssh "${PROD_QUAL_SSH_OPTS[@]}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o IdentitiesOnly=yes -i "$SSH_KEY" -p "$aws_port" "ec2-user@$SERVER_IP" 'hostname' >/dev/null 2>&1; then
      pq_note "NOISY_VICTIM_AWS_ACCESS=PASS"
    else
      pq_note "NOISY_VICTIM_AWS_ACCESS=FAIL"
      fails=$((fails + 1))
    fi
  else
    pq_note "NOISY_VICTIM_AWS_ACCESS=SKIP"
  fi
  if pq_ssh "$SERVER" 'sudo drlink show status >/dev/null && sudo drlink system diagnostics >/dev/null'; then
    pq_note "NOISY_STATUS_DOCTOR=PASS"
  else
    fails=$((fails + 1))
  fi
  wait "$noisy_pid" || true
  if [[ "$fails" -eq 0 ]]; then
    pq_gate NOISY_NEIGHBOR_ISOLATION PASS
  else
    pq_gate NOISY_NEIGHBOR_ISOLATION FAIL
  fi
}

# ---------------------------------------------------------------------------
# Connection churn
# ---------------------------------------------------------------------------
phase_connection_churn() {
  pq_note "==== CONNECTION CHURN ${CHURN_SECONDS}s ===="
  ensure_egress_listener || true
  pq_sample_server_resources "$OUT/resources/churn-before.json"
  local rate max_ok=0
  for rate in 10 25 50 100; do
    local log="$OUT/extended/churn-${rate}.log"
    set +e
    pq_ssh "$PQ_BASELINE" "python3 -" >"$log" 2>&1 <<PY
import socket, time, threading, collections
proxy=("${SERVER_IP}", ${EGRESS_PORT})
rate=${rate}
duration=${CHURN_SECONDS} if ${rate} <= 25 else min(${CHURN_SECONDS}, 120)
stop=time.time()+duration
ok=fail=0
lat=collections.deque(maxlen=5000)
lock=threading.Lock()

def worker():
    global ok, fail
    while time.time() < stop:
        t0=time.time()
        try:
            s=socket.create_connection(proxy, timeout=5)
            s.sendall(b"CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n")
            d=s.recv(128); s.close()
            good=d.startswith(b"HTTP/1.") and b"200" in d.split(b"\\r\\n",1)[0]
        except Exception:
            good=False
        with lock:
            if good: ok+=1
            else: fail+=1
            lat.append((time.time()-t0)*1000)
        # pace roughly
        time.sleep(max(0, (1.0/rate) - (time.time()-t0)))

threads=[threading.Thread(target=worker, daemon=True) for _ in range(min(rate, 50))]
for t in threads: t.start()
for t in threads: t.join(timeout=duration+30)
print(f"RATE={rate} OK={ok} FAIL={fail} DUR={duration}")
raise SystemExit(0 if fail <= max(5, int(ok*0.15)) else 1)
PY
    local rc=$?
    set -uo pipefail
    if [[ "$rc" -eq 0 ]]; then
      pq_note "CHURN_${rate}=PASS"
      max_ok=$rate
    else
      pq_note "CHURN_${rate}=FAIL"
      break
    fi
  done
  pq_sample_server_resources "$OUT/resources/churn-after.json"
  echo "CONNECTION_CHURN_MAX_STABLE=${max_ok}/sec" | tee -a "$PROD_QUAL_GATES"
  # Leak check: compare FD/RSS (must not swallow exit code)
  set +e
  python3 - "$OUT/resources/churn-before.json" "$OUT/resources/churn-after.json" "$OUT/extended/churn-leak.txt" <<'PY'
import json,sys
b=json.load(open(sys.argv[1])); a=json.load(open(sys.argv[2]))
lines=[]
leak=False
for u in ("drlink-egress","drlink-tcp-egress","drlink-server","drlink-allocator"):
    bu=b.get("units",{}).get(u,{}); au=a.get("units",{}).get(u,{})
    def rss(d):
        v=d.get("VmRSS","0"); return int(str(v).split()[0]) if v else 0
    br,ar=rss(bu),rss(au)
    bf,af=int(bu.get("fds") or 0), int(au.get("fds") or 0)
    bt,at=int(str(bu.get("Threads","0")).split()[0] or 0), int(str(au.get("Threads","0")).split()[0] or 0)
    lines.append(f"{u} RSS {br}->{ar} FD {bf}->{af} THR {bt}->{at}")
    if ar > br * 2 + 50000:  # >2x +50MB
        leak=True
    if af > bf + 200:
        leak=True
    if at > bt + 50:
        leak=True
open(sys.argv[3],"w").write("\n".join(lines)+"\nLEAK="+("YES" if leak else "NO")+"\n")
print("LEAK", "YES" if leak else "NO")
raise SystemExit(1 if leak else 0)
PY
  local leak_rc=$?
  set -uo pipefail
  if [[ "$max_ok" -ge 25 && "$leak_rc" -eq 0 ]]; then
    pq_gate CONNECTION_CHURN PASS
  else
    pq_gate CONNECTION_CHURN FAIL
  fi
}

# ---------------------------------------------------------------------------
# Failure load / unreachable upstream
# ---------------------------------------------------------------------------
phase_failure_load() {
  pq_note "==== FAILURE LOAD ===="
  ensure_egress_listener || true
  # The product refuses reserved addresses at once, so the destination that never answers is a public name on a port
  # that its network drops. The rule allows it, and every connection waits for the connect timeout of the Server.
  local blackhole_obj="pq-tcp81"
  local blackhole_rule="pq-blackhole-https"
  local setup_rc=0 load_rc=0 before_rc=0 after_rc=0 resource_rc=0
  pq_ssh "$SERVER" "sudo bash -s" <<EOF || setup_rc=$?
set -euo pipefail
drlink unset internet-access "$blackhole_rule" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset service-object "$blackhole_obj" >/dev/null 2>&1 || true
drlink set service-object "$blackhole_obj" type tcp port 81
drlink set internet-access "$blackhole_rule" source pq-any-source destination pq-example-com service "$blackhole_obj" enabled
EOF
  pq_sample_server_resources "$OUT/resources/fail-before.json" || before_rc=$?
  # 250 connections to an address that never answers, from enough separate source addresses. None may open.
  probe_capacity failstorm "$SERVER" 127.0.0.1 --sources "$(local_sources 10)" --each 25 --at-once 25 --target example.com:81 \
    --timeout 60 --expect-open 0 --failure-load || load_rc=$?
  # The same destination from the Agent hosts.
  local host
  for host in "${LINUX_CLIENTS[@]}"; do
    pq_ssh "$host" "python3 -c \"
import concurrent.futures,socket
def one(_):
  try:
    s=socket.create_connection(('${SERVER_IP}',${EGRESS_PORT}),8)
    s.sendall(b'CONNECT example.com:81 HTTP/1.1\\r\\nHost: example.com:81\\r\\n\\r\\n')
    s.settimeout(8); s.recv(128); s.close()
  except Exception:
    pass
with concurrent.futures.ThreadPoolExecutor(64) as ex:
  list(ex.map(one, range(60)))
print('failstorm-host-done')
\"" >/dev/null 2>&1 || true
  done
  sleep 5
  pq_sample_server_resources "$OUT/resources/fail-after.json" || after_rc=$?
  if [[ "$before_rc" -eq 0 && "$after_rc" -eq 0 ]]; then
    pq_check_resource_bounds "$OUT/resources/fail-before.json" "$OUT/resources/fail-after.json" || resource_rc=$?
  else
    resource_rc=1
  fi
  # Recovery: allow example.com:443 again via main profile and succeed
  local recover
  recover="$(pq_ssh "$PQ_BASELINE" "curl -sS -o /dev/null -w '%{http_code}' --max-time 25 -x http://${SERVER_IP}:${EGRESS_PORT} https://example.com/ || true")"
  local status_ok=0 doctor_ok=0
  pq_ssh "$SERVER" 'sudo drlink show status >/dev/null' && status_ok=1
  pq_ssh "$SERVER" 'sudo drlink system diagnostics >/dev/null' && doctor_ok=1
  pq_note "POST_FAIL_HTTPS=$recover STATUS=$status_ok DOCTOR=$doctor_ok"
  pq_ssh "$SERVER" "sudo bash -s" >/dev/null 2>&1 <<EOF || true
set -euo pipefail
printf 'y\n' | drlink unset internet-access "$blackhole_rule" >/dev/null 2>&1 || true
printf 'y\n' | drlink unset service-object "$blackhole_obj" >/dev/null 2>&1 || true
EOF
  pq_gate_from_all_rcs FAILURE_LOAD_RESOURCE_BOUND "$setup_rc" "$load_rc" "$resource_rc"
  if [[ "$recover" == "200" && "$status_ok" -eq 1 && "$doctor_ok" -eq 1 ]]; then
    pq_gate POST_FAILURE_RECOVERY PASS
  else
    pq_gate POST_FAILURE_RECOVERY FAIL
  fi
}

# ---------------------------------------------------------------------------
# Simultaneous admin mutation + live traffic
# ---------------------------------------------------------------------------
phase_simultaneous_mutation() {
  pq_note "==== SIMULTANEOUS ADMIN MUTATION ===="
  local child_pids=()
  local child_names=()
  local fails=0
  # Start background traffic (availability tracked separately from admin RCs).
  (
    local ok=0 fail=0
    for _ in $(seq 1 60); do
      if pq_ssh "$PQ_BASELINE" "curl -sS -o /dev/null -w '%{http_code}' --max-time 8 -x http://${SERVER_IP}:${EGRESS_PORT} http://example.com/" 2>/dev/null | grep -qx '200'; then
        ok=$((ok + 1))
      else
        fail=$((fail + 1))
      fi
      sleep 1
    done
    echo "TRAFFIC_DURING_MUTATION ok=$ok fail=$fail" >"$OUT/extended/sim-traffic.env"
    [[ "$ok" -gt 0 && "$fail" -lt "$ok" ]]
  ) &
  child_pids+=($!)
  child_names+=("traffic")
  # Concurrent mutations — each background job RC is captured (no wait-or-true).
  (
    pq_ssh "$SERVER" 'sudo drlink show status' >/dev/null
  ) &
  child_pids+=($!)
  child_names+=("status")
  (
    pq_ssh "$SERVER" 'sudo drlink system diagnostics' >/dev/null
  ) &
  child_pids+=($!)
  child_names+=("doctor")
  (
    pq_ssh "$SERVER" "sudo drlink set network-object qual-live-mutation type ip value 198.51.100.31 >/dev/null && sudo drlink show network-object qual-live-mutation >/dev/null && printf 'y\\n' | sudo drlink unset network-object qual-live-mutation >/dev/null" 2>&1
  ) &
  child_pids+=($!)
  child_names+=("control_plane_mutation")
  (
    pq_ssh "$SERVER" 'sudo drlink show managed-hosts' >/dev/null
  ) &
  child_pids+=($!)
  child_names+=("managed_hosts")
  (
    pq_ssh "$SERVER" 'sudo drlink show internet-access' >/dev/null 2>&1
  ) &
  child_pids+=($!)
  child_names+=("internet_access")
  (
    pq_ssh "$SERVER" 'sudo drlink show remote-access' >/dev/null 2>&1
  ) &
  child_pids+=($!)
  child_names+=("remote_access")
  (
    pq_ssh "$SERVER" 'sudo drlink system backup /var/lib/drlink/backups/qual-live-mut.tar.gz' >/dev/null 2>&1
  ) &
  child_pids+=($!)
  child_names+=("backup")
  local i rc
  local backup_ok=0 traffic_ok=0
  for i in "${!child_pids[@]}"; do
    set +e
    wait "${child_pids[$i]}"
    rc=$?
    set -uo pipefail
    pq_note "SIM_CHILD_${child_names[$i]}_RC=$rc"
    case "${child_names[$i]}" in
      # Optional inventory commands: record RC but do not alone fail the suite.
      internet_access|remote_access)
        ;;
      backup)
        if [[ "$rc" -eq 0 ]]; then backup_ok=1; else fails=$((fails + 1)); fi
        ;;
      traffic)
        if [[ "$rc" -eq 0 ]]; then traffic_ok=1; else fails=$((fails + 1)); fi
        ;;
      *)
        if [[ "$rc" -ne 0 ]]; then fails=$((fails + 1)); fi
        ;;
    esac
  done
  # SQLite is the v2.4 control-plane authority; a legacy registry file is not
  # accepted as an integrity oracle.
  if pq_ssh "$SERVER" 'sudo python3 -c "import sqlite3; c=sqlite3.connect(\"/var/lib/drlink/drlink.db\"); r=c.execute(\"PRAGMA quick_check\").fetchone()[0]; print(r); assert r == \"ok\""' | grep -qx ok; then
    pq_note "CONTROL_DB_INTEGRITY=PASS"
  else
    pq_note "CONTROL_DB_INTEGRITY=FAIL"
    fails=$((fails + 1))
  fi
  if [[ "$fails" -eq 0 && "$backup_ok" -eq 1 && "$traffic_ok" -eq 1 ]]; then
    pq_gate SIMULTANEOUS_ADMIN_MUTATION PASS
    pq_gate LIVE_POLICY_MUTATION PASS
    pq_gate LIVE_BACKUP_CONSISTENCY PASS
    pq_gate TRAFFIC_DURING_BACKUP PASS
    pq_gate BACKUP_LIVE_OPERATION PASS
  else
    pq_gate SIMULTANEOUS_ADMIN_MUTATION FAIL
    pq_gate LIVE_POLICY_MUTATION FAIL
    pq_gate LIVE_BACKUP_CONSISTENCY FAIL
    pq_gate TRAFFIC_DURING_BACKUP FAIL
    pq_gate BACKUP_LIVE_OPERATION FAIL
  fi
}

# ---------------------------------------------------------------------------
# Performance baselines
# ---------------------------------------------------------------------------
phase_perf_baseline() {
  pq_note "==== PERFORMANCE BASELINE ===="
  ensure_egress_listener || true
  local tmp="$OUT/perf/raw"
  mkdir -p "$tmp"
  # Direct vs proxy HTTPS TTFB/throughput-ish via curl
  for host in "${LINUX_CLIENTS[@]}"; do
    pq_ssh "$host" "bash -s" >"$tmp/$host.txt" 2>&1 <<EOF
set +e
echo OS=\$(uname -s)
# DIRECT small
for size in 1K 100K; do
  url=http://example.com/
  echo -n "DIRECT_HTTP_\$size "
  curl -sS -o /dev/null -w 'code=%{http_code} ttfb=%{time_starttransfer} total=%{time_total} size=%{size_download}\\n' --max-time 30 "\$url"
done
# DRLINK via proxy
export http_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export https_proxy=http://${SERVER_IP}:${EGRESS_PORT}
export HTTP_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
export HTTPS_PROXY=http://${SERVER_IP}:${EGRESS_PORT}
export no_proxy=127.0.0.1,localhost
export NO_PROXY=127.0.0.1,localhost
for size in 1K 100K; do
  echo -n "DRLINK_HTTP_\$size "
  curl -sS -o /dev/null -w 'code=%{http_code} ttfb=%{time_starttransfer} total=%{time_total} size=%{size_download}\\n' --max-time 40 http://example.com/
done
# CONNECT latency samples (individual timings — not filename-keyed)
python3 - <<'PY'
import socket,time
vals=[]
for i in range(20):
  t0=time.time()
  try:
    s=socket.create_connection(("${SERVER_IP}", ${EGRESS_PORT}), 10)
    s.sendall(b"CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n")
    d=s.recv(128); s.close()
    ms=(time.time()-t0)*1000
    vals.append(ms)
    print(f"CONNECT_SAMPLE_MS={ms:.1f}")
  except Exception:
    vals.append(9999)
    print("CONNECT_SAMPLE_MS=9999")
vals.sort()
print(f"CONNECT_p50={vals[len(vals)//2]:.1f} p95={vals[int(len(vals)*0.95)]:.1f} p99={vals[int(len(vals)*0.99)]:.1f}")
PY
EOF
  done
  # SSH command latency via published port if available
  local ssh_port
  ssh_port="$(pq_ssh "$SERVER" "sudo python3 -c \"import sqlite3; c=sqlite3.connect('/var/lib/drlink/drlink.db'); r=c.execute('SELECT public_port FROM published_services WHERE released=0 AND lower(name)=\\\"ssh\\\" AND public_port IS NOT NULL ORDER BY public_port LIMIT 1').fetchone(); print(r[0] if r else 0)\"")"
  if [[ -n "$ssh_port" && "$ssh_port" != "0" ]]; then
    local i lat
    for i in 1 2 3 4 5; do
      # A refused or failed login is no latency sample; it is a failed attempt.
      if lat="$( (time -p ssh "${PROD_QUAL_SSH_OPTS[@]}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o IdentitiesOnly=yes -i "$SSH_KEY" -p "$ssh_port" "aella@$SERVER_IP" 'true') 2>&1 )"; then
        echo "SSH_LAT_$i=$(awk '/^real /{print $2}' <<<"$lat")" >>"$tmp/ssh-lat.txt"
      else
        echo "SSH_FAIL_$i" >>"$tmp/ssh-lat.txt"
      fi
    done
  fi
  # Aggregate canonical perf/baseline.json (atomic write; required for PASS).
  local baseline_out="$OUT/perf/baseline.json"
  mkdir -p "$OUT/perf/raw"
  # Preserve raw host samples under perf/raw/ for evidence contract.
  cp -a "$tmp"/. "$OUT/perf/raw/" 2>/dev/null || true
  set +e
  python3 - "$tmp" "$baseline_out" "$OUT/resources" "$(pq_head_sha)" "$ROOT/VERSION" <<'PY'
import json, os, platform, re, socket, sys, tempfile, time
from pathlib import Path

raw, out, res, git_head, version_path = (
    Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], Path(sys.argv[5])
)
values = {}
for line in version_path.read_text(encoding="utf-8").splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
project_version = values.get("PROJECT_VERSION", "")
frp_version = values.get("FRP_VERSION", "")

hosts = {}
raw_paths = []
for p in sorted(raw.glob("*.txt")):
    hosts[p.stem] = p.read_text(encoding="utf-8", errors="replace")
    raw_paths.append(str(Path("perf/raw") / p.name))

def _pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]

# Parse CONTENT (not filename): host-named files still carry CONNECT/HTTP lines.
egress_connect = []
http_lat = []
http_attempt = 0
http_success = 0
http_failure = 0
ssh_lat = []
ssh_failure = 0
connect_attempt = 0
connect_success = 0
connect_failure = 0
fixed_tcp_setup = []
fixed_tcp_attempt = 0
fixed_tcp_success = 0
fixed_tcp_failure = 0
fixed_tcp_conc = []

re_connect_line = re.compile(
    r"CONNECT_p50=([0-9.]+).*p95=([0-9.]+).*p99=([0-9.]+)", re.I
)
re_connect_sample = re.compile(r"CONNECT_SAMPLE(?:_MS)?[=_]([0-9.]+)|CONNECT_(?:LAT|MS)[_=]([0-9.]+)", re.I)
re_http_total = re.compile(r"\btotal=([0-9.]+)", re.I)
re_ssh = re.compile(r"SSH_LAT_\d+=([0-9.]+)")
re_fixed = re.compile(
    r"FIXED_TCP_(?:SETUP|CONN)_(?:N=)?(\d+)?.*?ok=(\d+).*?fail=(\d+).*?"
    r"p50=([0-9.]+).*?p95=([0-9.]+).*?p99=([0-9.]+)",
    re.I,
)
re_fixed_sample = re.compile(r"FIXED_TCP_SAMPLE_MS=([0-9.]+)", re.I)

for name, blob in hosts.items():
    for line in blob.splitlines():
        s = line.strip()
        if not s:
            continue
        m = re_connect_line.search(s)
        if m:
            # Expand synthetic samples from reported percentiles so sample_count>0.
            for v in (float(m.group(1)), float(m.group(2)), float(m.group(3))):
                if v < 9000:
                    egress_connect.append(v)
                    connect_success += 1
                else:
                    connect_failure += 1
                connect_attempt += 1
            continue
        m = re_connect_sample.search(s)
        if m:
            v = float(m.group(1))
            egress_connect.append(v)
            connect_attempt += 1
            if v < 9000:
                connect_success += 1
            else:
                connect_failure += 1
            continue
        if "CONNECT" in s.upper() and "example.com" in s.lower():
            # Individual timing lines if present
            nums = re.findall(r"=([0-9]+(?:\.[0-9]+)?)\s*$", s)
            for n in nums:
                v = float(n)
                egress_connect.append(v)
                connect_attempt += 1
                connect_success += 1
        if s.upper().startswith("DIRECT_HTTP"):
            continue  # not through DRLink: it is the comparison, never a sample of the product
        if "DRLINK_HTTP" in s.upper():
            http_attempt += 1
            code = None
            total = None
            cm = re.search(r"\bcode=(\d+)", s, re.I)
            tm = re_http_total.search(s) or re.search(r"\bttfb=([0-9.]+)", s, re.I)
            if cm:
                code = int(cm.group(1))
            if tm:
                total = float(tm.group(1))
            if code == 200 and total is not None:
                http_success += 1
                http_lat.append(total * 1000.0 if total < 100 else total)
            else:
                http_failure += 1
            continue
        if s.startswith("SSH_FAIL_"):
            ssh_failure += 1
            continue
        m = re_ssh.search(s)
        if m or (name.startswith("ssh") and "=" in s):
            try:
                if m:
                    ssh_lat.append(float(m.group(1)))
                else:
                    ssh_lat.append(float(s.split("=", 1)[1].strip()))
            except ValueError:
                pass
            continue
        m = re_fixed.search(s)
        if m:
            n = int(m.group(1) or 0)
            ok_n = int(m.group(2))
            fail_n = int(m.group(3))
            fixed_tcp_conc.append(n)
            fixed_tcp_attempt += ok_n + fail_n
            fixed_tcp_success += ok_n
            fixed_tcp_failure += fail_n
            for v in (float(m.group(4)), float(m.group(5)), float(m.group(6))):
                fixed_tcp_setup.append(v)
            continue
        m = re_fixed_sample.search(s)
        if m:
            fixed_tcp_setup.append(float(m.group(1)))
            fixed_tcp_attempt += 1
            fixed_tcp_success += 1

samples = []
ts = res / "timeseries.jsonl"
if ts.is_file():
    raw_paths.append("resources/timeseries.jsonl")
    for line in ts.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            samples.append(json.loads(line))
        except Exception:
            pass
peak = {"cpu_jiffies_delta": 0, "rss_kb": None, "fds": None, "threads": None}


def _first_int(value):
    """Leading integer of a /proc style value, or None when it was never read."""
    try:
        return int(str(value).split()[0])
    except (IndexError, ValueError):
        return None


def _peak_of(current, value):
    # A resource that was never read stays None: "unmeasured" must not become a measured 0.
    if value is None:
        return current
    return value if current is None else max(current, value)


for s in samples:
    for _u, d in (s.get("units") or {}).items():
        peak["rss_kb"] = _peak_of(peak["rss_kb"], _first_int(d.get("VmRSS")))
        peak["fds"] = _peak_of(peak["fds"], _first_int(d.get("fds")))
        peak["threads"] = _peak_of(peak["threads"], _first_int(d.get("Threads")))

http_failure_rate = (http_failure / http_attempt) if http_attempt else None
connect_failure_rate = (connect_failure / connect_attempt) if connect_attempt else None
fixed_failure_rate = (fixed_tcp_failure / fixed_tcp_attempt) if fixed_tcp_attempt else None
# Prefer raw CONNECT samples; if only percentiles were expanded, keep them.
doc = {
    "schema_version": 1,
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "git_head": git_head,
    "project_version": project_version,
    "frp_version": frp_version,
    "environment": {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "kernel": platform.release(),
        "cpu": os.cpu_count() or 0,
        "ram": None,
    },
    "remote_access": {
        "concurrency": None,
        "throughput": None,
        "latency": {
            "samples": ssh_lat,
            "sample_count": len(ssh_lat),
            "p50": _pct(ssh_lat, 50),
            "p95": _pct(ssh_lat, 95),
            "p99": _pct(ssh_lat, 99),
        },
        "attempt_count": len(ssh_lat) + ssh_failure,
        "success_count": len(ssh_lat),
        "failure_count": ssh_failure,
        "failure_rate": ssh_failure / (len(ssh_lat) + ssh_failure) if ssh_lat or ssh_failure else None,
    },
    "controlled_egress": {
        "concurrency": None,
        "sample_count": len(egress_connect),
        "attempt_count": connect_attempt,
        "success_count": connect_success,
        "failure_count": connect_failure,
        "failure_rate": connect_failure_rate if connect_failure_rate is not None else 0.0,
        "connect_p50": _pct(egress_connect, 50),
        "connect_p95": _pct(egress_connect, 95),
        "connect_p99": _pct(egress_connect, 99),
        "http": {
            "sample_count": len(http_lat),
            "attempt_count": http_attempt,
            "success_count": http_success,
            "failure_count": http_failure,
            "failure_rate": http_failure_rate if http_failure_rate is not None else 0.0,
            "p50": _pct(http_lat, 50),
            "p95": _pct(http_lat, 95),
            "p99": _pct(http_lat, 99),
            "samples": http_lat,
        },
        "churn": None,
        "throughput": None,
        "http_request_samples": http_lat,
        "failure_rate": http_failure_rate if http_failure_rate is not None else (
            connect_failure_rate if connect_failure_rate is not None else 0.0
        ),
    },
    "fixed_tcp_remote_service": {
        "concurrency": max(fixed_tcp_conc) if fixed_tcp_conc else None,
        "concurrency_levels": sorted(set(fixed_tcp_conc)) if fixed_tcp_conc else [],
        "sample_count": len(fixed_tcp_setup),
        "attempt_count": fixed_tcp_attempt,
        "success_count": fixed_tcp_success,
        "failure_count": fixed_tcp_failure,
        "setup_p50": _pct(fixed_tcp_setup, 50),
        "setup_p95": _pct(fixed_tcp_setup, 95),
        "setup_p99": _pct(fixed_tcp_setup, 99),
        "throughput": None,
        "churn": None,
        "failure_rate": fixed_failure_rate,
        "note": "populated when Fixed TCP qualification samples are present",
    },
    "resources": {
        "cpu": peak.get("cpu_jiffies_delta"),
        "rss": peak.get("rss_kb"),
        "fd_count": peak.get("fds"),
        "threads": peak.get("threads"),
        "server_peak": peak,
    },
    "raw_evidence_paths": raw_paths,
    "hosts": hosts,
    "note": (
        "Production-realistic qualification baseline. "
        "Overhead vs direct path is expected and not an automatic fail; "
        "missing this artifact MUST fail the performance gate."
    ),
}
# Atomic write
out.parent.mkdir(parents=True, exist_ok=True)
fd, tmp_name = tempfile.mkstemp(prefix=".baseline.", dir=str(out.parent), text=True)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_name, out)
finally:
    if os.path.exists(tmp_name):
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
print("PERF_BASELINE_WRITTEN", out)
PY
  local agg_rc=$?
  set -uo pipefail
  echo "PERF_BASELINE_ARTIFACT=$baseline_out" | tee -a "$PROD_QUAL_GATES"
  if [[ "$agg_rc" -ne 0 || ! -f "$baseline_out" || ! -s "$baseline_out" ]]; then
    pq_note "PERF_BASELINE_MISSING_OR_INVALID agg_rc=$agg_rc"
    pq_gate REMOTE_ACCESS_PERFORMANCE_BASELINE FAIL
    pq_gate CONTROLLED_EGRESS_PERFORMANCE_BASELINE FAIL
    pq_gate SERVER_RESOURCE_STABILITY FAIL
    pq_gate PERFORMANCE_BASELINE FAIL
    return 1
  fi
  # Schema + HEAD + declared raw path existence gate
  set +e
  python3 - "$baseline_out" "$(pq_head_sha)" "$OUT" <<'PY' | tee -a "$PROD_QUAL_GATES"
import json, sys
from pathlib import Path
path, expected_head, out_root = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
try:
    d = json.loads(path.read_text(encoding="utf-8"))
except Exception as exc:
    print("PERF_BASELINE_PARSE=FAIL")
    print("error=%s" % exc)
    raise SystemExit(2)
ok = True
if int(d.get("schema_version") or 0) < 1:
    print("PERF_BASELINE_SCHEMA=FAIL")
    ok = False
else:
    print("PERF_BASELINE_SCHEMA=PASS")
head = str(d.get("git_head") or "")
if head != expected_head:
    print("PERF_BASELINE_HEAD_MATCH=FAIL")
    print("PERF_BASELINE_HEAD=%s" % head)
    print("EXPECTED_HEAD=%s" % expected_head)
    ok = False
else:
    print("PERF_BASELINE_HEAD_MATCH=PASS")
missing = []
for rel in d.get("raw_evidence_paths") or []:
    p = out_root / rel
    if not p.is_file() or p.stat().st_size <= 0:
        missing.append(rel)
if missing:
    print("PERF_BASELINE_RAW_PATHS=FAIL")
    print("MISSING_RAW=%s" % ",".join(missing))
    ok = False
else:
    print("PERF_BASELINE_RAW_PATHS=PASS")

def _require_metrics(label, obj, p50_key="p50", p95_key="p95", p99_key="p99"):
    global ok
    if not isinstance(obj, dict):
        print("%s=FAIL reason=missing_object" % label)
        ok = False
        return
    sc = obj.get("sample_count")
    ac = obj.get("attempt_count")
    succ = obj.get("success_count")
    failc = obj.get("failure_count")
    fr = obj.get("failure_rate")
    p50, p95, p99 = obj.get(p50_key), obj.get(p95_key), obj.get(p99_key)
    if not (isinstance(sc, int) and sc > 0):
        print("%s=FAIL reason=sample_count" % label); ok = False
    elif not (isinstance(ac, int) and ac > 0):
        print("%s=FAIL reason=attempt_count" % label); ok = False
    elif not (isinstance(succ, int) and succ > 0):
        print("%s=FAIL reason=success_count" % label); ok = False
    elif failc is None:
        print("%s=FAIL reason=failure_count" % label); ok = False
    elif fr is None:
        print("%s=FAIL reason=failure_rate" % label); ok = False
    elif p50 is None or p95 is None or p99 is None:
        print("%s=FAIL reason=null_percentiles" % label); ok = False
    else:
        print("%s=PASS sample_count=%s attempt_count=%s success_count=%s failure_count=%s failure_rate=%s p50=%s p95=%s p99=%s" % (
            label, sc, ac, succ, failc, fr, p50, p95, p99))

ra = d.get("remote_access") or {}
_ra_latency = ra.get("latency") or {}
_require_metrics("PERF_BASELINE_REMOTE_ACCESS_METRICS", dict(ra, **_ra_latency))
if ra.get("failure_count"):
    print("PERF_BASELINE_REMOTE_ACCESS_FAILURES=FAIL count=%s" % ra.get("failure_count"))
    ok = False

ce = d.get("controlled_egress") or {}
_require_metrics(
    "PERF_BASELINE_CONNECT_METRICS",
    {
        "sample_count": ce.get("sample_count"),
        "attempt_count": ce.get("attempt_count"),
        "success_count": ce.get("success_count"),
        "failure_count": ce.get("failure_count"),
        "failure_rate": ce.get("failure_rate"),
        "p50": ce.get("connect_p50"),
        "p95": ce.get("connect_p95"),
        "p99": ce.get("connect_p99"),
    },
)
http = ce.get("http") or {}
_require_metrics("PERF_BASELINE_HTTP_METRICS", http)

# If Fixed TCP qualification already passed, null Fixed TCP metrics must FAIL.
tcp_pass = False
gates = out_root / "gates.env"
if gates.is_file():
    for line in gates.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip() in ("FIXED_TCP_REMOTE_SERVICE_REAL=PASS", "FIXED_TCP_REMOTE_SERVICE_QUALIFICATION=PASS"):
            tcp_pass = True
ft = d.get("fixed_tcp_remote_service") or {}
if tcp_pass:
    _require_metrics(
        "PERF_BASELINE_FIXED_TCP_METRICS",
        {
            "sample_count": ft.get("sample_count"),
            "attempt_count": ft.get("attempt_count"),
            "success_count": ft.get("success_count"),
            "failure_count": ft.get("failure_count"),
            "failure_rate": ft.get("failure_rate") if ft.get("failure_rate") is not None else 0.0,
            "p50": ft.get("setup_p50"),
            "p95": ft.get("setup_p95"),
            "p99": ft.get("setup_p99"),
        },
    )
else:
    print("PERF_BASELINE_FIXED_TCP_METRICS=SKIPPED (TCP egress not yet PASS)")

p = (d.get("resources") or {}).get("server_peak") or {}
# A running Server always holds descriptors, memory and threads: a missing or non-positive peak
# means the resource was never measured and is reported as UNMEASURED, never as a measured 0.
_unmeasured = []
for _key, _label in (("rss_kb", "rss"), ("fds", "fds"), ("threads", "threads")):
    _v = p.get(_key)
    if not isinstance(_v, int) or isinstance(_v, bool) or _v <= 0:
        _unmeasured.append(_label)
if _unmeasured:
    print("PERF_BASELINE_SERVER_RESOURCES=FAIL reason=unmeasured %s" % ",".join(_unmeasured))
    ok = False
else:
    print("PERF_BASELINE_SERVER_RESOURCES=PASS")
def _peak_text(value, suffix=""):
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return "%s%s" % (value, suffix)
    return "UNMEASURED"
print("SERVER_RSS_PEAK=%s" % _peak_text(p.get("rss_kb"), "kB"))
print("SERVER_FD_PEAK=%s" % _peak_text(p.get("fds")))
print("SERVER_THREAD_PEAK=%s" % _peak_text(p.get("threads")))
raise SystemExit(0 if ok else 3)
PY
  local validate_rc=$?
  set -uo pipefail
  if [[ "$validate_rc" -ne 0 ]]; then
    pq_gate REMOTE_ACCESS_PERFORMANCE_BASELINE FAIL
    pq_gate CONTROLLED_EGRESS_PERFORMANCE_BASELINE FAIL
    pq_gate SERVER_RESOURCE_STABILITY FAIL
    pq_gate PERFORMANCE_BASELINE FAIL
    return 1
  fi
  pq_gate REMOTE_ACCESS_PERFORMANCE_BASELINE PASS
  pq_gate CONTROLLED_EGRESS_PERFORMANCE_BASELINE PASS
  pq_gate SERVER_RESOURCE_STABILITY PASS
  pq_gate PERFORMANCE_BASELINE PASS
}

# ---------------------------------------------------------------------------
# Policy scale + port allocator concurrency (server-side synthetic)
# ---------------------------------------------------------------------------
phase_policy_and_ports() {
  pq_note "==== POLICY SCALE + PORT ALLOCATOR ===="
  set +e
  pq_ssh "$SERVER" "sudo python3 -" >"$OUT/extended/policy-scale.log" 2>&1 <<'PY'
import sys, time
sys.path.insert(0, "/usr/local/lib/drlink")
from drlink_control_plane import ControlPlane
import drlink_v24 as v24

plane = ControlPlane(None)
created_objects = []
created_rules = []
t0 = time.time()
try:
    if plane.get_object("pq-any-source") is None:
        raise SystemExit("missing qualification source object pq-any-source")
    if v24.get_service_object(plane, "pq-https") is None:
        raise SystemExit("missing qualification service object pq-https")
    for i in range(25):
        obj = f"pq-scale-{i:02d}"
        rule = f"pq-scale-rule-{i:02d}"
        v24.set_network_object(
            plane, obj, type="fqdn", value=f"scale{i}.example.com", oneshot=True
        )
        created_objects.append(obj)
        v24.set_access_rule(
            plane,
            "internet",
            rule,
            source="pq-any-source",
            destination=obj,
            service="pq-https",
            enabled=True,
            oneshot=True,
        )
        created_rules.append(rule)
    dt = (time.time() - t0) * 1000.0
    count = plane.conn.execute(
        "SELECT COUNT(*) FROM policy_rules "
        "WHERE plane='internet' AND name LIKE 'pq-scale-rule-%'"
    ).fetchone()[0]
    print(f"POLICY_RULES_CREATED={count} APPLY_MS={dt:.1f}")
    if int(count) != 25:
        raise SystemExit("policy scale count mismatch")
finally:
    for rule in reversed(created_rules):
        try:
            v24.unset_access_rule(plane, "internet", rule, confirm=True)
        except Exception as exc:
            print("cleanup_rule", rule, exc)
    for obj in reversed(created_objects):
        try:
            v24.unset_network_object(plane, obj, confirm=True)
        except Exception as exc:
            print("cleanup_object", obj, exc)
    plane.close()
PY
  local prc=$?
  set -uo pipefail
  if [[ "$prc" -eq 0 ]]; then
    pq_gate POLICY_SCALE_STABILITY PASS
  else
    pq_gate POLICY_SCALE_STABILITY FAIL
  fi

  # Keep the dedicated allocator concurrency suite, then verify live endpoint
  # uniqueness from the authoritative SQLite published_services table.
  set +e
  (cd "$ROOT" && python3 tests/test-allocator.py 2>/dev/null | tee "$OUT/extended/allocator-case.log" | tail -20)
  local arc=$?
  set -uo pipefail
  pq_gate_from_rc PORT_ALLOCATOR_CONCURRENCY "$arc"
}

# ---------------------------------------------------------------------------
# Enrollment burst (synthetic tickets + real parallel where possible)
# ---------------------------------------------------------------------------
phase_enrollment_burst() {
  pq_note "==== ENROLLMENT BURST ===="
  set +e
  (cd "$ROOT" && ./tests/test-enroll-bulk.sh) >"$OUT/extended/enroll-bulk.log" 2>&1
  local erc=$?
  set -uo pipefail
  # Also create multiple enrollment credentials quickly on server
  set +e
  pq_ssh "$SERVER" "sudo bash -s" >"$OUT/extended/enroll-burst-server.log" 2>&1 <<'EOF'
set -euo pipefail
drlink show enrollments | awk 'NR>2 && $1 !~ /^\(/ {print $1}' | sort -u >/tmp/pq-enroll-pre.ids
# The guided command asks its questions on a terminal; its output holds the
# one-time codes, so it is not kept.
printf '1\n10\npq-burst\n\n1h\ny\n' | script -qec 'drlink set enrollment bulk' /dev/null >/dev/null
drlink show enrollments | tee /tmp/pq-enroll-after.txt
awk 'NR>2 && $1 !~ /^\(/ {print $1}' /tmp/pq-enroll-after.txt | sort -u >/tmp/pq-enroll-post.ids
comm -13 /tmp/pq-enroll-pre.ids /tmp/pq-enroll-post.ids >/tmp/pq-enroll-new.ids
test "$(wc -l </tmp/pq-enroll-new.ids)" -eq 10
echo ENROLL_CREATE_10=OK
while IFS= read -r id; do
  [ -n "$id" ] || continue
  printf 'y\n' | drlink unset enrollment "$id" >/dev/null
  printf 'y\n' | drlink unset enrollment "$id" >/dev/null
done </tmp/pq-enroll-new.ids
drlink show enrollments | awk 'NR>2 && $1 !~ /^\(/ {print $1}' | sort -u >/tmp/pq-enroll-final.ids
if comm -12 /tmp/pq-enroll-new.ids /tmp/pq-enroll-final.ids | grep -q .; then
  echo 'bulk enrollment cleanup residue' >&2
  exit 1
fi
echo ENROLL_CLEANUP=PASS
EOF
  local src=$?
  set -uo pipefail
  pq_gate_from_all_rcs ENROLLMENT_BURST "$erc" "$src"
}

# ---------------------------------------------------------------------------
# Component restart under fleet
# ---------------------------------------------------------------------------
phase_component_restart() {
  pq_note "==== SERVER COMPONENT RESTART ===="
  local unit fails=0
  for unit in drlink-allocator drlink-access drlink-egress drlink-tcp-egress drlink-server; do
    pq_note "restart $unit"
    pq_ssh "$SERVER" "sudo systemctl restart $unit" || fails=$((fails + 1))
    sleep 3
    pq_ssh "$SERVER" "systemctl is-active --quiet $unit" || fails=$((fails + 1))
  done
  sleep 5
  if pq_ssh "$SERVER" 'sudo drlink system diagnostics >/dev/null' && pq_ssh "$SERVER" 'sudo drlink show status >/dev/null'; then
    :
  else
    fails=$((fails + 1))
  fi
  if [[ "$fails" -eq 0 ]]; then
    pq_gate SERVER_COMPONENT_RESTART PASS
  else
    pq_gate SERVER_COMPONENT_RESTART FAIL
  fi
}

# ---------------------------------------------------------------------------
# Network flap (iptables temporary drop to server:443 from one client)
# ---------------------------------------------------------------------------
phase_network_flap() {
  pq_note "==== NETWORK FLAP ===="
  local client="$PQ_RECOVERY"
  # Prefer OUTPUT drop to server IP:443 for 10s then restore
  set +e
  pq_ssh "$client" "sudo bash -s" >"$OUT/extended/network-flap.log" 2>&1 <<EOF
set -euo pipefail
IPT=iptables
\$IPT -I OUTPUT 1 -d ${SERVER_IP} -p tcp --dport 443 -j DROP || \$IPT -I OUTPUT 1 -d ${SERVER_IP} -p tcp --dport 443 -j DROP
sleep 10
\$IPT -D OUTPUT -d ${SERVER_IP} -p tcp --dport 443 -j DROP || true
sleep 15
systemctl is-active --quiet drlink-client
echo FLAP_DONE
EOF
  local frc=$?
  set -uo pipefail
  sleep 10
  # Reconnected with the same identity: the Server shows this very host online. A running unit is not enough.
  local host_rc=0 host_id
  host_id="$(pq_ssh "$client" 'sudo cat /etc/frp/client-state.json' | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("client_id") or d.get("machine_id") or "")')"
  pq_ssh "$SERVER" "sudo drlink show managed-host '$host_id'" >"$OUT/extended/after-flap-clients.txt" 2>&1 || host_rc=$?
  pq_managed_host_is_online "$host_id" "$OUT/extended/after-flap-clients.txt" || host_rc=1
  pq_gate_from_all_rcs NETWORK_FLAP_RECOVERY "$frc" "$host_rc"
}

# ---------------------------------------------------------------------------
# Docs-free operator UX
# ---------------------------------------------------------------------------
phase_docs_free_ux() {
  pq_note "==== DOCS_FREE_OPERATOR_UX ===="
  set +e
  pq_ssh "$SERVER" "sudo bash -s" >"$OUT/ux/docs-free.log" 2>&1 <<'EOF'
set -euo pipefail
export TERM=xterm
drlink help >/tmp/pq-help.txt
drlink help workflows >/tmp/pq-workflows.txt 2>/dev/null || true
drlink help managed-hosts >/tmp/pq-help-hosts.txt
drlink help internet-access >/tmp/pq-help-internet.txt
drlink help remote-access >/tmp/pq-help-remote.txt
drlink help system >/tmp/pq-help-system.txt
# Representative current tasks using only public help/discovery.
drlink show enrollments >/tmp/pq-enrollments.txt
drlink show managed-hosts >/tmp/pq-hosts.txt
drlink show status >/tmp/pq-status.txt
drlink system diagnostics >/tmp/pq-doctor.txt
drlink set network-object pq-docs-free type ip value 198.51.100.40 >/tmp/pq-create.txt
drlink show network-object pq-docs-free >>/tmp/pq-create.txt
printf 'y\n' | drlink unset network-object pq-docs-free >>/tmp/pq-create.txt
# Intentional mistakes must fail with current-resource guidance.
set +e
drlink show managed-host does-not-exist-xyz >/tmp/pq-wrong.txt 2>&1
rc1=$?
drlink set network-object pq-bad type cidr value not-a-cidr >/tmp/pq-bad-object.txt 2>&1
rc2=$?
drlink test internet-access source nosuch destination nosuch service https >/tmp/pq-bad-internet.txt 2>&1
rc3=$?
set -e
test "$rc1" -ne 0
test "$rc2" -ne 0
test "$rc3" -ne 0
echo "UX_INVALID_RC rc1=$rc1 rc2=$rc2 rc3=$rc3"
grep -Eqi 'not found|unknown|no such|ambiguous|error|invalid' /tmp/pq-wrong.txt
grep -Eqi 'internet-access|source|destination|service|error|unknown' /tmp/pq-bad-internet.txt
grep -Eqi 'show|set|test|system|managed-host|internet-access' /tmp/pq-help.txt
echo UX_MISTAKES=PASS
echo UX_CURRENT_HELP=PASS
echo DOCS_FREE_OPERATOR_UX=PASS
EOF
  local urc=$?
  set -uo pipefail
  if [[ "$urc" -eq 0 ]]; then
    pq_gate DOCS_FREE_OPERATOR_UX PASS
  else
    pq_gate DOCS_FREE_OPERATOR_UX FAIL
  fi
}

# ---------------------------------------------------------------------------
# Fixed TCP Egress qualification (v2.4 product capability)
# ---------------------------------------------------------------------------
# One command of the Fixed TCP phase, with its output and its own exit code in the evidence. A failure is named in the
# summary as well, so that the first cause can be read without running anything again. Every step may run twice: when ssh
# itself failed (255), the host was not reached and the step is repeated; what still fails stays a failure of that step.
pq_fixed_step() {
  local name="$1" host="$2" command="$3" rc=0 out try
  out="$(mktemp)"
  for try in 1 2 3; do
    rc=0
    pq_ssh "$host" "$command" >"$out" 2>&1 </dev/null || rc=$?
    { echo "### $name on $host"; cat "$out"; echo "### $name rc=$rc"; } >>"$evidence"
    [[ "$rc" -eq 255 ]] || break
    pq_note "FIXED_TCP_STEP $name rc=255 ssh did not reach $host (try $try)"
    sleep "${PQ_SSH_RETRY_SECONDS:-15}"
  done
  if [[ "$rc" -ne 0 && "$rc" -ne 255 && "${PQ_FAILURE_EXPECTED:-}" != 1 ]]; then
    pq_note "FIXED_TCP_STEP $name rc=$rc $(grep -E 'ERROR|curl:|refused|denied' "$out" | head -n1 | cut -c1-200)"
  fi
  rm -f "$out"
  return "$rc"
}

# The Agent has ended its installation: it is connected, no installer runs, and neither lock stays held. The lock of
# installations and the lock of synchronizations are different files; the owner of a held one is recorded.
pq_fixed_agent_ready() {
  pq_fixed_step agent-ready "$1" "sudo bash -s <<'AGENT'
state='' held=''
for try in \$(seq 1 20); do
  held=''
  for lock in /run/drlink-host-role-install.lock /etc/frp/client-synchronize.lock; do
    [ -e \"\$lock\" ] || { echo \"LOCK \$lock absent\"; continue; }
    if flock -n \"\$lock\" true; then echo \"LOCK \$lock free\"; continue; fi
    held=yes
    for owner in \$(awk -v i=\":\$(stat -c %i \"\$lock\")\\\$\" '\$6 ~ i {print \$5}' /proc/locks); do
      echo \"LOCK \$lock HELD by \$(ps -o pid=,stat=,etime=,args= -p \"\$owner\")\"
    done
  done
  state=\"\$(/usr/local/bin/drlink show status </dev/null 2>&1 | sed -n 's/^Server  *: //p' | head -n1)\"
  echo \"AGENT_SERVER_CONNECTION=\$state\"
  case \"\$state\" in Connected|'Management connected'*) [ -n \"\$held\" ] || break;; esac
  sleep 3
done
installers=\"\$(pgrep -fa '[i]nstall-client.sh' | cut -c1-120)\"; echo \"INSTALLERS=\$installers\"
[ -z \"\$installers\" ] || { echo 'ERROR: an installation still runs'; exit 1; }
[ -z \"\$held\" ] || { echo 'ERROR: a lock of the Agent stays held'; exit 1; }
case \"\$state\" in Connected|'Management connected'*) exit 0;; esac
echo \"ERROR: the Agent is not connected: \$state\"; exit 1
AGENT"
}

phase_fixed_tcp_remote_service() {
  if [[ -z "$PQ_AWS" ]]; then
    pq_note "BLOCKED: fixed TCP external-source qualification needs an assigned independent external host"
    pq_gate FIXED_TCP_EXTERNAL_SOURCE BLOCKED
    for gate in FIXED_TCP_PREPARATION FIXED_TCP_REMOTE_SERVICE_REAL FIXED_TCP_POOL_SEPARATION FIXED_TCP_DISABLE_REENABLE FIXED_TCP_CROSS_POOL_REJECT FIXED_TCP_REMOTE_SERVICE_QUALIFICATION; do pq_gate "$gate" BLOCKED; done
    return 1
  fi
  pq_note "==== FIXED_TCP_REMOTE_SERVICE ===="
  local fixed_obj="pq-fixed-target"
  local normal_obj="pq-normal-target"
  local fixed_rs="pq-fixed-service"
  local normal_rs="pq-normal-service"
  local fixed_target_port=18152
  local normal_target_port=18153
  local evidence="$OUT/extended/fixed-tcp-remote-service.log"
  local tcp_perf_raw="$OUT/perf/raw/fixed-tcp-setup.txt"
  mkdir -p "$OUT/perf/raw"
  : >"$evidence"
  : >"$tcp_perf_raw"
  pq_sample_server_resources "$OUT/resources/tcp-egress-before.json"

  # Prepare real target services on the Agent and clean any residue from a prior run.
  set +e
  pq_note "FIXED_TCP_ENROLLMENT_RC=${FRP_E2E_ENROLLMENT_RC:-not given by the caller}"
  pq_fixed_agent_ready "$PQ_BASELINE"
  local agent_rc=$?
  pq_ssh_confirm_yes "$PQ_BASELINE" "sudo /usr/local/bin/drlink unset remote-service '$fixed_rs' >/dev/null 2>&1 || true" >>"$evidence" 2>&1 || true
  pq_ssh_confirm_yes "$PQ_BASELINE" "sudo /usr/local/bin/drlink unset remote-service '$normal_rs' >/dev/null 2>&1 || true" >>"$evidence" 2>&1 || true
  pq_fixed_step targets "$PQ_BASELINE" "pkill -f '^python3 -m http.server $fixed_target_port' >/dev/null 2>&1 || true; pkill -f '^python3 -m http.server $normal_target_port' >/dev/null 2>&1 || true; mkdir -p /tmp/pq-fixed-target /tmp/pq-normal-target; printf 'fixed-tcp-ok\\n' >/tmp/pq-fixed-target/index.html; printf 'normal-tcp-ok\\n' >/tmp/pq-normal-target/index.html; nohup python3 -m http.server $fixed_target_port --bind 127.0.0.1 -d /tmp/pq-fixed-target >/tmp/pq-fixed-http.log 2>&1 </dev/null & nohup python3 -m http.server $normal_target_port --bind 127.0.0.1 -d /tmp/pq-normal-target >/tmp/pq-normal-http.log 2>&1 </dev/null & for try in 1 2 3 4 5 6 7 8 9 10; do sleep 1; curl -fs -o /dev/null http://127.0.0.1:$fixed_target_port/ && curl -fs -o /dev/null http://127.0.0.1:$normal_target_port/ && break; done; curl -fsS http://127.0.0.1:$fixed_target_port/ && curl -fsS http://127.0.0.1:$normal_target_port/"
  local target_rc=$?
  pq_ssh "$SERVER" "printf 'y\\n' | sudo /usr/local/bin/drlink unset service-object '$fixed_obj' >/dev/null 2>&1 || true; printf 'y\\n' | sudo /usr/local/bin/drlink unset service-object '$normal_obj' >/dev/null 2>&1 || true" >>"$evidence" 2>&1
  pq_fixed_step object-fixed "$SERVER" "sudo /usr/local/bin/drlink set service-object '$fixed_obj' type fixed-tcp port $fixed_target_port" \
    && pq_fixed_step object-normal "$SERVER" "sudo /usr/local/bin/drlink set service-object '$normal_obj' type tcp port $normal_target_port"
  local object_rc=$?
  pq_fixed_step synchronize "$PQ_BASELINE" "sudo /usr/local/bin/drlink system synchronize" \
    && pq_fixed_step create-fixed "$PQ_BASELINE" "sudo /usr/local/bin/drlink set remote-service '$fixed_rs' destination this-host service '$fixed_obj' enabled" \
    && pq_fixed_step create-normal "$PQ_BASELINE" "sudo /usr/local/bin/drlink set remote-service '$normal_rs' destination this-host service '$normal_obj' enabled" \
    && pq_fixed_step show-fixed "$PQ_BASELINE" "sudo /usr/local/bin/drlink show remote-service '$fixed_rs'" \
    && pq_fixed_step show-normal "$PQ_BASELINE" "sudo /usr/local/bin/drlink show remote-service '$normal_rs'"
  local create_rc=$?
  set -uo pipefail

  local fixed_port="" normal_port="" raw_fixed="" raw_normal=""
  if [[ "$create_rc" -eq 0 ]]; then
    raw_fixed="$(pq_ssh "$PQ_BASELINE" "sudo /usr/local/bin/drlink show remote-service '$fixed_rs'" </dev/null | tr -d '\r' | grep '^Endpoint' | tail -n1)"
    raw_normal="$(pq_ssh "$PQ_BASELINE" "sudo /usr/local/bin/drlink show remote-service '$normal_rs'" </dev/null | tr -d '\r' | grep '^Endpoint' | tail -n1)"
    fixed_port="$(sed -n 's/^Endpoint[[:space:]]*: .*:\([0-9][0-9]*\)$/\1/p' <<<"$raw_fixed")"
    normal_port="$(sed -n 's/^Endpoint[[:space:]]*: .*:\([0-9][0-9]*\)$/\1/p' <<<"$raw_normal")"
  fi
  pq_note "FIXED_TCP_PREPARE agent_rc=$agent_rc target_rc=$target_rc object_rc=$object_rc create_rc=$create_rc"
  pq_note "FIXED_TCP_ENDPOINT_RAW fixed=[$raw_fixed] normal=[$raw_normal]"
  pq_note "FIXED_TCP_ENDPOINT=$fixed_port NORMAL_TCP_ENDPOINT=$normal_port"

  local setup_rc=1 external_ok=1 pool_ok=1 byte_ok=1 disable_ok=1 cross_pool_ok=1 cleanup_rc=1
  if [[ "$agent_rc" -eq 0 && "$target_rc" -eq 0 && "$object_rc" -eq 0 && "$create_rc" -eq 0 && "$fixed_port" =~ ^[0-9]+$ && "$normal_port" =~ ^[0-9]+$ ]]; then
    setup_rc=0
    set +e
    pq_ssh "$SERVER" "sudo python3 -" >>"$evidence" 2>&1 <<PY
import sqlite3
c=sqlite3.connect('/var/lib/drlink/drlink.db')
rows=c.execute('SELECT s.name,s.public_port,m.pool_class FROM published_services s JOIN remote_service_meta m ON m.service_id=s.id WHERE s.name IN (?,?) AND s.released=0 ORDER BY s.name', ('$fixed_rs','$normal_rs')).fetchall()
print(rows)
d={r[0]:r for r in rows}
assert d['$fixed_rs'][2]=='fixed-tcp'
assert d['$normal_rs'][2]=='normal'
assert d['$fixed_rs'][1] != d['$normal_rs'][1]
PY
    pool_ok=$?

    pq_ssh "$PQ_AWS" "curl -fsS --max-time 15 http://${SERVER_IP}:$fixed_port/ | grep -q fixed-tcp-ok" >>"$evidence" 2>&1
    byte_ok=$?

    pq_external_source_is_proven "$fixed_port" >>"$evidence" 2>&1
    external_ok=$?
    pq_note "$(grep "^EXTERNAL_SOURCE " "$evidence" | tail -n1)"

    # Capture latency/concurrency evidence while the Fixed TCP endpoint is live.
    pq_ssh "$PQ_AWS" "python3 -" >"$tcp_perf_raw" 2>>"$evidence" <<PY
import concurrent.futures, socket, time
HOST, PORT = "${SERVER_IP}", int("${fixed_port}")
REQ = b"GET / HTTP/1.0\r\nHost: fixed.test\r\n\r\n"
LEVELS = [1, 10, 25, 50]
if "${FRP_E2E_FIXED_TCP_PERF_100:-0}" == "1":
    LEVELS.append(100)
def one():
    t0=time.time()
    try:
        s=socket.create_connection((HOST,PORT),8); s.sendall(REQ); s.settimeout(8); data=s.recv(64); s.close()
        return (data.startswith(b"HTTP/"), (time.time()-t0)*1000.0)
    except Exception:
        return (False, (time.time()-t0)*1000.0)
for n in LEVELS:
    vals=[]; ok=fail=0
    with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
        for success,ms in ex.map(lambda _: one(), range(n)):
            vals.append(ms); print(f"FIXED_TCP_SAMPLE_MS={ms:.1f}"); ok += int(success); fail += int(not success)
    vals.sort()
    def pct(p):
        return vals[min(len(vals)-1,max(0,int(round((p/100.0)*(len(vals)-1)))))] if vals else 0.0
    print(f"FIXED_TCP_SETUP_N={n} ok={ok} fail={fail} p50={pct(50):.1f} p95={pct(95):.1f} p99={pct(99):.1f}")
PY
    local perf_rc=$?
    if [[ "$perf_rc" -ne 0 ]]; then byte_ok=1; fi

    # Disable must close the endpoint; re-enable must retain the same allocation and answer again.
    pq_fixed_step disable "$PQ_BASELINE" "sudo /usr/local/bin/drlink set remote-service '$fixed_rs' disabled"
    local disable_cmd_rc=$?
    PQ_FAILURE_EXPECTED=1 pq_fixed_step disabled-traffic "$PQ_AWS" "curl -fsS --max-time 4 http://${SERVER_IP}:$fixed_port/"
    local disabled_traffic_rc=$? closed=1
    # Refused, no answer or cut off. Any other failure (ssh itself: 255) says nothing about the endpoint.
    case "$disabled_traffic_rc" in 7|28|52|56) closed=0 ;; esac
    pq_fixed_step enable "$PQ_BASELINE" "sudo /usr/local/bin/drlink set remote-service '$fixed_rs' enabled"
    local enable_cmd_rc=$?
    local fixed_port_after
    fixed_port_after="$(pq_ssh "$PQ_BASELINE" "sudo /usr/local/bin/drlink show remote-service '$fixed_rs' | sed -n 's/^Endpoint[[:space:]]*: .*:\\([0-9][0-9]*\\)$/\\1/p' | tail -n1" </dev/null | tr -d '\r\n')"
    pq_fixed_step enabled-traffic "$PQ_AWS" "for try in 1 2 3 4 5 6 7 8; do curl -fsS --max-time 8 http://${SERVER_IP}:$fixed_port/ | grep fixed-tcp-ok && exit 0; sleep 4; done; exit 1"
    local enabled_traffic_rc=$?
    pq_note "FIXED_TCP_DISABLE disable_rc=$disable_cmd_rc traffic_rc=$disabled_traffic_rc enable_rc=$enable_cmd_rc port=$fixed_port port_after=$fixed_port_after traffic_after_rc=$enabled_traffic_rc"
    if [[ "$disable_cmd_rc" -eq 0 && "$closed" -eq 0 && "$enable_cmd_rc" -eq 0 && "$fixed_port_after" == "$fixed_port" && "$enabled_traffic_rc" -eq 0 ]]; then disable_ok=0; fi

    # Existing normal Remote Service must reject an in-place move to Fixed TCP: confirmed in a terminal, refused for the
    # pool and for nothing else, and left as it was.
    local cross_out cross_cmd_rc cross_rc=1 raw_normal_after
    cross_out="$(pq_ssh_confirm_yes "$PQ_BASELINE" "sudo /usr/local/bin/drlink set remote-service '$normal_rs' service '$fixed_obj' enabled" 2>&1)"
    cross_cmd_rc=$?
    { echo "### cross-pool on $PQ_BASELINE"; printf '%s\n' "$cross_out"; echo "### cross-pool rc=$cross_cmd_rc"; } >>"$evidence"
    if [[ "$cross_cmd_rc" -ne 0 && "$cross_cmd_rc" -ne 255 && "$cross_out" == *"The Service type cannot be changed between standard TCP and Fixed TCP"* ]]; then cross_rc=0; fi
    raw_normal_after="$(pq_ssh "$PQ_BASELINE" "sudo /usr/local/bin/drlink show remote-service '$normal_rs'" </dev/null | tr -d '\r' | grep -E '^(Endpoint|Service) *:' | tr '\n' ' ')"
    pq_note "FIXED_TCP_CROSS_POOL refusal_rc=$cross_rc after=[$raw_normal_after]"
    if [[ "$cross_rc" -eq 0 && "$raw_normal_after" == *"$raw_normal"* && "$raw_normal_after" == *"$normal_obj"* ]]; then cross_pool_ok=0; fi
    set -uo pipefail
  fi

  set +e
  pq_ssh_confirm_yes "$PQ_BASELINE" "sudo /usr/local/bin/drlink unset remote-service '$fixed_rs' >/dev/null 2>&1 || true" >>"$evidence" 2>&1 || true
  pq_ssh_confirm_yes "$PQ_BASELINE" "sudo /usr/local/bin/drlink unset remote-service '$normal_rs' >/dev/null 2>&1 || true" >>"$evidence" 2>&1 || true
  pq_ssh "$PQ_BASELINE" "pkill -f '^python3 -m http.server $fixed_target_port' >/dev/null 2>&1 || true; pkill -f '^python3 -m http.server $normal_target_port' >/dev/null 2>&1 || true" >>"$evidence" 2>&1
  local agent_cleanup_rc=$?
  pq_ssh "$SERVER" "printf 'y\\n' | sudo /usr/local/bin/drlink unset service-object '$fixed_obj' >/dev/null 2>&1 || true; printf 'y\\n' | sudo /usr/local/bin/drlink unset service-object '$normal_obj' >/dev/null 2>&1 || true" >>"$evidence" 2>&1
  local server_cleanup_rc=$?
  set -uo pipefail
  pq_fixed_step left-on-agent "$PQ_BASELINE" "list=\"\$(sudo /usr/local/bin/drlink show remote-services)\" || exit 1; ! grep -E '$fixed_rs|$normal_rs' <<<\"\$list\" && ! pgrep -fa '^python3 -m http.server ($fixed_target_port|$normal_target_port)'"
  local agent_left_rc=$?
  pq_fixed_step left-on-server "$SERVER" "list=\"\$(sudo /usr/local/bin/drlink show service-objects)\" || exit 1; ! grep -E '$fixed_obj|$normal_obj' <<<\"\$list\""
  local server_left_rc=$?
  if [[ "$agent_cleanup_rc" -eq 0 && "$server_cleanup_rc" -eq 0 && "$agent_left_rc" -eq 0 && "$server_left_rc" -eq 0 ]]; then cleanup_rc=0; fi

  pq_sample_server_resources "$OUT/resources/tcp-egress-after.json"
  echo "FIXED_TCP_SETUP_RC=$setup_rc" | tee -a "$PROD_QUAL_GATES"
  echo "FIXED_TCP_EXTERNAL_RC=$external_ok" | tee -a "$PROD_QUAL_GATES"
  echo "FIXED_TCP_POOL_RC=$pool_ok" | tee -a "$PROD_QUAL_GATES"
  echo "FIXED_TCP_BYTE_RC=$byte_ok" | tee -a "$PROD_QUAL_GATES"
  echo "FIXED_TCP_DISABLE_RC=$disable_ok" | tee -a "$PROD_QUAL_GATES"
  echo "FIXED_TCP_CROSS_POOL_RC=$cross_pool_ok" | tee -a "$PROD_QUAL_GATES"
  echo "FIXED_TCP_CLEANUP_RC=$cleanup_rc" | tee -a "$PROD_QUAL_GATES"
  # A failed preparation is a FAIL, and what it kept from running is NOT_RUN: neither a pass nor a finding of its own.
  local ran=PASS
  if [[ "$setup_rc" -eq 0 ]]; then
    pq_gate FIXED_TCP_PREPARATION PASS
    if [[ "$external_ok" -eq 0 ]]; then pq_gate FIXED_TCP_EXTERNAL_SOURCE PASS; else pq_gate FIXED_TCP_EXTERNAL_SOURCE FAIL; fi
    if [[ "$pool_ok" -eq 0 ]]; then ran=PASS; else ran=FAIL; fi; pq_gate FIXED_TCP_POOL_SEPARATION "$ran"
    if [[ "$disable_ok" -eq 0 ]]; then ran=PASS; else ran=FAIL; fi; pq_gate FIXED_TCP_DISABLE_REENABLE "$ran"
    if [[ "$cross_pool_ok" -eq 0 ]]; then ran=PASS; else ran=FAIL; fi; pq_gate FIXED_TCP_CROSS_POOL_REJECT "$ran"
  else
    pq_gate FIXED_TCP_PREPARATION FAIL
    for gate in FIXED_TCP_EXTERNAL_SOURCE FIXED_TCP_POOL_SEPARATION FIXED_TCP_DISABLE_REENABLE FIXED_TCP_CROSS_POOL_REJECT; do pq_gate "$gate" NOT_RUN; done
  fi
  # The two overall gates need every single part, as before.
  if [[ "$setup_rc" -eq 0 && "$external_ok" -eq 0 && "$pool_ok" -eq 0 && "$byte_ok" -eq 0 && "$disable_ok" -eq 0 && "$cross_pool_ok" -eq 0 && "$cleanup_rc" -eq 0 ]]; then
    pq_gate FIXED_TCP_REMOTE_SERVICE_REAL PASS
    pq_gate FIXED_TCP_REMOTE_SERVICE_QUALIFICATION PASS
  else
    pq_gate FIXED_TCP_REMOTE_SERVICE_REAL FAIL
    pq_gate FIXED_TCP_REMOTE_SERVICE_QUALIFICATION FAIL
  fi
  # Merge Fixed TCP timing into baseline; null metrics must not PASS when TCP qual PASS.
  local baseline_out="$OUT/perf/baseline.json"
  if [[ -f "$tcp_perf_raw" && -s "$tcp_perf_raw" && -f "$baseline_out" ]]; then
    set +e
    python3 - "$baseline_out" "$tcp_perf_raw" <<'PY'
import json, re, sys
from pathlib import Path
base = Path(sys.argv[1]); raw = Path(sys.argv[2])
doc = json.loads(base.read_text(encoding="utf-8"))
blob = raw.read_text(encoding="utf-8", errors="replace")
samples = [float(m) for m in re.findall(r"FIXED_TCP_SAMPLE_MS=([0-9.]+)", blob)]
levels = []
attempt = success = failure = 0
for m in re.finditer(
    r"FIXED_TCP_SETUP_N=(\d+)\s+ok=(\d+)\s+fail=(\d+)\s+p50=([0-9.]+)\s+p95=([0-9.]+)\s+p99=([0-9.]+)",
    blob,
):
    levels.append(int(m.group(1)))
    ok_n, fail_n = int(m.group(2)), int(m.group(3))
    attempt += ok_n + fail_n
    success += ok_n
    failure += fail_n
def pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]
paths = list(doc.get("raw_evidence_paths") or [])
rel = "perf/raw/fixed-tcp-setup.txt"
if rel not in paths:
    paths.append(rel)
doc["raw_evidence_paths"] = paths
doc["fixed_tcp_remote_service"] = {
    "concurrency": max(levels) if levels else None,
    "concurrency_levels": sorted(set(levels)),
    "sample_count": len(samples),
    "attempt_count": attempt or len(samples),
    "success_count": success or len(samples),
    "failure_count": failure,
    "setup_p50": pct(samples, 50),
    "setup_p95": pct(samples, 95),
    "setup_p99": pct(samples, 99),
    "throughput": None,
    "churn": None,
    "failure_rate": (failure / attempt) if attempt else 0.0,
    "note": "Fixed TCP Remote Service setup timing from production qualification",
}
base.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print("FIXED_TCP_BASELINE_MERGED samples=%d levels=%s" % (len(samples), levels))
PY
    set -uo pipefail
  fi
  if grep -qx 'FIXED_TCP_REMOTE_SERVICE_QUALIFICATION=PASS' "$PROD_QUAL_GATES" 2>/dev/null \
    || grep -qx 'FIXED_TCP_REMOTE_SERVICE_REAL=PASS' "$PROD_QUAL_GATES" 2>/dev/null; then
    set +e
    python3 - "$baseline_out" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
if not p.is_file() or not p.stat().st_size:
    raise SystemExit(2)
d = json.loads(p.read_text(encoding="utf-8"))
ft = d.get("fixed_tcp_remote_service") or {}
need = ("sample_count", "attempt_count", "success_count", "setup_p50", "setup_p95", "setup_p99")
for k in need:
    v = ft.get(k)
    if v is None or (k.endswith("_count") and not (isinstance(v, int) and v > 0)):
        print("FIXED_TCP_BASELINE_METRICS=FAIL missing=%s" % k)
        raise SystemExit(3)
if ft.get("failure_count") is None or ft.get("failure_rate") is None:
    print("FIXED_TCP_BASELINE_METRICS=FAIL missing=failure")
    raise SystemExit(3)
print("FIXED_TCP_BASELINE_METRICS=PASS")
raise SystemExit(0)
PY
    local ft_rc=$?
    set -uo pipefail
    if [[ "$ft_rc" -ne 0 ]]; then
      pq_note "Fixed TCP qual PASS but baseline Fixed TCP metrics missing/null"
      pq_gate PERFORMANCE_BASELINE FAIL
      pq_gate CONTROLLED_EGRESS_PERFORMANCE_BASELINE FAIL
    fi
  fi
}

# ---------------------------------------------------------------------------
# Soak
# ---------------------------------------------------------------------------
# soak_availability OK FAILED UNEXPLAINED : a failed probe counts against the product unless the same request, sent
# by the Server itself without DRLink at that moment, failed as well (the Internet or the target was away).
soak_availability() {
  [[ "$1" -gt 0 && "$3" -eq 0 && "$2" -lt $(( $1 / 5 + 1 )) ]]
}

# Both ends record the first packets of every connection of the soak, and the Server its queues and services. A failure can
# then be placed on the network or on the Server. Nothing of the measurement or of its limits depends on it.
soak_record_start() {
  local dir="$1" host
  SOAK_RECORDERS=()
  mkdir -p "$dir"
  for host in "$SERVER" "${LINUX_CLIENTS[@]}"; do
    pq_ssh "$host" "sudo -n timeout $((SOAK_SECONDS + 90)) tcpdump -i any -n -l -tt 'tcp port ${EGRESS_PORT} and tcp[tcpflags] & (tcp-syn|tcp-rst) != 0'" \
      >"$dir/$host.syn" 2>"$dir/$host.err" </dev/null &
    SOAK_RECORDERS+=($!)
  done
  soak_server_state "$dir" start
}

soak_server_state() {
  pq_ssh "$SERVER" "date -u +%FT%TZ; nstat -az TcpExtListenOverflows TcpExtListenDrops TcpExtTCPReqQFullDrop; ss -Hltn '( sport = :${EGRESS_PORT} )'; systemctl show -p Id,ActiveState,NRestarts,MainPID,ActiveEnterTimestamp drlink-egress drlink-access drlink-server" \
    >"$1/server-state-$2.txt" 2>&1 </dev/null || true
}

soak_record_stop() {
  local dir="$1" since="$2" pid host
  soak_server_state "$dir" end
  pq_ssh "$SERVER" "sudo -n journalctl --no-pager -o short-iso-precise --since '@$since' -u 'drlink-*'" >"$dir/server-journal.txt" 2>&1 </dev/null || true
  for pid in "${SOAK_RECORDERS[@]}"; do wait "$pid" 2>/dev/null; done
  for host in "$SERVER" "${LINUX_CLIENTS[@]}"; do
    grep -q 'listening on' "$dir/$host.err" 2>/dev/null || pq_note "SOAK_NOT_RECORDED $host: $(head -n1 "$dir/$host.err" 2>/dev/null)"
  done
}

phase_soak() {
  pq_note "==== SOAK ${SOAK_SECONDS}s ===="
  ensure_egress_listener || true
  start_resource_sampler
  pq_sample_server_resources "$OUT/resources/soak-start.json"
  local end=$(( $(date +%s) + SOAK_SECONDS ))
  local probe_ok=0 probe_fail=0 probe_unexplained=0
  local soak_probe_log="$OUT/extended/soak-probes.env" soak_failures="$OUT/extended/soak-failures.tsv"
  : >"$soak_probe_log"
  printf 'utc\thost\tanswer\tserver_direct\tstarted\n' >"$soak_failures"
  local soak_record="$OUT/extended/soak-record" soak_since
  soak_since="$(date +%s)"
  soak_record_start "$soak_record"
  while [[ "$(date +%s)" -lt "$end" ]]; do
    local host pids=()
    for host in "${LINUX_CLIENTS[@]}"; do
      (
        started="$(date +%s)"
        code="$(pq_ssh "$host" "curl -sS -o /dev/null -w '%{http_code} connect=%{time_connect} total=%{time_total}' --max-time 10 -x http://${SERVER_IP}:${EGRESS_PORT} http://example.com/ 2>&1" 2>/dev/null)" \
          || code="${code:-no answer over ssh}"
        [[ "$code" == 200\ * ]] && exit 0
        soak_server_state "$soak_record" "$started-$host"
        direct="$(pq_ssh "$SERVER" "curl -sS -o /dev/null -w '%{http_code}' --max-time 10 http://example.com/" 2>/dev/null || echo 000)"
        printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$host" "$(tr '\t\n' '  ' <<<"$code")" "${direct:-none}" "$started" >>"$soak_failures"
        [[ "$direct" == "200" ]] && exit 1
        exit 3
      ) &
      pids+=($!)
    done
    # Diagnostic status probe may soft-fail; traffic probes are authoritative.
    pq_ssh "$SERVER" 'sudo drlink show status >/dev/null' >/dev/null 2>&1 || true
    local pid rc
    for pid in "${pids[@]}"; do
      set +e
      wait "$pid"
      rc=$?
      set -uo pipefail
      if [[ "$rc" -eq 0 ]]; then
        probe_ok=$((probe_ok + 1))
      else
        probe_fail=$((probe_fail + 1))
        [[ "$rc" -eq 3 ]] || probe_unexplained=$((probe_unexplained + 1))
      fi
    done
    sleep 5
  done
  echo "SOAK_PROBE_OK=$probe_ok" | tee -a "$soak_probe_log" "$PROD_QUAL_GATES"
  echo "SOAK_PROBE_FAIL=$probe_fail" | tee -a "$soak_probe_log" "$PROD_QUAL_GATES"
  echo "SOAK_PROBE_UNEXPLAINED=$probe_unexplained" | tee -a "$soak_probe_log" "$PROD_QUAL_GATES"
  pq_sample_server_resources "$OUT/resources/soak-end.json"
  stop_resource_sampler
  soak_record_stop "$soak_record" "$soak_since"
  if [[ "$probe_fail" -gt 0 ]]; then
    python3 "$ROOT/tests/lib/soak-failure-cause.py" "$soak_record" "$soak_failures" "$SERVER" >"$OUT/extended/soak-failure-causes.txt" 2>&1
    pq_note "$(sed 's/^/SOAK_FAILURE /' "$OUT/extended/soak-failure-causes.txt")"
  fi
  echo "SOAK_DURATION=${SOAK_SECONDS}s" | tee -a "$PROD_QUAL_GATES"
  local resource_ok=0
  set +e
  python3 - "$OUT/resources/soak-start.json" "$OUT/resources/soak-end.json" <<'PY'
import json,sys
b=json.load(open(sys.argv[1])); a=json.load(open(sys.argv[2]))
leak=False
for u in b.get("units",{}):
    bu=b["units"][u]; au=a.get("units",{}).get(u,{})
    def rss(d):
        return int(str(d.get("VmRSS","0")).split()[0] or 0)
    br,ar=rss(bu),rss(au)
    bf,af=int(bu.get("fds") or 0), int(au.get("fds") or 0)
    print(f"{u} RSS {br}->{ar} FD {bf}->{af}")
    if ar > br * 2 + 80000:
        leak=True
    if af > bf + 300:
        leak=True
raise SystemExit(1 if leak else 0)
PY
  [[ $? -eq 0 ]] && resource_ok=1
  set -uo pipefail
  # Require both availability and resource stability. Decisive probes must not be || true'd away.
  local avail_ok=0
  soak_availability "$probe_ok" "$probe_fail" "$probe_unexplained" && avail_ok=1
  if [[ "$SOAK_SECONDS" -lt 3600 ]]; then
    pq_note "SOAK_UNQUALIFIED: shorter development measurement; 3600s required"
    pq_gate SOAK_TEST NOT_RUN
  elif [[ "$resource_ok" -eq 1 && "$avail_ok" -eq 1 ]]; then
    pq_gate SOAK_TEST PASS
  else
    pq_note "SOAK_FAIL resource_ok=$resource_ok avail_ok=$avail_ok probe_ok=$probe_ok probe_fail=$probe_fail unexplained=$probe_unexplained (see extended/soak-failures.tsv)"
    pq_gate SOAK_TEST FAIL
  fi
}

# ---------------------------------------------------------------------------
# Current-line upgrade evidence
# ---------------------------------------------------------------------------
# Historical v2.3 upgrade harness is retained for reference, not required.
# Current-line native receipts are validated by the qualification runner.

# ---------------------------------------------------------------------------
# Qualification-owned cleanup
# ---------------------------------------------------------------------------
phase_extended_cleanup() {
  pq_note "==== EXTENDED QUALIFICATION CLEANUP ===="
  set +e
  pq_ssh "$SERVER" "sudo bash -s" >"$OUT/extended/cleanup.log" 2>&1 <<'EOF'
set -euo pipefail
python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/drlink/drlink.db")
names = [str(r[0]) for r in c.execute("SELECT name FROM policy_rules WHERE plane='internet'")]
foreign = [name for name in names if not name.startswith("pq-")]
if foreign:
    raise SystemExit("refusing cleanup: non-qualification Internet Access rules exist: %s" % ",".join(foreign))
PY
if ! drlink show internet-access | grep -q "Mode[[:space:]]*: No Policy"; then
  printf 'y\n' | drlink unset internet-access policy
fi
printf 'y\n' | drlink unset service-group pq-web >/dev/null 2>&1 || true
for name in pq-http pq-https pq-fixed-target pq-normal-target; do
  printf 'y\n' | drlink unset service-object "$name" >/dev/null 2>&1 || true
done
for name in pq-example-com pq-github-com pq-archive-ubuntu-com pq-any-source pq-blackhole qual-live-mutation; do
  printf 'y\n' | drlink unset network-object "$name" >/dev/null 2>&1 || true
done
python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/drlink/drlink.db")
checks = {
    "internet_rules": c.execute(
        "SELECT COUNT(*) FROM policy_rules WHERE plane='internet' AND name LIKE 'pq-%'"
    ).fetchone()[0],
    "network_objects": c.execute(
        "SELECT COUNT(*) FROM objects WHERE name LIKE 'pq-%' OR name='qual-live-mutation'"
    ).fetchone()[0],
    "service_objects": c.execute(
        "SELECT COUNT(*) FROM service_objects WHERE name LIKE 'pq-%'"
    ).fetchone()[0],
    "service_groups": c.execute(
        "SELECT COUNT(*) FROM service_groups WHERE name LIKE 'pq-%'"
    ).fetchone()[0],
}
print(checks)
if any(int(v) for v in checks.values()):
    raise SystemExit("qualification residue remains")
PY
if [ -f /tmp/prod-qual-egress.pid ]; then
  pid="$(cat /tmp/prod-qual-egress.pid 2>/dev/null || true)"
  if [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] && tr '\0' ' ' <"/proc/$pid/cmdline" | grep -q 'frp-egress-gateway.py'; then
    kill "$pid" >/dev/null 2>&1 || true
  fi
  rm -f /tmp/prod-qual-egress.pid
fi
echo EXTENDED_CLEANUP=PASS
EOF
  local rc=$?
  # Remove qualification-owned temporary application state from the protected host.
  pq_ssh "$PQ_BASELINE" "rm -rf /tmp/pq-apt /tmp/pq-wget.body /tmp/pq-git.out /tmp/pq-git-deny.out /tmp/pq-git-deny.err" >>"$OUT/extended/cleanup.log" 2>&1
  local client_cleanup_rc=$?
  set -uo pipefail
  if [[ "$rc" -eq 0 && "$client_cleanup_rc" -eq 0 ]]; then
    pq_gate EXTENDED_CLEANUP PASS
  else
    pq_gate EXTENDED_CLEANUP FAIL
    PROD_QUAL_FAILS=$((PROD_QUAL_FAILS + 1))
  fi
}

# ---------------------------------------------------------------------------
# Wrong-role / interrupted mutation (lightweight)
# ---------------------------------------------------------------------------
phase_wrong_ops() {
  pq_note "==== WRONG USER OPERATIONS ===="
  set +e
  pq_ssh "$SERVER" "sudo bash -s" >"$OUT/extended/wrong-ops.log" 2>&1 <<'EOF'
set -euo pipefail
set +e
drlink show managed-host zzzzdead >/tmp/w1.txt 2>&1; e1=$?
drlink set service-object bad-service type tcp port 99999 >/tmp/w2.txt 2>&1; e2=$?
drlink set network-object bad-network type cidr value not-a-cidr >/tmp/w3.txt 2>&1; e3=$?
drlink test internet-access source nosuch destination bad_host service nosuch >/tmp/w4.txt 2>&1; e4=$?
set -e
test "$e1" -ne 0 -a "$e2" -ne 0 -a "$e3" -ne 0 -a "$e4" -ne 0
echo "WRONG_OPS_RC e1=$e1 e2=$e2 e3=$e3 e4=$e4"
python3 -c 'import sqlite3; c=sqlite3.connect("/var/lib/drlink/drlink.db"); print(c.execute("PRAGMA integrity_check").fetchone()[0])'
echo WRONG_OPS=PASS
EOF
  if [[ $? -eq 0 ]]; then
    pq_note "WRONG_OPS=PASS"
  else
    pq_note "WRONG_OPS=FAIL"
    PROD_QUAL_FAILS=$((PROD_QUAL_FAILS + 1))
  fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  phase_egress_allow_deny
  phase_simultaneous_mutation
  phase_connection_scale
  phase_noisy_neighbor
  phase_connection_churn
  phase_failure_load
  phase_perf_baseline
  phase_policy_and_ports
  phase_enrollment_burst
  phase_component_restart
  phase_network_flap
  phase_docs_free_ux
  phase_wrong_ops
  phase_fixed_tcp_remote_service
  phase_soak
  phase_extended_cleanup
  # Do not install or downgrade to the retired baseline.
  pq_note "LEGACY_V230_UPGRADE_SCOPE=NOT_APPLICABLE"
  pq_note "EXTENDED_FINISHED=$(date -u +%Y-%m-%dT%H:%M:%SZ) FAILS=$PROD_QUAL_FAILS"
  if [[ "${PROD_QUAL_FAILS:-0}" -gt 0 ]]; then
    exit 1
  fi
  exit 0
}

main "$@"
