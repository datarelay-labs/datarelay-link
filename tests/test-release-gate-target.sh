#!/usr/bin/env bash
# Release-gate targets must be explicit, owner-assigned and identity-consistent.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/require-release-target.sh
source "$ROOT/tests/lib/require-release-target.sh"

fail() { echo "FAIL $*" >&2; exit 1; }

for rel in \
  tests/run-real-e2e.sh \
  tests/run-real-e2e-matrix.sh \
  tests/run-production-realistic-qualification.sh \
  tests/lib/prod-qual-common.sh \
  tests/run-release-qualification-passes.sh \
  .engineering/release.yaml
do
  if grep -q '221\.139\.249\.113' "$ROOT/$rel"; then
    fail "$rel still references historical .113"
  fi
  if grep -q '129\.225\.184\.60' "$ROOT/$rel"; then
    fail "$rel commits the live release address"
  fi
done
if grep -q '129\.225\.184\.60' "$ROOT/tests/lib/require-release-target.sh"; then
  fail "require-release-target.sh commits the live release address"
fi

FIXTURE_HOME="$(mktemp -d)"
trap 'rm -rf "$FIXTURE_HOME"' EXIT
export HOME="$FIXTURE_HOME"
unset DRLINK_E2E_HOST_INVENTORY
unset FRP_E2E_SERVER_IP FRP_E2E_PUBLIC_HOSTNAME FRP_E2E_SERVER_ALIAS
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "empty target was accepted"
fi
grep -q 'explicitly' /tmp/release-target.err || fail "empty target error"

export FRP_E2E_SERVER_IP=221.139.249.113
export FRP_E2E_PUBLIC_HOSTNAME=203.0.113.10.nip.io
export FRP_E2E_SERVER_ALIAS=frp-release-example
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "historical IP was accepted"
fi

export FRP_E2E_SERVER_IP=203.0.113.10
export FRP_E2E_PUBLIC_HOSTNAME=221.139.249.113.nip.io
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "historical hostname was accepted"
fi

export FRP_E2E_PUBLIC_HOSTNAME=203.0.113.10.nip.io
export FRP_E2E_SERVER_ALIAS=frp-e2e-server
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "historical alias was accepted"
fi

RESOLVER="$(mktemp -d)"
cat >"$RESOLVER/getent" <<'EOF'
#!/bin/sh
if [ "$1" != "ahostsv4" ]; then
  exit 2
fi
case "$2" in
  xyz.example.test) printf '%s\n' "221.139.249.113 STREAM xyz.example.test" ;;
  match.example.test) printf '%s\n' "203.0.113.10 STREAM match.example.test" ;;
  mismatch.example.test) printf '%s\n' "198.51.100.20 STREAM mismatch.example.test" ;;
  *) exit 2 ;;
esac
EOF
cat >"$RESOLVER/ssh" <<'EOF'
#!/bin/sh
alias_name=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-G" ]; then
    alias_name="$arg"
  fi
  prev="$arg"
done
case "$alias_name" in
  frp-e2e-server) printf '%s\n' "hostname 221.139.249.113" ;;
  frp-release-example) printf '%s\n' "hostname match.example.test" ;;
  frp-mismatch-alias) printf '%s\n' "hostname 198.51.100.21" ;;
  *) exit 1 ;;
esac
EOF
chmod 755 "$RESOLVER/getent" "$RESOLVER/ssh"
export PATH="$RESOLVER:$PATH"

export FRP_E2E_SERVER_IP=203.0.113.10
export FRP_E2E_PUBLIC_HOSTNAME=mismatch.example.test
export FRP_E2E_SERVER_ALIAS=frp-release-example
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "mismatched hostname/IP was accepted"
fi
grep -q 'FRP_E2E_PUBLIC_HOSTNAME' /tmp/release-target.err || fail "hostname mismatch error"

export FRP_E2E_PUBLIC_HOSTNAME=match.example.test
export FRP_E2E_SERVER_ALIAS=frp-mismatch-alias
if frp_require_release_target >/tmp/release-target.out 2>/tmp/release-target.err; then
  fail "mismatched alias/IP was accepted"
fi
grep -q 'FRP_E2E_SERVER_ALIAS' /tmp/release-target.err || fail "alias mismatch error"

export FRP_E2E_SERVER_ALIAS=frp-release-example
frp_require_release_target || fail "matching alias/hostname/IP rejected"

# The explicitly reassigned functional server is valid only for the exact
# owner-private tuple. Test with mocked DNS/ssh -G; no host is contacted.
export FRP_E2E_SERVER_IP=221.139.249.113
export FRP_E2E_PUBLIC_HOSTNAME=xyz.example.test
export FRP_E2E_SERVER_ALIAS=frp-e2e-server
export DRLINK_E2E_HOST_INVENTORY="$FIXTURE_HOME/hosts.json"
cat >"$DRLINK_E2E_HOST_INVENTORY" <<'JSON'
{"version":1,"hosts":[{"ssh_alias":"frp-e2e-server","role":"server","disposable":true,"server_purpose":"functional-performance","server_ip":"221.139.249.113","public_hostname":"xyz.example.test"}]}
JSON
chmod 600 "$DRLINK_E2E_HOST_INVENTORY"
frp_require_release_target || fail "explicitly reassigned functional server rejected"
echo "PASS OWNER_ASSIGNED_FUNCTIONAL_SERVER"
export FRP_E2E_PUBLIC_HOSTNAME=221.139.249.113
if frp_require_release_target; then fail "unassigned public hostname accepted"; fi
export FRP_E2E_PUBLIC_HOSTNAME=xyz.example.test
export FRP_E2E_SERVER_IP=221.139.249.112
if frp_require_release_target; then fail "retired .112 accepted"; fi
export FRP_E2E_SERVER_IP=221.139.249.113
chmod 644 "$DRLINK_E2E_HOST_INVENTORY"
if frp_require_release_target; then fail "non-private inventory accepted"; fi
chmod 600 "$DRLINK_E2E_HOST_INVENTORY"
# An otherwise matching tuple is insufficient if the registry protects the host.
cat >"$DRLINK_E2E_HOST_INVENTORY" <<'JSON'
{"version":1,"hosts":[{"ssh_alias":"frp-e2e-server","role":"reserved","disposable":false,"reason":"protected test fixture","server_purpose":"functional-performance","server_ip":"221.139.249.113","public_hostname":"xyz.example.test"}]}
JSON
if frp_require_release_target; then fail "protected server accepted"; fi
unset DRLINK_E2E_HOST_INVENTORY


python3 - "$ROOT/tests/run-production-realistic-qualification.sh" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding="utf-8")
lines = text.splitlines()
call = next(
    (index for index, line in enumerate(lines) if "pq_precheck_hosts" in line and not line.strip().startswith("#")),
    None,
)
if call is None:
    raise SystemExit("pq_precheck_hosts call missing")
if "|| true" in lines[call]:
    raise SystemExit("pq_precheck_hosts is non-fatal")
window = "\n".join(lines[call:call + 6])
if "exit 1" not in window:
    raise SystemExit("pq_precheck_hosts failure does not exit")
matrix = next(index for index, line in enumerate(lines) if "run-real-e2e" in line)
if call > matrix:
    raise SystemExit("precheck runs after a matrix path")
print("PASS PRECHECK_FAIL_CLOSED")
PY

if ! grep -q 'PASS1' "$ROOT/tests/run-release-qualification-pass.sh" \
  || ! grep -q 'PASS2' "$ROOT/tests/run-release-qualification-pass.sh"; then
  fail "qualification pass entry does not name both passes"
fi
if grep -q 'V2_3_1' "$ROOT/tests/run-production-realistic-qualification.sh"; then
  fail "stale v2.3.1 qualification phase label remains"
fi
if ! grep -q 'PHASE=DATA_RELAY_LINK_V2_4_0_FINAL_PRODUCTION_REALISTIC_QUALIFICATION' \
  "$ROOT/tests/run-production-realistic-qualification.sh"; then
  fail "v2.4.0 qualification phase label missing"
fi
echo "PASS V240_QUALIFICATION_PHASE_LABEL"
python3 - "$ROOT/tests/run-release-qualification-pass.sh" <<'PY'
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
pass1 = next(i for i, line in enumerate(lines) if 'run-production-realistic-qualification.sh" PASS1' in line)
advance = next(i for i, line in enumerate(lines) if "NEXT=PASS2" in line and "printf" in line)
head_check = next(i for i, line in enumerate(lines) if "PASS1 changed HEAD" in line)
mv_state = next(i for i, line in enumerate(lines) if 'mv "$state_tmp" "$STATE"' in line)
if advance <= pass1:
    raise SystemExit("qualification state advances before PASS1 completes")
if advance <= head_check:
    raise SystemExit("qualification state advances before PASS1 HEAD validation")
if mv_state <= advance:
    raise SystemExit("qualification state is not atomically installed after write")
print("PASS PASS1_STATE_ADVANCE_ORDER")
PY
python3 - "$ROOT/tests/run-production-realistic-qualification.sh" <<'PY'
import sys
from pathlib import Path
lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
seen = 0
for index, line in enumerate(lines):
    if 'bash "$ROOT/tests/run-real-e2e' not in line:
        continue
    seen += 1
    window = "\n".join(lines[max(0, index - 18):index])
    for key in ("FRP_E2E_SERVER_ALIAS", "FRP_E2E_SERVER_IP", "FRP_E2E_PUBLIC_HOSTNAME"):
        if key not in window:
            raise SystemExit("missing %s before %s" % (key, line.strip()))
if seen < 3:
    raise SystemExit("expected matrix, macos retry, and fleet-keep invocations, saw %s" % seen)
print("PASS ALIAS_PROPAGATION")
PY
python3 - "$ROOT/tests/run-real-e2e.sh" <<'PY'
import sys
from pathlib import Path
real = Path(sys.argv[1]).read_text(encoding="utf-8")
if 'EXPECTED_SERVER_HOST="${FRP_E2E_SERVER_HOSTNAME:-frp-server}"' in real:
    raise SystemExit("stale frp-server hostname default remains")
if 'EXPECTED_SERVER_HOST="${FRP_E2E_SERVER_HOSTNAME:-}"' not in real:
    raise SystemExit("server hostname override is not explicit-only")
if 'SSH target resolves to this E2E controller host' not in real:
    raise SystemExit("dynamic controller-host protection missing")
print("PASS SERVER_HOSTNAME_EXPLICIT_ONLY")
print("PASS CONTROLLER_HOST_DYNAMIC_GUARD")
PY
python3 - "$ROOT" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
release = (root / ".engineering/release.yaml").read_text(encoding="utf-8")
tests = (root / ".engineering/tests.yaml").read_text(encoding="utf-8")
runner = (root / "tests/run-release-qualification-pass.sh").read_text(encoding="utf-8")

required_release = (
    "preflight_required: true",
    "preflight_command: python3 scripts/check-pre-release-exhaustive-gates.py --gate all",
)
for needle in required_release:
    if needle not in release:
        raise SystemExit("missing mandatory exhaustive release preflight: %s" % needle)

for scenario in (
    "DRLINK-CLI-FEATURE-SCENARIO-RELEASE",
    "DRLINK-FULL-USER-E2E-RELEASE",
):
    if scenario not in tests:
        raise SystemExit("missing release-gate scenario: %s" % scenario)

for needle in (
    "require_pre_release_exhaustive_gates PASS1",
    "require_pre_release_exhaustive_gates PASS2",
    "--gate cli-feature-scenario",
    "--gate full-user-e2e-pass1",
    "--gate full-user-e2e-pass2",
):
    if needle not in runner:
        raise SystemExit("direct qualification bypass remains: %s" % needle)

print("PASS PRE_RELEASE_EXHAUSTIVE_GATES_REQUIRED")
PY

echo "PASS RELEASE_GATE_TARGET"
echo "RELEASE_GATE_TARGET_TEST=PASS"
