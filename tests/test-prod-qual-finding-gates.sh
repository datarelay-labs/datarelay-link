#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/tests/lib/prod-qual-common.sh"
PROD_QUAL_GATES="$(mktemp)"
PROD_QUAL_SUMMARY="$(mktemp)"
trap 'rm -f "$PROD_QUAL_GATES" "$PROD_QUAL_SUMMARY"' EXIT
PROD_QUAL_FAILS=0
: >"$PROD_QUAL_GATES"

pq_gate_from_all_rcs GOOD 0 0 0
grep -qx 'GOOD=PASS' "$PROD_QUAL_GATES"
if pq_gate_from_all_rcs BAD 0 1 0; then
  echo 'failed child command was accepted' >&2
  exit 1
fi
grep -qx 'BAD=FAIL' "$PROD_QUAL_GATES"

awk 'NR>2 && $1 !~ /^\(/ {print $1}' <<'EOF' >"$PROD_QUAL_SUMMARY"
HEADER
------
enr-1 pending
(none)
EOF
grep -qx 'enr-1' "$PROD_QUAL_SUMMARY"
! grep -q '^(' "$PROD_QUAL_SUMMARY"

before="$PROD_QUAL_SUMMARY.before"
after="$PROD_QUAL_SUMMARY.after"
cat >"$before" <<'JSON'
{"units":{"drlink-server":{"VmRSS":"100000 kB","fds":100,"Threads":"20"}}}
JSON
cat >"$after" <<'JSON'
{"units":{"drlink-server":{"VmRSS":"120000 kB","fds":120,"Threads":"24"}}}
JSON
pq_check_resource_bounds "$before" "$after"
cat >"$after" <<'JSON'
{"units":{"drlink-server":{"VmRSS":"400000 kB","fds":120,"Threads":"24"}}}
JSON
if pq_check_resource_bounds "$before" "$after"; then
  echo 'resource spike was accepted' >&2
  exit 1
fi

bash -n "$ROOT/tests/run-prod-qual-extended.sh"
echo 'PASS extended qualification child gates and enrollment parser'
