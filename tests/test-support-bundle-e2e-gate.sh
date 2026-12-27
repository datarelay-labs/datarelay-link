#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/out"
cat >"$WORK/bin/ssh" <<'STUB'
#!/usr/bin/env bash
host="$1"; shift
cmd="$*"
printf '%s\n' "$cmd" >>"$SSH_STUB_LOG"
if [[ "${SUPPORT_FAIL_STEP:-}" == create && "$cmd" == *'drlink system support-bundle'* ]]; then exit 1; fi
if [[ "${SUPPORT_FAIL_STEP:-}" == mode && "$cmd" == *'stat -c %a'* ]]; then exit 1; fi
exit 0
STUB
chmod +x "$WORK/bin/ssh"
export PATH="$WORK/bin:$PATH" SSH_STUB_LOG="$WORK/ssh.log"
sshx() { ssh "$@"; }
source "$ROOT/tests/lib/support-bundle-e2e.sh"

support_bundle_remote_roundtrip server case /tmp/case.tar.gz "$WORK/out"
if SUPPORT_FAIL_STEP=create support_bundle_remote_roundtrip server broken /tmp/broken.tar.gz "$WORK/out"; then
  echo 'failed bundle creation was accepted' >&2
  exit 1
fi
if SUPPORT_FAIL_STEP=mode support_bundle_remote_roundtrip server public /tmp/public.tar.gz "$WORK/out"; then
  echo 'non-private bundle mode was accepted' >&2
  exit 1
fi
if grep -Eq 'chmod a\+r|/usr/local/(sbin|bin)/(frp-support-bundle|frpctl|drlink)' "$SSH_STUB_LOG"; then
  echo 'the bundle was made public or a tool was installed on the host' >&2
  exit 1
fi
grep -q 'test.*stat -c %a' "$SSH_STUB_LOG"
echo 'PASS support bundle creation, privacy, and failure propagation controls'
