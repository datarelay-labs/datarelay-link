#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
source "$ROOT/tests/lib/short-url-tunnel.sh"
source "$ROOT/tests/lib/short-url-reboot.sh"

SSH_SERVER_CALL=""
ssh_server() { SSH_SERVER_CALL="$*"; [[ "${SSH_SERVER_FAIL:-0}" == 0 ]]; }
unset FRP_E2E_CLOUDFLARED_PATH FRP_E2E_CLOUDFLARED_SHA256
if short_url_require_cloudflared; then echo 'missing operator binary inputs accepted' >&2; exit 1; fi
FRP_E2E_CLOUDFLARED_PATH=/opt/tools/cloudflared
FRP_E2E_CLOUDFLARED_SHA256=$(printf 'a%.0s' {1..64})
short_url_require_cloudflared
[[ "$SSH_SERVER_CALL" == *"sha256sum -c -"* && "$SSH_SERVER_CALL" == *"$FRP_E2E_CLOUDFLARED_SHA256"* ]]
if SSH_SERVER_FAIL=1 short_url_require_cloudflared; then echo 'remote hash failure was accepted' >&2; exit 1; fi
short_url_stop_owned_tunnel 4321
[[ "$SSH_SERVER_CALL" == "kill '4321' 2>/dev/null || true" ]]
short_url_stop_owned_tunnel unknown
[[ "$SSH_SERVER_CALL" == "kill '4321' 2>/dev/null || true" ]]
printf '%s\n' 'curl: (60) SSL certificate problem: certificate has expired' >"$WORK/tls.err"
short_url_assert_tls_rejection "$WORK/tls.err"
printf '%s\n' 'curl: (6) Could not resolve host' >"$WORK/dns.err"
if short_url_assert_tls_rejection "$WORK/dns.err"; then echo 'DNS failure was accepted as TLS rejection' >&2; exit 1; fi

cat >"$WORK/bin/ssh" <<'STUB'
#!/usr/bin/env bash
command="$1"
case "$command" in
  'cat /proc/sys/kernel/random/boot_id') cat "$SSH_BOOT_STATE" ;;
  *'reboot"'*|*'reboot'* )
    if [[ "${REBOOT_CHANGES_BOOT:-1}" == 1 ]]; then printf '%s\n' 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb' >"$SSH_BOOT_STATE"; fi
    exit 0 ;;
  'systemctl is-active --quiet drlink-client') [[ "${SERVICE_ACTIVE:-1}" == 1 ]] ;;
  *) echo "unexpected ssh action: $command" >&2; exit 2 ;;
esac
STUB
chmod +x "$WORK/bin/ssh"
export PATH="$WORK/bin:$PATH"
ssh_client() { ssh "$@"; }
sleep() { :; }
export SSH_BOOT_STATE="$WORK/boot-id"
printf '%s\n' 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' >"$SSH_BOOT_STATE"
SHORT_URL_REBOOT_POLL_ATTEMPTS=2 SHORT_URL_SERVICE_POLL_ATTEMPTS=2 short_url_reboot_and_wait

printf '%s\n' 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' >"$SSH_BOOT_STATE"
if REBOOT_CHANGES_BOOT=0 SHORT_URL_REBOOT_POLL_ATTEMPTS=2 short_url_reboot_and_wait; then
  echo 'unchanged boot ID was accepted' >&2
  exit 1
fi
printf '%s\n' 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' >"$SSH_BOOT_STATE"
if SERVICE_ACTIVE=0 SHORT_URL_REBOOT_POLL_ATTEMPTS=2 SHORT_URL_SERVICE_POLL_ATTEMPTS=2 short_url_reboot_and_wait; then
  echo 'inactive client after changed boot was accepted' >&2
  exit 1
fi
echo 'PASS short-URL cloudflared and reboot gate controls'
