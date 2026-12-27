short_url_require_cloudflared() {
  local path="${FRP_E2E_CLOUDFLARED_PATH:-}" expected="${FRP_E2E_CLOUDFLARED_SHA256:-}"
  [[ "$path" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo 'CLOUDFLARED_PATH must be an absolute remote path' >&2; return 1; }
  [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || { echo 'CLOUDFLARED_SHA256 must be a 64-character SHA-256' >&2; return 1; }
  ssh_server "test -x '$path' && printf '%s  %s\\n' '$expected' '$path' | sha256sum -c -"
}

short_url_stop_owned_tunnel() {
  local pid="${1:-}"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  # The PID came directly from this run's background start command. Never find
  # or kill a different cloudflared process by name.
  ssh_server "kill '$pid' 2>/dev/null || true"
}

short_url_assert_tls_rejection() {
  local log="$1"
  [[ -s "$log" ]] || return 1
  grep -qiE 'SSL|certificate|issuer|subject name' "$log"
}
