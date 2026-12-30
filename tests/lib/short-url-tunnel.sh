#!/usr/bin/env bash
# The temporary public address of the short URL E2E: a small proxy and a cloudflared quick tunnel on the Server.
#
# Everything one run starts carries the directory of that run on its command line, and nothing else does.
# Clean-up looks for that directory only. It works after a success, a failure, a timeout or an interrupt, also when
# the answer to the start was lost, and never touches the processes or files of another run.

short_url_require_cloudflared() {
  local path="${FRP_E2E_CLOUDFLARED_PATH:-}" expected="${FRP_E2E_CLOUDFLARED_SHA256:-}"
  [[ "$path" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo 'CLOUDFLARED_PATH must be an absolute remote path' >&2; return 1; }
  [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || { echo 'CLOUDFLARED_SHA256 must be a 64-character SHA-256' >&2; return 1; }
  ssh_server "test -x '$path' && printf '%s  %s\\n' '$expected' '$path' | sha256sum -c -"
}

short_url_begin() {
  # Names the directory of this run. Nothing exists yet; from here on short_url_cleanup is safe to call.
  local run="$1"
  [[ "$run" =~ ^[A-Za-z0-9_-]{8,64}$ ]] || { echo 'the run ID needs 8 to 64 letters, digits, _ or -' >&2; return 1; }
  SHORT_URL_RUN="$run"
  SHORT_URL_DIR="${SHORT_URL_BASE:-/tmp}/drlink-short-url-$run"
}

# Both run in a session of their own and end by themselves after SHORT_URL_MAX_SECONDS, in case nobody is left to
# clean up. The scripts travel on standard input, so that no shell carries the directory on its command line.
short_url_start_proxy() {
  # Standard input: the proxy program.
  local port="$1"
  ssh_server "umask 077; mkdir '$SHORT_URL_DIR' && cat > '$SHORT_URL_DIR/proxy.py'" || return 1
  ssh_server 'bash -s' <<REMOTE
(exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && exit 1
PORT=$port UPSTREAM_PORT=${SHORT_URL_UPSTREAM_PORT:-6099} setsid nohup timeout -k 5 ${SHORT_URL_MAX_SECONDS:-3600} python3 $SHORT_URL_DIR/proxy.py > $SHORT_URL_DIR/proxy.log 2>&1 < /dev/null &
for _ in \$(seq 40); do (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && break; sleep 0.25; done
grep -qi 'address already in use' $SHORT_URL_DIR/proxy.log && exit 1
grep -qsF -f <(echo $SHORT_URL_DIR/proxy.py) /proc/[0-9]*/cmdline
REMOTE
}

short_url_start_tunnel() {
  local port="$1"
  ssh_server 'bash -s' <<REMOTE
setsid nohup timeout -k 5 ${SHORT_URL_MAX_SECONDS:-3600} '$FRP_E2E_CLOUDFLARED_PATH' tunnel --no-autoupdate --pidfile $SHORT_URL_DIR/tunnel.pid --url http://127.0.0.1:$port > $SHORT_URL_DIR/tunnel.log 2>&1 < /dev/null &
REMOTE
}

short_url_hostname() {
  ssh_server "grep -oE '[a-zA-Z0-9-]+\\.trycloudflare\\.com' '$SHORT_URL_DIR/tunnel.log' 2>/dev/null | grep -v '^api\\.' | head -1" || true
}

short_url_cleanup() {
  # 0: nothing of this run is left on the Server.
  [[ -n "${SHORT_URL_DIR:-}" ]] || return 0
  ssh_server 'bash -s' <<REMOTE
d=$SHORT_URL_DIR
# The text to look for is read from a file: on the command line grep would find itself.
own() { grep -lF -f <(echo "\$d/") /proc/[0-9]*/cmdline 2>/dev/null | cut -d/ -f3; }
for signal in TERM KILL; do
  for _ in \$(seq 20); do
    pids=\$(own); [ -n "\$pids" ] || break 2
    kill -\$signal \$pids 2>/dev/null; sleep 0.5
  done
done
rm -rf "\$d"
[ -z "\$(own)" ] && [ ! -e "\$d" ]
REMOTE
}

short_url_reached() {
  # Did a request with this mark arrive at the proxy of this run?
  ssh_server "grep -qF 'run=$1' '$SHORT_URL_DIR/proxy.log'"
}

short_url_probe_edge() {
  # One request from here by way of the public address. 0: answered with 200 by the Server.
  # 1: it arrived at the Server, and the answer was wrong. 3: it did not arrive.
  local host="$1" mark="$SHORT_URL_RUN-$RANDOM$RANDOM" code
  code="$(curl -sS --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 15 -o /dev/null -w '%{http_code}' \
    "https://$host/healthz?run=$mark" 2>"${SHORT_URL_PROBE_LOG:-/dev/null}")" || true
  if short_url_reached "$mark"; then
    [[ "$code" == 200 ]] && return 0
    SHORT_URL_PROBE_CODE="$code"
    return 1
  fi
  return 3
}

short_url_wait_public_edge() {
  # Only a request that arrived says anything about the product. A name that Cloudflare does not publish, or an
  # address that leads nowhere, is a fault of the test environment (3), however long it lasts.
  local host="$1" attempt rc=3
  for ((attempt = 0; attempt < ${SHORT_URL_EDGE_ATTEMPTS:-60}; attempt++)); do
    short_url_probe_edge "$host" && return 0 || rc=$?
    sleep "${SHORT_URL_EDGE_SECONDS:-3}"
  done
  return "$rc"
}

short_url_assert_tls_rejection() {
  local log="$1"
  [[ -s "$log" ]] || return 1
  grep -qiE 'SSL|certificate|issuer|subject name' "$log"
}
