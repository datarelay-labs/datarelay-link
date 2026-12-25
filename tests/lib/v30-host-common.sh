#!/usr/bin/env bash
# Shared steps of the 3.0 qualification scripts that work on disposable hosts.
# Needs tests/lib/prod-qual-common.sh (pq_ssh). Sourced, never run alone.

# An SSH alias can lead to another machine than it did before: an address moves, and an
# alias without host key checking says nothing. mcp-link once was the 3.0 test host and now
# reaches a production Server. So the caller names the machine, and the machine must agree.
# v30_confirm_host ALIAS EXPECTED_HOSTNAME VARIABLE
v30_confirm_host() {
  local alias="$1" expected="$2" variable="$3" found
  if [[ -z "$expected" ]]; then
    echo "set $variable to the output of 'hostname' on the machine that may be erased" >&2; return 1
  fi
  found="$(pq_ssh "$alias" 'cat /proc/sys/kernel/hostname' 2>/dev/null </dev/null)" || {
    echo "$alias is not reachable" >&2; return 1; }
  [[ "$found" == "$expected" ]] && return 0
  echo "$alias leads to the machine '$found', not to '$expected'; nothing was changed" >&2
  return 1
}

# Run a check of v30_host_check.py on a host: v30_check HOST OUT_FILE COMMAND [ARG...]
v30_check() {
  local host="$1" out="$2"; shift 2
  local arg quoted=""
  for arg in "$@"; do quoted+=" $(printf '%q' "$arg")"; done
  pq_ssh "$host" "sudo python3 -$quoted" <"$V30_ROOT/tests/lib/v30_host_check.py" >"$out" 2>&1
}

# Save counts and hashes of the configuration: v30_observe HOST OUT_FILE
v30_observe() {
  pq_ssh "$1" "sudo python3 - collect" <"$V30_ROOT/tests/lib/v30_upgrade_observations.py" >"$2"
}

# Copy a file to a host and run it with sudo: v30_run_script HOST FILE LOG 'ENV=..' [ARG...]
v30_run_script() {
  local host="$1" file="$2" log="$3" env="$4"; shift 4
  local remote; remote="/var/tmp/drlink-qual-$(basename "$file")"
  pq_ssh "$host" "cat > '$remote' && chmod 700 '$remote'" <"$file" || return 1
  pq_ssh "$host" "sudo sh -c 'umask ${FRP_E2E_UMASK:-022}; exec \"\$@\"' sh env $env bash '$remote' $*; rc=\$?; rm -f '$remote'; exit \$rc" >"$log" 2>&1
}

# Register HOST as an Agent of SERVER with one Remote Service.
# The one-time install command is a secret: it stays in a variable and in no log.
v30_enroll_agent() {
  local server="$1" agent="$2" name="$3" log="$4" command
  local answer
  answer="$(pq_ssh "$server" "sudo /usr/local/lib/drlink/frp-create-client --one-line --client-name '$name'" 2>&1)"
  command="$(grep -E "^ *sudo bash -c '|sudo bash -s -- '|\| *sudo bash" <<<"$answer" | head -1)"
  [[ -n "$command" ]] || {
    { echo "no install command was issued"; sed -E "s/zt1\.[A-Za-z0-9._-]+/zt1.REDACTED/g; s#https?://[^ ]+#URL#g" <<<"$answer"; } >"$log"; return 1; }
  pq_ssh "$agent" "bash -s" <<<"$command" 2>&1 | sed -E "s/zt1\.[A-Za-z0-9._-]+/zt1.REDACTED/g" >"$log"
  [[ "${PIPESTATUS[0]}" == 0 ]] || return 1
  pq_ssh "$agent" "sudo drlink set remote-service qual-ssh destination this-host service ssh enabled" >>"$log" 2>&1 || return 1
  for _ in $(seq 1 30); do
    pq_ssh "$server" "sudo drlink show managed-host '$name' remote-services" 2>/dev/null | grep -q qual-ssh && return 0
    sleep 2
  done
  echo "the Remote Service did not reach the Server" >>"$log"
  return 1
}

v30_boot_id() { pq_ssh "$1" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null; }

# Wait until HOST has another boot ID than OLD, print the new one.
v30_wait_reboot() {
  local now
  for _ in $(seq 1 60); do
    sleep 5
    now="$(v30_boot_id "$1" || true)"
    if [[ -n "$now" && "$now" != "$2" ]]; then printf '%s\n' "$now"; return 0; fi
  done
  return 1
}

v30_wait_running() {
  for _ in $(seq 1 30); do v30_check "$1" "$2" running && return 0; sleep 3; done
  return 1
}
