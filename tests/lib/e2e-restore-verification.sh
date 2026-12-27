e2e_verify_restored_state() {
  local marker="$1" host="$2" marker_output="" marker_rc=0
  local root="${DRLINK_E2E_VERIFY_ROOT:-}"
  marker_output="$(drlink show network-object "$marker" 2>&1)" || marker_rc=$?
  if [[ "$marker_rc" -eq 0 ]] || ! grep -Eqi 'not found|does not exist' <<<"$marker_output"; then
    echo "restore marker remains or lookup failed: $marker_output" >&2
    return 1
  fi
  if [[ -n "$host" ]]; then
    drlink show managed-host "$host" >/dev/null || return 1
  else
    drlink show managed-hosts >/dev/null || return 1
  fi
  drlink system diagnostics >/dev/null || return 1
  test ! -f "$root/var/lib/drlink/server-update-pending.json" || return 1
  test ! -f "$root/var/lib/drlink/client-update-pending.json" || return 1
  return 0
}
