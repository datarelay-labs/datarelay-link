access_control_policy_lists_match() {
  local before="$1" after="$2"
  python3 - "$before" "$after" <<'PY'
import sys, yaml
from pathlib import Path
def remote_access(path):
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    body = doc.get("configurationBundle") or {}
    if not isinstance(body, dict):
        raise SystemExit("invalid ConfigurationBundle body")
    return body.get("remoteAccess")
if remote_access(sys.argv[1]) != remote_access(sys.argv[2]):
    raise SystemExit("Remote Access policy/rule list changed")
PY
}

# The caller defines sshx and sshx_confirm_yes. A Bundle cannot put a policy back: it does not
# delete what it does not name. `system rollback` returns to the exact earlier revision.
access_control_export() { # SERVER REMOTE_FILE LOCAL_FILE
  sshx "$1" "sudo drlink system export configuration '$2'" >/dev/null \
    && sshx "$1" "sudo cat '$2'" >"$3" \
    && sshx "$1" "sudo rm -f '$2'"
}

access_control_capture() { # SERVER OUT_DIR RUN_ID
  local revisions
  access_control_export "$1" "/tmp/drlink-remote-access-pre-$3.yaml" "$2/policy-before.yaml" || return 1
  revisions="$(sshx "$1" "sudo drlink system revisions")" || return 1
  ACCESS_CONTROL_REVISION="$(sed -n 's/^[[:space:]]*\([0-9][0-9]*\)[[:space:]].*$/\1/p' <<<"$revisions" | sort -n | tail -n 1)"
  [[ -n "$ACCESS_CONTROL_REVISION" ]] || { echo "no configuration revision to return to" >&2; return 1; }
}

access_control_restore() { # SERVER OUT_DIR RUN_ID
  if ! sshx_confirm_yes "$1" "sudo drlink system rollback $ACCESS_CONTROL_REVISION" >"$2/restore-pre-run.log" 2>&1; then
    echo "RESTORE_FAILED: could not return to configuration revision $ACCESS_CONTROL_REVISION" >&2
    return 1
  fi
  if ! access_control_export "$1" "/tmp/drlink-remote-access-post-$3.yaml" "$2/policy-after.yaml" \
      || ! access_control_policy_lists_match "$2/policy-before.yaml" "$2/policy-after.yaml"; then
    echo "RESTORE_COMPARISON_FAILED: the Remote Access policy differs from the one before this run" >&2
    return 1
  fi
}
