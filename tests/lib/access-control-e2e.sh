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
