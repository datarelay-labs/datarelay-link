access_control_policy_lists_match() {
  local before="$1" after="$2"
  cmp -s "$before" "$after"
}
