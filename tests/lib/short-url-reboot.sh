short_url_reboot_and_wait() {
  local before after attempt service_attempt
  before="$(ssh_client 'cat /proc/sys/kernel/random/boot_id')" || return 1
  [[ "$before" =~ ^[0-9a-fA-F-]{16,}$ ]] || return 1
  # The action itself is required to succeed; a previously running unit is not
  # evidence that the requested reboot happened.
  ssh_client 'sudo nohup bash -c "sleep 1; reboot" >/dev/null 2>&1 &' >/dev/null 2>&1 || return 1
  for ((attempt = 0; attempt < ${SHORT_URL_REBOOT_POLL_ATTEMPTS:-90}; attempt++)); do
    after="$(ssh_client 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null)" || after=""
    if [[ -n "$after" && "$after" != "$before" ]]; then
      for ((service_attempt = 0; service_attempt < ${SHORT_URL_SERVICE_POLL_ATTEMPTS:-24}; service_attempt++)); do
        if ssh_client 'systemctl is-active --quiet drlink-client' >/dev/null 2>&1; then
          return 0
        fi
        sleep "${SHORT_URL_REBOOT_POLL_SECONDS:-2}"
      done
      return 1
    fi
    sleep "${SHORT_URL_REBOOT_POLL_SECONDS:-2}"
  done
  return 1
}
