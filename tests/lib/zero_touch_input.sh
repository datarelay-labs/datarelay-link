#!/usr/bin/env bash
# Canonical answers for the public guided Zero-Touch wizard.
# Inputs: platform-choice label note; blank proxy; lifetime; SSH enable/port; Apply.
zero_touch_wizard_payload() {
  local platform_choice="$1" label="$2" note_text="$3"
  printf '%s\n' "$platform_choice" "$label" "$note_text" '' '' '1' '22' '1' \
    | base64 -w0 2>/dev/null ||
    printf '%s\n' "$platform_choice" "$label" "$note_text" '' '' '1' '22' '1' | base64
}
