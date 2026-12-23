#!/usr/bin/env bash
# Remove the optional Data Relay Link Web package. Core state stays.
set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -I "$BASE_DIR/lib/drlink_console_install.py" uninstall --package "$BASE_DIR"
