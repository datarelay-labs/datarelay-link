#!/usr/bin/env bash
# Install or upgrade the optional Data Relay Link Web package.
set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -I "$BASE_DIR/lib/drlink_console_install.py" install --package "$BASE_DIR"
