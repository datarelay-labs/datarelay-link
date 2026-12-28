#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
(cd "$ROOT/third_party/frp/v0.72.1" && sha256sum -c SHA256SUMS)
