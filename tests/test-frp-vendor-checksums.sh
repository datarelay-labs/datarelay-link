#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
(cd "$ROOT/third_party/frp/v0.71.0" && sha256sum -c SHA256SUMS)
