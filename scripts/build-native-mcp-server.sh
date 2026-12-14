#!/usr/bin/env bash
# Build and provenance-bind the Linux Rust Native MCP public server binary.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
crate=native/drlink-mcp-server
shared=native/drlink-mcp-runtime/src/file_ops.rs
if ! git diff --quiet HEAD -- "$crate/Cargo.toml" "$crate/Cargo.lock" "$crate/src" "$shared" \
  || [[ -n "$(git ls-files --others --exclude-standard -- "$crate/Cargo.toml" "$crate/Cargo.lock" "$crate/src" "$shared")" ]]; then
  echo "ERROR: Rust MCP server source tree must be committed before packaging" >&2
  exit 1
fi
source_head="${DRLINK_MCP_SERVER_SOURCE_HEAD:-$(git rev-parse HEAD)}"
git cat-file -e "${source_head}^{commit}" || {
  echo "ERROR: Rust MCP server source HEAD is unavailable" >&2
  exit 1
}
git merge-base --is-ancestor "$source_head" HEAD || {
  echo "ERROR: Rust MCP server source HEAD is not contained in this checkout" >&2
  exit 1
}
if ! git diff --quiet "$source_head" HEAD -- "$crate/Cargo.toml" "$crate/Cargo.lock" "$crate/src" "$shared"; then
  echo "ERROR: selected Rust MCP server source HEAD has different build inputs" >&2
  exit 1
fi
host_target="$(rustc +1.75.0 -vV | sed -n 's/^host: //p')"
target="${DRLINK_MCP_SERVER_TARGET:-$host_target}"
case "$target" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) ;;
  *) echo "ERROR: unsupported Rust MCP server target: $target" >&2; exit 1 ;;
esac
linker="${DRLINK_MCP_SERVER_LINKER:-cc}"
linker_version="$("$linker" --version | head -n 1)"
cargo +1.75.0 build --release --locked --target "$target" --manifest-path "$crate/Cargo.toml"
out="lib/native/$target"
mkdir -p "$out"
install -m 0755 "$crate/target/$target/release/drlink-mcp-server" "$out/drlink-mcp-server"
"${DRLINK_MCP_SERVER_STRIP:-strip}" --strip-unneeded "$out/drlink-mcp-server"
python3 - "$out/mcp-server-build.json" "$target" "$(rustc +1.75.0 -vV)" "$linker" "$linker_version" "$source_head" <<'PY'
import hashlib, json, subprocess, sys
from pathlib import Path
output, target, rust_info, linker, linker_version, source_head = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
root = Path.cwd()
def digest(path): return hashlib.sha256((root / path).read_bytes()).hexdigest()
source = ["native/drlink-mcp-server/Cargo.toml", "native/drlink-mcp-server/Cargo.lock", "native/drlink-mcp-runtime/src/file_ops.rs", *(p.relative_to(root).as_posix() for p in sorted((root / "native/drlink-mcp-server/src").rglob("*.rs")))]
payload = {
    "schema": 1,
    "source_head": source_head,
    "target": target,
    "rustc": next((line.partition(": ")[2] for line in rust_info.splitlines() if line.startswith("release: ")), "unknown"),
    "linker": linker,
    "linker_version": linker_version,
    "build_script": digest("scripts/build-native-mcp-server.sh"),
    "cargo_lock": digest("native/drlink-mcp-server/Cargo.lock"),
    "sources": {path: digest(path) for path in source},
    "binary": hashlib.sha256((output.parent / "drlink-mcp-server").read_bytes()).hexdigest(),
}
output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
echo "NATIVE_MCP_SERVER_ASSET=PASS target=$target source_head=$(git rev-parse --short "$source_head")"
