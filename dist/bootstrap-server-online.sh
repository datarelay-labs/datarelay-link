#!/usr/bin/env bash
# Generated distribution entry is small. The entire function must arrive
# before its invocation, so a truncated initial response cannot install.
drlink_online_install() (
  set -euo pipefail
  umask 077
  fail() { printf 'ERROR: %s\nNo installation was started. Retry the same command.\n' "$*" >&2; exit 1; }
  ref="${1:-}"
  [[ "$ref" =~ ^([0-9a-f]{40}|v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?)$ ]] ||
    fail 'Pass the exact immutable Git SHA or release tag as the first argument.'
  shift
  [[ -z "${FRP_EXPECTED_SOURCE_REF:-}" || "$FRP_EXPECTED_SOURCE_REF" == "$ref" ]] ||
    fail 'Requested source ref conflicts with the existing expected source ref.'
  [[ "$(uname -s)" == Linux ]] || fail 'Data Relay Link Server requires Linux.'
  case "$(uname -m)" in
    x86_64|amd64) native=linux_amd64.tar.gz; target=x86_64-unknown-linux-gnu ;;
    aarch64|arm64) native=linux_arm64.tar.gz; target=aarch64-unknown-linux-gnu ;;
    *) fail 'Unsupported Linux CPU architecture.' ;;
  esac
  for cmd in curl tar base64 sha256sum mktemp cat; do
    command -v "$cmd" >/dev/null || fail "Required command not found: $cmd"
  done
  [[ "${EUID}" == 0 || -n "${FRP_SERVER_TEST_ROOT:-}" ]] || fail 'Run the online installer with sudo.'
  work="$(mktemp -d)" || fail 'Cannot create private staging directory.'
  trap 'rm -rf -- "$work"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  base="${FRP_SERVER_PACKAGE_BASE_URL:-https://raw.githubusercontent.com/datarelay-labs/datarelay-link/$ref}"
  [[ "$base" == https://* && "$base" != *'?'* && "$base" != *'#'* && "$base" != *@* ]] ||
    fail 'Package base URL must be HTTPS and must not contain credentials, a query, or a fragment.'
  base="${base%/}"
  fetch() {
    local rel="$1" digest="$2" size="$3" dest="$4"
    printf '\nDownloading %s (%s bytes)...\n' "${rel##*/}" "$size" >&2
    if ! curl --disable --fail --location --show-error --progress-bar \
      --proto '=https' --proto-redir '=https' --connect-timeout 10 \
      --max-time 300 --retry 2 --retry-max-time 600 \
      --speed-limit 1024 --speed-time 30 --max-filesize "$size" \
      --output "$dest" "$base/$rel"; then
      fail "Download failed or timed out: $rel"
    fi
    printf 'Verifying %s...\n' "${rel##*/}" >&2
    printf '%s  %s\n' "$digest" "$dest" | sha256sum --check --status ||
      fail "SHA256 mismatch: $rel"
  }
  core_rel='dist/bootstrap-server-core.tar'
  core_sha='61006fa8f0e86cbe17e0a9ceab6a2e6077af4aed7b2a04bac31b2632bca6da06'; core_size='15831040'
  rows=(
    "lib/native/aarch64-unknown-linux-gnu/drlink-egress-worker|eb0bc4222a3e4c0b5f90de3a56b359baa53a211c5cc7f58e780bf144e44f1c04|1085376"
    "lib/native/aarch64-unknown-linux-gnu/drlink-relay|64e3728911001186dbd006416059f4b59b9141e429db4e70b261ad9fbd7b704d|2708864"
    "lib/native/x86_64-unknown-linux-gnu/drlink-egress-worker|93413f2a18f1da6e9573b1d59f6741dd663fbd8fca15ec374eafeadb1a2578ef|1131152"
    "lib/native/x86_64-unknown-linux-gnu/drlink-relay|597a3666e76f31ef3b638763023ab151d5fff6ecf159e79274749ce2029f6a33|3077400"
    "lib/native/aarch64-unknown-linux-gnu/drlink-mcp-server|6222099b55945b61709dd0760587b34572ad73f57c24989c04879db41dbce747|1533920"
    "lib/native/aarch64-unknown-linux-gnu/mcp-server-build.json|ad67c224225185f666a1b05c221ad1549e87658848acb3be9b56e93ec91a80fe|1644"
    "lib/native/x86_64-unknown-linux-gnu/drlink-mcp-server|2801640024370c26f7459c4b871ada3bb55029da12c57c73711c261080493429|1724496"
    "lib/native/x86_64-unknown-linux-gnu/mcp-server-build.json|45f4d8fa3f7b7c8dc0e21875f74076df5da127bc478fa936fb6a4c3614f44bea|1641"
    "third_party/frp/v0.72.1/binaries/frp_0.72.1_darwin_arm64.tar.gz|05b04f1b23ada78c1bd683f510914e4631e8726a3c069a2ab0327600b0aea6cc|13219871"
    "third_party/frp/v0.72.1/binaries/frp_0.72.1_linux_amd64.tar.gz|2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394|14564462"
    "third_party/frp/v0.72.1/binaries/frp_0.72.1_linux_arm64.tar.gz|3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d|12931461"
    "third_party/frp/v0.72.1/binaries/frp_0.72.1_windows_amd64_client.zip|c48ac9352585a8c5ce625aefcbf0a3f566fc5c7b9ded36c287035df1d05aa717|6538212"
  )
  echo "Data Relay Link Server online installation: $(uname -m), $ref"
  fetch "$core_rel" "$core_sha" "$core_size" "$work/core.tar"
  mkdir "$work/core"
  tar -xf "$work/core.tar" -C "$work/core" || fail 'Core extraction failed.'
  # Native FRP and MCP artifacts first. The other three archives are required
  # by the existing Server-local Agent distribution contract, not by this CPU.
  for row in "${rows[@]}"; do
    IFS='|' read -r rel digest size <<< "$row"
    [[ "$rel" != lib/native/* && "$rel" == *"$native" ]] || continue
    fetch "$rel" "$digest" "$size" "$work/${rel//\//__}"
  done
  # Host MCP artifacts first. The other target's pair is not run here; it is
  # needed only to rebuild the exact offline bundle verified below.
  for row in "${rows[@]}"; do
    IFS='|' read -r rel digest size <<< "$row"
    [[ "$rel" == lib/native/"$target"/* ]] || continue
    fetch "$rel" "$digest" "$size" "$work/${rel//\//__}"
  done
  for row in "${rows[@]}"; do
    IFS='|' read -r rel digest size <<< "$row"
    [[ "$rel" == lib/native/* && "$rel" != lib/native/"$target"/* ]] || continue
    fetch "$rel" "$digest" "$size" "$work/${rel//\//__}"
  done
  for row in "${rows[@]}"; do
    IFS='|' read -r rel digest size <<< "$row"
    [[ "$rel" != lib/native/* && "$rel" != *"$native" ]] || continue
    fetch "$rel" "$digest" "$size" "$work/${rel//\//__}"
  done
  echo 'Reconstructing and verifying the qualified offline installer...'
  bundle="$work/bootstrap-server.sh"
  {
    index=0
    for row in "${rows[@]}"; do
      IFS='|' read -r rel digest size <<< "$row"
      cat "$work/core/part-$index"
      base64 --wrap=4096 "$work/${rel//\//__}"
      index=$((index + 1))
    done
    cat "$work/core/part-$index"
  } >"$bundle" || fail 'Installer reconstruction failed.'
  printf '%s  %s\n' '942b819822e44531a7ad4669c2890e97a5bcfc62520cc31c1ab88565fab93f9a' "$bundle" | sha256sum --check --status ||
    fail 'Reconstructed installer differs from the qualified offline bundle.'
  echo 'Installer verified. Starting installation...'
  export FRP_EXPECTED_SOURCE_REF="$ref"
  export FRP_BUNDLE_SHA256='942b819822e44531a7ad4669c2890e97a5bcfc62520cc31c1ab88565fab93f9a'
  bash "$bundle" "$@"
)
drlink_online_install "$@"
