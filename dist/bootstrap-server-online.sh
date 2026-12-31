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
  core_sha='fc20f1e377bc5abd6a6a197af5e7bdfd82d2f8807e5ebbc2f95e2661ce7da320'; core_size='15779840'
  rows=(
    "lib/native/aarch64-unknown-linux-gnu/drlink-egress-worker|4c2d7e6a00ab6fb8ab9d70156f4033fae960f4423b6ed198f662f580273e6b06|1084608"
    "lib/native/aarch64-unknown-linux-gnu/drlink-relay|554aa3c49fcbb4c8f284fdf7420e957149f484d6e7b1f9a651399f592fbd50fa|2705256"
    "lib/native/x86_64-unknown-linux-gnu/drlink-egress-worker|598535465fa20f4b4d5717be6898aa92b0fd0cfe187313c282af82b9acce5707|1130832"
    "lib/native/x86_64-unknown-linux-gnu/drlink-relay|a8b17ea2a61ab757fde18cc4b13f9ea4a4699ba82b1ded2c6f3c46a870b7c337|3073720"
    "lib/native/aarch64-unknown-linux-gnu/drlink-mcp-server|61a81e78b8fcaa04ead82dae9002add2130b7d4bac55542855fa8ce17cf2dfe4|1535488"
    "lib/native/aarch64-unknown-linux-gnu/mcp-server-build.json|acb7ca3d5f0a6ab7e2f21d292f0e180db27b3e5bb5c838f784acfa8c375f5d77|1643"
    "lib/native/x86_64-unknown-linux-gnu/drlink-mcp-server|c9c753d0add876dda6b1f7818a58ba9a41711e65dcd221fcc2ef6c96896b3569|1724368"
    "lib/native/x86_64-unknown-linux-gnu/mcp-server-build.json|8ee29459e998ab07870f2e0e15d7e55d68ed8326f5b9f34c10f117e2898611e2|1641"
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
  printf '%s  %s\n' '84d581edeadac639252043de270a6dfac46f1b54338ce686a6b7a9acde0547bc' "$bundle" | sha256sum --check --status ||
    fail 'Reconstructed installer differs from the qualified offline bundle.'
  echo 'Installer verified. Starting installation...'
  export FRP_EXPECTED_SOURCE_REF="$ref"
  export FRP_BUNDLE_SHA256='84d581edeadac639252043de270a6dfac46f1b54338ce686a6b7a9acde0547bc'
  bash "$bundle" "$@"
)
drlink_online_install "$@"
