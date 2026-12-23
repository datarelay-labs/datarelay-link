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
  core_sha='f9ffc4872bf55a0d8de828eaaf66f83e302b892e07157fb9de5a86e3495b109f'; core_size='15257600'
  rows=(
    "lib/native/aarch64-unknown-linux-gnu/drlink-egress-worker|92cb31984c425c50c0aa72638066ce63670aaafeaeb17db31cb5c7621e13a14c|1084184"
    "lib/native/aarch64-unknown-linux-gnu/drlink-relay|663c7fe672d4567c8887e40d56229d51b891910b12e699840126c8067f99417c|2706424"
    "lib/native/x86_64-unknown-linux-gnu/drlink-egress-worker|aaba91c8925c03da46e0101bab8339edb375fbff693d56fce7275716ad669662|1129176"
    "lib/native/x86_64-unknown-linux-gnu/drlink-relay|74843d7141bf694448d415a80431cfaabd0d3ea4b5f605b0715735ae9c7417f0|3074696"
    "lib/native/aarch64-unknown-linux-gnu/drlink-mcp-server|98cda3a2900aa505db4d0dc2aa43ec49a375d5855ef708813515965587f0fb20|1503008"
    "lib/native/aarch64-unknown-linux-gnu/mcp-server-build.json|cfb78f7652bfa8ca0ebbfb38a10fef94fb279bad82bed5cd65f7d7797b81478c|1643"
    "lib/native/x86_64-unknown-linux-gnu/drlink-mcp-server|4f663009070433fd2a3eb5ee617b65ffb4d8959ca09b1d4d39401c0254842bfd|1688352"
    "lib/native/x86_64-unknown-linux-gnu/mcp-server-build.json|9b1c097154bc812e22a839b241979d5b9e668fd9ad915789a273e44a3cd2fbe8|1641"
    "third_party/frp/v0.71.0/binaries/frp_0.71.0_darwin_arm64.tar.gz|45be02b186860d375ed49a8941ae9569628a54bf14e67fc36b29c98c99dabcc6|12680181"
    "third_party/frp/v0.71.0/binaries/frp_0.71.0_linux_amd64.tar.gz|84f27e39f11169f7adcef8e8b70c9329de17747b1f14dad9fb95eef5682ea716|13932092"
    "third_party/frp/v0.71.0/binaries/frp_0.71.0_linux_arm64.tar.gz|f33c293c275d8fc68c654b6fba8f10b2551d6463d09a9fc9cffb7227eae82266|12375716"
    "third_party/frp/v0.71.0/binaries/frp_0.71.0_windows_amd64.zip|9e5062e3e5cf07e67144a3a4acf175ef6a2486f3605dd6cf288bae34ab39819f|13933256"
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
      base64 --wrap=76 "$work/${rel//\//__}"
      index=$((index + 1))
    done
    cat "$work/core/part-$index"
  } >"$bundle" || fail 'Installer reconstruction failed.'
  printf '%s  %s\n' '0cebb8176b990d5db6060ecef06f2b50f4307c61af1a745654ee21915deb18d1' "$bundle" | sha256sum --check --status ||
    fail 'Reconstructed installer differs from the qualified offline bundle.'
  echo 'Installer verified. Starting installation...'
  export FRP_EXPECTED_SOURCE_REF="$ref"
  export FRP_BUNDLE_SHA256='0cebb8176b990d5db6060ecef06f2b50f4307c61af1a745654ee21915deb18d1'
  bash "$bundle" "$@"
)
drlink_online_install "$@"
