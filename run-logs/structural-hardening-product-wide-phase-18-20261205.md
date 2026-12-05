# Product-wide structural hardening — Phase 18

## Scope and candidate

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`.
- Branch: `feat/structural-hardening-product-wide-20261204`.
- Starting HEAD: `dd5295637f6553299d5b4158f801079ab81b54f8`.
- This phase continued owner priority from HSI into PKG-R2 after bounded attempts on the two remaining live HSI environment/browser checks. Frozen candidate `5e562292` / PR #338 and PRs #331/#332 were not touched.

## HSI carryover evidence

- HSI B5 live nginx stream route matrix is NOT_RUN: `/usr/sbin/nginx -V` shows dynamic stream support, but `dpkg-query` reports no `libnginx-mod-stream`, the configured module file is absent, and the product renderer fails closed with `ValueError: nginx stream module is unavailable for service SNI routing`. No system package, host nginx service, or host config was changed.
- HSI B6 Chromium attempt failed to produce a receipt: two isolated loopback Chromium/CDP fixture runs exceeded the script's 60-second timeout and emitted no assertions. This is recorded as NOT_RUN, not PASS, and is not product app acceptance. The process failure is in the fixture driver; Chromium binaries are present.
- HSI B3: proxy protocol remains OFF by default; forwarding compatibility review and source assertions are recorded in Phase 17.
- HSI B4: bounded configurable shared-443 idle timeout landed in `902cbf254b55a36af73ca11803600f58a94cb1d6`; default 3600 seconds; range 60–86400; HSI suite PASS 18/18 on that source.
- HSI H0–H4 remain PARTIAL/OPEN in the ledger; these live environment/product acceptance criteria have not been converted to PASS.

## PKG-R2 implementation batch

- PKG-0 first-pass inventory now records Server online bootstrap, generated Agent installation URLs, Linux/macOS self-update and rollback, Windows Agent/FRP, Linux FRP/latest lookup, macOS FRP, macOS Zero-Touch Python runtime, release/provenance workflows, and source/metadata call sites. It remains PARTIAL pending exhaustive path reconciliation.
- Added `lib/drlink_package_distribution.py`: strict versioned manifest validation; full source SHA and `test/` namespace requirements; safe relative object paths; SHA-256 and exact size binding; HTTPS-only download; same-origin HTTPS redirect check; range resume validation; verified temporary file then atomic placement; fail closed on malformed or unpinned packages.
- Added `tools/package-manifest.py` for deterministic manifest creation, pin verification, local verification and HTTPS download.
- Added `tools/r2_test_upload.py` and `tools/check_r2_secret_hygiene.py`. The uploader requires an HTTPS R2 endpoint, step-provided R2 credentials, immutable test-only keys and refuses an existing object before PUT. The hygiene scanner checks tracked files and captured output without printing values.
- Added `.github/workflows/package-r2-test.yml`: exact branch push trigger, same-repository guard, read-only GitHub permission, pinned checkout and Python S3 dependencies, TEST-only unique namespace `test/pr-339/<full-sha>/<run-id>`, step-scoped secrets, no fork PR or `pull_request_target` path, public HTTPS download of the manifest and each package, SHA/size verification. It never updates stable/latest or any default install channel.
- RED/GREEN: initial loopback test exposed that `test/../stable` passed namespace validation; path-component validation fixed it. The default sandbox denied loopback socket creation at fixture setup, then the authorized identical test command ran through ordinary scoped approval.
- `python3 tests/test-package-distribution.py` -> PASS 5/5 with TLS loopback fixture, manifest digest/source/size checks, wrong-size/tamper rejection, HTTP rejection, range resume, fake S3 TEST-only key proof and overwrite refusal.
- `python3 -m py_compile lib/drlink_package_distribution.py tools/package-manifest.py tools/r2_test_upload.py tools/check_r2_secret_hygiene.py` -> PASS.
- `python3 tools/structure_lint.py --check` -> PASS, S1–S7=0.
- Workflow YAML parse -> PASS. `git diff --check` -> PASS.
- `python3 tools/check_r2_secret_hygiene.py --root .` plus explicit untracked package files/workflow -> PASS, scanned 975 paths, no credential or signed-URL material found. No local R2 credential values were accessed or printed.
- Live R2 TEST upload/download/verification PASS on exact candidate `c8d9f86aa9c83eb0a4d1c5e24f0b9925f762e5c7`, workflow run [47479830871](https://github.com/datarelay-labs/datarelay-link/actions/runs/47479830871). Downloaded manifest SHA-256 `9dd6c323811bf4327778853289c3972df4c45e8ea97b38f7325d99d583f9e13f` matched the generated pin. Secret hygiene PASS, scanned 979 paths; stable sentinel `stable/channel.json` returned 404; no stable promotion.
- Exact TEST object prefix: `test/pr-339/c8d9f86aa9c83eb0a4d1c5e24f0b9925f762e5c7/47479830871/`. Uploaded keys: `dist/bootstrap-server-core.tar`, `dist/bootstrap-server.sh`, `dist/bootstrap-server-online.sh`, `dist/bootstrap-client.sh`, `dist/bootstrap-client.ps1`, `install-server.sh`, `install-client.sh`, `windows/install-client.ps1`, `uninstall-server.sh`, `uninstall-client.sh`, and `manifest.json` under that prefix. Each package download from `https://download.datarelay.run` passed exact manifest size and SHA-256 checks:

| Package | Size (bytes) | SHA-256 |
|---|---:|---|
| `dist/bootstrap-server-core.tar` | 20408320 | `45367df0367601ec9d95e4af09f74e9054ddb165b02f09c50f90567f7f3b7840` |
| `dist/bootstrap-server.sh` | 91890415 | `402dcd8c48c6bda5c1f21d619ced82808ecb3f5105c55f691629c692f540d5c0` |
| `dist/bootstrap-server-online.sh` | 4286 | `e2bd405caca15c03cbc6348e428d90099a519f50ef3259cd2de2ef351eb6c76f` |
| `dist/bootstrap-client.sh` | 7391062 | `f6b63174331f47462697eb17dceab0b0c050621e9d325193393540c833e28e89` |
| `dist/bootstrap-client.ps1` | 680238 | `686b938f5296ba458a1bd9d3c50a3916c508bf1de3d4fb2e1740ccd76e309d6f` |
| `install-server.sh` | 117420 | `3161dd995dba4d8c6b7dba1e4fa93cbccb46f387e7cb8046b8dd1d6238790b95` |
| `install-client.sh` | 43786 | `52440365841b2eb7693c3cedf61a11edbf288595ec0d8c1f68c4fa7f789051d2` |
| `windows/install-client.ps1` | 6998 | `ccdcde943b30eef6ea33a8d2077b0064c01bb3f481777829144e7ab1ed7abbbb` |
| `uninstall-server.sh` | 24366 | `6b268bb042d719ed7d2138f2636c5091e8cd1c7e644ed501ac7f0d67e2ca31ec` |
| `uninstall-client.sh` | 18912 | `f42fee9270cbade0d79c55532b0c0a09c246b2b40b74a5c33e6036787bb979a9` |

- This successful run predates the current pending extension to include pinned FRP/Python runtime packages. It does not qualify installer/update/rollback consumption or stable publication.
- Initial workflow run `47478527280` on exact `5a158bf4192f8f4b7ff55e4add901b3d151e9d97` failed before any secret-bearing step: shallow checkout omitted a Git object referenced by a native runtime provenance file (`ERROR: source HEAD is unavailable ... runtime-build.json`). The workflow now fetches full history. No R2 write occurred in the failed run.
- Corrected-checkout workflow run `47478752020` on exact `c5d586ecd90ed7c901f6b34dda230b5d42ecae87` built artifacts and created the pinned manifest. Its uploader completed 11 PUTs under `test/pr-339/c5d586ecd90ed7c901f6b34dda230b5d42ecae87/47478752020/`; the next secret-hygiene command failed before output because the workflow passed the manifest path without a second `--extra`. Public downloads and stable sentinel read were skipped. No key outside this TEST prefix was written. The command line is corrected; the next push uses a distinct run-id prefix and will emit keys only after the secret scan passes.
- Added `docs/PACKAGE_DISTRIBUTION.md`, exact official public-domain enforcement, immutable cache metadata, root-contained upload file checks, per-object downloaded size/SHA receipts, and a read-only `stable/channel.json` 404 sentinel. These updates await the next exact push.
- The exact-canonical Windows assertions are now part of the standard managed-request suite rather than its focused-only option. Added a `macos-14` PR job running `tests/test-remote-service-upsert-no-churn.py` so IDNA repeat-sync evidence is collected on native macOS even when the existing Apple Silicon job is skipped by policy. These wiring changes await the next exact push.
- The first native macOS job attempt on run `47479836481` was cancelled before any step began (no native test executed). The job label is changed to `macos-15`, already used by the existing native Apple Silicon workflow, and remains pending a fresh exact-HEAD result.
- Expanded the TEST manifest inventory to include pinned FRP v0.71.0 Linux/Windows/macOS archives, source archive, qualification metadata, checksums and license; this mirrors only already-qualified bytes and does not imply that installer defaults have migrated yet.

## Exact residual IDs after this phase

- F-012 remains PARTIAL: exact server-canonical echo implementation is pushed at `ad64fd19594a74ea8beee68e0d6a35d6480f4bdc`; Linux repeat-sync and Windows PowerShell managed-request RED/GREEN pass. Native Windows PS 5.1/7 and macOS repeat-sync CI receipts still need exact-HEAD review; latest workflow at `dd529563` is in progress.
- HSI-0 remains PARTIAL; HSI-1 remains PARTIAL; HSI-2 remains PARTIAL; HSI-3 and HSI-4 remain OPEN. B5 live nginx and B6 real same-browser product app acceptance are NOT_RUN as above.
- PKG-0 through PKG-5 remain PARTIAL/OPEN: first-pass inventory, local tooling/docs and live first-party TEST upload/download run `47479830871` are recorded. Current local batch extends coverage to pinned FRP and macOS Python runtime packages. Exhaustive path migration/removal of GitHub package downloads, cross-platform installer/update/rollback parity, old-Agent acceptance, complete negative gates on exact pushed HEAD, and independent audit remain.
- MHJ-0 through MHJ-5 remaining rows, A1–A15, N-002/N-003, the full 244 behavioral-closure rows, F-001 through F-013 audit dispositions, and final exact-HEAD gate remain as recorded in the ledger. No final gate or project PASS is claimed.

## Resume continuation — exact-head R2 and CI follow-up

- Exact pushed candidate `799f8b3fafe32cb429e8f1b3644b65f9e54f600b`, live TEST-only package workflow [47480709865](https://github.com/datarelay-labs/datarelay-link/actions/runs/47480709865): SUCCESS. TEST prefix `test/pr-339/799f8b3fafe32cb429e8f1b3644b65f9e54f600b/47480709865/`; manifest SHA-256 `77a238ecd7286115256d106d1de90da4e91ab4b37cf452c0a81a629aba41423a`. Nineteen package objects plus `manifest.json` uploaded and downloaded from `https://download.datarelay.run`; each passed exact manifest size/SHA verification. This set includes ten first-party bundles/scripts, pinned FRP v0.71.0 qualification/checksum/license, Linux amd64/arm64, macOS arm64 and Windows archives, source archive, and pinned macOS Zero-Touch Python runtime. Secret hygiene PASS (980 scanned paths); stable-channel sentinel 404. No stable write or local credential access.
- Exact-head macOS repeat-sync no-churn job PASS in macOS workflow [47480717855](https://github.com/datarelay-labs/datarelay-link/actions/runs/47480717855), job `macos-idna-repeat-sync`; Linux aarch64 native runtime job PASS. Windows PowerShell 7 and Linux pwsh cross-language jobs PASS in run [47480717796](https://github.com/datarelay-labs/datarelay-link/actions/runs/47480717796). PowerShell 5.1 was still running when this note was written; do not claim it until its job completes.
- Exact-head lint run [47480717863](https://github.com/datarelay-labs/datarelay-link/actions/runs/47480717863) exposed `tests/test-package-distribution.py` missing from platform runners. Root cause was a missing runner registration, not product code. Added the test to both `tests/run-fast-pr.sh` and `tests/run-all.sh`; did not add an allowlist or weaken validation. `bash tests/test-orphan-suite-coverage.sh` PASS (437 top-level + 68 Windows test candidates). The first focused package-fixture attempt was denied at loopback bind before assertions; the identical command with ordinary scoped loopback approval passed 6/6. The corrected candidate still needs artifact regeneration, commit/push, and exact-head CI.
- Remaining PKG work: no installer/update/rollback consumers have migrated to R2; GitHub package references and source/metadata references require full call-site classification; old-Agent and cross-platform consumer qualification remain. TEST objects prove distribution integrity only. No final gate or project PASS is claimed.

## Next action

The latest owner directive reordered work: complete F-014, then F-012/F-015, remaining MHJ, HSI, PKG-R2, A1–A15 audit and final gate. Phase 19 starts F-014; do not continue the earlier PKG-first next action. No stable/default channel pointer may be written. Preserve exact residual IDs and evidence.

## PKG consumer integration — Server online bootstrap

- `scripts/bootstrap-server-online.sh` now accepts `FRP_SERVER_PACKAGE_BASE_URL` as an explicit HTTPS object prefix. Credentials, query strings and fragments are rejected. When configured, downloads stay under that prefix and fail without falling back to GitHub. Existing exact-source-ref GitHub behavior remains the default until a stable manifest and consumer rollout are separately qualified.
- `tests/test-server-online-bootstrap.py` initially exercised the stale generated `dist/bootstrap-server-online.sh` and exposed that the override was absent from the bundle. After regenerating the bundle from the changed source, the complete test passed 11/11. Added cases prove explicit TEST-prefix selection and reject HTTP, credential-bearing, query and fragment bases before any download.
- `.github/workflows/package-r2-test.yml` now runs the generated bootstrap against that run's immutable TEST prefix with `--help` and an isolated `FRP_SERVER_TEST_ROOT`; this exercises the actual public R2 path, embedded SHA/size checks and reconstruction without installing or changing host state. This change is pending exact-head R2 workflow verification.
- PKG-3 remains PARTIAL: Linux Server online bootstrap is the first integrated consumer. Linux/macOS/Windows Agent bootstrap, Zero-Touch, self-update and rollback integrations remain open. No TEST URL becomes a real user default.

## Exact-head R2 Server bootstrap receipt — `401b88720c20867833de1ccbe37a0e615516ab70`

- Live TEST workflow [47482356314](https://github.com/datarelay-labs/datarelay-link/actions/runs/47482356314) completed SUCCESS. Prefix: `test/pr-339/401b88720c20867833de1ccbe37a0e615516ab70/47482356314/`. Manifest SHA-256: `14425e47b23b75c3bbde87e415c93e54de91abe615410d9dcf2db20394ec4361`.
- Nineteen package objects plus `manifest.json` were uploaded with HEAD-before-PUT and downloaded through `https://download.datarelay.run`; all matched manifest size and SHA-256. This includes first-party bundles/scripts, FRP v0.71.0 archives/metadata/source and the pinned macOS Python runtime. Secret hygiene PASS (980 scanned paths); stable-channel sentinel 404.
- The generated Server online bootstrap fetched its core and four FRP assets from this same TEST prefix, verified and reconstructed the offline bundle, then ran `--help` under `FRP_SERVER_TEST_ROOT`. Receipt: `R2_SERVER_ONLINE_BOOTSTRAP_TEST_NAMESPACE_DOWNLOAD=PASS`. No installation or host state change occurred.
- The expanded manifest's `SHA256SUMS`, `release-manifest.json`, and `dist/sbom.spdx.json` entries are not covered by this 19-object receipt; they await live verification on the next candidate.
- F-013 is classified `BLOCKED_PLATFORM_POLICY` per owner decision. `pull_request_target` runs `47480716478`, `47481496778`, and `47482362987` each failed at startup in 0 seconds before steps under GitHub's public-repository default policy. No workflow bypass was attempted; ordinary `pull_request` Engineering System run `47482366200` passed.

## Exact-head expanded metadata receipt — `0c8ef86c0a565b9e43cfd91067eef0ea0bb94c37`

- Live TEST workflow [47483337356](https://github.com/datarelay-labs/datarelay-link/actions/runs/47483337356) completed SUCCESS. Prefix: `test/pr-339/0c8ef86c0a565b9e43cfd91067eef0ea0bb94c37/47483337356/`. Manifest SHA-256: `c01d164eee15d71e2754e9c824bd5837b6b9a006e2c46081f64d04f38d52cf76`.
- All 22 package objects plus `manifest.json` uploaded and downloaded. Newly included metadata verified via public HTTPS: `SHA256SUMS` 99,752 bytes / SHA-256 `4f7394d6c50a3a180e366e9a3edc021a5bd0ceab8e2621e122f45fef1c4b311e`; `release-manifest.json` 5,872 bytes / SHA-256 `9088d0e8156a650b5de3ad02894466d6680df2048a186f48c137a50a122613a0`; `dist/sbom.spdx.json` 656,147 bytes / SHA-256 `17da79084b46ba98010c31857ffe143e06b8ecf4029a02e450aceb921afc9bce`.
- Secret hygiene PASS (980 scanned paths); stable-channel sentinel 404. The generated Server online bootstrap consumed its TEST-prefix core/runtime objects and completed `--help` without installing. This remains package-byte and transport acceptance only; installer, Agent, Zero-Touch, update/rollback consumer coverage remains incomplete.
- Exact-head artifact closure on `0c8ef86c`: PASS (`DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`). Exact-head Fast PR, Windows and macOS jobs are still running at this note; do not claim their completion until actual job results are available.

