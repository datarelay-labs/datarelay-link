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
- Live R2 test has not run yet; this exact branch push workflow will perform only TEST namespace upload and public-domain download/verification. Stable promotion remains NOT_RUN pending separate owner approval.
- Initial workflow run `47478527280` on exact `5a158bf4192f8f4b7ff55e4add901b3d151e9d97` failed before any secret-bearing step: shallow checkout omitted a Git object referenced by a native runtime provenance file (`ERROR: source HEAD is unavailable ... runtime-build.json`). The workflow now fetches full history. No R2 write occurred in the failed run.
- Corrected-checkout workflow run `47478752020` on exact `c5d586ecd90ed7c901f6b34dda230b5d42ecae87` built artifacts and created the pinned manifest. Its uploader completed 11 PUTs under `test/pr-339/c5d586ecd90ed7c901f6b34dda230b5d42ecae87/47478752020/`; the next secret-hygiene command failed before output because the workflow passed the manifest path without a second `--extra`. Public downloads and stable sentinel read were skipped. No key outside this TEST prefix was written. The command line is corrected; the next push uses a distinct run-id prefix and will emit keys only after the secret scan passes.
- Added `docs/PACKAGE_DISTRIBUTION.md`, exact official public-domain enforcement, immutable cache metadata, root-contained upload file checks, per-object downloaded size/SHA receipts, and a read-only `stable/channel.json` 404 sentinel. These updates await the next exact push.
- The exact-canonical Windows assertions are now part of the standard managed-request suite rather than its focused-only option. Added a `macos-14` PR job running `tests/test-remote-service-upsert-no-churn.py` so IDNA repeat-sync evidence is collected on native macOS even when the existing Apple Silicon job is skipped by policy. These wiring changes await the next exact push.

## Exact residual IDs after this phase

- F-012 remains PARTIAL: exact server-canonical echo implementation is pushed at `ad64fd19594a74ea8beee68e0d6a35d6480f4bdc`; Linux repeat-sync and Windows PowerShell managed-request RED/GREEN pass. Native Windows PS 5.1/7 and macOS repeat-sync CI receipts still need exact-HEAD review; latest workflow at `dd529563` is in progress.
- HSI-0 remains PARTIAL; HSI-1 remains PARTIAL; HSI-2 remains PARTIAL; HSI-3 and HSI-4 remain OPEN. B5 live nginx and B6 real same-browser product app acceptance are NOT_RUN as above.
- PKG-0 through PKG-5 remain PARTIAL/OPEN: first-pass inventory and local tooling/workflow are implemented, but exact pushed live R2 run, exhaustive path migration/removal of GitHub package downloads, cross-platform installer/update/rollback parity, negative/truncation/outage/old-Agent coverage, docs, and independent audit remain.
- MHJ-0 through MHJ-5 remaining rows, A1–A15, N-002/N-003, the full 244 behavioral-closure rows, F-001 through F-013 audit dispositions, and final exact-HEAD gate remain as recorded in the ledger. No final gate or project PASS is claimed.

## Next action

Regenerate tracked bundles and provenance for this phase's source, commit/push the coherent batch, inspect the TEST-only R2 workflow and exact-HEAD GitHub CI, record every object key and downloaded digest/size from the action, then continue PKG-0..5 path migrations and acceptance. Revisit HSI B5/B6 if exact environment evidence becomes available. After PKG, resume remaining MHJ, A1–A15, and the final gate per owner order.
