# Structural hardening product-wide — Phase 90

## PKG-0g / PKG-0l: macOS Zero-Touch runtime consumer

Phase source base: `946156e07bca0fb3553bf868f70ada5ca2097774`.

### Change

- Added the opt-in `FRP_MACOS_RUNTIME_URL` path for a runtime object in the official `https://download.datarelay.run/test/pr-339/<40-hex-source>/<run-id>/r2-package-runtime/macos-python-runtime.tar.gz` namespace.
- Invalid URL forms fail before curl. TEST downloads do not follow redirects and do not fall back. The existing upstream default remains unchanged, including its HTTPS-only redirect support. Both paths retain the pinned SHA-256 check before extraction.
- Extended the existing R2 cross-platform macOS consumer job to run the actual managed-runtime download, extraction, execution, and reuse test with the exact downloaded TEST namespace URL on Apple Silicon. Other runner architectures report NOT_RUN with the observed OS/architecture.

### RED / GREEN and local receipts

- Baseline RED reproduction: the shell generated from `946156e0` ignored `FRP_MACOS_RUNTIME_URL` and passed the pinned GitHub URL to curl (`BASELINE_RED_REPRODUCTION=PASS`).
- Regression covers TEST URL selection, `--max-redirs 0`, and rejection of HTTP, a foreign host, query strings, and a non-TEST path before curl.
- Focused regression: `python3 tests/test-zero-touch-entry-fields.py EntryFields.test_macos_runtime_test_override_is_exact_and_no_redirect` — PASS.
- Full affected suite with authorized localhost fixtures: `python3 tests/test-zero-touch-entry-fields.py` — PASS, 10 tests run, 9 passed, 1 native Apple Silicon test skipped on this Linux x86_64 host. The test reports `LOOPBACK_LINUX_PWSH=PASS`.
- Generated shell `bash -n`, Python `py_compile`, workflow YAML parse, and `git diff --check` — PASS.
- Real native Apple Silicon download/extract/execute/reuse — NOT_RUN locally; exact live R2 workflow receipt pending.

### Exact-head CI / R2 state

At prior artifact HEAD `946156e07bca0fb3553bf868f70ada5ca2097774`, Engineering System run `47674355939` and macOS client run `47674355656` succeeded; P0 run `47674355679` was skipped by repository policy. Lint `47674355633`, Windows `47674355693`, and R2 TEST push run `47674345673` were still in progress at the last query. These are prior-HEAD receipts and do not qualify this phase. The new source/artifact candidate requires exact-HEAD CI and a fresh live TEST namespace run.

Implementation commit `d5cf56c9fb09af473521b2572a04b9691ca39e5c` was pushed to PR #339. Its exact-head lint `47675371348`, Windows `47675371337`, macOS `47675371340`, and R2 TEST run `47675362635` were queued/in progress at the last query. Engineering System `47675371644` succeeded and P0 `47675371365` was skipped by repository policy. `scripts/build-release-artifacts.sh` passed against exact source `d5cf56c9`, rebuilding generated client/server bootstrap bundles and integrity metadata. No exact-head result is inferred from prior runs.

Artifact refresh `422c65266118d37e68d0bd7c104f59ac1acab700` is pushed. Its artifact-closure suite passes bundle parity, SHA256SUMS parity, release-manifest provenance, artifact ordering, and derived integrity; the only output warning is that the immutable bundles were stamped with source `d5cf56c9` and artifact-only HEAD is `422c6526`. At exact HEAD `422c6526`, Engineering System `47675689341` succeeded, P0 `47675688860` was skipped by repository policy, and lint `47675688921`, Windows `47675689133`, macOS `47675688966`, and live R2 TEST run `47675679363` were still in progress.

`bash tests/test-change-closure-artifacts.sh` was invoked before the separate artifact refresh commit and returned `FAIL DERIVED_BUNDLE_STALE` at source-only HEAD `d5cf56c9`; this is the expected intermediate state because generated bundle files are not part of the source commit. Re-run after the derived artifact commit; no closure PASS is claimed here.

### Exact R2 TEST result

On exact artifact HEAD `4296824ab7fe6f2d491969666cc6e6a7b47e1195`, run `47676001734` completed SUCCESS in `test/pr-339/4296824ab7fe6f2d491969666cc6e6a7b47e1195/47676001734`, manifest SHA-256 `6f7d1123c7e4ff4b0164aef63caa40ced82c21b2d5d0bb81362bfac9a32f0468`. Linux created 23 immutable objects; public size/SHA verification, isolated Server install, stable sentinel 404, secret scan and receipt upload passed. Receipt artifact IDs: Linux `15998744685`, Windows `15999221115`, macOS `15998579354`. Windows and macOS cross-platform consumers passed, including Windows PowerShell 7/5.1 and Linux pwsh. macOS ran on `macos-26-arm64` and the actual R2 managed runtime download, pinned SHA check, extraction, execution, and repeat install/reuse all passed: `MANAGED_PYTHON=3.11.18`, `MACOS_MANAGED_RUNTIME_NATIVE=PASS`. Stable namespace was not written.

At the same exact HEAD, Engineering System `47676013811`, Windows `47676013048`, and macOS `47676013025` succeeded; P0 `47676013084` was skipped by policy. Lint/Fast PR `47676013086` remained in the Fast deterministic PR gate at the last query.

### Exact artifact HEAD `16f62c31` refresh

The ledger addendum records the second full R2 TEST run `47677477125` on exact artifact HEAD `16f62c31d1bcd5923c2f100071f0c3de05103f3b`, including its manifest digest, all three receipt artifact IDs and digests, and native `macos-26-arm64` managed-runtime PASS. Exact-head lint `47677488591`, Windows `47677488603`, macOS `47677488598`, and Engineering System `47677489159` all completed SUCCESS. P0 `47677488586` was skipped by policy. Artifact closure passed bundle parity, checksum parity, provenance, ordering and integrity with expected source stamp `4296824a` versus artifact HEAD `16f62c31`.

### Remaining work

- PKG-0g/PKG-0l: live R2 TEST native Apple Silicon receipt if the runner is Apple Silicon; otherwise record exact architecture and NOT_RUN. Confirm runtime object digest against the pinned source SHA.
- PKG-0a..0n exhaustive caller reconciliation and PKG-0 remaining call-site inventory.
- PKG-1..5 acceptance residuals, including complete Windows/macOS Agent install/update/rollback; no stable promotion.
- All prior ledger residuals remain open: A1–A15 re-audit, all 244 behavioral-closure rows not already proven, MHJ-0..5 acceptance, HSI-0..4 acceptance, F-014/F-012 final exact-head review, P-1/P-4, H-1/H-2/H-5, final non-Docker `run-all.sh`, artifact closure, and final exact-head gate. F-013 remains `BLOCKED_PLATFORM_POLICY`; Full User E2E, Docker distro matrix, Apple Silicon outside the R2 run, and other explicitly unavailable real environments remain NOT_RUN unless actual receipts are produced.

No final-gate file is created by this phase.
