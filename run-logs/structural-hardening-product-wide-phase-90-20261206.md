# Structural hardening product-wide — Phase 90

## PKG-0g / PKG-0l: macOS Zero-Touch runtime consumer

Phase source base: `946156e07bca0fb3553bf868f70ada5ca2097774`.

### Change

- Added the opt-in `FRP_MACOS_RUNTIME_URL` path for a runtime object in the official `https://download.datarelay.run/test/pr-339/<40-hex-source>/<run-id>/r2-package-runtime/macos-python-runtime.tar.gz` namespace.
- Invalid URL forms fail before curl. TEST downloads do not follow redirects and do not fall back. The existing upstream default remains unchanged, including its HTTPS-only redirect support. Both paths retain the pinned SHA-256 check before extraction.
- Extended the existing R2 cross-platform macOS consumer job to run the actual managed-runtime download, extraction, execution, and reuse test with the exact downloaded TEST namespace URL on Apple Silicon. Other runner architectures report NOT_RUN with the observed OS/architecture.

### RED / GREEN and local receipts

- Regression covers TEST URL selection, `--max-redirs 0`, and rejection of HTTP, a foreign host, query strings, and a non-TEST path before curl.
- Focused regression: `python3 tests/test-zero-touch-entry-fields.py EntryFields.test_macos_runtime_test_override_is_exact_and_no_redirect` — PASS.
- Full affected suite with authorized localhost fixtures: `python3 tests/test-zero-touch-entry-fields.py` — PASS, 10 tests run, 9 passed, 1 native Apple Silicon test skipped on this Linux x86_64 host. The test reports `LOOPBACK_LINUX_PWSH=PASS`.
- Generated shell `bash -n`, Python `py_compile`, workflow YAML parse, and `git diff --check` — PASS.
- Real native Apple Silicon download/extract/execute/reuse — NOT_RUN locally; exact live R2 workflow receipt pending.

### Exact-head CI / R2 state

At prior artifact HEAD `946156e07bca0fb3553bf868f70ada5ca2097774`, Engineering System run `47674355939` and macOS client run `47674355656` succeeded; P0 run `47674355679` was skipped by repository policy. Lint `47674355633`, Windows `47674355693`, and R2 TEST push run `47674345673` were still in progress at the last query. These are prior-HEAD receipts and do not qualify this phase. The new source/artifact candidate requires exact-HEAD CI and a fresh live TEST namespace run.

### Remaining work

- PKG-0g/PKG-0l: live R2 TEST native Apple Silicon receipt if the runner is Apple Silicon; otherwise record exact architecture and NOT_RUN. Confirm runtime object digest against the pinned source SHA.
- PKG-0a..0n exhaustive caller reconciliation and PKG-0 remaining call-site inventory.
- PKG-1..5 acceptance residuals, including complete Windows/macOS Agent install/update/rollback; no stable promotion.
- All prior ledger residuals remain open: A1–A15 re-audit, all 244 behavioral-closure rows not already proven, MHJ-0..5 acceptance, HSI-0..4 acceptance, F-014/F-012 final exact-head review, P-1/P-4, H-1/H-2/H-5, final non-Docker `run-all.sh`, artifact closure, and final exact-head gate. F-013 remains `BLOCKED_PLATFORM_POLICY`; Full User E2E, Docker distro matrix, Apple Silicon outside the R2 run, and other explicitly unavailable real environments remain NOT_RUN unless actual receipts are produced.

No final-gate file is created by this phase.
