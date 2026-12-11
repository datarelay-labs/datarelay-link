# Structural hardening product-wide — Phase 76 (2026-12-06)

## PKG-4 Agent paired-Server updater integration regression

- Scope: only the assigned PR #339 worktree and branch. No production, stable R2, shared host, frozen candidate, merge or release effect.
- RED: temporarily disabled the paired-Server branch in `tools/frp-update`; `bash tests/test-frp-update.sh` failed at `Agent FRP update failed using paired Server artifact` after the updater correctly refused unqualified upstream download. The production branch was restored before GREEN.
- GREEN: regression now invokes `tools/frp-update --role client` with enrolled WSS state and an isolated test root. The fixture checks remapping from allocator port 6099 to the enrolled Server public port, HTTPS-only curl protocol, the installed CA path, exact Server-local SHA256SUMS and FRP archive URLs, actual archive digest verification, and successful FRPC install. Curl is a deterministic fixture; no live network/TLS acceptance is claimed.
- Full `bash tests/test-frp-update.sh` PASS after restoration, including Server local package selection, fail-closed missing package, Agent paired-Server update, and existing update/rollback/token/registry preservation scenarios. `bash -n tests/test-frp-update.sh tools/frp-update` PASS.
- The implementation under test is the already-pushed `222edb9428a8de54950b86d0c19eca916204c679`; test ran against parent `80d18f673e457bee12093ae45d03d8fd4f394f39`. Exact-head CI/R2 status for `80d18f67` was still in progress at last capture: Engineering run `47605500336` success; lint `47605499942`, Windows `47605499990`, macOS `47605499988` in progress; P0 sync `47605499950` skipped by policy. This Phase 76 test/report change requires a new exact-head workflow capture.

## Exact residual IDs after Phase 76

- PKG-4 focused origin-selection regression is closed with RED/GREEN. PKG-0..5 remain PARTIAL/OPEN for live TEST namespace end-to-end acceptance, complete producer/consumer/install/update/rollback qualification, exact-head R2, and final audit. Live transport and stable publication remain NOT_RUN / unauthorized respectively.
- HSI-0..4 remain PARTIAL/OPEN: authenticated app-origin/cookie acceptance, concurrent login/refresh, 3600-second soak and independent review.
- MHJ-0..5 remain OPEN/PARTIAL pending full platform/transport/job qualification and independent review.
- A1–A15 focused evidence exists; N-003/N-006 independent review, full A4 binding audit, final retro replay and terminal acceptance remain open.
- N-002 full exception-handler inventory, all 244 baseline behavioral proof rows/formal closures, P-1/P-4, H-1/H-2/H-5, full final-candidate non-Docker suite, retirement/restore/package hash gates and final exact-head gate remain open/partial.
- Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains BLOCKED_PLATFORM_POLICY. Stable/official publishing remains NOT_RUN.
