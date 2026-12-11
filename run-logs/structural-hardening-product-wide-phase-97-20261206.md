# Structural hardening product-wide — Phase 97

Source implementation commit: `9392b67411876888074fe3ca3604a9e370e8a7f3`
Evidence/report commit: pending

## SRE-3 FRP updater

`tools/frp-update` now selects a single role from the shared fail-closed detector. It refuses conflicting, corrupt, ambiguous, unknown, uninstalled, or mismatched override state before checks or mutation; `--role both` is no longer accepted. Removed dual-role backup, rollback, restart, artifact extraction, validation, installation, and output branches. Agent-only fixtures in the paired Server-artifact tests now contain only Agent identity markers while retaining the separate artifact fixture path.

RED on the prior updater: after replacing the positive coexistence test, `bash tests/test-frp-update.sh` stopped at `FAIL dual-role updater accepted: --check`; default detection selected `both` and returned success.

GREEN on source `9392b674`:

- `bash tests/test-frp-update.sh` — PASS: qualified Server package/fail-closed path, paired Server Agent package (WSS and TCP), normal Server/Agent update, rollback, no-op, and conflict default/override rejection with byte-for-byte no-mutation check.
- `rg -n -i 'both|dual' tools/frp-update` — no matches.
- `bash -n tools/frp-update`, `git diff --check` — PASS.

## Phase residuals

SRE-3 remains PARTIAL: `tools/frpctl` both-role menu/status/update/uninstall dispatch and coexistence recovery in restore/uninstaller code are open. SRE-1 native acceptance remains pending for interrupted/legacy markers and native platform evidence. No A1–A15 item, MHJ/HSI/PKG criterion, or 244-row behavioral closure item closes here. Full-candidate qualification remains deferred.
