# Structural hardening phase 176 — serialize uninstall with host-role lifecycle

## Source and coordination

Source/test/evidence commit: `a50e5a32aa3e35c804e818a6b50dfdb0b114b2a2`, pushed to the existing PR #339 branch. The exact-SHA GitHub combined-status and pull-request workflow queries returned empty arrays at capture; no CI PASS is claimed. PR note: comment `7478040476`.

## Scope

SRE-1 lifecycle serialization. Server and Linux Agent uninstall now acquire the same `/run/drlink-host-role-install.lock` used by install, update, and restore before service shutdown or filesystem deletion. An explicit `DRLINK_HOST_ROLE_LOCK_FILE` keeps the regression confined to a disposable lock. Existing test-root behavior remains isolated; macOS Agent continues using its separate launchd lifecycle path and is not represented as covered by the Linux shared-lock receipt.

## RED → GREEN

RED used the previous committed uninstall scripts copied into a disposable probe tree. With a separate process holding the shared lock, both old scripts returned 0 and deleted their fixture state (`PRECHANGE_AGENT_UNINSTALL_EXIT=0 CLIENT_STATE_PRESENT=no`; `PRECHANGE_SERVER_UNINSTALL_EXIT=0 SERVER_CONFIG_PRESENT=no`).

GREEN adds nonblocking shared-lock acquisition and fail-closed path/type/availability handling. `tests/test-single-role-preflight.sh` PASS, including `SERVER_AGENT_UNINSTALL_SHARED_LOCK_NO_MUTATION=PASS` and final `SINGLE_ROLE_PREFLIGHT=PASS`. `tests/test-uninstall-zero-residue.sh` PASS, including Server/Client zero-residue, idempotence, conflicting-role no-mutation, and mocked macOS uninstall cases. `bash -n uninstall-server.sh uninstall-client.sh tests/test-single-role-preflight.sh` PASS; `git diff --check` PASS.

## Scope and limitations

All actions used isolated temporary roots and a temporary lock file. No installed host, service, deployment, credentials, or live configuration was touched. The Linux contention behavior is proven by process-level fixtures. Native supported-platform lifecycle acceptance, macOS Agent lock integration, Windows role-install behavior, other interruption windows, full SRE-1 integration, and SRE-3 remain open. This focused development phase did not run full regression, exhaustive audit, full CI, or E2E.

## Exact residual IDs

SRE-1 remains PARTIAL: native lifecycle acceptance; macOS Agent serialization semantics; Windows role-install behavior; remaining interruption windows; integrated lifecycle acceptance. Continue with SRE-3 implementation after this bounded SRE-1 batch, then return to the execution-method roadmap: ACR-1/2/3 and ACR/SRE-4, CLI simplification, Remote Service CLI UX, CLI-DISC-001..008. Also open: A1–A15, N-002/N-003/N-006, 244 behavioral-proof rows, MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and the integrated frozen-candidate full test/audit/repair loop. No E2E, merge, Ready, release, production, or shared-host action is claimed.
