# Structural hardening product-wide — Phase 175

## SRE-1 interrupted shared-lock owner recovery

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source commit: `30f65579b558125c50cba56d6da33fedfef1f1d8` (pushed to the existing PR #339 branch).
- Extended the existing disposable Server→Agent installer race. The Server passes role checks, owns the shared flock, and pauses at the first post-lock boundary. A real Agent installer is rejected with no fixture changes. The test then SIGKILLs the lock owner and retries the Agent installer: it acquires the released kernel lock, reaches the expected missing allocator URL precondition, and creates no fixture paths.
- Focused command: `bash tests/test-single-role-preflight.sh` — PASS; receipts include `CONCURRENT_SERVER_AGENT_INSTALL_NO_MUTATION=PASS`, `INTERRUPTED_SERVER_LOCK_RECOVERY_NO_MUTATION=PASS`, and `SINGLE_ROLE_PREFLIGHT=PASS`.
- Static checks: `bash -n tests/test-single-role-preflight.sh` PASS; `git diff --check` PASS.
- Exact source SHA workflow state: Engineering System `47790215516` IN_PROGRESS; Windows `47790214798` IN_PROGRESS; macOS `47790214874` QUEUED; lint `47790214910` IN_PROGRESS; P0 bundle sync `47790214837` SKIPPED_BY_POLICY. No aggregate CI PASS claimed.
- Scope: test-only change; no production behavior, installed host, deployment, auth/permission setting, or live configuration changed. This proves local Linux flock cleanup behavior only.

## Exact residual IDs

SRE-1 remains PARTIAL: native supported-platform lifecycle acceptance; Windows/macOS role-install behavior; other interruption windows; and integrated lifecycle acceptance. The 2026-12-07 execution method still has SRE-3, ACR-1/2/3 and ACR/SRE-4, CLI simplification, Remote Service CLI UX, and CLI-DISC-001..008 open. The previously tracked structural rows remain: A1–A15, N-002/N-003/N-006, and all 244 behavioral-proof rows (only S4 formally closed); MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, plus the integrated frozen-candidate full test/audit/repair loop. P0 evidence/candidate separation is implemented with focused regression evidence; final candidate qualification remains deferred to the integrated freeze stage. No E2E, exhaustive audit, full regression, Ready, merge, release, production, or shared-host action is claimed.

## Next action

Continue the remaining SRE-1 implementation/acceptance work that can be completed in this isolated checkout, then proceed to SRE-3. During DEV, run only affected focused regressions; defer the full test and exhaustive audit until all in-scope development is integrated and one exact candidate is frozen.
