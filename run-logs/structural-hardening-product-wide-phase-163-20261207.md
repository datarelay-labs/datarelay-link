# Structural hardening product-wide — Phase 163

## Server-managed Remote Service hostname pre-validation

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Source/test commit: `cac326ab27cccea5d6cc57cbd8607da2f45c07dc`.
- The Server-managed Wizard now validates an optional hostname before Review and queueing, then displays the shared canonical form. It reuses `normalize_public_hostname_change`, preserving unchanged legacy values while still applying strict validation to changed inputs. No API, permission, policy, or lifecycle semantics changed.

### RED / GREEN

- RED on prior exact source `404e1c14a93d6a98f8065335ed43214e5adc02b2`: new `bad/name` test reached `queue_managed_remote_service` and errored only after Apply (`public hostname must be a fully qualified DNS name`).
- GREEN: Server-managed Wizard suite `python3 tests/test-v24-managed-remote-service-wizard.py` PASS 9/9, including malformed-input retry and `faß.de` normalization through the same shared policy.
- Agent Wizard suite `python3 tests/test-v24-ux02-remote-service-wizard.py` PASS 15/15.
- Hostname policy suite `python3 tests/test-hsi-service-hostnames.py` PASS 24/24.
- `git diff --check` PASS.

## Exact residual IDs

- Remote Service UX remains open for live Server/Agent LAN SSH, offline/timeout, negotiated `hostname_v1`, native platform, and Full User E2E acceptance. UX-02/03/06 implementation exists; canonical user gates remain NOT_RUN on the future frozen candidate.
- CLI-DISC-001..008 remain open for installed live inventory, native macOS/libedit, complete actual novice workflows, and candidate acceptance; the isolated failed-mutation inventory-refresh subcase of CLI-DISC-003/006 is recorded in Phase 162.
- ACR/SRE-4, ACR-1/2/3 residual convergence, SRE-1 native/Windows/race acceptance, SRE-3 integration, P0 final artifact closure, A1–A15, N-002/N-003/N-006, F-014/F-012 exact-candidate review, all 244 baseline behavioral proof rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, and final candidate full-test/exhaustive-audit/batch-fix/reverification remain open as tracked in the ledger.
- Excluded: Docker, Web UI, UAG, SRE-2, Dual-role Legacy Recovery/migration.

No full suite, exhaustive audit, artifact refresh, E2E, merge, Ready, release, deployment, or production change was performed.
