# Structural hardening product-wide — Phase 142

## SRE-3 public CLI reference consistency

- Removed the unsupported dual-role host description from the public CLI reference. It now states the enforced Server-or-Agent single-role contract and that conflicting or ambiguous role state is refused before install or restore changes.
- **RED:** before the documentation fix, `bash tests/test-cli-information-architecture.sh` failed at `CLI_REFERENCE_MUST_NOT_DOCUMENT_UNSUPPORTED_DUAL_ROLE` because `docs/CLI_REFERENCE.md` described a combined Server/Agent host.
- **GREEN:** `bash tests/test-cli-information-architecture.sh` PASS, including `CLI_REFERENCE_SINGLE_ROLE_CONTRACT` and the complete information architecture checks. `python3 -c 'import yaml; yaml.safe_load(open(".engineering/tests.yaml"))'` PASS. `bash tests/test-orphan-suite-coverage.sh` PASS (441 top-level + 68 Windows candidates). `git diff --check` PASS.
- Registered the focused regression in Fast PR and the affected public-surface scenario. The full Fast PR gate was not run during DEV per the owner execution method.
- No runtime behavior changed. No CI PASS, installed-host evidence, Surface Reconciliation, or user E2E is claimed.
- Source/test commit: `ad4cfd57` (`docs: align CLI reference with single host role`).
- This phase report and ledger update are evidence-only; run-logs are excluded from product checksums and SBOM, and the evidence manifest binds them separately to the candidate.

## Exact residual IDs

SRE-1 remains partial for native dual-role/no-partial-mutation acceptance, Windows parity, activation/restore entry-point coverage beyond shared-lock exclusion, and complete lifecycle race acceptance. SRE-3 remains open for the remaining coexistence dispatch/status/help/completion/update/orchestration removal and ordinary single-role lifecycle preservation. ACR-1/2/3 and ACR/SRE-4 remain open. CLI simplification, Remote Service CLI UX and CLI-DISC-001..008 remain open for their full registered criteria and real-user acceptance. P0 #302 terminal integration/acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral-closure rows (S4 only formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, and the final frozen-candidate full verification loop remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery/migration remain excluded.

No merge, Ready, release, deployment, production, permission, or live-configuration action occurred.
