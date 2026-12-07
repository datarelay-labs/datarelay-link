# Structural hardening product-wide — Phase 121

## Remote Service inventory menu guidance

- **RED observation:** the Agent Remote Services submenu showed “List Remote Services” with no description. The adjacent Create and Manage paths now had explanatory text, but the inventory action still did not tell the operator that it shows activation status.
- **Fix:** the List action now says it views configured services and their activation status; the submenu regression asserts this alongside the create/manage distinctions.
- **GREEN:** `python3 tests/test-cli-navigation-consistency.py FrpctlMenuBehaviour.test_remote_services_menu_explains_create_and_manage_choices` PASS 1/1; `git diff --check` PASS.
- **Commit:** `7f660c8ba2fbce2d579d0a94606fe90f1633d673`, pushed to PR #339.
- **Exact-head CI:** `gh pr checks 339 --repo datarelay-labs/datarelay-link` returned `no checks reported` at capture. This is not a CI PASS.

## Exact residual IDs

- CLI-DISC-001..008 remain open for full role-appropriate surface inventory/reconciliation, real Server/Agent journeys, complete defect collection and final-candidate acceptance. This is a narrow Agent menu improvement.
- Remaining structural/roadmap work is unchanged: 244 baseline behavioral rows (only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit; P0 #302; ACR/SRE incl. ACR/SRE-4; CLI simplification/Remote Service acceptance; MHJ-0..5, HSI-0..4, PKG-0..5; P-1/P-4; H-1/H-2/H-5; F-014/F-012 review; applicable user lanes; and frozen-candidate full verification.
- External UI E2E and Apple Silicon remain NOT_RUN; governance `pull_request_target` is BLOCKED_PLATFORM_POLICY. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded.

**Next action:** continue CLI-DISC development, then return to any still-runnable independent P0 or structural work before integration freeze.
