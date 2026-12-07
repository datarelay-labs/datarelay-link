# Structural hardening product-wide — Phase 120

## Agent Remote Services menu discoverability

- **RED:** `python3 tests/test-cli-navigation-consistency.py FrpctlMenuBehaviour.test_remote_services_menu_explains_create_and_manage_choices` failed because the submenu listed Create and Manage without describing which path applies to a new versus existing service.
- **Root cause:** the shared navigation tree had empty descriptions for both Remote Services submenu actions, so both the menu and Menu Help omitted action context.
- **Fix:** the create action says it creates a new Agent-owned service and reviews endpoint settings; the manage action says it reviews or changes an existing service, destination, or activation.
- **GREEN:** both focused tests passed: `FrpctlMenuBehaviour.test_remote_services_menu_explains_create_and_manage_choices` and `FrpctlMenuBehaviour.test_client_menu_uses_same_semantics` (actual Agent REPL output). `git diff --check` PASS.
- **Commit:** `987c340bcce1d203b23e522bb627ef0d2029fd52`, pushed to PR #339.
- **Exact-head CI:** GitHub checks at this SHA reported adoption compliance, enforcement reconcile, Linux x86/aarch64 native, portable, Linux pwsh, lint, macOS IDNA, and Windows qualification pending. Retro-detection, Apple Silicon, distro, regenerate, governance floor, and complete non-Docker functionality were skipping. No CI PASS is claimed.
- **Scope:** no installed host, product service, lab, deployment, or release artifact was changed.

## Exact residual IDs

- CLI-DISC-001..008 remain open for complete role-appropriate public command inventory and help/Tab/menu/parser/document/state-safety reconciliation, actual Server/Agent user journeys, same-candidate finding collection and acceptance. This phase improves one Agent menu path only.
- 244 structural behavioral-closure rows remain open for current exact-HEAD proof except formal S4; A1–A15 and N-002/N-003/N-006 remain for candidate re-audit.
- P0 #302 integration; ACR/SRE work including ACR-1/2/3/4 and SRE-1/3/4; CLI simplification and Remote Service real-user acceptance; MHJ-0..5, HSI-0..4, PKG-0..5; P-1/P-4; H-1/H-2/H-5; F-014/F-012 final review; applicable Direct and AI/MCP lanes; and frozen-candidate full verification remain open.
- External UI E2E and Apple Silicon remain NOT_RUN; governance `pull_request_target` remains BLOCKED_PLATFORM_POLICY. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded.

**Next action:** continue CLI-DISC-001..008 development and reselect independent P0/structural work; freeze only after all integrated implementation is complete.
