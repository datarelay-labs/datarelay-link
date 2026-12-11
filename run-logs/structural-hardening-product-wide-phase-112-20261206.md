# Structural hardening product-wide — Phase 112

## ACR-3 release checklist and retained-AI/MCP terminology convergence

The release checklist still required every FCS workflow to have an AI-assisted persona pass, conflicting with the canonical FCS contract and the already-updated Full User E2E/release verifier. Updated §14.1 and §16 to specify direct operator CLI/Bundle acceptance, separate retained AI/MCP evidence only for applicable canonical surfaces, and no ordinary workflow adviser/mirror requirement. Updated the FCS retained-lane label to avoid the retired `AI-MCP` noun while preserving the listed Permission, AI Identity/Access, and MCP TLS/OAuth behaviors.

RED evidence: new `DocConsistencyV24.test_release_checklist_scopes_retained_ai_mcp_to_applicable_surfaces` failed before the documentation fix because the required canonical retained-AI/MCP scope was absent. The first whole-file run after that wording fix exposed that the existing obsolete-noun regex also rejected the canonical filename prefix `retained-ai-mcp-*.txt`; narrowed the assertion so it continues rejecting the obsolete standalone noun while allowing that retained-evidence filename. It also detected the FCS row's old lane label, which was rewritten to `FCS-003/007/008 retained AI/MCP`.

GREEN evidence:

- Source commit: `588704f76dd2b56844b1de2297c300fdbbabf9ac`.
- `python3 tests/test-v24-doc-consistency.py` — PASS 10/10 (0.221s).
- `bash tests/test-release-docs.sh` — PASS (`RELEASE_DOCS_TEST=PASS`, including retained-AI/MCP scope and public-doc parity checks).
- `git diff --check` — PASS.

No runtime persona/FCS execution, full test, exhaustive audit, artifact regeneration, merge, or release was performed.

## Exact residual IDs

P0 #302 terminal integration/acceptance; A1–A15 final candidate dispositions; N-002/N-003/N-006; F-014/F-012 final exact-candidate review; 244 behavioral proof rows (only S4 formally closed); MHJ-0..5 applicable acceptance; HSI-0..4 remaining owner-app acceptance; PKG-0..5 remaining acceptance; P-1/P-4; H-1/H-2/H-5; ACR-1 external docs/image review; ACR-2 runtime/caller convergence; ACR-3 remaining mixed-scenario convergence and actual eligible user lanes; ACR/SRE-4; SRE-1 native/Windows/concurrency acceptance; SRE-3 integrated qualification; CLI simplification; UX-02/03/06; Remote Service CLI UX; CLI-DISC-001..008; final non-Docker frozen-candidate verification and applicable real-user gates. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded.
