# Structural hardening product-wide — Phase 189

## Bounded ACR-1 public docs source review

- Worktree: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`
- Branch: `feat/structural-hardening-product-wide-20261204`
- Product worktree base HEAD: `d84c963bff8aec1343694fac7e9e2952acf3e188`
- External docs source: `datarelay-labs/datarelay-link-docs` default branch; latest commit observed `c505623e6a27af44fc8316b3742a995a764b82d0` (2026-11-29).
- Scope: read-only ACR-1 content/asset review. No external repository edits or publication.

### Evidence and result

- Reviewed 49 reachable English pages and 20 Korean setup, CLI, operations, security and AI/MCP pages for retired AI configuration-adviser/mirror terminology, unsupported Docker deployment claims, combined-role migration claims, and stale command references. No actionable stale contract appeared in the sampled pages.
- Inspected key public CLI and ConfigurationBundle wording in English/Korean. The docs describe Server/Agent ownership and direct operator Bundle workflows consistently. “Check both roles” in Remote SSH examples means inspect Server and Agent on separate hosts; platform docs explicitly state dual-role hosts are unsupported.
- Verified eight referenced CLI capture assets exist in the docs repo; each fetched Base64 payload begins with the PNG signature: Server/Agent menu, Server status, revision diff/history, Server version/system menu and Agent diagnostics.
- Live site/render verification was attempted and unavailable: Mintlify `list_deployments` returned internal error; authorized Web MCP returned `website is not configured`; web open for `https://link.datarelay.run/` returned inaccessible.

### Residual IDs

- ACR-1 external feedback/live rendered-page and visual screenshot review remains PARTIAL. This source review does not confirm the deployed site equals the GitHub source or that screenshots visually match current CLI output.
- ACR/SRE-4 and the remaining ACR-2/ACR-3 caller/user evidence remain open.
- SRE-1/SRE-3 integration, A1–A15 terminal dispositions, N-002/N-003/N-006, 244 behavioral rows except S4 formal closure, MHJ-0..5, HSI-0..4, PKG-0..5, P-1/P-4, H-1/H-2/H-5, CLI simplification, Remote Service UX, CLI-DISC-001..008, and final non-Docker candidate qualification remain open/partial.

No external edits, full audit, artifact refresh, E2E, host mutation, merge, Ready, release, or production action occurred.
