# Phase 89 — artifact-head CI and live TEST R2 qualification

Exact checked-out artifact/evidence HEAD: `587446ca059c2836457e4f4153180fffec02def4`.
The worktree and origin branch matched this SHA and were clean before this report.

## Exact-head checks

- lint/Fast PR `47672298515`: SUCCESS.
- Windows `47672298517`: SUCCESS (Linux pwsh, Windows PowerShell 5.1 and 7).
- macOS `47672298522`: SUCCESS (portable and native Linux jobs; Apple Silicon SKIPPED by host guard).
- Engineering System `47672298694`: SUCCESS.
- TEST-only R2 distribution `47672289135`: SUCCESS.
- P0 derived synchronization `47672298511`: SKIPPED by policy.
- `pull_request_target`: remains `BLOCKED_PLATFORM_POLICY`; no bypass or workflow policy change.

The live R2 workflow completed the test-only namespace upload, official-domain
download with manifest/size/SHA-256 verification, isolated Linux Server install,
pre/post-upload secret scans, stable-channel absence check, and Windows/macOS
package-download consumers. Retained receipt artifacts:

- Linux: artifact `15997432086`, archive digest
  `sha256:660706ab7caddfba55ce2a8104659fe40cdb0523a73d2c7c1fe23faad2f94cb1`.
- macOS: artifact `15997382098`, archive digest
  `sha256:05abf08b9ebdca3ecc45fe2bbb357bac5df9c4006dd5d48b7a75daeb8a619623`.
- Windows: artifact `15996699676`, archive digest
  `sha256:7d81d1760a46d27dc699e0a3a83275ec4532a639e3e18f237fe86d9f7f96de09`.

No stable/latest object was written or promoted. The run's receipt scanners
passed. This is TEST namespace evidence only.

## Residual IDs after Phase 89

- A1–A15 focused checks are refreshed; independent terminal disposition and
  N-002/N-003/N-006 remain open.
- All 244 behavioral baseline rows remain OPEN/PARTIAL; only S4 is formally
  closed under the existing behavioral proof contract.
- MHJ-0..5 deterministic acceptance passes 39/39; native/remote Agent,
  external MCP-client, disconnect/restart and PTY/ConPTY acceptance remains
  PARTIAL.
- HSI-0..4 remains PARTIAL for owner-authenticated app origin/cookie/redirect/
  refresh and forwarded-client-IP acceptance. Existing docs distinguish the
  exact Control/MCP certificate rule from backend-owned passthrough service
  certificates.
- PKG-0..5 remains PARTIAL for exhaustive package-path reconciliation and full
  Windows/macOS Agent install/update/rollback. Stable/official publication is
  NOT_RUN and unauthorized.
- F-014/F-012 terminal exact-candidate review, H-1/H-2/H-5 owner-app acceptance,
  final full non-Docker `tests/run-all.sh`, terminal retirement/restore/package
  hash closure, and final same-HEAD gate remain open.
- External Full User E2E, Apple Silicon runtime, and Docker distro matrix remain
  NOT_RUN. P0 is policy-skipped; `pull_request_target` is
  BLOCKED_PLATFORM_POLICY.

No frozen candidate, other worktree, shared host, production, permission,
credential, live configuration, stable namespace, merge or release action was
performed.
