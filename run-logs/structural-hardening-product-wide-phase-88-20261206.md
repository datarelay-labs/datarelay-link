# Phase 88 — full retro replay and exact-head qualification

Source under test: `76041bf3b9deaef2dabdb86340e21fdfafcc70e1` on
`feat/structural-hardening-product-wide-20261204`.

## Full retro-detection replay

`PATH=/home/aella/.nvm/versions/node/v22.23.2/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin python3 tools/retro_detect.py --json`
exited 0 against the full-history checkout. Result: 33 `DETECTED`, 2 `WAIVED`,
0 `UNUSABLE`, and 0 `NOT_RUN`. All executable historical regressions reported
`post: pass`; the two pre-existing waivers remain separate with their original
rationales and are not counted as detected. The replay included the six S2
queue/restore regressions. The command created and removed temporary detached
worktrees using the ordinary scoped Git metadata approval. No product or other
worktree state was changed.

## Exact-head GitHub receipts

At source `76041bf3b9deaef2dabdb86340e21fdfafcc70e1`:

- lint/Fast PR run `47670435032`: SUCCESS.
- Windows run `47670435095`: SUCCESS.
- macOS run `47670435039`: SUCCESS.
- Engineering System pull-request run `47670435543`: SUCCESS.
- TEST-only R2 distribution run `47670423804`: SUCCESS.
- P0 derived synchronization run `47670435067`: SKIPPED by policy.
- `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`; no workflow bypass or
  policy change was attempted.

This qualifies the source HEAD above only. The following evidence/artifact
commit is a different HEAD and requires its own exact-head CI.

## Phase 88 residual IDs

- A1–A15 retain focused receipts; independent terminal disposition/provenance,
  N-003 and N-006 remain open. Full retro replay is now PASS at the source SHA
  above; it does not replace the A1–A15 review or N-002 inventory disposition.
- All 244 behavioral baseline rows remain OPEN/PARTIAL; only S4 is formally
  closed under the existing behavioral proof contract. N-002 full candidate
  disposition remains open.
- MHJ-0..5 deterministic tests pass 39/39; native/remote Agent, external
  MCP-client, disconnect/restart and PTY/ConPTY acceptance remains PARTIAL.
- HSI-0..4 remains PARTIAL for owner-authenticated app origin/cookie/redirect/
  refresh and forwarded-client-IP acceptance. Synthetic fixtures do not close
  owner-app criteria.
- PKG-0..5 remains PARTIAL for exhaustive package-path reconciliation and full
  Windows/macOS Agent install/update/rollback. Stable/official publication is
  NOT_RUN and unauthorized.
- F-014/F-012 terminal exact-candidate review, H-1/H-2/H-5 owner-app acceptance,
  final full non-Docker `tests/run-all.sh`, terminal retirement/restore/package
  hash closure, and final same-HEAD gate remain open.
- External Full User E2E, Apple Silicon runtime, and Docker distro matrix remain
  NOT_RUN. P0 is policy-skipped; `pull_request_target` is
  BLOCKED_PLATFORM_POLICY.

No merge, release, production, live configuration, credential/permission,
stable R2, frozen candidate, other worktree, or shared host was changed.
