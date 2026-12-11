# Structural hardening continuation — phase 29

## Scope and exact source

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`, existing PR #339.
- Source/test commit: `c5833e430bca479c001113ae7ec8ecde61c9a913`.
- This phase adds explicit per-vector receipts to the PowerShell managed-request test. It does not alter product behavior or the frozen E2E candidate.

## F-012 vector receipt

- Local PowerShell 7.6.5 executed the managed-request test with the configured hostname echo fixture.
- `run-logs/structural-hardening-product-wide-f012-powershell-vectors-20261205.log` records 21 individual `F012_IDNA_VECTOR_PASS` lines, `F012_IDNA_VECTOR_SUMMARY passed=21`, and `PASS v24-managed-remote-service-hostname`.
- The log SHA-256 at report creation is `10c2702e4c7b1421ab118499f6c16e011dc0c0fa7037e96e9bdae5a991d53a62`.
- This is additional observability for an already passing assertion suite; no product-failure RED is claimed for the output-format change.

## Exact-head CI observed on c5833e4

At the latest query, these checks were complete:

- PASS: `portable` (`145635588531`), `Linux pwsh cross-language` (`145635588101`), `adoption-compliance / compliance` (`145635589247`), and `enforcement-reconcile / reconcile` (`145635589508`).
- NOT RUN by workflow policy: `governance-floor` (`145635590708`), `regenerate` (`145635589874`), full non-Docker qualification, distro matrix, Apple Silicon, and the retro-detection job. Skipped checks are not PASS.
- IN PROGRESS: Windows PowerShell 5.1 (`145635697310`), Windows PowerShell 7 (`145635697309`), Linux native x86_64 (`145635588998`), Linux native aarch64 (`145635588598`), macOS IDNA repeat-sync (`145635588550`), lint (`145635588135`), and R2 `test-namespace` (`145635567180`).
- PR #339 head was `c5833e430bca479c001113ae7ec8ecde61c9a913` when queried. These checks must be reconciled again against the report/checksum commit before any exact-head closure claim.

## Residual IDs

F-012 exact-head native Windows/Linux/macOS results; HSI-0..4 full acceptance (product-app origin/redirect/WebSocket acceptance remains open); PKG-0..5 TEST-namespace live acceptance and remaining audit; MHJ-0..5 remaining acceptance and timeout-policy supplement tests/docs; F-014 exact-head gate; A1–A15 independent current-head audit; N-002/N-003/N-006; P-1..P-7; H-1..H-5; retro-detection replay; all 244 behavioral-closure rows; final `run-all.sh`, retirement 12/12, restore 17/17, and package-hash receipts. F-013 remains `BLOCKED_PLATFORM_POLICY`; no workflow bypass was attempted. No final-gate file is created.
