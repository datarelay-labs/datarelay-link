# Structural hardening continuation — phase 24

## Scope

- Repository/worktree/branch: `datarelay-link`, `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Starting pushed exact HEAD: `1bf9505888efec0cd7ff67b5d0714662caa97e8a`.
- Scope: close the HSI-2 Agent hostname rollback regression gap and capture F-012/F-014 exact-head CI evidence. No other worktree, candidate, lab, installed service or external object was changed.

## HSI-2 restore/rollback regression

Added `HsiServiceHostnames.test_agent_rollback_restores_hostname_and_removes_later_service` in `tests/test-hsi-service-hostnames.py`. It creates an Agent ConfigurationBundle with an existing FQDN, exports that state, changes the FQDN and adds a later service, then materializes and applies the historical rollback. The final assertions require the original FQDN and absence of the later service.

The initial test attempts exposed only fixture assumptions: role detection uses the Agent `client-state.json` marker (the generic test setup has a Server config marker), and generated rollback plans use operation `DELETE` for absent services. After correcting those fixture assumptions, the new test passed. Full affected suite: `python3 tests/test-hsi-service-hostnames.py` PASS 22/22 in 2.591s. `git diff --check` PASS. Product behavior needed no change.

## Exact-head CI observed at `1bf9505888efec0cd7ff67b5d0714662caa97e8a`

- Engineering System run `47501785644`: SUCCESS.
- macOS client run `47501785436`: SUCCESS.
- Windows PowerShell 7 job `145617362001`: SUCCESS.
- Linux PowerShell cross-language job `145617241309`: SUCCESS.
- Windows PowerShell 5.1 job `145617361981`: IN_PROGRESS at report time.
- Lint run `47501785301`: Fast deterministic PR gate IN_PROGRESS; no terminal conclusion yet.
- P0 derived bundle sync `47501785426`: SKIPPED_BY_POLICY, recorded as NOT_RUN.
- Package distribution R2 test namespace push run `47501778618`: IN_PROGRESS; no upload/download/verify result claimed.
- `bash tests/test-change-closure-artifacts.sh` PASS on the source state at `1bf9505888efec0cd7ff67b5d0714662caa97e8a`: derived bundle parity, SHA256SUMS parity, release manifest provenance and artifact ordering passed; the expected provenance notice says the generated bundle source stamp is `894a31e`, older than this artifact/report-only follow-up HEAD. `DRLINK_DERIVED_ARTIFACT_INTEGRITY=PASS`.

The MAC and Windows receipts apply to the pushed F-012 fixture at the exact SHA shown above. The Linux F-012 test command previously passed 11/11 after adding audit-event immutability. Do not transfer these results to a later source/test HEAD.

## Exact residual IDs

- F-012: native Windows PowerShell 5.1 and final exact-head workflow confirmation.
- F-014: exact-head Fast PR/lint terminal result.
- HSI-0..4: final exact-head audit remains open; HSI-1 service behavior and HSI-3 app-specific cookie/origin/WebSocket acceptance remain partial. HSI-2 now has rollback value evidence.
- PKG-0..5: continue authorized TEST namespace lifecycle; official/stable publish remains out of scope.
- MHJ-0..5: timeout policy is implemented; broader native/remote Agent, PTY, transport/restart/disconnect, and four MCP-client acceptance remain as previously itemized.
- A1–A15 current-head audit, N-002/N-003, retro replay, and all 244 behavioral-closure rows remain to be reconciled with current evidence.
- F-013 remains `BLOCKED_PLATFORM_POLICY`.

No final-gate file is created. Before pushing this report and regression, finish current CI observation and refresh derived artifact closure if required. Later changes require exact-head revalidation.
