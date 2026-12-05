# Structural hardening product-wide — Phase 32 (2026-12-05)

## Scope

Refreshed the A1–A15 focused regression suites on exact candidate `fd95193202d37365e400e18b6a95e2f5414d4a15` and fixed the newly exposed exact-head lint failure in MCP test teardown.

## F-016 RED → GREEN

GitHub lint run `47516574969`, job `145663340229`, failed in the Fast deterministic PR gate because an AgentLoop worker remained alive after the fixture's 5-second teardown join. `AgentLoop` performs a bounded urllib claim request with a 10-second timeout; setting the stop event cannot cancel a request already in flight.

A new deterministic regression held a worker in an in-flight request for 5.1 seconds. It failed with the old join bound, then passed after the test harness join bound increased to 15 seconds. Product behavior, authorization policy and Agent timeout remain unchanged.

## Evidence

- Focused regression plus original failure case: PASS 2/2.
- Complete `tests/test-ai-access-mcp-e2e.py`: PASS 22/22.
- `py_compile`, `git diff --check`: PASS.
- Fix commit: `c91e93c9`. Exact-head CI at `95cb0532`: lint Fast deterministic gate, Windows, macOS and Engineering System all PASS; P0 skipped by policy. The subsequent `b63e93b9` fix candidate still needs CI.
- A1–A15 suite receipts at `fd951932` are enumerated in the tracked ledger. Independent N-002/N-003/N-006 review and 244-row final behavioral proof remain open.

## Residuals

HSI shared-stream Control active-traffic live fixture, remaining MHJ/PKG acceptance, P-1/P-4, H-1/H-2/H-5, exact-head Fast PR and non-Docker `run-all.sh`, final artifact closure, exact-head CI and the final gate remain open. Governance `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`. No merge, deployment, stable publication or release is claimed.
