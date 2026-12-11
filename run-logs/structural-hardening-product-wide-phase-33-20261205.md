# Structural hardening product-wide — Phase 33 (2026-12-05)

## Scope

Repaired two current-head retro verifier failures, refreshed their focused RED/GREEN evidence, and reconciled the N-002 direct-handler inventory from its audited snapshot to the current source.

## Retro findings

- `IA-18`: the shared `frp_hostname.py` runtime helper was missing from the upgrade restart closure for allocator, Access, Egress and MCP Bridge. Added it to all four lists. `tests/test-upgrade-restart-closure.py` PASS 8/8.
- `F-01/03/04/05/08`: the verifier's Remote Service wizard answers were stale after the Public Hostname and Enabled prompts. Corrected the scripted answers without changing product behavior. `tests/test-v24-wizard-draft-fidelity.py` PASS 11/11.
- Both focused retro entries now report `DETECTED`: each pre-fix tree fails its expected invariant and current tree passes. Fix commit: `b63e93b9`.

The preceding full replay at `95cb0532` yielded 31 DETECTED, 2 VERIFIER_UNUSABLE, 2 existing WAIVED. After the two fixes, only those two entries were replayed, and both detected. A complete replay on one final exact HEAD remains required.

## N-002 differential

The same direct-handler-body AST predicate reproduces the audit snapshot count: `fbc146ef` = 686 handlers in 470 tracked Python files. At `95cb0532`, it finds 711 in 483 files, net +25. Top file counts: egress control 54, port allocator 42, ControlPlane 40, v24 32. The newer cases cluster in process/job lifecycle, spool cleanup/recovery, hostname parsing, job result fallback, wizard parsing and test process probes. The reviewed handlers use narrow operating-system or data-parse conditions and explicit cleanup/fail-closed results, with owning suites; broader disposition of all 711 remains OPEN. This is not a blanket waiver or PASS.

## Candidate evidence at `95cb0532`

- Focused A1–A15 suites: 18/18 commands passed; detailed receipts are in the ledger.
- Package distribution: PASS 14/14.
- Exact-head GitHub Fast deterministic PR, Windows, macOS and Engineering System: PASS. P0 derived sync: skipped by policy.
- R2 TEST run `47517584474`: all upload, hygiene, download/verify, bootstrap, stable-sentinel and receipt steps passed. Windows/macOS consumers passed. Artifacts and SHA256 receipts are recorded in the ledger.

## Residuals

The new `b63e93b9` candidate needs artifact regeneration/closure and exact-head CI. Full retro replay on the eventual final HEAD, N-002 complete disposition, N-003/N-006 independent review, 244-row behavioral proof, remaining MHJ/HSI/PKG items, P-1/P-4, H-1/H-2/H-5, final `run-all.sh` and final gate remain open. Governance `pull_request_target` is `BLOCKED_PLATFORM_POLICY`. No final gate, merge, deployment, stable publication or release is claimed.
