# Implementation completion claim

Implementation candidate: `f02cd9b1269edd4b5ff8abae21c9739edecb0667` on `feat/ie-ap-install-egress-agent-proxy-20261211`.

The candidate contains the final shipped-source commit `e2458e697bb489a17bfd923a43d2a95ded768984` and its separate derived-artifacts commit `f02cd9b1269edd4b5ff8abae21c9739edecb0667`. This claim file is bookkeeping; its commit follows the implementation candidate and does not alter shipped behavior. PR #344 is a draft and remains unmerged. CI and the full run-all / Full Real E2E gates are not claimed here; Claude owns the VERIFY stage.

## Backlog disposition

| # | Change | Evidence |
|---|---|---|
| 1 | Replaced weak release-gate string containment checks with behavior and parsed-structure assertions. | `f50282f7`; `PYTHONDONTWRITEBYTECODE=1 bash tests/test-release-gate-target.sh` PASS. |
| 2 | Corrected the FULL_USER E2E no-preflight wording and regenerated the CLI-only contract. | `87cbcbfb`; generator `--check` PASS: `CLI_ONLY_CONTRACT_PARITY=PASS`, 116 original IDs / 100 CLI IDs / 16 AI+MCP exclusions. |
| 3 | Restricted host inventory report output to aggregate counts, omitting alias/host mapping. | `262ecf6a`; `tests/test-e2e-host-inventory.py` PASS (11 tests), including redaction assertion. |
| 4 | Made inventory freeze atomic, mode 0600, serialized and cleanup-safe. | `262ecf6a`; same 11-test inventory suite PASS, including failed-write cleanup. |
| 5 | Prevented SSH gate reconciliation from replacing an existing FAIL with PASS. | `39b9ada1`; regression confirmed failing before the fix and passing afterward in `tests/test-e2e-host-inventory.py`. |
| 6 | Added bounded draining and connection-close behavior for rejected chunked allocator requests. | `521152c5`; pure byte-stream unit regression PASS (`PASS ALLOCATOR_CHUNKED_REJECTED_BODY_UNIT`). Local-socket integration attempt was NOT_RUN after the platform returned `PermissionError: [Errno 1] Operation not permitted` during socket creation. No alternate route or retry was used. |
| 7 | Added INT/TERM/HUP restoration with exit statuses 130/143/129. | `76b8c560`; `tests/test-agent-proxy-signals.sh` PASS; verified the TERM regression before the fix. |
| 8 | Added reentrant per-thread grant locking, bounded flock wait, stronger timing synchronization, and uninstall temp-file cleanup. Existing docs say the helper is not wired into installer flow, so it remains unwired. | `791eb2f6`; focused grant-lock tests and `tests/test-uninstall-install-grant-temps.sh` PASS. |
| 9 | Clarified section 2.3 as the implemented grant API and Agent helper scope. | `3c2626e8`; docs review/search completed; no installer-integration claim remains in the heading. |
| 10 | Prevented privileged bytecode residue in installer/test Python execution and excluded `__pycache__`/`.pyc` in safe-copy paths. | `e2458e69`; focused safe-copy/remediation tests PASS; changed shell scripts pass `bash -n`. |

## Derived artifacts and other verification

- `f02cd9b1` regenerated the derived artifacts from source `e2458e69`; artifact build, SHA256 verification, release manifest artifact verification and governance checks passed.
- Optional backlog observation: `POST_CONNECT_TLS_IDENTITY_DENY` is the gateway's expected fail-closed response when `probe_route()` opens CONNECT and closes without a TLS ClientHello. A subsequent real TLS/SNI connection is accepted. No security policy change was made.
- GitHub branch and PR #344 were checked after the artifact push; both reported candidate HEAD `f02cd9b1269edd4b5ff8abae21c9739edecb0667`.
- CI: NOT_RUN / not yet confirmed for this candidate. Full `tests/run-all.sh` and final Full Real E2E x2: NOT_RUN in this implementation stage; Claude performs VERIFY.

## Handoff

Next action: Claude verifies this claim on the exact resulting branch HEAD, checks current CI, then performs the VERIFY-stage gates under the issue/work-packet instructions. Do not merge, release, or deploy to production.
