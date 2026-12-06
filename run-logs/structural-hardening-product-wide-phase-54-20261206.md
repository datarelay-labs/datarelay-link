# Structural hardening — Phase 54

**Date:** 2026-12-06
**Assigned worktree/branch:** `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`

## N-002 sample: private egress request-body spool cleanup

During exception-disposition review of `server/frp-egress-gateway.py`, `_BodySpool.close()` was found to suppress every unlink error and clear its pathname. Large request bodies were written to a named `mkstemp` file, so a failed unlink could silently leave sensitive bytes on disk after the request.

### RED

On prior source HEAD `9d94903947793a23f031fca767b4c735fccb4989`, added `EgressHardeningFeatureTests.test_large_request_body_spool_is_private_and_unlinked_while_open`. The ordinary sandbox attempt failed before assertions at loopback `socket()` creation. With the owner's scoped loopback approval, the same test reached the behavior and failed: the old spool had no retained private file handle, so it could not establish that the file was anonymous while open.

### Root fix

Changed `_BodySpool` to hold `tempfile.TemporaryFile(mode="w+b")` for large bodies, stream from that handle, and close it deterministically. The named `mkstemp` plus ignored unlink path is removed. The new regression checks POSIX link count zero, file mode 0600, and byte-exact payload. Request framing, authorization, spool quota and upstream relay behavior are unchanged.

### GREEN evidence

- Focused loopback regression: PASS 1/1.
- `python3 tests/test-egress-control.py`: PASS 110/110 in 93.508 seconds. The test runner emitted ResourceWarnings for fixture socket objects, but exited 0 with no test failures.
- `python3 -m py_compile server/frp-egress-gateway.py tests/test-egress-control.py`: PASS.
- `bash -n tests/run-fast-pr.sh`: PASS.
- `bash tests/test-orphan-suite-coverage.sh`: PASS (438 top-level + 68 Windows candidates).
- `git diff --check`: PASS.

The focused case is registered in Fast PR; the complete egress suite is already registered in `tests/run-all.sh`. `bash scripts/build-release-artifacts.sh` exited 0 on source HEAD `9d949039`: native asset provenance, bundles, SHA256SUMS over 1005 files, seven release artifact hashes, SBOM, release manifest provenance, and release governance all passed. `bash tests/test-change-closure-artifacts.sh` then passed on exact implementation/artifact commit `acd652397ba870cf7b98b2601ab603f71095867c`, covering derived bundle parity, SHA256SUMS parity, manifest provenance, and release artifact ordering. Its `source_head 9d94903 != HEAD acd65239` warning is expected because generated bundles bind to their source commit before the artifact commit. GitHub CI is pending.

## Exact residual IDs

N-002 full exception-handler disposition, N-003 independent A1–A15/MHJ audit, N-006 current-head review, and all 244 baseline behavioral proof rows remain OPEN/PARTIAL. MHJ-0..5 native/remote/transport/four-client residuals; HSI-0..4 owner-authenticated app acceptance; PKG-0..5 terminal package acceptance; P-1/P-4; H-1/H-2/H-5; exact-head F-012 3-OS receipts; final full non-Docker suite, retro replay, terminal retirement/restore/package hashes and final gate remain outstanding. Authenticated ChatGPT/Claude E2E, Apple Silicon and Docker distro matrix remain NOT_RUN. `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.

No production action, live config, stable publication, permission change, merge/release, or frozen-candidate mutation occurred.
