# Structural hardening product-wide — Phase 91

## SRE-1 Doctor conflict diagnosis

Implementation commit: `41da65e2d5c270adedd88ca0b462c32b73e5daed`.

### RED / GREEN

- RED: `bash tests/test-single-role-preflight.sh` against the prior committed Doctor detector exited 1 because the dual-identity fixture returned `dual`, while the single-role safety contract requires `conflict`.
- GREEN: `bash tests/test-single-role-preflight.sh` passed on the implementation.
- GREEN: `bash tests/test-frpctl-doctor.sh` passed (`DOCTOR_TESTS=PASS`), including corrupt Agent state diagnostics and dual-role overall FAIL.
- `python3 -m py_compile lib/frp_doctor.py` and `git diff --check` passed.

Doctor retains the fail-closed `unknown`/`conflict` classification and still runs the applicable read-only component checks from present identity markers. No repair, service activation, host mutation, or live configuration change occurred.

### Exact residual IDs

SRE-1 remains PARTIAL: shared classifier adoption in `tools/frpctl`; service activation and restore guards; Windows installer parity; a deterministic concurrent Server/Agent install race; native dual-role rejection with before/after no-partial-mutation evidence. This phase closes no other requirement, no A1–A15 disposition, no behavioral-closure row, and no final-gate item. PR #339 requires exact-head CI at the eventual frozen candidate. No merge, Ready, release, or deployment was performed.
