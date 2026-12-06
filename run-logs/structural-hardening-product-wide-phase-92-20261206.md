# Structural hardening product-wide — Phase 92

## SRE-1 shared role model

Implementation commit: `159541756661312e278c43abb424ccd1640529a7`.

Installer role guards now obtain the enum from `frp_doctor.detect_role`; `frpctl` role tokens and allow/deny scopes use the same detector; Doctor and support bundles use `conflict` for simultaneous authoritative identities; CLI catalog role filters understand the same partial-role names; support bundles retain read-only Server and Agent diagnostic sections for conflict. Unknown/corrupt state stays fail-closed. No repair or service action is triggered by role detection.

### RED / GREEN

- RED: the prior committed `frpctl` and installer classifier both returned `both` for a dual-authority fixture, not the required `conflict`. The prior Doctor detector returned `dual` for the same safety condition.
- GREEN: `bash tests/test-single-role-preflight.sh` PASS. It compares the shared enum across Doctor, installer and CLI, proves neither CLI role-specific scope is allowed on conflict, and verifies both support-bundle summary collectors execute read-only for conflict.
- GREEN: `bash tests/test-frpctl-doctor.sh` PASS (`DOCTOR_TESTS=PASS`).
- GREEN: `bash tests/test-support-bundle.sh` PASS (`ALL SUPPORT BUNDLE TESTS PASSED`).
- GREEN: `bash tests/test-partial-client-install-recovery.sh` PASS (`ALL_PARTIAL_CLIENT_INSTALL_RECOVERY_PASS`).
- `python3 -m py_compile lib/frp_doctor.py lib/frp_support_bundle.py lib/frp_cli_catalog.py`, shell syntax checks, and `git diff --check` PASS.

`bash tests/test-install-lifecycle.sh` did not produce a passing receipt. Its first normal sandbox run was denied on an ephemeral loopback bind; the authorized loopback rerun progressed but failed because the test retained `FRP_ROLE_TEST_ROOT` and `FRP_UNINSTALL_TEST_ROOT` into a later Agent fixture. The fixture now unsets both. The broad script has not been rerun after that last test-only correction; the dedicated state-only/partial recovery suite is green. This is recorded as NOT_RUN after fixture correction, not PASS.

### Exact residual IDs

SRE-1 remains PARTIAL: service activation/restore entry guards; Windows installer parity; a real concurrent Server/Agent install race; native dual-role rejection plus before/after no-partial-mutation evidence. No other SRE item, A1–A15 disposition, 244-behavioral-closure row, or final-gate item closes here. Candidate-wide verification, artifact refresh, full audits and CI remain deferred to the owner's freeze point. No merge, Ready, release, production, shared host, permission, or live-config action was performed.
