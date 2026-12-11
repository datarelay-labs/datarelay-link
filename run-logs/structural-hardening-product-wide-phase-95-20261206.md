# Structural hardening product-wide — Phase 95

Source implementation commit: `dac10a67f5cf470c60886c3b0c3ec3e0d868cbeb`
Evidence/report commit: pending

## SRE-1 service activation role guards

Added a read-only `frp_doctor.py --require-role server|client` mode. It exits successfully only when the detected role exactly matches the requested complete role; conflict, corrupt, unknown, partial, uninstalled, or opposite-role state refuses startup. Every canonical Linux Server/Agent systemd unit now runs this guard before its service command. The client source-only generated unit fallback is kept in parity. The Doctor library is already part of both Server and Agent bundles.

RED on pre-change Doctor source: `tests/test-single-role-preflight.sh` invoked `--require-role server` against a conflicting fixture and got argparse exit 2 for an unknown option, rather than the expected explicit fail-closed role refusal.

GREEN on source `dac10a67`:

- `bash tests/test-single-role-preflight.sh` — PASS; accepted complete single-role Server and Agent fixtures; rejected both conflict and corrupt fixtures for both role expectations; verified all canonical unit templates and the client fallback include their required guard.
- `bash tests/test-frpctl-doctor.sh` — PASS (`DOCTOR_TESTS=PASS`).
- `python3 -m py_compile lib/frp_doctor.py` — PASS.
- `bash -n install-client.sh`, `bash -n tests/test-single-role-preflight.sh`, `git diff --check` — PASS.

No host service was started/restarted. SRE-1 remains PARTIAL: Windows installer parity, a real concurrent Server/Agent installer race, and native dual-role/no-partial-mutation acceptance remain open. This is deterministic unit and CLI evidence, not live systemd activation acceptance.

## Phase residuals

No A1–A15 item, MHJ/HSI/PKG criterion, or 244-row behavioral closure item closes here. Full candidate test/audit/CI remains deferred to the owner freeze point.
