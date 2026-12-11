# Structural hardening product-wide — Phase 158

## SRE-1 isolated install/update/uninstall lifecycle receipt

- Worktree/branch: `/home/aella/datarelay-link-worktrees/structural-hardening-product-wide-20261204`, `feat/structural-hardening-product-wide-20261204`.
- Exact tested source SHA: `d45bd214fb9904b7a83987906e0cb0521fae1f9c`.
- The tracked suite had previously been marked NOT_RUN because its receipt was incomplete. First current attempt stopped at a sandbox-denied loopback bind during a temporary nginx config test. The same full command then ran under ordinary scoped loopback approval. No host nginx service/config, installed product, or shared test host was touched; test source confines product paths to isolated temporary roots.

### GREEN evidence

- `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash tests/test-install-lifecycle.sh` — PASS, final marker `P2_10_INSTALL_UPDATE_UNINSTALL_HARDENING=PASS`, exit 0.
- Covered fresh Server install/reinstall, single-443 nginx configuration and rollback, disabled pre-existing nginx preservation, uninstall without service auto-start, systemd start/health/enable failure rollback, interrupted install/update recovery, Server/Agent uninstall/update, backup retention, shared Server/Agent lock contention (including restore and updater helpers), opposite-role install refusal with no mutation, and systemd unit update safety.
- The lifecycle script invoked `tests/test-single-role-preflight.sh`, which reported `SERVER_ROLE_RECHECK_AFTER_LOCK=PASS`, `SERVER_RESTORE_SHARED_ROLE_LOCK=PASS`, `SERVER_AGENT_SHARED_LOCK=PASS`, stale lock fail-closed/ownership passes, `OPPOSITE_ROLE_INSTALL_NO_MUTATION=PASS`, and `SINGLE_ROLE_PREFLIGHT=PASS`.

## Exact residual IDs

SRE-1 remains PARTIAL: no native dual-role host/no-partial-mutation acceptance, genuine concurrent Server-versus-Agent installer race, interruption at every lifecycle boundary, or Windows installer parity receipt. The successful suite uses isolated temporary roots; it does not close native host qualification. SRE-3 integrated normal single-role CLI lifecycle acceptance remains open. ACR/SRE-4, ACR-1/2/3 residuals, P0 #302 terminal acceptance, A1–A15/N-002/N-003/N-006, all 244 behavioral rows (only S4 formally closed), MHJ-0..5, HSI-0..4, PKG-0..5, UX/CLI final user gates, and final frozen-candidate full test/audit/batch-fix/reverification remain open. Docker, Web UI, UAG, SRE-2 and Dual-role Legacy Recovery remain excluded.

No production, installed host, permission, live configuration, frozen candidate, merge, Ready, release, or deployment action occurred.
