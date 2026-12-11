# Structural hardening product-wide — Phase 114

## Remote Service CLI UX — registered destination guidance

The Agent Remote Service Wizard accepted a literal IP/FQDN as a destination and told users that such values worked. The synchronized Agent catalog and Server management contract require `this-host` or a registered Network Object / supported Managed Host selector. A literal target therefore reached Review and failed only after Apply against the authoritative Server catalog.

RED evidence: added focused regressions demonstrated that an unregistered `192.168.219.125` reached Review instead of returning a pre-Apply Server registration instruction, and the Wizard help explicitly said raw IP/FQDN input worked.

GREEN evidence:

- Agent Wizard destinations now validate against `this-host`, the installed Agent hostname, and the local plus synchronized Server Network Object / Managed Host names before Review. Unknown IP/FQDN inputs stay on the destination step and show a suggested Server-side `set network-object` command, `system synchronize`, and retry using the registered name. No Server object is created implicitly; authoritative Server validation remains unchanged.
- The Wizard identifies whether the entered Remote Service name creates a new service or edits an existing one. Existing edits retain the Before/After review.
- Public help, CLI Master, and CLI Information Architecture now describe create/edit behavior and the registered-destination rule.
- Source commit: `466e3064aa165480c49ffa1a7a73ca6f2f4958fe` (pushed to PR #339 branch).
- `python3 tests/test-v24-ux02-remote-service-wizard.py` — PASS 12/12.
- `bash tests/test-frpctl-pty-completion.sh` — PASS (`FRPCTL_PTY_COMPLETION_TEST=PASS`; real Linux PTY/Readline run).
- `bash tests/test-cli-information-architecture.sh` — PASS (all checks).
- `python3 -m py_compile lib/drlink_v24_wizard.py lib/frp_cli_catalog.py` — PASS.
- `git diff --check` — PASS.

CLI simplicity UX-02/UX-03/UX-06 implementation is already present on this branch (feature commit `73da9385` and registered focused regressions); it was not changed or retested. Its canonical Direct/AI/MCP and native user acceptance remains NOT_RUN on the eventual frozen candidate. The Remote Service UX local regressions do not satisfy its real Server/Agent LAN SSH, offline/timeout and full user acceptance rows; those remain NOT_RUN for final candidate qualification.

No shared host, deployment, live config, production, permission/auth, merge, Ready, or release effect was performed. Exact-head GitHub CI will be checked at the next bounded lookup, without waiting during DEV.

## Exact residual IDs

Continue CLI-DISC-001..008: new AI Access rule discoverability and global-versus-rule-local scope guidance; exact current installed public command inventory; every Tab boundary; help/`?`/nested help/menu/Wizard/parser/document semantics; read-only/security/state invariants; real new-Server/Agent user journey; registered ongoing Grammar+PTY+candidate regressions; full defect collection and same-candidate reinspection after fixes.

Also open for final owner-ordered integration: P0 #302 terminal integration/acceptance; ACR/SRE residuals and ACR/SRE-4; actual user acceptance for CLI simplicity and Remote Service UX; A1–A15; N-002/N-003/N-006; F-014/F-012 exact-candidate review; all 244 behavioral closure entries (only S4 formally closed); MHJ-0..5; HSI-0..4; PKG-0..5; P-1/P-4; H-1/H-2/H-5; ACR-1; remaining ACR-2/ACR-3; SRE-1/SRE-3; and final frozen-candidate verification. Docker, Web UI, UAG, SRE-2, and Dual-role Legacy Recovery remain excluded. Governance `pull_request_target` remains `BLOCKED_PLATFORM_POLICY`.
