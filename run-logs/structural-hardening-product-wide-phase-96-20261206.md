# Structural hardening product-wide — Phase 96

Source test/evidence branch HEAD before this report: `c887f8e55be452a33d5002239455a0df0752b1a2`
Evidence/report commit: pending

## SRE-1 opposite-role installs and shared lock

Expanded `tests/test-single-role-preflight.sh` to call the real Server and Agent installer entry functions against opposite-role disposable roots. Server-on-Agent and Agent-on-Server both fail before mutation, with byte-for-byte file snapshots unchanged. The regression also starts a separate process holding the actual Server shared lock helper's disposable path and confirms the Agent installer's exact `flock -n -o -E 75` protocol is rejected until release.

`bash tests/test-single-role-preflight.sh` — PASS: `OPPOSITE_ROLE_INSTALL_NO_MUTATION`, `SERVER_ROLE_RECHECK_AFTER_LOCK`, `SERVER_AGENT_SHARED_LOCK`, `SINGLE_ROLE_PREFLIGHT`.

Windows evidence review: native Windows only installs Agent; Server is Linux/systemd-only. `windows/install-client.ps1` acquires the Agent lifecycle lock before `Initialize-FrpDirectories`; `windows/lib/FrpLock.ps1` uses an exclusive OS file handle; existing `tests/windows/test-client-lock.ps1` contains a four-process single-winner contention check. A PowerShell run was not performed in this Linux session, so Windows runtime evidence remains pending the owner freeze exact-head gate.

## Phase residuals

SRE-1 remains PARTIAL: interrupted/legacy marker acceptance and native Linux/macOS/Windows role acceptance remain; actual systemd activation was not invoked; the isolated cross-process test exercises the shared lock protocols rather than two complete OS installers performing service changes. No A1–A15 item, MHJ/HSI/PKG criterion, or 244-row behavioral closure item closes here.
