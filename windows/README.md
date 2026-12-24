# Windows client

See [docs/WINDOWS_CLIENT.md](../docs/WINDOWS_CLIENT.md) for the full user guide.


> **Native Runtime scope update (2026-12-14):** The [expanded NRA roadmap](../docs/DATA_RELAY_ROADMAP.md) adds compatible Agent transport/bounded helper work. Existing Windows Job Object and PowerShell installation/recovery stay authoritative; full native executor rewrite (NRA-4B) is conditional on actual evidence and separate scope. Native Windows installed qualification remains pending.

## Release identity

Current development target: **Data Relay Link 2.4.0** with pinned Relay Engine **FRP 0.71.0**. The documented stable baseline is **v2.3.0**. **v2.2.1** is an older published release. **v2.3.1** was not manufactured. There is no stable **v2.4.0** tag yet, so this page does not claim a current stable Windows release.

| Environment | Current claim |
| --- | --- |
| Windows 10 / PowerShell 5.1 | Final Full Real E2E on the exact candidate HEAD is still required |
| PowerShell 7 | CI may validate the client; same-host Real E2E is claimed only where `pwsh` is actually installed and the final E2E matrix records it |

The Windows path under qualification includes installation/enrollment, SYSTEM Scheduled Task persistence, lifecycle operations, reboot/autostart, and real service connectivity as applicable to the release E2E matrix.

## Zero-Touch bootstrap

The fixed target for administrator PowerShell is:

```powershell
$s=(curl.exe --ssl-no-revoke -fsS https://remote.xdr.ooo/A3xK9mP2)-join"`n";if(-join([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($s))|%{$_.ToString("x2")}) -ceq "9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c9f2c"){iex $s}else{throw "ERROR: this is not the installation script the Server issued. Nothing was run. Create a new command."}
```

The Server selects the OS-specific entry file. No client-side DataRelay prerequisite or inline enrollment configuration. Public/private HTTPS share the target. Downstream integrity and automatic first-claim enrollment are mandatory; the command verifies the Server and the script before it runs. Native Windows and security qualification remain pending. See [canonical contract](../docs/ZERO_TOUCH_REGRESSION_CONTROL.md).

### Customer proxy

`drlink set proxy <http://host:port>`, `show proxy`, `unset proxy`. See [Windows Client Guide](../docs/WINDOWS_CLIENT.md).

## Lifecycle

```text
tools\drlink.cmd show status
tools\drlink.cmd show agent
tools\drlink.cmd show remote-services
tools\drlink.cmd system info
tools\drlink.cmd system pause
tools\drlink.cmd system resume
tools\drlink.cmd system restart
tools\drlink.cmd system autostart enable|disable
tools\drlink.cmd system synchronize
tools\drlink.cmd system update product
tools\drlink.cmd system update engine
tools\drlink.cmd system diagnostics
tools\drlink.cmd system uninstall
# Automation only (explicit destructive approval):
tools\drlink.cmd system uninstall --yes
```

`system uninstall` prompts `Remove local Data Relay Link Agent? [y/N]`
before removing local software, identity or configuration. The default is No;
unanswered or non-interactive prompts cancel without mutation. Only the
explicit `--yes` argument bypasses the prompt; do not add it to beginner
copy/paste flows. Server-side Managed Host records and reservations remain.

Remote Service and ConfigurationBundle grammar is the same canonical v2.4 Agent grammar used on other supported platforms. Retired Windows root aliases are rejected with canonical guidance.

On Windows, `system uninstall` deletes local Agent software, configuration, enrollment
credentials and private keys. It deliberately retains only a non-secret, ACL-restricted
machine binding at `%ProgramData%\DataRelayLinkHostIdentity\machine-id` so the same
Windows installation can reuse its Managed Host ID and reserved ports after
re-enrollment. This identifier is **not** an authentication credential. An OS reinstall
or loss of this file cannot be assumed to preserve identity; administrator review is
required if the machine identity conflicts with enrolled state.

The Windows client reuses the same server enrollment and management model. It does not fork a Windows-only API.

## UEI Windows target

The existing Windows execution and management paths remain distinct from the planned UEI support. SYSTEM is not an implicit execution account; an actual approved OS account/token and existing Job Object must be qualified on native Windows before enabling UEI. Do not change service account or add a credential vault.
