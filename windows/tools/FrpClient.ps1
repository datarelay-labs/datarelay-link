#Requires -Version 5.1

<#
.SYNOPSIS
  Data Relay Link Agent Host lifecycle tool for Windows.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command,

    [Parameter(Position = 1)]
    [string]$SubCommand,

    [Parameter(Position = 2)][string]$Id,
    [Parameter(Position = 3)][string]$Property,
    [Parameter(Position = 4)][string]$Value,
    [Parameter(Position = 5)][string]$Extra1,
    [Parameter(Position = 6)][string]$Extra2,
    [Parameter(Position = 7)][string]$Extra3,
    [Parameter(Position = 8)][string]$Extra4,
    [Parameter(Position = 9, ValueFromRemainingArguments = $true)][string[]]$Remaining,

    [switch]$Check,
    [switch]$Yes,
    [switch]$Force,
    [string]$DownloadUrl,
    [string]$ExpectedSha256,

    [string]$Preset = 'custom',
    [string]$Name,
    [string]$TargetHost = '127.0.0.1',
    [int]$TargetPort,

    [switch]$Enable,
    [switch]$Disable,

    [string]$Output
)

$ErrorActionPreference = 'Stop'

# --- Canonical v2.4 public grammar ---
$script:FrpUpdateMode = 'engine'
$script:FrpUninstallApproved = $false
$script:FrpAssumeYes = [bool]$Yes
$normalized = $false
$script:V24Destination = $null
$script:V24Service = $null
$script:V24Enabled = $null
$script:V24Publication = $null
$script:V24WebFields = @{}
$script:V24File = $null
$interactiveEntry = -not $PSBoundParameters.ContainsKey('Command') -and $PSBoundParameters.Count -eq 0
$cmdLower = ([string]$Command).ToLowerInvariant()
$subLower = if ($SubCommand) { $SubCommand.ToLowerInvariant() } else { '' }
if ($Remaining -and -not ($cmdLower -eq 'set' -and $subLower -eq 'remote-service' -and $Id -and $Id -ne '?')) {
    Write-Host 'ERROR: unexpected extra arguments.'
    exit 2
}

foreach ($legacyNamed in @('Force','DownloadUrl','ExpectedSha256','Preset','Name','TargetHost','TargetPort','Enable','Disable','Output')) {
    if ($PSBoundParameters.ContainsKey($legacyNamed)) {
        Write-Host ("ERROR: noncanonical Windows CLI option: -{0}" -f $legacyNamed)
        Write-Host 'Use the positional v2.4 command grammar shown by: drlink help'
        exit 2
    }
}
if ($Yes -and -not (($cmdLower -eq 'system' -and $subLower -in @('uninstall','apply')) -or ($cmdLower -eq 'unset' -and $subLower -eq 'remote-service'))) {
    Write-Host 'ERROR: --yes is supported only for system uninstall, system apply configuration and unset remote-service.'
    exit 2
}
if ($Check -and -not ($cmdLower -eq 'system' -and $subLower -eq 'update' -and $Id -in @('product','engine','check-engine'))) {
    Write-Host 'ERROR: -Check is supported only with system update product|engine|check-engine.'
    exit 2
}

function Assert-FrpNoTrailingAfterRoot {
    if ($SubCommand -or $Id -or $Property -or $Value -or $Extra1 -or $Extra2 -or $Extra3 -or $Extra4) {
        Write-Host 'ERROR: unexpected extra arguments.'
        exit 2
    }
}
function Assert-FrpNoTrailingAfterSubcommand {
    if ($Id -or $Property -or $Value -or $Extra1 -or $Extra2 -or $Extra3 -or $Extra4) {
        Write-Host 'ERROR: unexpected extra arguments.'
        exit 2
    }
}
function Assert-FrpNoTrailingAfterId {
    if ($Property -or $Value -or $Extra1 -or $Extra2 -or $Extra3 -or $Extra4) {
        Write-Host 'ERROR: unexpected extra arguments.'
        exit 2
    }
}
function Assert-FrpNoTrailingAfterProperty {
    if ($Value -or $Extra1 -or $Extra2 -or $Extra3 -or $Extra4) {
        Write-Host 'ERROR: unexpected extra arguments.'
        exit 2
    }
}

function Write-FrpLegacyCliError {
    param([string]$Legacy, [string[]]$Next)
    Write-Host ("ERROR: obsolete Windows CLI path: {0}" -f $Legacy)
    foreach ($command in $Next) {
        Write-Host ("Use: {0}" -f $command)
    }
    exit 2
}

function Exit-FrpServerOwnedAccessPolicy {
    param([string]$Resource)
    if ($Resource -notin @('remote-access', 'internet-access')) { return }
    $family = if ($Resource -eq 'remote-access') { 'Remote Access' } else { 'Internet Access' }
    Write-Host ("ERROR: {0} policy is managed on the DRLink Server." -f $family)
    Write-Host ''
    Write-Host 'No changes were applied.'
    Write-Host ''
    Write-Host 'Run this command on the DRLink Server.'
    exit 1
}

function Set-FrpV24RemoteTokens {
    $tokens = @((@($Property, $Value, $Extra1, $Extra2, $Extra3, $Extra4) + @($Remaining)) |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($tokens.Count -gt 21) { Write-Host 'ERROR: unexpected extra arguments.'; exit 2 }
    $seenDestination = $false
    $seenService = $false
    $seenEnabled = $false
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $token = ([string]$tokens[$i]).ToLowerInvariant()
        switch ($token) {
            'destination' {
                if ($seenDestination) { Write-Host 'ERROR: duplicate destination field'; exit 2 }
                if ($i + 1 -ge $tokens.Count) { Write-Host 'ERROR: destination value is required'; exit 2 }
                $seenDestination = $true
                $script:V24Destination = [string]$tokens[++$i]
            }
            'service' {
                if ($seenService) { Write-Host 'ERROR: duplicate service field'; exit 2 }
                if ($i + 1 -ge $tokens.Count) { Write-Host 'ERROR: service value is required'; exit 2 }
                $seenService = $true
                $script:V24Service = [string]$tokens[++$i]
            }
            'enabled' {
                if ($seenEnabled) { Write-Host 'ERROR: enabled/disabled may be supplied only once'; exit 2 }
                $seenEnabled = $true
                $script:V24Enabled = $true
            }
            'disabled' {
                if ($seenEnabled) { Write-Host 'ERROR: enabled/disabled may be supplied only once'; exit 2 }
                $seenEnabled = $true
                $script:V24Enabled = $false
            }
            'publication' {
                if ($script:V24Publication -or $i + 1 -ge $tokens.Count) { Write-Host 'ERROR: duplicate or missing publication field'; exit 2 }
                $script:V24Publication = ([string]$tokens[++$i]).ToLowerInvariant()
                if ($script:V24Publication -notin @('port','fqdn')) { Write-Host 'ERROR: publication must be port or fqdn'; exit 2 }
            }
            { $_ -in @('application','hostname','public-scheme','tls','origin-host','origin-tls-name','origin-trust') } {
                $wire = switch ($token) { 'public-scheme' {'public_scheme'} 'tls' {'tls_mode'} 'origin-host' {'origin_host'} 'origin-tls-name' {'origin_tls_name'} 'origin-trust' {'origin_trust_ref'} default {$token} }
                if ($script:V24WebFields.ContainsKey($wire) -or $i + 1 -ge $tokens.Count) {
                    Write-Host ('ERROR: duplicate or missing {0} field' -f $token); exit 2
                }
                $script:V24WebFields[$wire] = [string]$tokens[++$i]
            }
            default {
                Write-Host ("ERROR: unknown Remote Service field: {0}" -f $tokens[$i])
                Write-Host 'Use: set remote-service <NAME> destination <DEST|this-host> service <SERVICE> enabled|disabled'
                exit 2
            }
        }
    }
}

if ($interactiveEntry) {
    $Command = 'interactive'
    $normalized = $true
} else {
switch -Regex ($cmdLower) {
    '^\?$' { Assert-FrpNoTrailingAfterRoot; $Command = 'help-root'; $normalized = $true }
    '^help$' {
        Assert-FrpNoTrailingAfterSubcommand
        switch ($subLower) {
            '' { $Command = 'help' }
            'commands' { $Command = 'help-commands' }
            'workflows' { $Command = 'help-workflows' }
            'remote-service' { $Command = 'help-remote-service' }
            'remote-services' { $Command = 'help-remote-service' }
            'system' { $Command = 'help-system' }
            'show' { $Command = 'help-show' }
            'set' { $Command = 'help-set' }
            'unset' { $Command = 'help-unset' }
            'test' { $Command = 'help-test' }
            default { Write-Host ("ERROR: unknown help topic: {0}" -f $SubCommand); exit 2 }
        }
        $normalized = $true
    }
    '^menu$' { Assert-FrpNoTrailingAfterRoot; $Command = 'menu'; $normalized = $true }
    '^exit$' { Assert-FrpNoTrailingAfterRoot; $Command = 'exit'; $normalized = $true }
    '^show$' {
        switch ($subLower) {
            '' { Write-Host 'ERROR: use show status|agent|remote-services|remote-service <NAME>|proxy'; exit 2 }
            '?' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'help-show' }
            'status' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'status' }
            'agent' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'show-agent' }
            'remote-services' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'v24-list' }
            'proxy' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'proxy-show' }
            'remote-service' {
                if (-not $Id) { Write-Host 'ERROR: use show remote-service <NAME>'; exit 2 }
                elseif ($Id -eq '?') { Assert-FrpNoTrailingAfterId; $Command = 'help-remote-service' }
                else { Assert-FrpNoTrailingAfterId; $Command = 'v24-show' }
            }
            default {
                Exit-FrpServerOwnedAccessPolicy -Resource $subLower
                Write-Host ("ERROR: unknown show resource: {0}" -f $SubCommand)
                Write-Host 'Use: drlink show status'
                Write-Host 'Use: drlink show agent'
                Write-Host 'Use: drlink show remote-services'
                Write-Host 'Use: drlink show remote-service <NAME>'
                Write-Host 'Use: drlink show proxy'
                exit 2
            }
        }
        $normalized = $true
    }
    '^set$' {
        if ($subLower -eq '') { Write-Host 'ERROR: use set remote-service <NAME> ... or set proxy <URL>'; exit 2 }
        if ($subLower -eq '?') { Assert-FrpNoTrailingAfterSubcommand; $Command = 'help-set'; $normalized = $true; break }
        if ($subLower -eq 'proxy') {
            Assert-FrpNoTrailingAfterId
            if (-not $Id -or $Id -eq '?') { Write-Host 'Usage: set proxy <http://host:port>'; exit $(if ($Id) { 0 } else { 2 }) }
            $Command = 'proxy-set'; $normalized = $true; break
        }
        if ($subLower -ne 'remote-service') {
            Exit-FrpServerOwnedAccessPolicy -Resource $subLower
            Write-Host ("ERROR: unknown set resource: {0}" -f $SubCommand)
            Write-Host 'Use: set remote-service <NAME> ...'
            Write-Host 'Use: set proxy <http://host:port>'
            exit 2
        }
        if (-not $Id) { Write-Host 'ERROR: use set remote-service <NAME> ...'; exit 2 }
        if ($Id -eq '?') { Assert-FrpNoTrailingAfterId; $Command = 'help-remote-service'; $normalized = $true; break }
        Set-FrpV24RemoteTokens
        $Command = 'v24-set'
        $normalized = $true
    }
    '^unset$' {
        if ($subLower -eq '') { Write-Host 'ERROR: use unset remote-service <NAME> or unset proxy'; exit 2 }
        if ($subLower -eq '?') { Assert-FrpNoTrailingAfterSubcommand; $Command = 'help-unset'; $normalized = $true; break }
        if ($subLower -eq 'proxy') { Assert-FrpNoTrailingAfterSubcommand; $Command = 'proxy-unset'; $normalized = $true; break }
        if ($subLower -ne 'remote-service') {
            Exit-FrpServerOwnedAccessPolicy -Resource $subLower
            Write-Host ("ERROR: unknown unset resource: {0}" -f $SubCommand)
            Write-Host 'Use: unset remote-service <NAME>'
            Write-Host 'Use: unset proxy'
            exit 2
        }
        if (-not $Id) { Write-Host 'ERROR: use unset remote-service <NAME>'; exit 2 }
        if ($Id -eq '?') { Assert-FrpNoTrailingAfterId; $Command = 'help-remote-service'; $normalized = $true; break }
        Assert-FrpNoTrailingAfterId
        $Command = 'v24-unset'
        $normalized = $true
    }
    '^test$' {
        if ($subLower -eq '') { Write-Host 'ERROR: use test configuration <file|->'; exit 2 }
        if ($subLower -eq '?') { Assert-FrpNoTrailingAfterSubcommand; $Command = 'help-test'; $normalized = $true; break }
        if ($subLower -ne 'configuration' -or -not $Id) {
            Write-Host 'ERROR: use test configuration <file|->'
            exit 2
        }
        Assert-FrpNoTrailingAfterId
        $script:V24File = $Id
        $Command = 'v24-test-bundle'
        $normalized = $true
    }
    '^system$' {
        switch ($subLower) {
            { $_ -in @('', '?') } { Assert-FrpNoTrailingAfterSubcommand; $Command = 'help-system' }
            'info' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'info' }
            'version' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'version' }
            'pause' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'pause' }
            'resume' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'resume' }
            'restart' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'restart' }
            'synchronize' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'v24-sync' }
            'autostart' {
                if ($Property -or $Value -or $Extra1 -or $Extra2 -or $Extra3 -or $Extra4) { Write-Host 'ERROR: unexpected extra arguments.'; exit 2 }
                $Command = 'autostart'
                if ($Id -eq 'enable') { $Enable = $true; $Id = $null }
                elseif ($Id -eq 'disable') { $Disable = $true; $Id = $null }
                elseif ($Id) { Write-Host ("ERROR: unknown system autostart command: {0}" -f $Id); exit 2 }
            }
            'diagnostics' { Assert-FrpNoTrailingAfterSubcommand; $Command = 'doctor' }
            'execution' {
                Assert-FrpNoTrailingAfterId
                $script:ExecutionAction = if ($Id) { ([string]$Id).ToLowerInvariant() } else { 'overview' }
                if ($script:ExecutionAction -notin @('overview', 'status', 'configure', 'withdraw') -or $Id -ieq 'overview') {
                    Write-Host 'Usage: system execution [status|configure|withdraw]'; exit 2
                }
                $Id = $null
                $Command = 'execution'
            }
            'support-bundle' {
                Assert-FrpNoTrailingAfterId
                $Output = $Id
                $Id = $null
                $Command = 'support-bundle'
            }
            'uninstall' {
                # A literal positional --yes is the only non-interactive
                # confirmation. It is rejected by all other command paths.
                Assert-FrpNoTrailingAfterSubcommand
                $script:FrpUninstallApproved = [bool]$Yes
                $Command = 'uninstall'
            }
            'update' {
                Assert-FrpNoTrailingAfterId
                $Command = 'update'
                if ($Id -eq 'product') { $script:FrpUpdateMode = 'project' }
                elseif ($Id -eq 'engine') { $script:FrpUpdateMode = 'engine' }
                elseif ($Id -eq 'check-engine') {
                    Write-Host 'ERROR: system update check-engine is available on the Server only.'
                    Write-Host 'Run it on the Server. On this Agent, use system update engine -Check to check its Server-provided engine.'
                    exit 2
                }
                else { Write-Host 'ERROR: use system update product | engine'; exit 2 }
                $Id = $null
            }
            'export' {
                if ($Id -ne 'configuration' -or -not $Property) { Write-Host 'ERROR: use system export configuration <FILE>'; exit 2 }
                Assert-FrpNoTrailingAfterProperty
                $script:V24File = $Property
                $Command = 'v24-export-bundle'
            }
            'diff' {
                if ($Id -ne 'configuration' -or -not $Property) { Write-Host 'ERROR: use system diff configuration <file|->'; exit 2 }
                Assert-FrpNoTrailingAfterProperty
                $script:V24File = $Property
                $Command = 'v24-diff-bundle'
            }
            'apply' {
                if ($Id -ne 'configuration' -or -not $Property) { Write-Host 'ERROR: use system apply configuration <file|->'; exit 2 }
                Assert-FrpNoTrailingAfterProperty
                $script:V24File = $Property
                $Command = 'v24-apply-bundle'
            }
            default { Write-Host ("ERROR: unknown system command: {0}" -f $SubCommand); Write-Host 'Use: system ?'; exit 2 }
        }
        $normalized = $true
    }
    default {
        $next = 'drlink help'
        switch ($cmdLower) {
            'status' { $next = 'drlink show status' }
            'info' { $next = 'drlink system info' }
            'version' { $next = 'drlink system version' }
            'start' { $next = 'drlink system resume' }
            'stop' { $next = 'drlink system pause' }
            'pause' { $next = 'drlink system pause' }
            'resume' { $next = 'drlink system resume' }
            'restart' { $next = 'drlink system restart' }
            'autostart' { $next = 'drlink system autostart' }
            'doctor' { $next = 'drlink system diagnostics' }
            'update' { $next = @('drlink system update product', 'drlink system update engine') }
            'service' { $next = @('drlink show remote-services', 'drlink set remote-service <NAME>', 'drlink unset remote-service <NAME>') }
            'client' { $next = @('drlink show agent', 'drlink system info') }
            'list' { $next = 'drlink show remote-services' }
            'sync' { $next = 'drlink system synchronize' }
        }
        Write-FrpLegacyCliError -Legacy $Command -Next $next
    }
}

}

if (-not $normalized) {
    Write-Host ("ERROR: unknown command: {0}" -f $Command)
    Write-Host 'Run: drlink help'
    exit 2
}

function Import-FrpWindowsModules {
    $roots = New-Object System.Collections.ArrayList
    [void]$roots.Add((Join-Path $PSScriptRoot '..\lib'))
    if ($env:FRP_WINDOWS_ROOT) {
        [void]$roots.Add((Join-Path $env:FRP_WINDOWS_ROOT 'lib'))
    }
    if ($env:ProgramData) {
        [void]$roots.Add((Join-Path $env:ProgramData 'drlink\lib'))
    }

    $libDir = $null
    foreach ($r in $roots) {
        $full = [System.IO.Path]::GetFullPath($r)
        if (Test-Path -LiteralPath (Join-Path $full 'FrpPaths.ps1')) {
            $libDir = $full
            break
        }
    }
    if (-not $libDir) {
        throw 'ERROR: cannot locate windows/lib modules'
    }
    foreach ($mod in @(
            'FrpPaths.ps1', 'FrpLock.ps1', 'FrpCrypto.ps1', 'FrpTls.ps1', 'FrpState.ps1',
            'FrpConfig.ps1', 'FrpProcess.ps1', 'FrpShim.ps1', 'FrpAutostart.ps1', 'FrpCustomerProxy.ps1', 'FrpWeb.ps1', 'FrpBootstrap.ps1', 'FrpV24.ps1', 'FrpAiExecutor.ps1', 'FrpInteractive.ps1'
        )) {
        . (Join-Path $libDir $mod)
    }
}

# Dot-source so dotted lib functions stay in this script scope. A normal
# function call would discard them when Import-FrpWindowsModules returns
# (powershell.exe -File FrpClient.ps1 doctor|status|update).
. Import-FrpWindowsModules
if ($script:V24File -eq '-') { Set-FrpStandardInputUtf8 }
try { Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue | Out-Null } catch { }

function Show-FrpClientHelp {
    @'
Data Relay Link - Windows Agent Host Commands
=============================================

show
  show status
  show agent
  show remote-services
  show remote-service <NAME>
  show proxy

set
  set remote-service <NAME> destination <DEST|this-host> service <SERVICE> enabled|disabled
  set remote-service <NAME> service <SERVICE> publication fqdn enabled|disabled
    A new web service (Service Object with application http|https) is published by hostname
    unless publication port is given.
    Optional fields: destination, application http|https, hostname auto|NAME|FQDN,
    public-scheme http|https, tls server|passthrough
    origin-host HOST[:PORT]|none, origin-tls-name DNS|none, origin-trust REF|none
  set proxy <http://host:port>
    The customer HTTP CONNECT proxy between this Agent and its Server. A user name and
    password are asked for, never typed in the command.

unset
  unset remote-service <NAME>
  unset proxy

test
  test configuration <file|->

system
  system info
  system pause
  system resume
  system restart
  system autostart
  system autostart enable
  system autostart disable
  system synchronize
  system update product
  system update engine
  system diagnostics
  system execution [status|configure|withdraw]
  system support-bundle
  system version
  system export configuration <FILE>
  system diff configuration <file|->
  system apply configuration <file|-> [--yes]
  system uninstall [--yes]

menu
help
exit

Type "<command> ?" for contextual discovery.
'@ | Write-Host
}

function Show-FrpClientContextHelp {
    param([string]$Area)
    switch ($Area) {
        'show' { Write-Host 'Available: status, agent, remote-services, remote-service <NAME>, proxy' }
        'set' { Write-Host 'Available: remote-service <NAME> destination <DEST|this-host> service <SERVICE> enabled|disabled; proxy <http://host:port>' }
        'unset' { Write-Host 'Available: remote-service <NAME>  (interactive y/N), proxy' }
        'test' { Write-Host 'Available: configuration <file|->' }
        'system' { Write-Host 'Available: info, pause, resume, restart, autostart, synchronize, update, diagnostics, execution, support-bundle, version, export, diff, apply, uninstall' }
        'remote-service' {
            Write-Host 'Remote Services'
            Write-Host '  show remote-services'
            Write-Host '  show remote-service <NAME>'
            Write-Host '  set remote-service <NAME> destination <DEST|this-host> service <SERVICE> enabled|disabled'
            Write-Host '  set remote-service <NAME> service <SERVICE> publication fqdn enabled|disabled'
            Write-Host '  FQDN fields: destination, application http|https, hostname auto|NAME|FQDN, public-scheme http|https, tls server|passthrough, origin-host, origin-tls-name, origin-trust'
            Write-Host '  A new web service is published by hostname unless publication port is given. The Server must answer.'
            Write-Host '  unset remote-service <NAME>'
        }
        'workflows' {
            Write-Host 'Remote Service: set remote-service <NAME> destination <DEST|this-host> service <SERVICE> enabled'
            Write-Host 'ConfigurationBundle: test configuration <file|->; system diff configuration <file|->; system apply configuration <file|->'
        }
        default { Show-FrpClientHelp }
    }
}

function Show-FrpClientInfo {
    if (-not (Test-Path -LiteralPath (Get-FrpStatePath))) {
        Write-Host 'ERROR: not enrolled (client-state.json missing)'
        return 1
    }
    $state = Read-FrpClientState
    $server = [string]$state.frp_server
    $alias = ''
    if (Test-FrpObjectHasProperty -Object $state -Name 'public_hostname') {
        $alias = ([string]$state.public_hostname).Trim()
    }
    $preferred = ''
    if ($alias -and $alias -ne $server) { $preferred = $alias }
    Write-Host ("Data Relay Link Server: {0}" -f $server)
    Write-Host ("Transport: {0}" -f $state.frp_transport)
    Write-Host ("Machine ID: {0}" -f $state.machine_id)
    Write-Host ''
    Write-Host 'Services:'
    Write-Host ''
    $services = $state.services
    $items = @()
    if ($services -is [System.Collections.IDictionary]) {
        foreach ($k in $services.Keys) {
            $items += $services[$k]
        }
    } else {
        foreach ($p in $services.PSObject.Properties) {
            $items += $p.Value
        }
    }
    $httpsGuidanceShown = $false
    foreach ($item in $items) {
        $enabled = $true
        if ($null -ne $item.enabled) { $enabled = [bool]$item.enabled }
        if (-not $enabled) { continue }
        $sid = [string]$item.id
        $name = [string]$item.name
        $preset = [string]$item.preset
        if (-not $preset) { $preset = 'custom' }
        $remote = $item.remote_port
        $localIp = [string]$item.local_ip
        $localPort = $item.local_port
        Write-Host ("{0} ({1})" -f $sid, $name)
        Write-Host ("  Target : {0}:{1}" -f $localIp, $localPort)
        if (-not $remote -or $item.pending_allocation -or $item.publication_conflict) {
            Write-Host ('  Public : {0}' -f $(if ($item.publication_conflict) { 'CONFLICT (review Server state)' } else { 'Pending allocation' }))
            Write-Host ''
            continue
        }
        if ($preferred) {
            Write-Host ("  Public : {0}:{1}" -f $preferred, $remote)
            Write-Host ("  Fallback public : {0}:{1}" -f $server, $remote)
        } else {
            Write-Host ("  Public : {0}:{1}" -f $server, $remote)
        }
        $isRdp = ($preset -eq 'rdp') -or ($sid -eq 'rdp') -or ([int]$localPort -eq 3389 -and $preset -eq 'custom')
        if ($isRdp) {
            Write-Host '  Connect:'
            if ($preferred) {
                Write-Host '    Preferred:'
                Write-Host ("      mstsc /v:{0}:{1}" -f $preferred, $remote)
                Write-Host '    Fallback:'
                Write-Host ("      mstsc /v:{0}:{1}" -f $server, $remote)
            } else {
                Write-Host ("    mstsc /v:{0}:{1}" -f $server, $remote)
            }
        } elseif ($preset -eq 'ssh') {
            Write-Host '  Connect:'
            if ($preferred) {
                Write-Host '    Preferred:'
                Write-Host ("      ssh -p {0} <username>@{1}" -f $remote, $preferred)
                Write-Host '    Fallback:'
                Write-Host ("      ssh -p {0} <username>@{1}" -f $remote, $server)
            } else {
                Write-Host ("    ssh -p {0} <username>@{1}" -f $remote, $server)
            }
        } elseif ($preset -eq 'http') {
            Write-Host '  URL:'
            if ($preferred) {
                Write-Host '    Preferred:'
                Write-Host ("      http://{0}:{1}" -f $preferred, $remote)
                Write-Host '    Fallback:'
                Write-Host ("      http://{0}:{1}" -f $server, $remote)
            } else {
                Write-Host ("    http://{0}:{1}" -f $server, $remote)
            }
        } elseif ($preset -eq 'https') {
            Write-Host '  URL:'
            if ($preferred) {
                Write-Host '    Preferred:'
                Write-Host ("      https://{0}:{1}" -f $preferred, $remote)
                Write-Host '    Fallback:'
                Write-Host ("      https://{0}:{1}" -f $server, $remote)
            } else {
                Write-Host ("    https://{0}:{1}" -f $server, $remote)
            }
            if ($preferred -and -not $httpsGuidanceShown) {
                Write-Host '  Note:'
                Write-Host '    TLS is passed through to the target HTTPS service.'
                Write-Host '    To avoid certificate warnings, the target service certificate'
                Write-Host ("    must be valid for {0}." -f $preferred)
                $httpsGuidanceShown = $true
            }
        } else {
            Write-Host '  Connect:'
            if ($preferred) {
                Write-Host '    Preferred:'
                Write-Host ("      {0}:{1}" -f $preferred, $remote)
                Write-Host '    Fallback:'
                Write-Host ("      {0}:{1}" -f $server, $remote)
            } else {
                Write-Host ("    {0}:{1}" -f $server, $remote)
            }
        }
        Write-Host ''
    }
    return 0
}

function Assert-FrpProjectUpdateStateCompatible {
    # The candidate reader runs before any installed management file is
    # replaced. A future schema or unreadable queue cannot be normalized by
    # accident, including when upgrading a legacy installation.
    if (Test-Path -LiteralPath (Get-FrpStatePath)) {
        $null = Read-FrpClientState
    }
    $null = Get-FrpV24PendingDeletes
    if ((Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) -or
        (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath))) {
        throw 'ERROR: RECOVERY_REQUIRED: finish the existing engine/configuration transaction before updating product management software.'
    }
}

function Install-FrpProjectManagementFiles {
    param([Parameter(Mandatory = $true)][string]$SrcRoot)
    Initialize-FrpDirectories
    $srcClient = Join-Path $SrcRoot 'tools/FrpClient.ps1'
    $srcCmd = Join-Path $SrcRoot 'tools/frp-client.cmd'
    $srcDrlink = Join-Path $SrcRoot 'tools/drlink.cmd'
    $srcAuto = Join-Path $SrcRoot 'tools/frp-autostart.cmd'
    $srcLifecycleWorker = Join-Path $SrcRoot 'tools/FrpLifecycleWorker.ps1'
    if (-not (Test-Path -LiteralPath $srcClient)) {
        throw ("ERROR: project source missing FrpClient.ps1 under {0}" -f $SrcRoot)
    }
    if (-not (Test-Path -LiteralPath $srcLifecycleWorker)) {
        throw ("ERROR: project source missing FrpLifecycleWorker.ps1 under {0}" -f $SrcRoot)
    }
    Copy-Item -LiteralPath $srcClient -Destination (Join-Path (Get-FrpToolsDir) 'FrpClient.ps1') -Force
    Copy-Item -LiteralPath $srcLifecycleWorker -Destination (Join-Path (Get-FrpToolsDir) 'FrpLifecycleWorker.ps1') -Force
    if (Test-Path -LiteralPath $srcCmd) {
        Copy-Item -LiteralPath $srcCmd -Destination (Join-Path (Get-FrpToolsDir) 'frp-client.cmd') -Force
    }
    if (Test-Path -LiteralPath $srcDrlink) {
        $destDrlink = Join-Path (Get-FrpToolsDir) 'drlink.cmd'
        if (Test-FrpIsWindowsHost) {
            Install-FrpProjectLauncherDeferred -Source $srcDrlink -Destination $destDrlink
        } else {
            Copy-Item -LiteralPath $srcDrlink -Destination $destDrlink -Force
        }
    }
    if (Test-Path -LiteralPath $srcAuto) {
        Copy-Item -LiteralPath $srcAuto -Destination (Join-Path (Get-FrpToolsDir) 'frp-autostart.cmd') -Force
    }
    $srcLib = Join-Path $SrcRoot 'lib'
    if (Test-Path -LiteralPath $srcLib) {
        $destLib = Get-FrpLibDir
        Get-ChildItem -LiteralPath $srcLib -Filter '*.ps1' -File -ErrorAction SilentlyContinue | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $destLib $_.Name) -Force
        }
    }
    # Preserve identity/ports: do not rewrite client-state or frpc.toml.
    $manifestSource = Join-Path (Split-Path -Parent $SrcRoot) 'release-manifest.json'
    if (Test-Path -LiteralPath $manifestSource) {
        Copy-Item -LiteralPath $manifestSource -Destination (Join-Path (Get-FrpWindowsRoot) 'release-manifest.json') -Force
    }
    Write-FrpInstalledVersion -SourceRoot $SrcRoot
    Protect-FrpExecutionTree
}

function New-FrpProjectUpdateSnapshot {
    param([Parameter(Mandatory=$true)][string]$SrcRoot)
    $paths = [System.Collections.Generic.List[string]]::new()
    foreach ($name in @('FrpClient.ps1','FrpLifecycleWorker.ps1','frp-client.cmd','drlink.cmd','frp-autostart.cmd')) {
        if (Test-Path -LiteralPath (Join-Path $SrcRoot ('tools/' + $name))) {
            $paths.Add((Join-Path (Get-FrpToolsDir) $name))
        }
    }
    $sourceLib = Join-Path $SrcRoot 'lib'
    foreach ($file in @(Get-ChildItem -LiteralPath $sourceLib -Filter '*.ps1' -File -ErrorAction Stop)) {
        $paths.Add((Join-Path (Get-FrpLibDir) $file.Name))
    }
    foreach ($name in @('release-manifest.json','source-provenance.json','version')) {
        $paths.Add((Join-Path (Get-FrpWindowsRoot) $name))
    }
    $backup = New-FrpBackupRoot -Prefix 'product-update'
    $entries = @()
    $i = 0
    foreach ($path in $paths) {
        $existed = Test-Path -LiteralPath $path -PathType Leaf
        if ((Test-Path -LiteralPath $path) -and -not $existed) { throw 'ERROR: product update target is not a file' }
        $copy = Join-Path $backup ([string]$i)
        if ($existed) { Copy-FrpProtectedFile -Source $path -Destination $copy | Out-Null }
        $entries += [pscustomobject]@{Path=$path;Backup=$copy;Existed=$existed;Sha=$(if ($existed) { Get-FrpSha256HexOfFile -Path $path } else { '' })}
        $i++
    }
    return [pscustomobject]@{Root=$backup;Entries=$entries}
}

function Restore-FrpProjectUpdateSnapshot {
    param($Snapshot)
    Clear-FrpLauncherUpdate  # or the launcher of the version that is taken back would follow
    foreach ($entry in $Snapshot.Entries) {
        if ($entry.Existed) {
            if ((Get-FrpSha256HexOfFile -Path $entry.Backup) -cne $entry.Sha) { throw 'ERROR: product rollback backup digest mismatch' }
            Copy-Item -LiteralPath $entry.Backup -Destination $entry.Path -Force -ErrorAction Stop
            if ((Get-FrpSha256HexOfFile -Path $entry.Path) -cne $entry.Sha) { throw 'ERROR: product rollback digest mismatch' }
        } elseif (Test-Path -LiteralPath $entry.Path -PathType Leaf) {
            Remove-Item -LiteralPath $entry.Path -Force -ErrorAction Stop
        }
    }
}

function Write-FrpProjectUpdateJournal {
    param($Snapshot)
    $path = Get-FrpProductUpdateJournalPath
    [IO.File]::WriteAllText("$path.tmp", (ConvertTo-Json -Depth 4 -InputObject @{root=$Snapshot.Root;entries=@($Snapshot.Entries)}))
    Restrict-FrpFileAcl -Path "$path.tmp"
    Move-FrpFileIntoPlace -Source "$path.tmp" -Destination $path
}

function Restore-FrpUnfinishedProjectUpdate {
    <# Files of two versions side by side: put the previous ones back. True when there was something to do. #>
    $path = Get-FrpProductUpdateJournalPath
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    $journal = Read-FrpUtf8File $path | ConvertFrom-Json
    $root = [IO.Path]::GetFullPath((Get-FrpWindowsRoot)) + [IO.Path]::DirectorySeparatorChar
    foreach ($entry in @($journal.entries)) {
        if (-not [IO.Path]::GetFullPath([string]$entry.Path).StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'ERROR: RECOVERY_REQUIRED: the journal of the product update names a file outside the product; preserve it.'
        }
    }
    Restore-FrpProjectUpdateSnapshot -Snapshot ([pscustomobject]@{Root=$journal.root;Entries=@($journal.entries)})
    Protect-FrpExecutionTree
    Remove-Item -LiteralPath $path -Force -ErrorAction Stop
    return $true
}

function Test-FrpIsInstalledProductTree {
    param([Parameter(Mandatory = $true)][string]$CandidateRoot)
    try {
        $productRoot = [System.IO.Path]::GetFullPath((Get-FrpWindowsRoot).TrimEnd('\', '/'))
        $cand = [System.IO.Path]::GetFullPath($CandidateRoot.TrimEnd('\', '/'))
        return ($cand -eq $productRoot)
    } catch {
        return $false
    }
}

function Resolve-FrpProjectSourceRoot {
    # Optional reviewed source tree (or a distinct developer checkout). The
    # installed CLI otherwise fetches the qualified Server artifact; never
    # copy the installed tree onto itself.
    if ($env:FRP_WINDOWS_PROJECT_SRC) {
        if (-not (Test-Path -LiteralPath $env:FRP_WINDOWS_PROJECT_SRC)) {
            return $null
        }
        $explicit = $env:FRP_WINDOWS_PROJECT_SRC.TrimEnd('\', '/')
        if (Test-FrpIsInstalledProductTree -CandidateRoot $explicit) {
            return $null
        }
        return $explicit
    }
    if ($script:FrpWindowsSrcRoot -and (Test-Path -LiteralPath $script:FrpWindowsSrcRoot)) {
        $srcRoot = $script:FrpWindowsSrcRoot.TrimEnd('\', '/')
        if (-not (Test-FrpIsInstalledProductTree -CandidateRoot $srcRoot)) {
            return $srcRoot
        }
    }
    # Repo layout when running from a checkout: windows/tools/FrpClient.ps1
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    if (Test-Path -LiteralPath (Join-Path $candidate 'tools/FrpClient.ps1')) {
        if (Test-FrpIsInstalledProductTree -CandidateRoot $candidate) {
            return $null
        }
        $hasInstaller = Test-Path -LiteralPath (Join-Path $candidate 'install-client.ps1')
        $hasVersion = Test-Path -LiteralPath (Join-Path $candidate '..\VERSION')
        if ($hasInstaller -or $hasVersion) {
            return $candidate
        }
    }
    return $null
}

function Write-FrpProjectUpdateCheck {
    param([string]$InstalledProject)
    Write-Host 'Data Relay Link project:'
    Write-Host ("  installed : {0}" -f $InstalledProject)
    Write-Host '  apply path : drlink system update product (qualified Server artifact); optional reviewed source: FRP_WINDOWS_PROJECT_SRC to the windows/ directory of a verified immutable repository package'
    Write-Host '  prerequisite: verify source identity, channel and checksums; keep the source package outside the installed product tree'
    Write-Host '  guide      : docs/UPGRADE.md#windows-product-update-from-verified-source'
    Write-Host '  note       : download and verify the qualified Server artifact; do not uninstall or re-enroll for a software update'
}

function Write-FrpEngineUpdateCheck {
    param([string]$Url, [string]$Sha256)
    Write-Host 'Relay Engine (FRP) (project-pinned/tested only):'
    Write-Host ("  Would download: {0}" -f $Url)
    Write-Host ("  Expected SHA256: {0}" -f $Sha256)
    Write-Host '  note      : Does not install latest upstream Relay Engine (FRP) - only the pinned release.'
    Write-Host 'Identity, ports, and frpc.toml token would be preserved.'
}

function Invoke-FrpClientUpdate {
    param([switch]$CheckOnly)
    $mode = $script:FrpUpdateMode
    if (-not $mode) { $mode = 'engine' }

    $installedProject = Get-FrpProjectVersion
    # Product update uses its own qualified artifact; engine lookup must
    # never block a project-only update/check.
    if ($mode -ne 'project') {
        $engineUrl = $DownloadUrl
        if (-not $engineUrl) { $engineUrl = Get-FrpWindowsAmd64Url }
        $engineSha = $ExpectedSha256
        if (-not $engineSha) { $engineSha = Get-FrpWindowsAmd64Sha256 }
    }

    # Distinct -Check semantics:
    #   update --check           -> both-check (project + engine)
    #   update project -Check    -> project only
    #   update engine -Check     -> engine only (Would download)
    if ($mode -eq 'both-check') {
        Write-FrpProjectUpdateCheck -InstalledProject $installedProject
        Write-Host ''
        Write-FrpEngineUpdateCheck -Url $engineUrl -Sha256 $engineSha
        Write-Host 'Identity, ports, services, CA trust, and management state are preserved.'
        return 0
    }

    if ($mode -eq 'project') {
        $src = Resolve-FrpProjectSourceRoot
        if (-not $src -and -not $env:FRP_WINDOWS_PROJECT_SRC -and (Test-FrpIsEnrolled)) {
            try {
                Invoke-FrpQualifiedWindowsProductUpdate -CheckOnly:$CheckOnly
                return 0
            } catch {
                Write-Host ("ERROR: product update failed: {0}" -f $_.Exception.Message)
                Write-Host 'Do not uninstall or re-enroll the Agent Host. See docs/UPGRADE.md.'
                $failureClass = [string]$_.Exception.Data['DrlinkFailureClass']
                if (-not $failureClass) { $failureClass = 'UPDATE_PREPARATION_FAILED' }
                Write-Host ("FAILURE_CLASS={0}" -f $failureClass)
                return 1
            }
        }
        if ($CheckOnly) {
            Write-FrpProjectUpdateCheck -InstalledProject $installedProject
            Write-Host 'Identity, ports, services, CA trust, and management state are preserved.'
            return 0
        }
        if (-not $src) {
            Write-Host 'ERROR: no separate Windows product source package is available for this update.'
            Write-Host 'No update changes were applied. Do not uninstall or re-enroll the Agent Host to repair this software update.'
            Write-Host 'Verify an immutable repository package and its source identity, channel and checksums; keep it outside the installed product tree.'
            Write-Host 'For this process, set FRP_WINDOWS_PROJECT_SRC to that package''s windows/ directory (tools/ and lib/), then run drlink system update product.'
            Write-Host 'See docs/UPGRADE.md#windows-product-update-from-verified-source. The source-update path preserves Agent identity and configuration.'
            Write-Host 'FAILURE_CLASS=PROJECT_UPDATE_USE_INSTALLER'
            return 1
        }
        if (-not (Enter-FrpClientLock)) { return 1 }
        $snapshot = $null
        $lifecycleTouched = $false
        $lifecycleWasPresent = $false
        try {
            if (Restore-FrpUnfinishedProjectUpdate) { Write-Host 'An earlier product update stopped midway. The previous files were put back first.' }
            Assert-FrpProjectUpdateStateCompatible
            $beforeStatus = Get-FrpClientStatus
            $lifecycleWasPresent = Test-FrpAutostartTaskExists -TaskName (Get-FrpLifecycleTaskName)
            if ($lifecycleWasPresent -and -not (Test-FrpLifecycleTaskHealthy)) {
                throw 'ERROR: existing lifecycle task ownership could not be verified; no update applied'
            }
            if ($env:FRP_WINDOWS_BOOTSTRAP_PATH) {
                $existingState = Read-FrpClientState
                Confirm-FrpWindowsSourceProvenance -AllocatorUrl ([string]$existingState.allocator_url) -VerifyOnly
            }
            # Secure executable paths before reading/copying existing files or
            # persisting provenance. Do not undo this hardening on rollback.
            Protect-FrpExecutionTree
            if (Repair-FrpAllocatorCaFile) { Write-Host 'Enrollment CA: kept only the certificate of this Server.' }
            $snapshot = New-FrpProjectUpdateSnapshot -SrcRoot $src
            if ($env:FRP_WINDOWS_BOOTSTRAP_PATH) {
                # Prior-stable bridge: verify the complete outer bootstrap
                # against the existing Server/CA before updating management
                # files or recording candidate source identity. No enrollment.
                $existingState = Read-FrpClientState
                Confirm-FrpWindowsSourceProvenance -AllocatorUrl ([string]$existingState.allocator_url)
            }
            Write-FrpProjectUpdateJournal -Snapshot $snapshot
            Install-FrpProjectManagementFiles -SrcRoot $src
            if ((Test-FrpIsEnrolled) -and $beforeStatus.RuntimeIntent -ne 'paused') {
                $lifecycleTouched = $true
                Install-FrpLifecycleTask | Out-Null
            }
            Remove-Item -LiteralPath (Get-FrpProductUpdateJournalPath) -Force -ErrorAction Stop
            Remove-FrpOldBackup -Prefix 'product-update'
            # PATH repair is nonfatal and only happens after the update transaction.
            try { Install-FrpCommandShim -Quiet | Out-Null } catch { }
            if ($null -ne (Get-FrpLauncherUpdate)) {
                Write-Host ("Project update installed from {0}" -f $src)
                Write-Host 'NOT COMPLETE YET: drlink.cmd is in use by this command and is replaced a few seconds after it ends.'
                Write-Host 'The Agent checks that and repeats it when needed. See: drlink system diagnostics'
            } else {
                Write-Host ("Project update complete from {0}" -f $src)
            }
            Write-Host 'Identity, ports, services, and CA trust were preserved.'
            Write-Host 'Restart this PowerShell session (or re-run drlink) to load updated CLI modules.'
            return 0
        } catch {
            Write-Host ("ERROR: project update failed: {0}" -f $_.Exception.Message)
            if ($null -ne $snapshot) {
                try {
                    if ($lifecycleTouched) { Uninstall-FrpLifecycleTask | Out-Null }
                    Restore-FrpProjectUpdateSnapshot -Snapshot $snapshot
                    Protect-FrpExecutionTree
                    if ($lifecycleTouched -and $lifecycleWasPresent) { Install-FrpLifecycleTask | Out-Null }
                    Remove-Item -LiteralPath (Get-FrpProductUpdateJournalPath) -Force -ErrorAction SilentlyContinue
                    Write-Host 'Product rollback restored prior management software and provenance.'
                } catch {
                    Write-Host 'ERROR: product rollback incomplete. Preserve backup and recover before retrying.'
                    Write-Host ("Backup: {0}" -f $snapshot.Root)
                    Write-Host 'RECOVERY_REQUIRED=YES'
                }
            }
            return 1
        } finally {
            Exit-FrpClientLock
        }
    }

    # Engine update (frpc.exe) — mode engine (also bare `update`)
    $url = $engineUrl
    $sha = $engineSha
    if ($CheckOnly) {
        Write-FrpEngineUpdateCheck -Url $url -Sha256 $sha
        return 0
    }
    if (-not (Enter-FrpClientLock)) { return 1 }
    try {
    $backupRoot = $null
    $candidateDir = $null
    $journal = $null
    $mutationStarted = $false
    $replacementStarted = $false
    $journalPath = Get-FrpEngineUpdateJournalPath
    try {
        if (Test-Path -LiteralPath $journalPath) {
            return (Invoke-FrpInterruptedEngineRecovery)
        }
        Assert-FrpEngineRecoveryReady
        Initialize-FrpDirectories
        Protect-FrpExecutionTree
        $backupRoot = New-FrpBackupRoot -Prefix 'update'
        $candidateDir = Join-Path $backupRoot 'candidate'
        $null = New-FrpProtectedDirectory -Path $candidateDir
        $candidate = Install-FrpWindowsBinary -DownloadUrl $url -ExpectedSha256 $sha -StageDirectory $candidateDir
        if ([string]$candidate -cne (Join-Path $candidateDir 'frpc.exe') -or
            -not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw 'ERROR: staged Relay Engine (FRP) missing or unexpected path'
        }
        # Verified download, extraction and actual short execution BEFORE stop.
        $candidateDigest = Get-FrpSha256HexOfFile -Path $candidate
        Assert-FrpEngineExecutable -Path $candidate
        if ((Get-FrpSha256HexOfFile -Path $candidate) -cne $candidateDigest) {
            throw 'ERROR: staged Relay Engine (FRP) changed during execution preflight'
        }
        $snapshotMap = [ordered]@{
            'frpc.exe'          = (Get-FrpFrpcPath)
            'frpc.toml'         = (Get-FrpTomlPath)
            'client-state.json' = (Get-FrpStatePath)
            'version'           = (Get-FrpVersionPath)
            'runtime-intent.json' = (Join-Path (Get-FrpStateDir) 'runtime-intent.json')
        }
        $hashes = [ordered]@{}
        foreach ($name in @($snapshotMap.Keys)) {
            $src = $snapshotMap[$name]
            $hashes[$name] = $null
            if (Test-Path -LiteralPath $src -PathType Leaf) {
                $bak = Join-Path $backupRoot $name
                Copy-FrpProtectedFile -Source $src -Destination $bak | Out-Null
                $hashes[$name] = Get-FrpSha256HexOfFile -Path $src
                if ((Get-FrpSha256HexOfFile -Path $bak) -cne $hashes[$name]) { throw 'ERROR: engine update backup digest mismatch' }
            } elseif (Test-Path -LiteralPath $src) { throw 'ERROR: engine update snapshot target is not a file' }
        }
        $restoreIntent = {
            $name = 'runtime-intent.json'
            $dest = $snapshotMap[$name]
            if ($hashes[$name]) {
                $bak = Join-Path $backupRoot $name
                if ((Get-FrpSha256HexOfFile -Path $bak) -cne $hashes[$name]) { throw 'ERROR: runtime intent backup digest mismatch' }
                if (-not (Test-Path -LiteralPath $dest -PathType Leaf) -or
                    (Get-FrpSha256HexOfFile -Path $dest) -cne $hashes[$name]) {
                    Copy-FrpProtectedFile -Source $bak -Destination $dest | Out-Null
                }
                if ((Get-FrpSha256HexOfFile -Path $dest) -cne $hashes[$name]) { throw 'ERROR: runtime intent restoration failed' }
            } elseif (Test-Path -LiteralPath $dest) {
                Remove-Item -LiteralPath $dest -Force -ErrorAction Stop
            }
        }
        $before = Get-FrpClientStatus
        $wasRunning = [bool]$before.Running
        $journal = [ordered]@{
            schema_version=2; phase='APPLYING'; backup=$backupRoot
            previous_running=$wasRunning; previous_pid=$before.Pid
            previous_intent=$before.RuntimeIntent; snapshot_sha256=$hashes
            invariant_sha256=(Get-FrpEngineRecoveryInvariantHashes)
            candidate_sha256=$candidateDigest; package_sha256=$sha
        }
        Write-FrpEngineUpdateJournal -Journal $journal
        $mutationStarted = $true
        $script:FrpEngineUpdateActive = $true
        if ($wasRunning) {
            Stop-FrpClient | Out-Null
            if ((Get-FrpClientStatus).Running) { throw 'ERROR: existing Relay Engine process did not stop' }
        }
        # Windows cannot replace a program that runs. The lifecycle worker starts it again.
        Stop-FrpWebProcess
        $replacementStarted = $true
        Copy-Item -LiteralPath $candidate -Destination (Get-FrpFrpcPath) -Force -ErrorAction Stop
        if ((Get-FrpSha256HexOfFile -Path (Get-FrpFrpcPath)) -cne $candidateDigest) { throw 'ERROR: installed engine digest mismatch' }
        if ($env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE -eq '1') {
            throw 'ERROR: simulated failure after binary replace (FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE=1)'
        }
        Write-FrpInstalledVersion -EngineSha256 $sha
        Protect-FrpExecutionTree
        if ($env:FRP_WINDOWS_FAIL_AFTER_METADATA_WRITE -eq '1') {
            throw 'ERROR: simulated failure after metadata write (FRP_WINDOWS_FAIL_AFTER_METADATA_WRITE=1)'
        }
        if ($wasRunning) {
            if ($env:FRP_WINDOWS_FAIL_BEFORE_RESTART -eq '1') { throw 'ERROR: simulated failure before restart' }
            Start-FrpClient | Out-Null
        }
        & $restoreIntent
        if ([bool](Get-FrpClientStatus).Running -ne $wasRunning) { throw 'ERROR: engine update runtime verification failed' }
        foreach ($name in @('frpc.toml','client-state.json')) {
            if (($hashes[$name] -and (Get-FrpSha256HexOfFile -Path $snapshotMap[$name]) -cne $hashes[$name]) -or
                (-not $hashes[$name] -and (Test-Path -LiteralPath $snapshotMap[$name]))) {
                throw 'ERROR: engine update changed enrolled configuration'
            }
        }
        Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop
        if ($before.RuntimeIntent -ne 'paused') {
            try { Set-FrpWebConnectionPaused $false }
            catch { Write-Host ('WARNING: the connection for published hostnames has not started yet; the Agent tries again: {0}' -f $_.Exception.Message) }
        }
        Remove-FrpOldBackup -Prefix 'update'
        Write-Host 'Relay Engine (FRP) update complete (identity and port reservations preserved).'
        return 0
    } catch {
        Write-Host ("ERROR: update failed: {0}" -f $_.Exception.Message)
        if (-not $mutationStarted) {
            Write-Host 'No runtime changes were applied.'
            return 1
        }
        Write-Host 'Attempting rollback from verified backup...'
        try {
            if ($replacementStarted) {
                if ((Get-FrpClientStatus).Running) { Stop-FrpClient | Out-Null }
                if ((Get-FrpClientStatus).Running) { throw 'ERROR: replacement still running' }
                Stop-FrpWebProcess
                foreach ($name in @('frpc.exe','version')) {
                    $dest = $snapshotMap[$name]
                    if ($hashes[$name]) {
                        $bak = Join-Path $backupRoot $name
                        if ((Get-FrpSha256HexOfFile -Path $bak) -cne $hashes[$name]) { throw 'ERROR: engine rollback backup digest mismatch' }
                        Copy-Item -LiteralPath $bak -Destination $dest -Force -ErrorAction Stop
                        if ((Get-FrpSha256HexOfFile -Path $dest) -cne $hashes[$name]) { throw 'ERROR: engine rollback restored digest mismatch' }
                    } elseif (Test-Path -LiteralPath $dest) {
                        Remove-Item -LiteralPath $dest -Force -ErrorAction Stop
                    }
                }
                Protect-FrpExecutionTree
            }
            foreach ($name in @('frpc.toml','client-state.json')) {
                if (($hashes[$name] -and (Get-FrpSha256HexOfFile -Path $snapshotMap[$name]) -cne $hashes[$name]) -or
                (-not $hashes[$name] -and (Test-Path -LiteralPath $snapshotMap[$name]))) {
                    throw 'ERROR: enrolled configuration changed; manual recovery required'
                }
            }
            if ($wasRunning -and -not (Get-FrpClientStatus).Running) { Start-FrpClient | Out-Null }
            & $restoreIntent
            if ([bool](Get-FrpClientStatus).Running -ne $wasRunning) { throw 'ERROR: prior runtime could not be verified' }
            Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop
            Write-Host 'Rollback restored snapshotted files and prior run state.'
        } catch {
            Write-Host ("ERROR: rollback failed: {0}" -f $_.Exception.Message)
            $journal.phase = 'RECOVERY_REQUIRED'
            try { Write-FrpEngineUpdateJournal -Journal $journal } catch { Write-Host 'ERROR: could not update recovery journal; preserve existing journal.' }
            Write-Host ("Backup: {0}" -f $backupRoot)
            Write-Host 'RECOVERY_REQUIRED=YES'
        }
        return 1
    } finally {
        $script:FrpEngineUpdateActive = $false
        if ($candidateDir -and -not (Test-Path -LiteralPath $journalPath)) {
            Remove-Item -LiteralPath $candidateDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    } finally {
        Exit-FrpClientLock
    }
}

function Invoke-FrpClientUninstall {
    # No lifecycle notification, runtime stop, registry mutation or file
    # removal before this explicit operator confirmation.
    if (-not $script:FrpUninstallApproved) {
        Write-Host 'This removes local Data Relay Link Agent software, identity and configuration.'
        Write-Host 'Server-side records and public reservations will remain.'
        $answer = $null
        try {
            $answer = Read-Host 'Remove local Data Relay Link Agent? [y/N]'
        } catch {
            Write-Host 'Cancelled. No changes were applied.'
            return 1
        }
        if ([string]$answer -notin @('y','yes','Y','YES')) {
            Write-Host 'Cancelled. No changes were applied.'
            return 1
        }
    }
    if (-not (Enter-FrpClientLock)) { return 1 }
    try {
        return (Invoke-FrpClientUninstallLocked)
    } finally {
        Exit-FrpClientLock
    }
}

function Invoke-FrpClientUninstallLocked {
    Write-Host 'LOCAL SOFTWARE / STATE REMOVED'
    Write-Host 'SERVER-SIDE RESERVATIONS PRESERVED'
    Write-Host ''
    Write-Host 'WHAT WILL BE REMOVED'
    Write-Host ''
    Write-Host 'Local Data Relay Link software'
    Write-Host 'Local Agent enrollment keys and credentials'
    Write-Host 'Local Agent Host configuration'
    Write-Host 'Local service state'
    Write-Host 'Local autostart configuration'
    Write-Host ''
    Write-Host 'WHAT WILL REMAIN ON THE SERVER'
    Write-Host ''
    Write-Host 'Managed Host record'
    Write-Host 'Remote Service reservations'
    Write-Host 'Public port reservations'
    Write-Host 'Server-side policy state'
    Write-Host ''
    # Seed the non-secret machine binding for agents upgraded from a release
    # that stored its entire identity inside the removable product directory.
    # Refuse removal on corrupt/conflicting identity instead of silently
    # abandoning the Server-managed host and its reserved public ports.
    try {
        $null = Get-FrpOrCreateClientId
    } catch {
        Write-Host ("ERROR: cannot preserve persistent machine identity before uninstall: {0}" -f $_.Exception.Message)
        Write-Host 'ERROR: leaving product files in place; repair Agent identity first.'
        return 1
    }
    try {
        $null = Invoke-FrpAgentLifecycle -State 'disconnected'
        Write-Host 'Signed disconnect notification sent to the Server.'
    } catch {
        Write-Host 'Signed disconnect notification could not be delivered; local uninstall will continue.'
    }
    Write-Host 'Offline uninstall still completes; Server presence expires by heartbeat timeout.'
    Write-Host 'Remote Managed Host records and reservations remain until removed on the server.'
    Write-Host 'On the DRLink Server:'
    Write-Host '  unset managed-host <HOST>'
    try {
        Stop-FrpClient | Out-Null
    } catch {
        Write-Host ("ERROR: failed to stop project-owned frpc: {0}" -f $_.Exception.Message)
        Write-Host 'ERROR: leaving product files in place. Uninstall did not complete.'
        return 1
    }
    try {
        Uninstall-FrpAutostartTask | Out-Null
        Uninstall-FrpLifecycleTask | Out-Null
        $null = Invoke-FrpWithWebLock { Remove-FrpWebConnection }
    } catch {
        Write-Host ("ERROR: failed to remove product scheduled task: {0}" -f $_.Exception.Message)
        Write-Host 'ERROR: leaving product files in place so task state can be recovered. Uninstall did not complete.'
        return 1
    }
    if ((Test-FrpAutostartTaskExists) -or (Test-FrpAutostartTaskExists -TaskName (Get-FrpLifecycleTaskName))) {
        Write-Host 'ERROR: autostart task still present; leaving product files in place.'
        return 1
    }
    # Must run while state\path-shim.json is still readable: it records whether
    # this product added the PATH entry, so nothing else on PATH is touched.
    try {
        Uninstall-FrpCommandShim | Out-Null
    } catch {
        Write-Host ("WARNING: could not update the system PATH: {0}" -f $_.Exception.Message)
    }
    $root = Get-FrpWindowsRoot
    # The management lock is an open exclusive handle on a file inside $root, and Windows cannot
    # delete an open file. Close the handle (the lock stays logically held until the caller exits).
    Close-FrpClientLockHandle
    # On a real host this process was started through drlink.cmd. Keep the running
    # launcher until its batch exits (deferred cleanup) so a successful uninstall
    # does not end with a cmd.exe "path not found" error and exit code 1.
    $deferLaunchers = ((Test-FrpIsWindowsHost) -and -not $env:FRP_WINDOWS_ROOT)
    $keptLaunchers = @()
    if ($deferLaunchers) { $keptLaunchers = @(Get-FrpLauncherFiles -Root $root) }
    Remove-FrpProductRoot -Root $root -DeferLaunchers:$deferLaunchers | Out-Null
    $unexpected = @()
    if (Test-Path -LiteralPath $root) {
        foreach ($item in @(Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue)) {
            $toolsPath = Join-Path $root 'tools'
            if ($deferLaunchers -and [string]::Equals($item.FullName, $toolsPath, [StringComparison]::OrdinalIgnoreCase)) {
                foreach ($child in @(Get-ChildItem -LiteralPath $toolsPath -Force -ErrorAction SilentlyContinue)) {
                    if ($keptLaunchers -notcontains $child.FullName) { $unexpected += $child.FullName }
                }
            } elseif (-not ($deferLaunchers -and $keptLaunchers -contains $item.FullName)) {
                $unexpected += $item.FullName
            }
        }
    }
    if ($unexpected.Count -gt 0 -and -not $deferLaunchers) {
        Start-Sleep -Milliseconds 200
        Remove-FrpProductRoot -Root $root | Out-Null
        $unexpected = @()
        if (Test-Path -LiteralPath $root) {
            $unexpected = @(Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        }
    }
    if ($unexpected.Count -gt 0) {
        Write-Host ('ERROR: failed to remove all product files; remaining: {0}' -f ($unexpected -join ', '))
        Write-Host 'ERROR: uninstall did not complete.'
        return 1
    }
    Write-Host ("Removed: {0}" -f $root)
    return 0
}

function Get-FrpClientDoctorReport {
    $lines = New-Object System.Collections.Generic.List[string]
    $issues = 0
    [void]$lines.Add('Data Relay Link Agent Host diagnostics')
    if (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) {
        [void]$lines.Add('Engine update     : RECOVERY_REQUIRED (preserve transaction journal and backup; do not re-enroll)')
        $issues++
    }
    if (Test-Path -LiteralPath (Get-FrpProductUpdateJournalPath)) {
        [void]$lines.Add('Product update    : RECOVERY_REQUIRED (it stopped midway; run system update product, which first puts the previous files back)')
        $issues++
    }
    if ($null -ne (Get-FrpLauncherUpdate)) {
        $left = Complete-FrpLauncherUpdate
        if ($left) {
            [void]$lines.Add(('Product update    : drlink.cmd is not replaced yet: {0}' -f $left))
            $issues++
        }
    }
    if (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath)) {
        [void]$lines.Add('Relay config      : RECOVERY_REQUIRED (run system synchronize before starting relay)')
        $issues++
    }
    [void]$lines.Add(("Root: {0}" -f (Get-FrpWindowsRoot)))
    if (Test-FrpIsEnrolled) {
        [void]$lines.Add('Enrolled: yes')
    } else {
        [void]$lines.Add('Enrolled: no')
        $issues++
    }
    foreach ($p in @((Get-FrpTomlPath), (Get-FrpStatePath), (Get-FrpAllocatorCaPath), (Get-FrpIdentityPubPath))) {
        if (Test-Path -LiteralPath $p) {
            [void]$lines.Add(("OK  {0}" -f $p))
        } else {
            [void]$lines.Add(("MISS {0}" -f $p))
            $issues++
        }
    }
    if ((Get-FrpCaCertificateCount) -gt 1) {
        [void]$lines.Add('WARN The CA file holds more than one certificate, and the Agent trusts them all. Run drlink system update product, which keeps only the one of this Server.')
        $issues++
    }
    if (Test-Path -LiteralPath (Get-FrpFrpcPath)) {
        [void]$lines.Add(("OK  {0}" -f (Get-FrpFrpcPath)))
    } else {
        [void]$lines.Add(("MISS {0}" -f (Get-FrpFrpcPath)))
        $issues++
    }
    $st = Get-FrpClientStatus
    $enrolledNow = $st.Enrolled
    $logPath = Get-FrpLogPath
    if (Test-Path -LiteralPath $logPath) {
        [void]$lines.Add(("OK  {0}" -f $logPath))
    } else {
        if (-not $st.RelayRequired -or $st.RuntimeIntent -eq 'paused') {
            [void]$lines.Add('SKIP runtime log: no active relay required')
        } else {
            [void]$lines.Add(("MISS {0} (runtime log)" -f $logPath))
            if ($enrolledNow) { $issues++ }
        }
    }
    $shim = Get-FrpCommandShimStatus
    if ($shim.ResolvesToProduct) {
        [void]$lines.Add(("OK  drlink resolves from a new shell: {0}" -f $shim.Resolved))
    } elseif ($shim.ForeignCommand) {
        [void]$lines.Add(("WARN drlink on PATH belongs to another product: {0}" -f $shim.ForeignCommand))
        [void]$lines.Add(("     run the product CLI as {0}" -f $shim.ShimPath))
    } else {
        [void]$lines.Add(("MISS drlink is not on the system PATH; run it as {0}" -f $shim.ShimPath))
        if ($enrolledNow) { $issues++ }
    }
    [void]$lines.Add(("Agent runtime     : {0}" -f $st.RuntimeLevel))
    [void]$lines.Add(("Runtime detail    : {0}" -f $st.RuntimeState))
    [void]$lines.Add(("Autostart         : {0}" -f $(if ($st.AutostartEnabled) { 'enabled' } else { 'disabled' })))
    [void]$lines.Add(("Lifecycle task    : {0}" -f $(if ($st.LifecycleStopped) { 'stopped' } elseif ($st.LifecycleEnabled) { 'enabled' } else { 'disabled' })))
    if ($st.RuntimeLevel -eq 'Critical') { $issues++ }
    if (Test-FrpIsWindowsHost) {
        if (Test-FrpExecutionTreeAcl) {
            [void]$lines.Add('Execution ACL     : PASS')
            if ($st.Enrolled -and $st.RelayRequired -and $st.RuntimeIntent -ne 'paused' -and
                (Test-Path -LiteralPath (Get-FrpFrpcPath) -PathType Leaf)) {
                try {
                    Assert-FrpEngineExecutable
                    [void]$lines.Add('Engine execution  : PASS (local version probe)')
                } catch {
                    $kind = $(if ($_.Exception.Message -match 'FRP_EXECUTION_BLOCKED') { 'FRP_EXECUTION_BLOCKED' } else { 'FRP_EXECUTION_PREFLIGHT_FAILED' })
                    [void]$lines.Add(("Engine execution  : FAIL ({0}); verify qualified binary and Windows security events." -f $kind))
                    if ($kind -eq 'FRP_EXECUTION_BLOCKED') {
                        $detections = @(Get-FrpEngineDefenderDetection)
                        if ($detections.Count -gt 0) {
                            [void]$lines.Add(('Defender evidence : ' + ($detections -join ', ')))
                        } else {
                            [void]$lines.Add('Defender evidence : NOT VERIFIED (check Protection History/application-control events)')
                        }
                    }
                    $issues++
                }
            }
        } else {
            [void]$lines.Add('Execution ACL     : FAIL (verified product repair required)')
            $issues++
        }
    }
    [void]$lines.Add(('AI executor       : {0}' -f (Get-FrpAiExecutorStatusText)))
    $receipt = Get-FrpWorkerReceipt
    [void]$lines.Add(('Worker receipt    : {0}' -f $receipt.Text))
    if ($st.Enrolled -and $st.RuntimeIntent -ne 'paused') {
        if ($receipt.Valid -and $receipt.Lifecycle -eq 'SYNC_OK') {
            [void]$lines.Add('Management sync   : PASS (recent local receipt; Server verification separate)')
        } elseif ($receipt.Valid -and $receipt.Lifecycle -in @('SYNC_FAILED','INTEGRITY_FAILED','AUTH_OR_REQUEST_REJECTED','TRANSPORT_FAILED','WORKER_FAILED')) {
            [void]$lines.Add(('Management sync   : FAIL ({0}); run system synchronize and inspect the specific error.' -f $receipt.Lifecycle))
            $issues++
        } elseif ($receipt.Valid -and $receipt.Lifecycle -eq 'SERVER_BUSY') {
            [void]$lines.Add('Management sync   : WAITING (the Server is busy; the Agent asks again by itself)')
            $issues++
        } else {
            [void]$lines.Add('Management sync   : NOT VERIFIED (no successful recent receipt)')
        }
    }
    [void]$lines.Add(("Running: {0} pid={1}" -f $st.Running, $st.Pid))
    if ($issues -gt 0) {
        [void]$lines.Add(("Doctor found {0} issue(s)" -f $issues))
    } else {
        [void]$lines.Add('Doctor: basic checks passed')
    }
    $exitCode = 0
    if ($issues -gt 0) {
        $exitCode = 1
    }
    return [pscustomobject]@{
        ExitCode = $exitCode
        Text = ($lines -join "`n")
    }
}

function Invoke-FrpClientDoctor {
    $report = Get-FrpClientDoctorReport
    Write-Host $report.Text
    return $report.ExitCode
}

function Invoke-FrpClientSupportBundle {
    param([string]$OutputPath)
    # Read-only Windows stub: collect sanitized metadata into a zip. Never
    # include private keys, tokens, DPAPI blobs, or identity secret material.
    $root = Get-FrpWindowsRoot
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $hostName = $env:COMPUTERNAME
    if (-not $hostName) { $hostName = 'windows' }
    $hostName = ($hostName -replace '[^A-Za-z0-9._-]', '-')
    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $dir = Join-Path $root 'support-bundles'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $OutputPath = Join-Path $dir ("frp-support-{0}-{1}.zip" -f $hostName, $stamp)
    }
    if (Test-Path -LiteralPath $OutputPath) {
        Write-Host ('ERROR: {0} exists already. Name a file that does not exist yet.' -f $OutputPath)
        return 1
    }
    $tempRoot = [System.IO.Path]::GetTempPath()
    if ([string]::IsNullOrWhiteSpace($tempRoot)) { $tempRoot = $root }
    $stage = Join-Path $tempRoot ("frp-support-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $sections = New-Object System.Collections.Generic.List[string]
    try {
        # Read only published install identity fields. Copying the raw version
        # file would also copy any unrelated/secret fields added to that file.
        $provenance = [ordered]@{
            project_version = $null
            relay_engine_version = $null
            release_channel = $null
            source_head = $null
            content_source_head = $null
            relay_engine_sha256 = $null
        }
        $published = @{
            PROJECT_VERSION = 'project_version'; FRP_VERSION = 'relay_engine_version'
            RELEASE_CHANNEL = 'release_channel'; SOURCE_HEAD = 'source_head'
            CONTENT_SOURCE_HEAD = 'content_source_head'; FRP_SHA256_WINDOWS_AMD64 = 'relay_engine_sha256'
        }
        $versionPath = Get-FrpVersionPath
        if (Test-Path -LiteralPath $versionPath) {
            foreach ($line in Get-Content -LiteralPath $versionPath) {
                if ($line -notmatch '^([^=]+)=(.*)$') { continue }
                $key = $Matches[1]; $value = $Matches[2].Trim()
                if (-not $published.ContainsKey($key)) { continue }
                $field = $published[$key]
                if ($field -in @('source_head','content_source_head') -and $value -notmatch '^[a-fA-F0-9]{40}$') { continue }
                if ($field -eq 'relay_engine_sha256' -and $value -notmatch '^[a-fA-F0-9]{64}$') { continue }
                if ($value -and $value -ne 'UNKNOWN') { $provenance[$field] = $value }
            }
        }
        $missingProvenance = @($provenance.Keys | Where-Object { -not $provenance[$_] })
        $meta = @{
            format = 'data-relay-link-support-bundle-windows'
            created_at = (Get-Date).ToUniversalTime().ToString('o')
            hostname = $hostName
            role = 'AgentHost'
            root = $root
            read_only = $true
            secrets_policy = 'private keys, tokens, and DPAPI secrets omitted'
            provenance = $provenance
            provenance_status = $(if ($missingProvenance.Count) { 'incomplete' } else { 'complete' })
            missing_provenance_fields = $missingProvenance
        } | ConvertTo-Json -Depth 5
        Set-Content -LiteralPath (Join-Path $stage 'meta.json') -Value $meta -Encoding UTF8
        [void]$sections.Add('meta')

        $doctorReport = Get-FrpClientDoctorReport
        Set-Content -LiteralPath (Join-Path $stage 'doctor.txt') -Value $doctorReport.Text -Encoding UTF8
        [void]$sections.Add('doctor')

        $safeCopies = @()
        $publicSources = @(
            @{ Src = (Get-FrpAllocatorCaPath); Name = 'allocator-ca.crt' },
            @{ Src = (Get-FrpIdentityPubPath); Name = 'client-identity.pub' }
        )
        foreach ($item in $publicSources) {
            if (Test-Path -LiteralPath $item.Src) {
                $destDir = Join-Path $stage 'certs'
                New-Item -ItemType Directory -Force -Path $destDir | Out-Null
                Copy-Item -LiteralPath $item.Src -Destination (Join-Path $destDir $item.Name) -Force
                $safeCopies += $item.Name
            }
        }
        if ($safeCopies.Count) { [void]$sections.Add('public-certs') }

        # Summarize client-state without secret fields.
        $statePath = Get-FrpStatePath
        if (Test-Path -LiteralPath $statePath) {
            try {
                $state = Read-FrpUtf8File -Path $statePath | ConvertFrom-Json
                $machineId = $(if ($state.machine_id) { [string]$state.machine_id } else { [string]$state.client_id })
                $svcOut = [ordered]@{}
                if ($null -ne $state.services) {
                    $map = ConvertTo-FrpServiceMap -Services $state.services
                    foreach ($sid in $map.Keys) {
                        $item = $map[$sid]
                        $localIp = $(if ($item.local_ip) { [string]$item.local_ip } else { '127.0.0.1' })
                        $localPort = $item.local_port
                        $entry = [ordered]@{
                            enabled     = ($item.enabled -ne $false)
                            type        = $(if ($item.preset) { [string]$item.preset } else { [string]$item.protocol })
                            local_ip    = $localIp
                            local_port  = $localPort
                            remote_port = $item.remote_port
                            name        = $item.name
                            target      = ('{0}:{1}' -f $localIp, $localPort)
                        }
                        if ($null -ne $item.health_check -and $item.health_check) {
                            $entry['health_check'] = $item.health_check
                        }
                        $svcOut[[string]$sid] = [pscustomobject]$entry
                    }
                }
                $summary = [ordered]@{
                    machine_id       = $machineId
                    client_id        = $(if ($state.client_id) { [string]$state.client_id } else { $machineId })
                    label            = $state.label
                    hostname         = $state.hostname
                    allocator_url    = $state.allocator_url
                    frp_server       = $state.frp_server
                    frp_server_port  = $state.frp_server_port
                    frp_transport    = $(if ($state.frp_transport) { $state.frp_transport } else { $state.transport })
                    services         = [pscustomobject]$svcOut
                }
                ($summary | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath (Join-Path $stage 'client-summary.json') -Encoding UTF8
                [void]$sections.Add('client-summary')
            } catch {
                Set-Content -LiteralPath (Join-Path $stage 'client-summary.json') -Value '{"error":"unreadable"}' -Encoding UTF8
                [void]$sections.Add('client-summary')
            }
        }

        # Sanitized generated frpc.toml (tokens redacted); never copy raw secrets.
        $tomlPath = Get-FrpTomlPath
        if (Test-Path -LiteralPath $tomlPath) {
            try {
                $lines = New-Object System.Collections.Generic.List[string]
                foreach ($line in Get-Content -LiteralPath $tomlPath -ErrorAction Stop) {
                    # Only values known to be harmless are copied. What is added later is left out by itself.
                    if ($line -match '^\s*(\[|$)') { [void]$lines.Add($line); continue }
                    if ($line -notmatch '^\s*([A-Za-z0-9_.]+)\s*=') { [void]$lines.Add('# <line omitted>'); continue }
                    $key = $Matches[1]
                    if ($key -in @('serverAddr','serverPort','auth.method','loginFailExit','transport.protocol','name','type','localIP','localPort','remotePort') -or
                        $key -like 'transport.tls.*' -or $key -like 'log.*' -or $key -like 'healthCheck.*') { [void]$lines.Add($line) }
                    else { [void]$lines.Add(('{0} = "<redacted>"' -f $key)) }
                }
                $genDir = Join-Path $stage 'generated'
                New-Item -ItemType Directory -Force -Path $genDir | Out-Null
                Set-Content -LiteralPath (Join-Path $genDir 'frpc.toml.sanitized') -Value ($lines -join "`n") -Encoding UTF8
                [void]$sections.Add('generated-config')
            } catch { }
        }

        # Sanitized tail of the advertised runtime log (logs\frpc.log). The
        # tail is redacted line by line; the raw log is never copied.
        try {
            $logTail = @(Get-FrpSanitizedLogTail -Lines 200)
            $logDir = Join-Path $stage 'logs'
            New-Item -ItemType Directory -Force -Path $logDir | Out-Null
            if ($logTail.Count -gt 0) {
                Set-Content -LiteralPath (Join-Path $logDir 'frpc.log.tail') -Value ($logTail -join "`n") -Encoding UTF8
            } else {
                Set-Content -LiteralPath (Join-Path $logDir 'frpc.log.tail') -Value ('runtime log not present: {0}' -f (Get-FrpLogPath)) -Encoding UTF8
            }
            [void]$sections.Add('runtime-log-tail')
        } catch { }

        # Process / service status via existing helpers when available.
        try {
            $st = Get-FrpClientStatus
            $statusLines = @(
                ('Running   : {0}' -f $st.Running),
                ('Pid       : {0}' -f $st.Pid),
                ('Enrolled  : {0}' -f $st.Enrolled),
                ('Server    : {0}' -f $st.Server),
                ('Transport : {0}' -f $st.Transport),
                ('StatePath : {0}' -f $st.StatePath),
                ('TomlPath  : {0}' -f $st.TomlPath),
                ('FrpcPath  : {0}' -f $st.FrpcPath)
            )
            Set-Content -LiteralPath (Join-Path $stage 'service-status.txt') -Value ($statusLines -join "`n") -Encoding UTF8
            [void]$sections.Add('service-status')
        } catch {
            Set-Content -LiteralPath (Join-Path $stage 'service-status.txt') -Value 'service status unavailable' -Encoding UTF8
        }

        $omitted = @(
            'client-identity.key',
            'client-identity.key.dpapi',
            'client-identity.mac',
            'enroll-pending.json (DPAPI / enrollment secrets)',
            'any auth.token / server token material'
        )
        Set-Content -LiteralPath (Join-Path $stage 'OMITTED_SECRETS.txt') -Value ($omitted -join "`n") -Encoding UTF8

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $OutputPath)
        $size = (Get-Item -LiteralPath $OutputPath).Length
        Write-Host 'Support bundle created'
        Write-Host ("  path     : {0}" -f $OutputPath)
        Write-Host ("  size     : {0} bytes" -f $size)
        Write-Host ("  sections : {0}" -f ($sections -join ', '))
        Write-Host '  redaction: private keys, tokens, and DPAPI secrets omitted'
        return 0
    } catch {
        Write-Host ("ERROR: support-bundle failed: {0}" -f $_.Exception.Message)
        return 1
    } finally {
        if (Test-Path -LiteralPath $stage) {
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-FrpClientAutostart {
    param([switch]$Enable, [switch]$Disable)
    if ($Enable -and $Disable) {
        Write-Host 'ERROR: specify only one of -Enable or -Disable'
        return 2
    }
    $taskName = Get-FrpAutostartTaskName
    if ($Disable) {
        try {
            Uninstall-FrpAutostartTask -TaskName $taskName | Out-Null
            Set-FrpAutostartIntent -Intent disabled
        } catch {
            Write-Host $_.Exception.Message
            return 1
        }
        Write-Host 'Autostart : disabled'
        Write-Host 'Supervisor: Scheduled Task'
        return 0
    }
    if ($Enable) {
        try {
            Install-FrpAutostartTask -TaskName $taskName | Out-Null
            Set-FrpAutostartIntent -Intent enabled
        } catch {
            Write-Host $_.Exception.Message
            return 1
        }
        Write-Host ("Autostart enabled: {0} starts the Data Relay Link Agent Host at system startup." -f $taskName)
        Write-Host 'Runs as SYSTEM; no interactive login is required.'
        return 0
    }
    if ((Get-FrpClientStatus).AutostartEnabled) {
        Write-Host 'Autostart : enabled'
        Write-Host 'Supervisor: Scheduled Task'
    } else {
        Write-Host 'Autostart : disabled'
        Write-Host 'Supervisor: Scheduled Task'
        Write-Host 'Run: drlink system autostart enable'
    }
    return 0
}

function Test-FrpAdministrator {
    if (-not (Test-FrpIsWindowsHost)) { return $true }
    $who = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# The files of the Agent are closed to other accounts, so without this an enrolled host would
# look like one that was never enrolled.
if ($Command -notmatch '^(help|exit$)' -and -not $env:FRP_WINDOWS_ROOT -and -not (Test-FrpAdministrator)) {
    Write-Host 'ERROR: this needs administrator rights. Open PowerShell with "Run as administrator" and run it again.'
    exit 1
}

switch ($Command) {
    'help' { Show-FrpClientHelp; exit 0 }
    'help-root' { Show-FrpClientHelp; exit 0 }
    'help-commands' { Show-FrpClientHelp; exit 0 }
    'help-workflows' { Show-FrpClientContextHelp -Area workflows; exit 0 }
    'help-show' { Show-FrpClientContextHelp -Area show; exit 0 }
    'help-set' { Show-FrpClientContextHelp -Area set; exit 0 }
    'help-unset' { Show-FrpClientContextHelp -Area unset; exit 0 }
    'help-test' { Show-FrpClientContextHelp -Area test; exit 0 }
    'help-system' { Show-FrpClientContextHelp -Area system; exit 0 }
    'help-remote-service' { Show-FrpClientContextHelp -Area remote-service; exit 0 }
    'interactive' { Invoke-FrpInteractive -Entry $PSCommandPath; exit 0 }
    'menu' { Invoke-FrpInteractiveMenu -Entry $PSCommandPath; exit 0 }
    'exit' { exit 0 }
    'show-agent' { exit (Show-FrpV24Agent) }
    'proxy-show' { exit (Invoke-FrpCustomerProxyCommand -Action show) }
    'proxy-set' { exit (Invoke-FrpCustomerProxyCommand -Action set -Url $Id) }
    'proxy-unset' { exit (Invoke-FrpCustomerProxyCommand -Action unset) }
    'v24-list' { exit (Show-FrpV24RemoteServices) }
    'v24-show' { exit (Show-FrpV24RemoteService -Name $Id) }
    'v24-set' {
        $rc = Invoke-FrpWithClientLock {
            try {
                $observedWeb = Resolve-FrpV24PendingWebForEdit -Name $Id
                if ($observedWeb -and $script:V24Publication -eq 'port') {
                    throw 'ERROR: pending FQDN to port migration requires separate review'
                }
                if (-not $observedWeb -and -not $script:V24Publication -and $script:V24Service -and $null -ne $script:V24Enabled -and
                    (Test-FrpV24NewWebFqdnFirst -Name $Id -Service $script:V24Service -Fields $script:V24WebFields)) {
                    $script:V24Publication = 'fqdn'
                    Write-Host 'Publication: FQDN (default for a new Web service; use publication port for legacy Port)'
                }
                if ($script:V24Publication -eq 'fqdn' -or $observedWeb) {
                    $fields = @{} + $script:V24WebFields
                    if ($script:V24Destination) { $fields['destination'] = $script:V24Destination }
                    if ($script:V24Service) { $fields['service'] = $script:V24Service }
                    if ($null -ne $script:V24Enabled) { $fields['enabled'] = $script:V24Enabled }
                    $reviewed=$null
                    if ($observedWeb) {
                        $reviewed=@{epoch=$observedWeb.server_epoch;version=(Get-FrpV24PendingWebVersion -Record $observedWeb)}
                    }
                    return (Invoke-FrpV24PendingWebChange -Name $Id -Fields $fields -Reviewed $reviewed -Connect)
                }
                if ($null -eq $script:V24Enabled -and $null -eq (Get-FrpV24RemoteRecord -Name $Id)) {
                    throw "ERROR: a new Remote Service needs its state.`nMissing: enabled|disabled`n`nNo changes were applied."
                }
                $args = @{ Name = $Id }
                $webFields = @($script:V24WebFields.Keys)
                if ($webFields.Count -eq 1 -and $webFields[0] -eq 'hostname' -and $script:V24WebFields['hostname'] -ine 'auto') {
                    # A Port service may have a DNS name of its own; none removes it.
                    $args['PublicHostname'] = $(if ($script:V24WebFields['hostname'] -in @('none','off','clear')) { '' } else { $script:V24WebFields['hostname'] })
                } elseif ($webFields.Count -gt 0) {
                    throw 'ERROR: web publication fields require publication fqdn or an observed pending FQDN'
                }
                if ($script:V24Destination) { $args['Destination'] = $script:V24Destination }
                if ($script:V24Service) { $args['Service'] = $script:V24Service }
                if ($null -ne $script:V24Enabled) { $args['Enabled'] = $script:V24Enabled }
                return (Invoke-FrpV24SetRemoteService @args)
            } catch {
                Write-Host $_.Exception.Message
                return 1
            }
        }
        exit [int]$rc
    }
    'v24-unset' {
        $rc = Invoke-FrpWithClientLock {
            try {
                $observedWeb=Resolve-FrpV24PendingWebForEdit -Name $Id
                if ($observedWeb) {
                    $reviewed=@{epoch=$observedWeb.server_epoch;version=(Get-FrpV24PendingWebVersion -Record $observedWeb)}
                    return (Invoke-FrpV24PendingWebChange -Name $Id -Cancel -Reviewed $reviewed)
                }
                return (Invoke-FrpV24UnsetRemoteService -Name $Id)
            }
            catch { Write-Host $_.Exception.Message; return 1 }
        }
        exit [int]$rc
    }
    'v24-sync' {
        $rc = Invoke-FrpWithClientLock { return (Invoke-FrpV24Synchronize) }
        exit [int]$rc
    }
    'v24-test-bundle' { exit (Test-FrpV24AgentBundle -Path $script:V24File) }
    'v24-diff-bundle' { exit (Test-FrpV24AgentBundle -Path $script:V24File -Diff) }
    'v24-export-bundle' {
        try { exit (Export-FrpV24AgentBundle -Path $script:V24File) }
        catch { Write-Host $_.Exception.Message; exit 1 }
    }
    'v24-apply-bundle' {
        $rc = Invoke-FrpWithClientLock { return (Invoke-FrpV24AgentBundleApply -Path $script:V24File) }
        exit [int]$rc
    }
    'resume' {
        if (-not (Enter-FrpClientLock)) { exit 1 }
        try {
            try { Assert-FrpEngineRecoveryReady } catch { Write-Host $_.Exception.Message; exit 1 }
            if (-not (Test-FrpIsEnrolled)) {
                Write-Host 'ERROR: not enrolled; run install-client.ps1 -ZeroTouch first'
                exit 1
            }
            $st = Get-FrpClientStatus
            $autoOn = Test-FrpAutostartTaskExists
            $lifecycleOn = Test-FrpAutostartTaskExists -TaskName (Get-FrpLifecycleTaskName)
            # Re-register only what is missing or unhealthy. Install-FrpAutostartTask ends the
            # task before replacing it, and this command normally runs *as* that boot task:
            # re-registering a healthy task would terminate the resume itself before frpc starts.
            $autoHealthy = $autoOn -and (Test-FrpAutostartHealthy)
            if ($st.Running -and $autoOn -and $lifecycleOn) {
                Set-FrpAutostartIntent -Intent enabled
                Set-FrpClientRuntimeIntent -Intent active
                try {
                    if (-not $autoHealthy) { Install-FrpAutostartTask | Out-Null }
                    Repair-FrpLifecycleTask
                } catch { Write-Host $_.Exception.Message; exit 1 }
                Write-Host 'Agent Host is already active.'
                Write-Host 'Runtime    : active'
                Write-Host 'Autostart  : enabled'
                Write-Host 'Identity   : preserved'
                exit 0
            }
            try {
                Set-FrpAutostartIntent -Intent enabled
                if (-not $autoHealthy) { Install-FrpAutostartTask | Out-Null }
                Repair-FrpLifecycleTask
            } catch {
                Write-Host $_.Exception.Message
                exit 1
            }
            Start-FrpClient -Force:$Force | Out-Null
            try { Set-FrpWebConnectionPaused $false }
            catch { Write-Host ('WARNING: the connection for published hostnames has not started yet; the Agent tries again: {0}' -f $_.Exception.Message) }
            Write-Host 'Agent Host resumed.'
            Write-Host 'Runtime    : active'
            Write-Host 'Autostart  : enabled'
            Write-Host 'Identity   : preserved'
            exit 0
        } finally {
            Exit-FrpClientLock
        }
    }
    'pause' {
        if (-not (Enter-FrpClientLock)) { exit 1 }
        try {
            $st = Get-FrpClientStatus
            $autoOn = Test-FrpAutostartTaskExists
            $lifecycleOn = Test-FrpAutostartTaskExists -TaskName (Get-FrpLifecycleTaskName)
            if (-not $st.Running -and -not $autoOn -and -not $lifecycleOn) {
                Set-FrpClientRuntimeIntent -Intent paused
                Set-FrpWebConnectionPaused $true
                Write-Host 'Agent Host is already paused.'
                Write-Host 'Runtime is stopped and autostart is disabled.'
                exit 0
            }
            try { $null = Invoke-FrpAgentLifecycle -State 'disconnected' } catch { }
            Stop-FrpClient | Out-Null
            try {
                Uninstall-FrpAutostartTask | Out-Null
                Uninstall-FrpLifecycleTask | Out-Null
                Set-FrpClientRuntimeIntent -Intent paused
                Set-FrpWebConnectionPaused $true
            } catch {
                Write-Host $_.Exception.Message
                exit 1
            }
            Write-Host 'Agent Host paused.'
            Write-Host 'Runtime    : stopped'
            Write-Host 'Autostart  : disabled'
            Write-Host 'Identity   : preserved'
            Write-Host 'Services   : preserved'
            Write-Host 'Public ports: preserved'
            exit 0
        } finally {
            Exit-FrpClientLock
        }
    }
    'restart' {
        if (-not (Enter-FrpClientLock)) { exit 1 }
        try {
            try { Assert-FrpEngineRecoveryReady } catch { Write-Host $_.Exception.Message; exit 1 }
            if (-not (Test-FrpIsEnrolled)) {
                Write-Host 'ERROR: not enrolled; run install-client.ps1 -ZeroTouch first'
                exit 1
            }
            if ((Get-FrpClientRuntimeIntent) -ceq 'paused') {
                Write-Host 'ERROR: this Agent is paused, so its Remote Services stay closed. Start it with: drlink system resume'
                exit 1
            }
            # The common restart path preflights launch before stopping the owned process.
            Start-FrpClient -Force:$true | Out-Null
            Write-Host 'Agent Host restarted.'
            Write-Host 'Identity and public port reservations were preserved.'
            exit 0
        } finally {
            Exit-FrpClientLock
        }
    }
    'status' {
        $st = Get-FrpClientStatus
        Write-Host ("enrolled={0}" -f $st.Enrolled)
        Write-Host ("running={0}" -f $st.Running)
        Write-Host 'Role: Agent Host'
        Write-Host ("Server connection : {0}" -f $(if ($st.Server) { $st.Server } else { 'not configured' }))
        Write-Host ("Hostname          : {0}" -f $(if ($st.Hostname) { $st.Hostname } else { '-' }))
        Write-Host ("Machine ID        : {0}" -f $(if ($st.MachineId) { $st.MachineId } else { '-' }))
        Write-Host ("Agent runtime     : {0}" -f $st.RuntimeLevel)
        Write-Host ("Runtime detail    : {0}" -f $st.RuntimeState)
        Write-Host ("Runtime intent    : {0}" -f $st.RuntimeIntent)
        Write-Host ("Autostart         : {0}" -f $(if ($st.AutostartEnabled) { 'enabled' } else { 'disabled' }))
        Write-Host ("Lifecycle task    : {0}" -f $(if ($st.LifecycleStopped) { 'stopped' } elseif ($st.LifecycleEnabled) { 'enabled' } else { 'disabled' }))
        Write-Host ('AI executor       : {0}' -f (Get-FrpAiExecutorStatusText))
        if ($null -ne $st.Pid) { Write-Host ("pid={0}" -f $st.Pid) }
        if ($st.Server) { Write-Host ("server={0}" -f $st.Server) }
        if ($st.Transport) { Write-Host ("transport={0}" -f $st.Transport) }
        exit 0
    }
    'info' { exit (Show-FrpClientInfo) }
    'version' {
        $verPath = Join-Path (Get-FrpWindowsRoot) 'version'
        $values = @{}
        if (Test-Path -LiteralPath $verPath) {
            foreach ($line in Get-Content -LiteralPath $verPath) {
                if ($line -match '^([^=]+)=(.*)$') { $values[$Matches[1]] = $Matches[2].Trim() }
            }
        }
        $project = [string]$values['PROJECT_VERSION']
        $channel = [string]$values['RELEASE_CHANNEL']
        $head = [string]$values['SOURCE_HEAD']
        $content = [string]$values['CONTENT_SOURCE_HEAD']
        $engine = [string]$values['FRP_VERSION']
        if ($project -notmatch '^\d+\.\d+\.\d+$') { $project = 'unknown' }
        if ($channel -notin @('stable','preview','development')) { $channel = 'unknown' }
        if ($head -notmatch '^[0-9a-f]{40}$') { $head = 'UNKNOWN' }
        if ($content -notmatch '^[0-9a-f]{40}$') { $content = 'UNKNOWN' }
        if ($engine -notmatch '^\d+\.\d+\.\d+$') { $engine = 'unknown' }
        $installedEngine = Get-FrpInstalledEngineVersion
        if ($installedEngine -and $installedEngine -ne $engine) {
            if ($engine -eq 'unknown') { $engine = $installedEngine }
            else { $engine = "$installedEngine (this release is qualified with $engine; next: drlink system update engine)" }
        }
        $ref = ''
        try {
            $manifestPath = Join-Path (Get-FrpWindowsRoot) 'release-manifest.json'
            $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json
            if ($manifest.channel -ceq $channel -and $manifest.project_version -ceq $project -and $head -ne 'UNKNOWN') {
                $ref = [string]$manifest.git_ref
            }
        } catch { }
        # As on Linux, a bare version or SHA cannot prove a stable tag.
        if ($channel -eq 'stable' -and $ref -cne ('v' + $project)) { $channel = 'development' }
        $display = $project
        if ($project -ne 'unknown' -and $channel -eq 'development') {
            $display = "$project-dev"
            if ($head -ne 'UNKNOWN') { $display += '+g' + $head.Substring(0,7).ToLowerInvariant() }
        } elseif ($project -ne 'unknown' -and $channel -eq 'preview') {
            $display = "$project-rc"
            if ($ref -cmatch ('^v' + [regex]::Escape($project) + '-rc\.(\d+)$')) { $display += '.' + $Matches[1] }
            elseif ($head -ne 'UNKNOWN') { $display += '+g' + $head.Substring(0,7).ToLowerInvariant() }
        }
        Write-Host ('Data Relay Link: {0}' -f $display)
        Write-Host ('Channel: {0}' -f $channel)
        Write-Host ('Source HEAD: {0}' -f $head)
        Write-Host ('Relay Engine (FRP): {0}' -f $engine)
        Write-Host 'Role: Agent Host'
        Write-Host ('Content Source HEAD: {0}' -f $content)
        if (-not (Test-Path -LiteralPath $verPath)) { Write-Host 'Windows Agent Host version metadata unavailable.' }
        if ([string]$values['SOURCE_HEAD'] -notmatch '^[0-9a-f]{40}$') {
            Write-Host 'Source provenance is not verified. This Agent Host cannot qualify as an exact release candidate.'
            Write-Host 'Next action: Run drlink system update product to fetch and verify the enrolled Server artifact, then run drlink system version again. For explicitly reviewed offline source, use FRP_WINDOWS_PROJECT_SRC. See docs/UPGRADE.md.'
            Write-Host 'Do not rerun Zero-Touch, re-enroll, or edit provenance files. If Source HEAD remains UNKNOWN, keep release qualification on HOLD until source provenance is independently verified.'
        }
        exit 0
    }
    'update' { exit (Invoke-FrpClientUpdate -CheckOnly:$Check) }
    'uninstall' { exit (Invoke-FrpClientUninstall) }
    'doctor' { exit (Invoke-FrpClientDoctor) }
    'support-bundle' { exit (Invoke-FrpClientSupportBundle -OutputPath $Output) }
    'execution' {
        switch ($script:ExecutionAction) {
            'configure' { exit (Set-FrpAiExecution) }
            'withdraw' { exit (Clear-FrpAiExecution) }
            default { Show-FrpAiExecution -Overview:($script:ExecutionAction -eq 'overview'); exit 0 }
        }
    }
    'autostart' { exit (Invoke-FrpClientAutostart -Enable:$Enable -Disable:$Disable) }
    default { Show-FrpClientHelp; exit 1 }
}
