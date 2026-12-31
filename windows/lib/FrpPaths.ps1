# FrpPaths.ps1 — filesystem layout for the Windows Link Agent.
# Dot-source only. Respects FRP_WINDOWS_ROOT for non-Windows / test hosts.

if ((Test-Path variable:script:FrpPathsLoaded) -and $script:FrpPathsLoaded) { return }
$script:FrpPathsLoaded = $true

function Test-FrpIsWindowsHost {
    $edition = $null
    if ($PSVersionTable.ContainsKey('PSEdition')) {
        $edition = [string]$PSVersionTable['PSEdition']
    }
    if ($edition -eq 'Core') {
        $isWin = $false
        try { $isWin = [bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction Stop) } catch { $isWin = $false }
        return $isWin
    }
    return ($env:OS -match 'Windows_NT')
}

function Get-FrpLauncherFiles {
    # Launchers (*.cmd) in <root>\tools. The one that started this process is a
    # running batch file; cmd.exe re-opens it to read its next line, so it must
    # not be deleted until that batch has exited.
    param([Parameter(Mandatory)][string]$Root)
    $tools = Join-Path $Root 'tools'
    if (-not (Test-Path -LiteralPath $tools -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $tools -Filter '*.cmd' -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName })
}

function New-FrpDeferredRemovalCommandLine {
    # Delay (~3 s), delete the launchers, then remove the directories only if
    # they are empty. Never recursive: a reinstall that races this cleanup keeps
    # its files.
    param([Parameter(Mandatory)][string]$Root, [string[]]$Launchers = @())
    $tools = Join-Path $Root 'tools'
    $parts = New-Object System.Collections.Generic.List[string]
    [void]$parts.Add('ping -n 4 127.0.0.1 >nul')
    foreach ($f in $Launchers) { [void]$parts.Add(('del /f /q "{0}"' -f $f)) }
    [void]$parts.Add(('rmdir "{0}"' -f $tools))
    [void]$parts.Add(('rmdir "{0}"' -f $Root))
    return ($parts -join ' & ')
}

function Remove-FrpProductRoot {
    # Returns the deferred cleanup command line when launchers were kept, else $null.
    param(
        [Parameter(Mandatory)][string]$Root,
        [switch]$DeferLaunchers,
        [switch]$NoSpawn
    )
    if (-not (Test-Path -LiteralPath $Root)) { return $null }
    $keep = @()
    if ($DeferLaunchers) { $keep = @(Get-FrpLauncherFiles -Root $Root) }
    if ($keep.Count -eq 0) {
        Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
        return $null
    }
    $tools = Join-Path $Root 'tools'
    foreach ($item in @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction SilentlyContinue)) {
        if ([string]::Equals([IO.Path]::GetFullPath($item.FullName), [IO.Path]::GetFullPath($tools), [StringComparison]::OrdinalIgnoreCase)) {
            foreach ($inner in @(Get-ChildItem -LiteralPath $tools -Force -ErrorAction SilentlyContinue)) {
                if ($keep -notcontains $inner.FullName) {
                    Remove-Item -LiteralPath $inner.FullName -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        } else {
            Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $cmdline = New-FrpDeferredRemovalCommandLine -Root $Root -Launchers $keep
    if (-not $NoSpawn) {
        try {
            Start-FrpDeferredCommand -CommandLine $cmdline
        } catch {
            Write-Warning ('Deferred launcher cleanup could not be started; remove "{0}" manually. {1}' -f $Root, $_.Exception.Message)
        }
    }
    return $cmdline
}

function Read-FrpUtf8File {
    <# Windows PowerShell 5.1 reads a file without a byte order mark in the code page of the system. #>
    param([Parameter(Mandatory = $true)][string]$Path)
    return [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath, (New-Object Text.UTF8Encoding($false)))
}

function Set-FrpStandardInputUtf8 {
    <#
    .SYNOPSIS
      Reads a piped ConfigurationBundle as UTF-8; [Console]::In would use the code page of the
      system. Not inside a piped interactive session: its reader already holds the next lines.
    #>
    if (-not [Console]::IsInputRedirected -or $global:FrpStandardInputInUse) { return }
    $utf8 = New-Object Text.UTF8Encoding($false)
    [Console]::SetIn((New-Object IO.StreamReader([Console]::OpenStandardInput(), $utf8)))
}

function Move-FrpFileIntoPlace {
    <#
    .SYNOPSIS
      Puts a finished file in the place of another one. Move-Item -Force deletes the old file
      first: a stop in between, or a reader at that moment, would find none.
    #>
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Destination)
    $stream = [IO.File]::Open($Source, 'Open', 'ReadWrite', 'None')
    try { $stream.Flush($true) } finally { $stream.Dispose() }
    if ([IO.File]::Exists($Destination)) {
        [IO.File]::Replace($Source, $Destination, [System.Management.Automation.Language.NullString]::Value)
    } else { [IO.File]::Move($Source, $Destination) }
}

function Get-FrpWindowsRoot {
    if ($env:FRP_WINDOWS_ROOT -and $env:FRP_WINDOWS_ROOT.Trim().Length -gt 0) {
        return $env:FRP_WINDOWS_ROOT.Trim().TrimEnd('\', '/')
    }
    if (-not (Test-FrpIsWindowsHost)) {
        $fallback = '/tmp/drlink-windows-test'
        return $fallback
    }
    $canonical = Join-Path $env:ProgramData 'drlink'
    $legacy = Join-Path $env:ProgramData 'frp-auto-deploy'
    $enrolled = @()
    foreach ($candidate in @($canonical, $legacy)) {
        $complete = $true
        foreach ($rel in @('state/client-state.json','config/frpc.toml','state/client-identity.pub')) {
            if (-not (Test-Path -LiteralPath (Join-Path $candidate $rel) -PathType Leaf)) { $complete = $false; break }
        }
        # Match Get-FrpIdentityKeyPath without recursing through root discovery:
        # native Windows keeps the existing private key encrypted with DPAPI.
        $dpapiKey = Join-Path $candidate 'state/client-identity.key.dpapi'
        $plainKey = Join-Path $candidate 'state/client-identity.key'
        if (-not ((Test-Path -LiteralPath $dpapiKey -PathType Leaf) -or
                  (Test-Path -LiteralPath $plainKey -PathType Leaf))) { $complete = $false }
        if ($complete) {
            try {
                $owner = Get-FrpDirectoryOwnerSid -Path $candidate
            } catch {
                if ([string]::Equals($candidate, $canonical, [StringComparison]::OrdinalIgnoreCase)) {
                    throw 'ERROR: cannot verify ownership of the canonical Windows product root.'
                }
                continue
            }
            if (-not (Test-FrpDirectoryOwnerTrusted -Sid $owner)) {
                if ([string]::Equals($candidate, $canonical, [StringComparison]::OrdinalIgnoreCase)) {
                    throw 'ERROR: canonical Windows product root is not owned by a trusted account.'
                }
                Write-Warning 'Ignoring an enrolled legacy Windows root with an untrusted owner.'
                continue
            }
            $enrolled += $candidate
        }
    }
    if ($enrolled.Count -gt 1) {
        throw 'ERROR: multiple enrolled Windows product roots found; refusing to select or replace an identity.'
    }
    # A verified candidate's public CLI can refresh prior-stable management
    # files in place. Keep its real enrolled root, CA, identity and engine;
    # never fabricate a new install by redirecting FRP_WINDOWS_ROOT.
    if ($enrolled.Count -eq 1) { return $enrolled[0] }
    return $canonical
}

function Test-FrpTrustedWindowsRootOwnerSid {
    param([Parameter(Mandatory = $true)][string]$Sid)
    return ($Sid -cin @(
        'S-1-5-18',
        'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    ))
}

function Get-FrpBinDir { Join-Path (Get-FrpWindowsRoot) 'bin' }
function Get-FrpConfigDir { Join-Path (Get-FrpWindowsRoot) 'config' }
function Get-FrpStateDir { Join-Path (Get-FrpWindowsRoot) 'state' }
function Get-FrpCertsDir { Join-Path (Get-FrpWindowsRoot) 'certs' }
function Get-FrpLogsDir { Join-Path (Get-FrpWindowsRoot) 'logs' }
function Get-FrpToolsDir { Join-Path (Get-FrpWindowsRoot) 'tools' }
function Get-FrpLibDir { Join-Path (Get-FrpWindowsRoot) 'lib' }
function Get-FrpBackupDir { Join-Path (Get-FrpWindowsRoot) 'backups' }

function Get-FrpFrpcPath { Join-Path (Get-FrpBinDir) 'frpc.exe' }
function Get-FrpTomlPath { Join-Path (Get-FrpConfigDir) 'frpc.toml' }
function Get-FrpStatePath { Join-Path (Get-FrpStateDir) 'client-state.json' }
function Get-FrpClientIdPath { Join-Path (Get-FrpStateDir) 'client-id' }
function Get-FrpPendingEnrollPath { Join-Path (Get-FrpStateDir) 'enroll-pending.json' }
function Get-FrpIdentityKeyPath {
    $root = Get-FrpStateDir
    $dpapi = Join-Path $root 'client-identity.key.dpapi'
    $plain = Join-Path $root 'client-identity.key'
    if (Test-Path -LiteralPath $dpapi) { return $dpapi }
    if (Test-Path -LiteralPath $plain) { return $plain }
    # Prefer DPAPI path on Windows; plain key path elsewhere / until written.
    if (Test-FrpIsWindowsHost) { return $dpapi }
    return $plain
}
function Get-FrpIdentityPubPath { Join-Path (Get-FrpStateDir) 'client-identity.pub' }
function Get-FrpIdentityMacPath { Join-Path (Get-FrpStateDir) 'client-identity.mac' }
function Get-FrpAllocatorCaPath { Join-Path (Get-FrpCertsDir) 'allocator-ca.crt' }
# Each Remote Service has an frpc of its own, so that a change of one leaves the connections of the others alone.
# Inside Use-FrpUnit the files below are those of one service; outside they belong to the Agent as a whole.
$script:FrpUnit = ''
function Get-FrpUnitSuffix { if ($script:FrpUnit) { return '-' + $script:FrpUnit }; return '' }
function Get-FrpLogPath { Join-Path (Get-FrpLogsDir) ('frpc{0}.log' -f (Get-FrpUnitSuffix)) }
function Get-FrpPidPath { Join-Path (Get-FrpLogsDir) ('frpc{0}.pid' -f (Get-FrpUnitSuffix)) }
function Get-FrpUnitConfigDir { Join-Path (Get-FrpConfigDir) 'services' }
function Get-FrpRuntimeTomlPath {
    if ($script:FrpUnit) { return (Join-Path (Get-FrpUnitConfigDir) ($script:FrpUnit + '.toml')) }
    return (Get-FrpTomlPath)
}
function Get-FrpLauncherUpdatePath { Join-Path (Get-FrpStateDir) 'launcher-update.json' }

function Get-FrpLogMaxDays {
    # frpc rotates its own log daily and keeps this many days.
    if ($env:FRP_WINDOWS_LOG_MAX_DAYS -match '^[0-9]+$') {
        $v = [int]$env:FRP_WINDOWS_LOG_MAX_DAYS
        if ($v -ge 1) { return $v }
    }
    return 7
}

function Get-FrpLogMaxBytes {
    # Product-side ceiling so a fast-failing frpc cannot fill the disk between
    # daily rotations. The tail is preserved when the ceiling is exceeded.
    if ($env:FRP_WINDOWS_LOG_MAX_BYTES -match '^[0-9]+$') {
        $v = [int64]$env:FRP_WINDOWS_LOG_MAX_BYTES
        if ($v -ge 4096) { return $v }
    }
    return 8388608
}
function Get-FrpVersionPath { Join-Path (Get-FrpWindowsRoot) 'version' }
function Get-FrpEngineUpdateJournalPath { Join-Path (Get-FrpStateDir) 'engine-update-transaction.json' }
function Get-FrpProductUpdateJournalPath { Join-Path (Get-FrpStateDir) 'product-update-transaction.json' }
function Get-FrpRuntimeReconcileJournalPath { Join-Path (Get-FrpStateDir) 'runtime-reconcile-transaction.json' }

function Get-FrpProjectVersion {
    if ($env:PROJECT_VERSION -and $env:PROJECT_VERSION.Trim().Length -gt 0) {
        return $env:PROJECT_VERSION.Trim()
    }
    # Prefer installed version file (written at install/update).
    try {
        $verPath = Get-FrpVersionPath
        if (Test-Path -LiteralPath $verPath) {
            foreach ($line in Get-Content -LiteralPath $verPath -ErrorAction Stop) {
                if ($line -match '^\s*PROJECT_VERSION\s*=\s*(.+)\s*$') {
                    $v = $Matches[1].Trim()
                    if ($v) { return $v }
                }
            }
        }
    } catch { }
    # Packaged fallback must track canonical VERSION (do not hardcode stale releases).
    return '2.4.0'
}

# The installed frpc.exe says which engine it is; the version file names the engine of the release.
function Get-FrpInstalledEngineVersion {
    param([string]$Path = (Get-FrpFrpcPath))
    if (-not (Test-FrpIsWindowsHost) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Path
    $info.Arguments = '--version'
    $info.WorkingDirectory = [System.IO.Path]::GetDirectoryName($Path)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $info
    try {
        if (-not $proc.Start()) { return '' }
        if (-not $proc.WaitForExit(10000)) { try { $proc.Kill() } catch { }; return '' }
        if ($proc.StandardOutput.ReadToEnd() -match '(\d+\.\d+\.\d+)') { return $Matches[1] }
        return ''
    } catch { return '' } finally { $proc.Dispose() }
}

function Get-FrpUpstreamVersion {
    if ($env:FRP_VERSION -and $env:FRP_VERSION.Trim().Length -gt 0) {
        return $env:FRP_VERSION.Trim()
    }
    return '0.72.1'
}

function Get-FrpWindowsAmd64Sha256 {
    if ($env:FRP_SHA256_WINDOWS_AMD64 -and $env:FRP_SHA256_WINDOWS_AMD64.Trim().Length -gt 0) {
        return $env:FRP_SHA256_WINDOWS_AMD64.Trim().ToLowerInvariant()
    }
    return 'c48ac9352585a8c5ce625aefcbf0a3f566fc5c7b9ded36c287035df1d05aa717'
}

function Get-FrpWindowsAmd64Url {
    $ver = Get-FrpUpstreamVersion
    if ($env:FRP_WINDOWS_DOWNLOAD_URL -and $env:FRP_WINDOWS_DOWNLOAD_URL.Trim().Length -gt 0) {
        $url = $env:FRP_WINDOWS_DOWNLOAD_URL.Trim()
        if ($url -match 'github\.com/fatedier' -or $url -match 'frp/releases/download') {
            throw @"
ERROR:
Required qualified artifact is not available on this DRLink Server.

Required:
  Data Relay Link Agent 2.4.0
  Relay Engine (FRP) $ver
  windows/amd64

Reinstall or update the DRLink Server package containing
the required qualified artifacts.

No changes were applied.
"@
        }
        return $url
    }
    $allocator = ''
    if ($env:FRP_ALLOCATOR_URL -and $env:FRP_ALLOCATOR_URL.Trim().Length -gt 0) {
        $allocator = $env:FRP_ALLOCATOR_URL.Trim()
    }
    # Enrolled clients persist allocator_url in client-state.json. update -Check
    # and engine apply must resolve qualified artifacts from that origin without
    # requiring FRP_ALLOCATOR_URL to be re-exported in the operator shell.
    if (-not $allocator) {
        $statePath = Get-FrpStatePath
        if (Test-Path -LiteralPath $statePath) {
            try {
                $raw = Get-Content -LiteralPath $statePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                if ($raw -and $raw.allocator_url) {
                    $allocator = [string]$raw.allocator_url
                }
            } catch {
                # Ignore unreadable/partial state; fall through to fail-closed.
            }
        }
    }
    if ($allocator -match '^https://') {
        $uri = [Uri]$allocator
        $origin = '{0}://{1}' -f $uri.Scheme, $uri.Authority
        return "$origin/artifacts/frp/$ver/frp_${ver}_windows_amd64_client.zip"
    }
    throw @"
ERROR:
Required qualified artifact is not available on this DRLink Server.

Required:
  Data Relay Link Agent 2.4.0
  Relay Engine (FRP) $ver
  windows/amd64

Reinstall or update the DRLink Server package containing
the required qualified artifacts.

No changes were applied.
"@
}

function Get-FrpDirectoryOwnerSid {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-FrpIsWindowsHost)) { return 'S-1-5-18' }
    return (Get-Acl -LiteralPath $Path -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}

function Get-FrpAdministratorSids {
    <# The account that runs this, and the administrators of this PC. #>
    [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    try {
        Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.SID.Value }
    } catch { }
}

function Test-FrpDirectoryOwnerTrusted {
    <#
    .SYNOPSIS
      SYSTEM, Administrators, TrustedInstaller, or an administrator of this PC. The choice of the
      product root and the installation ask the same question, so that no enrolled Agent is lost.
    #>
    param([Parameter(Mandatory = $true)][string]$Sid)
    if (Test-FrpTrustedWindowsRootOwnerSid -Sid $Sid) { return $true }
    if (-not (Test-FrpIsWindowsHost)) { return $false }
    return (@(Get-FrpAdministratorSids) -contains $Sid)
}
