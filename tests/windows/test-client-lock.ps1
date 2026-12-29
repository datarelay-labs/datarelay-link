# test-client-lock.ps1 — Windows client mutation lock
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

$clientPath = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
$hostExe = 'pwsh'
if ($PSVersionTable.PSEdition -eq 'Desktop') { $hostExe = 'powershell.exe' }
try {
    $hp = (Get-Process -Id $PID).Path
    if ($hp) { $hostExe = $hp }
} catch { }

$procs = @()
$env:FRP_CLIENT_LOCK_WAIT_SECONDS = '1'
try {
    $id = New-FrpEcdsaIdentity
    Save-FrpIdentityKey -PrivatePem $id.PrivatePem | Out-Null
    Save-FrpIdentityPublic -PublicPem $id.PublicPem | Out-Null
    $mid = Get-FrpOrCreateClientId
    $services = @{
        rdp = @{ id = 'rdp'; name = 'RDP'; preset = 'rdp'; local_ip = '127.0.0.1'; local_port = 3389; remote_port = 60030; enabled = $true }
    }
    Save-FrpClientState -AllocatorUrl 'https://example.test/enroll' -FrpServer 'example.test' `
        -FrpServerPort 7000 -Hostname 'win' -MachineId $mid -HostId 'abcd' `
        -Services $services -Transport 'tcp' -InstallStatus 'installed' | Out-Null

    $lock = Get-FrpClientLockPath
    Assert-FrpTrue (Enter-FrpClientLock) 'acquire lock'
    Assert-FrpTrue (Enter-FrpClientLock) 'reentrant same process'
    Exit-FrpClientLock
    Exit-FrpClientLock
    # The lock file is a persistent inode; released means it can be opened exclusively again.
    Assert-FrpTrue (Test-Path -LiteralPath $lock -PathType Leaf) 'lock file persists after release'
    $probe = [System.IO.File]::Open($lock, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    $probe.Dispose()

    # Uninstall deletes the product root, which contains this lock file. Windows cannot delete a file
    # that another handle holds open, so the owner must be able to close its OS handle while it is
    # still inside the critical section, and the later release must stay harmless.
    Assert-FrpTrue (Enter-FrpClientLock) 'acquire lock before closing its handle'
    Close-FrpClientLockHandle
    $probe = [System.IO.File]::Open($lock, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    $probe.Dispose()
    Exit-FrpClientLock
    Assert-FrpTrue (Enter-FrpClientLock) 'lock is acquirable after its handle was closed and released'
    Exit-FrpClientLock

    # AUD-15: concurrent acquisition by real processes. Exactly one may win.
    $libDir = $script:WindowsLib
    $childCode = @"
`$ErrorActionPreference = 'Stop'
. '$libDir/FrpPaths.ps1'
. '$libDir/FrpState.ps1'
. '$libDir/FrpLock.ps1'
`$ok = [bool](Enter-FrpClientLock)
[Console]::Out.WriteLine('LOCK=' + `$ok)
[Console]::Out.Flush()
if (`$ok) { Start-Sleep -Seconds 300 }
"@
    $childFile = Join-Path $env:FRP_WINDOWS_ROOT 'lock-child.ps1'
    Set-Content -LiteralPath $childFile -Value $childCode
    $procs = @()
    foreach ($i in 1..4) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $hostExe
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$childFile`""
        $psi.RedirectStandardOutput = $true
        $psi.UseShellExecute = $false
        $procs += [System.Diagnostics.Process]::Start($psi)
    }
    $winners = @()
    $holder = $null
    foreach ($p in $procs) {
        $line = $p.StandardOutput.ReadLine()
        if ($line -eq 'LOCK=True') { $winners += $p; $holder = $p }
    }
    Assert-FrpEqual $winners.Count 1 'exactly one concurrent process owns the lock'

    # A live owner blocks every other caller, including the CLI.
    Assert-FrpTrue (-not (Enter-FrpClientLock)) 'live holder blocks'
    $addOut = & $hostExe -NoProfile -ExecutionPolicy Bypass -File $clientPath set remote-service web destination this-host service ssh enabled 2>&1 | Out-String
    Assert-FrpTrue ($LASTEXITCODE -ne 0) 'set remote-service fails when lock held'
    Assert-FrpTrue ($addOut -match 'already running') ("set remote-service reports lock contention: $addOut")
    $statusOut = & $hostExe -NoProfile -ExecutionPolicy Bypass -File $clientPath show status 2>&1 | Out-String
    Assert-FrpTrue ($LASTEXITCODE -eq 0) ("show status remains usable while lock is held: $statusOut")
    Assert-FrpTrue ($statusOut -match '(?i)enrolled=') ("status output while lock held: $statusOut")

    # Crash recovery: the OS releases a dead owner's handle; nothing to reclaim by hand.
    $holder.Kill()
    $holder.WaitForExit()
    foreach ($p in $procs) { if (-not $p.HasExited) { $p.Kill() } ; $p.WaitForExit() }

    # A round of the background worker is short; a command waits for its end instead of failing.
    Set-Content -LiteralPath $childFile -Value ($childCode -replace 'Seconds 300', 'Seconds 5')
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$childFile`""
    $round = [System.Diagnostics.Process]::Start($psi)
    $procs += $round
    Assert-FrpEqual 'LOCK=True' $round.StandardOutput.ReadLine() 'another process holds the lock for a moment'
    $env:FRP_CLIENT_LOCK_WAIT_SECONDS = '60'
    Assert-FrpTrue (Enter-FrpClientLock) 'the command goes on when the other operation has ended'
    Exit-FrpClientLock
    $env:FRP_CLIENT_LOCK_WAIT_SECONDS = '1'
    $round.WaitForExit()
    Assert-FrpTrue (Enter-FrpClientLock) 'lock is acquirable after the owner was killed'
    Exit-FrpClientLock

    # Releases before this one used a directory lock with a PID file.
    Remove-Item -LiteralPath $lock -Force
    New-Item -ItemType Directory -Path $lock -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $lock 'pid') -Value ([string]$PID)
    Assert-FrpTrue (-not (Enter-FrpClientLock)) 'live legacy directory owner blocks'
    Remove-Item -LiteralPath $lock -Recurse -Force

    # F027: a stale PowerShell lock PID can be reused by an unrelated live OS
    # process (observed Windows svchost.exe). Never mistake it for the owner.
    $other = Get-Process | Where-Object {
        $_.Id -gt 0 -and $_.ProcessName -notin @('powershell', 'pwsh')
    } | Sort-Object Id | Select-Object -First 1
    Assert-FrpTrue ($null -ne $other) 'fixture has a live unrelated OS process'
    Remove-Item -LiteralPath $lock -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $lock -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $lock 'pid') -Value ([string]$other.Id)
    Assert-FrpTrue (Enter-FrpClientLock) 'stale reused PID does not block update'
    Exit-FrpClientLock
    Assert-FrpTrue ($null -ne (Get-Process -Id $other.Id -ErrorAction SilentlyContinue)) 'unrelated process untouched'

    # Even another PowerShell process can inherit a reused numeric PID.
    # Its process start time must not be newer than the lock ownership file.
    Remove-Item -LiteralPath $lock -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $lock -Force | Out-Null
    $pidFile = Join-Path $lock 'pid'
    Set-Content -LiteralPath $pidFile -Value ([string]$PID)
    (Get-Item -LiteralPath $pidFile).LastWriteTimeUtc = [datetime]::UtcNow.AddDays(-2)
    Assert-FrpTrue (Enter-FrpClientLock) 'reused PowerShell PID with older lock is reclaimed'
    Exit-FrpClientLock

    Remove-Item -LiteralPath $lock -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $lock -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $lock 'pid') -Value '999999'
    Assert-FrpTrue (Enter-FrpClientLock) 'stale pid reclaimed'
    Exit-FrpClientLock

    Write-FrpTestPass 'test-client-lock'
} finally {
    foreach ($p in @($procs)) { try { if (-not $p.HasExited) { $p.Kill() } } catch { } }
    try { Exit-FrpClientLock } catch { }
    Remove-FrpWindowsTestRoot
}
