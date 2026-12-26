# FrpLock.ps1 — local exclusive lock for client state/draft/runtime mutation.
# Same role as Unix frp_acquire_client_lock: serialize add/set/enable/disable,
# apply, discard, sync, update, and uninstall on one host. Read-only commands
# (status/info/list/doctor) must not take this lock.
#
# Exclusive OS file handle (FileShare.None) on a persistent lock file.
# Re-entrant for the same process so apply can call internal helpers that also
# enter the lock.

if ((Test-Path variable:script:FrpLockLoaded) -and $script:FrpLockLoaded) { return }
$script:FrpLockLoaded = $true
$script:FrpClientLockDepth = 0
$script:FrpClientLockOwner = $null
$script:FrpClientLockPath = $null
$script:FrpClientLockStream = $null

$script:FrpClientLockWaitSeconds = 30

function Get-FrpClientLockWaitSeconds {
    if ($env:FRP_CLIENT_LOCK_WAIT_SECONDS -match '^[0-9]{1,3}$') { return [int]$env:FRP_CLIENT_LOCK_WAIT_SECONDS }
    return $script:FrpClientLockWaitSeconds
}

function Get-FrpClientLockPath {
    Join-Path (Get-FrpStateDir) 'client-manage.lock'
}

function Test-FrpLockPidAlive {
    param([string]$ProcessId, [string]$PidPath)
    if (-not $ProcessId -or $ProcessId -notmatch '^[0-9]+$') { return $false }
    try {
        $holder = Get-Process -Id ([int]$ProcessId) -ErrorAction Stop
        # Every client management lock is written with the PowerShell $PID.
        # Windows may reuse that numeric PID for unrelated processes after an
        # interrupted command. Never let svchost.exe or another non-PowerShell
        # process indefinitely block updates, enrollment, or local recovery.
        if ($holder.ProcessName -notin @('powershell', 'pwsh')) { return $false }
        if ($PidPath -and (Test-Path -LiteralPath $PidPath)) {
            try {
                $pidWrittenAt = (Get-Item -LiteralPath $PidPath -ErrorAction Stop).LastWriteTimeUtc
                $processStartedAt = $holder.StartTime.ToUniversalTime()
                # A new PowerShell process started after this pid file was
                # written is also PID reuse, not the original lock owner.
                if ($processStartedAt -gt $pidWrittenAt) { return $false }
            } catch {
                # Unknown process timestamps are NOT proof of a stale lock.
                return $true
            }
        }
        return $true
    } catch {
        return $false
    }
}

function Enter-FrpClientLock {
    if ($script:FrpClientLockDepth -gt 0 -and [string]$script:FrpClientLockOwner -eq [string]$PID) {
        $script:FrpClientLockDepth++
        return $true
    }
    Initialize-FrpDirectories
    $lock = Get-FrpClientLockPath
    $busy = 'ERROR: another Data Relay Link Agent management operation is already running.'
    # Releases before this one kept the lock as a directory with a PID file.
    # Honour a live legacy owner; reclaim the directory of a dead one.
    if (Test-Path -LiteralPath $lock -PathType Container) {
        $pidPath = Join-Path $lock 'pid'
        $old = ''
        if (Test-Path -LiteralPath $pidPath) {
            try { $old = ([string](Get-Content -LiteralPath $pidPath -ErrorAction SilentlyContinue | Select-Object -First 1)).Trim() } catch { $old = '' }
        }
        if (Test-FrpLockPidAlive -ProcessId $old -PidPath $pidPath) {
            Write-Host $busy
            return $false
        }
        Remove-Item -LiteralPath $lock -Recurse -Force -ErrorAction SilentlyContinue
    }
    # Ownership is an OS-level exclusive handle on a persistent file: it is
    # granted atomically, is released by the OS when the owner dies, and needs
    # no PID bookkeeping that a second process could discard mid-publication.
    # The background worker holds it for a few seconds twice a minute; a command waits for that.
    $until = [DateTime]::UtcNow.AddSeconds((Get-FrpClientLockWaitSeconds))
    $tellAt = [DateTime]::UtcNow.AddSeconds(3)
    $stream = $null
    while ($null -eq $stream) {
        try {
            $stream = [System.IO.File]::Open($lock, [System.IO.FileMode]::OpenOrCreate,
                [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        } catch {
            $now = [DateTime]::UtcNow
            if ($now -ge $until) {
                Write-Host $busy
                return $false
            }
            if ($now -ge $tellAt) {
                Write-Host 'Waiting for another Data Relay Link Agent operation to end...'
                $tellAt = [DateTime]::MaxValue
            }
            Start-Sleep -Milliseconds 200
        }
    }
    $script:FrpClientLockStream = $stream
    $script:FrpClientLockDepth = 1
    $script:FrpClientLockOwner = $PID
    $script:FrpClientLockPath = $lock
    return $true
}

# Close this process's OS handle on the lock file while it is still inside the critical section.
# Windows cannot delete a file that a handle holds open, so an operation that removes the directory
# containing the lock file (uninstall) must close the handle first. Only a handle this process owns
# is closed; the later Exit-FrpClientLock is then a harmless no-op for the stream.
function Close-FrpClientLockHandle {
    if ($script:FrpClientLockStream -and [string]$script:FrpClientLockOwner -eq [string]$PID) {
        try { $script:FrpClientLockStream.Dispose() } catch { }
        $script:FrpClientLockStream = $null
    }
}

function Exit-FrpClientLock {
    if ($script:FrpClientLockDepth -gt 1 -and [string]$script:FrpClientLockOwner -eq [string]$PID) {
        $script:FrpClientLockDepth--
        return
    }
    # Release only a lock this process owns, and leave the file in place.
    Close-FrpClientLockHandle
    $script:FrpClientLockStream = $null
    $script:FrpClientLockDepth = 0
    $script:FrpClientLockOwner = $null
    $script:FrpClientLockPath = $null
}

function Invoke-FrpWithClientLock {
    param([Parameter(Mandatory = $true)][scriptblock]$Action)
    if (-not (Enter-FrpClientLock)) { return 1 }
    try {
        return (& $Action)
    } finally {
        Exit-FrpClientLock
    }
}
