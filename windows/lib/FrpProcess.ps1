# FrpProcess.ps1 — start/stop/status for project-managed frpc.

if ((Test-Path variable:script:FrpProcessLoaded) -and $script:FrpProcessLoaded) { return }
$script:FrpProcessLoaded = $true

function Limit-FrpRuntimeLog {
    <#
    .SYNOPSIS
      Bound the live runtime log by size. frpc prunes by day (log.maxDays); a
      crash-looping client can still write a very large log inside one day, so
      keep only the tail once the ceiling is crossed.
    #>
    param([int64]$MaxBytes = 0)
    if ($MaxBytes -le 0) { $MaxBytes = Get-FrpLogMaxBytes }
    $path = Get-FrpLogPath
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    try {
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.Length -le $MaxBytes) { return $false }
        $keep = [int]([Math]::Max(1, [Math]::Floor($MaxBytes / 2)))
        $all = @(Get-Content -LiteralPath $path -ErrorAction Stop)
        $tail = $all
        $bytes = 0
        $start = $all.Count
        for ($i = $all.Count - 1; $i -ge 0; $i--) {
            $bytes += ($all[$i].Length + 1)
            if ($bytes -gt $keep) { break }
            $start = $i
        }
        if ($start -gt 0) { $tail = $all[$start..($all.Count - 1)] }
        $header = ('# {0} drlink: earlier entries trimmed (log exceeded {1} bytes)' -f (Get-Date).ToUniversalTime().ToString('o'), $MaxBytes)
        [System.IO.File]::WriteAllText($path, (@($header) + @($tail) -join "`n") + "`n")
        Restrict-FrpFileAcl -Path $path
        return $true
    } catch {
        return $false
    }
}

function Initialize-FrpRuntimeLog {
    <#
    .SYNOPSIS
      Guarantee the advertised runtime log exists before frpc is started, so
      "check logs\frpc.log" is never a dead end, and keep it size-bounded.
    #>
    Initialize-FrpDirectories
    $path = Get-FrpLogPath
    if (-not (Test-Path -LiteralPath $path)) {
        $line = '# {0} drlink: runtime log created; frpc appends here (log.to in frpc.toml)' -f (Get-Date).ToUniversalTime().ToString('o')
        [System.IO.File]::WriteAllText($path, $line + "`n")
        Restrict-FrpFileAcl -Path $path
    }
    $null = Limit-FrpRuntimeLog
    return $path
}

function Get-FrpSanitizedLogTail {
    <#
    .SYNOPSIS
      Last lines of the runtime log with secret-shaped material removed. Used
      by the error paths and by the support bundle; never emits the Link Control token.
    #>
    param([int]$Lines = 200)
    $paths = @((Get-FrpLogPath))
    if (-not $script:FrpUnit) { $paths += @(Get-FrpKnownUnits | ForEach-Object { Use-FrpUnit $_ { Get-FrpLogPath } }) }
    $paths = @($paths | Where-Object { Test-Path -LiteralPath $_ })
    if (-not $paths.Count) { return @() }
    $each = [int][Math]::Max(20, [Math]::Floor($Lines / $paths.Count))
    $raw = @()
    foreach ($path in $paths) {
        if ($paths.Count -gt 1) { $raw += ('== {0}' -f (Split-Path -Leaf $path)) }
        try {
            $raw += @(Get-Content -LiteralPath $path -Tail $each -ErrorAction Stop)
        } catch {
            try { $raw += @(Get-Content -LiteralPath $path -ErrorAction Stop | Select-Object -Last $each) } catch { continue }
        }
    }
    $token = $null
    try { $token = Get-FrpTokenFromToml } catch { $token = $null }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($line in $raw) {
        $s = [string]$line
        if ($token -and $token.Length -ge 4) { $s = $s.Replace($token, '<redacted>') }
        $s = [regex]::Replace($s, '(?i)\b(token|secret|password|passwd|ticket|enrollment_code|authorization|auth)\b(\s*[:=]\s*|\s+)("?)[^\s"'']+("?)', '$1$2<redacted>')
        $s = [regex]::Replace($s, '(?i)\bbearer\s+[A-Za-z0-9._\-]+', 'Bearer <redacted>')
        $s = [regex]::Replace($s, '[A-Za-z0-9+/=_-]{32,}', '<redacted>')
        [void]$out.Add($s)
    }
    return $out.ToArray()
}

function Read-FrpPidMetadata {
    $path = Get-FrpPidPath
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $raw = ([System.IO.File]::ReadAllText($path)).Trim()
    if (-not $raw) { return $null }
    # Legacy bare PID
    $pidVal = 0
    if ([int]::TryParse($raw, [ref]$pidVal)) {
        if ($pidVal -le 0) { return $null }
        return [pscustomobject]@{
            pid        = $pidVal
            exe        = $null
            started_at = $null
        }
    }
    try {
        $obj = $raw | ConvertFrom-Json
    } catch {
        return $null
    }
    $pidVal = 0
    if (-not [int]::TryParse([string]$obj.pid, [ref]$pidVal) -or $pidVal -le 0) { return $null }
    return [pscustomobject]@{
        pid        = $pidVal
        exe        = $(if ($obj.exe) { [string]$obj.exe } else { $null })
        started_at = $(if ($obj.started_at) { [string]$obj.started_at } else { $null })
    }
}

function Write-FrpPidFile {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [string]$ExePath
    )
    Initialize-FrpDirectories
    $path = Get-FrpPidPath
    $tmp = "$path.tmp"
    if (-not $ExePath) { $ExePath = Get-FrpFrpcPath }
    $meta = [ordered]@{
        pid        = [int]$ProcessId
        exe        = [string]$ExePath
        started_at = [DateTimeOffset]::UtcNow.ToString('o')
    }
    $json = ($meta | ConvertTo-Json -Compress)
    [System.IO.File]::WriteAllText($tmp, $json + "`n")
    Move-FrpFileIntoPlace -Source $tmp -Destination $path
}

function Clear-FrpPidFile {
    $path = Get-FrpPidPath
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

function Test-FrpProcessOwned {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [string]$ExpectedExe
    )
    try {
        $p = Get-Process -Id $ProcessId -ErrorAction Stop
    } catch {
        return $false
    }
    if (-not $ExpectedExe) { $ExpectedExe = Get-FrpFrpcPath }
    $expectedLeaf = [System.IO.Path]::GetFileName($ExpectedExe)
    $expectedBase = [System.IO.Path]::GetFileNameWithoutExtension($ExpectedExe)
    $path = $null
    try { $path = $p.Path } catch { $path = $null }
    if ($env:FRP_WINDOWS_SIMULATE_PATH_UNAVAILABLE -eq '1') { $path = $null }

    # Fake-process tests (Linux CI sleep surrogate) may expose a Path that is
    # not the recorded ExpectedExe; allow only under explicit test env.
    if ($env:FRP_WINDOWS_ALLOW_FAKE_PROCESS -eq '1') {
        if ($expectedBase -ieq 'sleep' -or $expectedLeaf -ieq 'sleep' -or $expectedLeaf -ieq 'sleep.exe') {
            if ($p.ProcessName -ieq 'sleep') { return $true }
        }
    }

    if ($path) {
        # Prefer canonical absolute-path match when the OS exposes Path.
        # Same basename at a different path is NOT owned (PID reuse / unrelated install).
        try {
            if ([System.IO.Path]::GetFullPath($path) -ieq [System.IO.Path]::GetFullPath($ExpectedExe)) {
                return $true
            }
        } catch { }
        return $false
    }
    # Path unavailable: cannot prove ownership. Do not treat basename "frpc"
    # as sufficient — an unrelated frpc.exe must not be killed.
    return $false
}

function Test-FrpProcessAlive {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [switch]$ValidateOwnership,
        [string]$ExpectedExe
    )
    try {
        $null = Get-Process -Id $ProcessId -ErrorAction Stop
    } catch {
        return $false
    }
    if ($ValidateOwnership) {
        if (-not $ExpectedExe) {
            $meta = Read-FrpPidMetadata
            if ($meta -and [int]$meta.pid -eq [int]$ProcessId -and $meta.exe) {
                $ExpectedExe = [string]$meta.exe
            }
        }
        return (Test-FrpProcessOwned -ProcessId $ProcessId -ExpectedExe $ExpectedExe)
    }
    return $true
}

function Restore-FrpPidFile {
    <#
    .SYNOPSIS
      Finds the running frpc of this Agent when its PID file is gone. Without it the Agent
      would report "stopped" and start a second frpc with the same identity beside it.
    #>
    if (-not (Test-FrpIsWindowsHost)) { return }
    $exe = Get-FrpFrpcPath
    $own = @(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($exe)) -ErrorAction SilentlyContinue |
        Where-Object { Test-FrpProcessOwned -ProcessId $_.Id -ExpectedExe $exe } | ForEach-Object { $_.Id })
    if (-not $own.Count) { return }
    $toml = Get-FrpRuntimeTomlPath
    foreach ($started in @(Get-CimInstance -ClassName Win32_Process -Filter ("Name='{0}'" -f [IO.Path]::GetFileName($exe)) -ErrorAction SilentlyContinue)) {
        # Other services and the connection for published hostnames are the same program with another configuration.
        if ($own -contains [int]$started.ProcessId -and $started.CommandLine -and
            $started.CommandLine.IndexOf($toml, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            Write-FrpPidFile -ProcessId ([int]$started.ProcessId) -ExePath $exe
            return
        }
    }
}

function Clear-FrpStalePid {
    $meta = Read-FrpPidMetadata
    if ($null -eq $meta) { Restore-FrpPidFile; return }
    $pidVal = [int]$meta.pid
    $exe = $meta.exe
    if (-not (Test-FrpProcessAlive -ProcessId $pidVal)) {
        Clear-FrpPidFile
        return
    }
    if (-not (Test-FrpProcessOwned -ProcessId $pidVal -ExpectedExe $exe)) {
        # Stale / mismatched ownership: clear metadata, do NOT kill
        Clear-FrpPidFile
    }
}

function Start-FrpDetachedProcess {
    param([string]$CommandLine, [string]$WorkingDirectory)
    # Keep WMI launch outside the SSH/WinRM job object. The WMI provider
    # accepts DETACHED_PROCESS (8); native CI rejected CREATE_NO_WINDOW
    # with Win32_Process.Create return 21. A detached console executable
    # has no parent console, and ShowWindow=0 requests hidden startup.
    $startup = New-CimInstance -Namespace root/cimv2 -ClassName Win32_ProcessStartup -ClientOnly -Property @{
        CreateFlags = [uint32]8
        ShowWindow  = [uint16]0
    }
    return (Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine               = $CommandLine
        CurrentDirectory          = $WorkingDirectory
        ProcessStartupInformation = $startup
    } -ErrorAction Stop)
}

function Start-FrpDeferredCommand {
    <#
    .SYNOPSIS
      Runs a cmd.exe command line that has to outlive this command. Start-Process stays in the
      job object of an SSH or WinRM session and ends with it; the detached start does not.
    #>
    param([Parameter(Mandatory = $true)][string]$CommandLine)
    $created = $null
    try {
        $created = Start-FrpDetachedProcess -CommandLine ('"{0}" /d /s /c "{1}"' -f $env:ComSpec, $CommandLine) -WorkingDirectory $env:SystemRoot
    } catch { $created = $null }
    if ($null -ne $created -and [int]$created.ReturnValue -eq 0) { return }
    # A policy of the host can refuse this way; at a local console the ordinary start is enough.
    Start-Process -FilePath $env:ComSpec -WindowStyle Hidden -ArgumentList @('/d', '/s', '/c', ('"{0}"' -f $CommandLine)) | Out-Null
}

# Verify the installed engine can actually execute under the current account.
# File presence and ACLs alone cannot detect application-control/AV denial.
# The short-lived version probe has no tunnel or configuration side effects.
function Invoke-FrpEngineVersionProbe {
    param([Parameter(Mandatory=$true)][string]$Path)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Path
    $info.Arguments = '--version'
    $info.WorkingDirectory = [System.IO.Path]::GetDirectoryName($Path)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $info
    try {
        if (-not $proc.Start()) { throw 'engine version probe did not start' }
        if (-not $proc.WaitForExit(10000)) {
            try { $proc.Kill(); $null = $proc.WaitForExit(1000) } catch { }
            throw 'engine version probe timed out'
        }
        return $proc.ExitCode
    } finally {
        $proc.Dispose()
    }
}

function Assert-FrpEngineExecutable {
    param([string]$Path = (Get-FrpFrpcPath))
    if (-not (Test-FrpIsWindowsHost)) { return }
    try {
        $rc = Invoke-FrpEngineVersionProbe -Path $path
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [System.ComponentModel.Win32Exception]) {
            $code = $cause.NativeErrorCode
            if ($code -in @(5,225,226,577,1260)) {
                throw ("ERROR: FRP_EXECUTION_BLOCKED: frpc.exe launch denied by Windows (error {0}). Check Windows security/application-control events and verify the qualified binary. Do not disable protection." -f $code)
            }
            throw ("ERROR: FRP_EXECUTION_PREFLIGHT_FAILED: frpc.exe launch failed (Windows error {0})." -f $code)
        }
        throw 'ERROR: FRP_EXECUTION_PREFLIGHT_FAILED: frpc.exe version probe could not complete.'
    }
    if ($rc -ne 0) {
        throw ("ERROR: FRP_EXECUTION_PREFLIGHT_FAILED: frpc.exe version probe exited {0}." -f $rc)
    }
}

# Advisory, read-only Defender evidence for this exact engine file. Do not
# enumerate unrelated detections in diagnostics or change protection policy.
function Get-FrpEngineDefenderDetection {
    if (-not (Test-FrpIsWindowsHost)) { return @() }
    if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) -or
        -not (Get-Command Get-MpThreat -ErrorAction SilentlyContinue)) { return @() }
    try {
        $expected = 'file:_' + (Get-FrpFrpcPath)
        $ids = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object {
            @($_.Resources) -icontains $expected
        } | ForEach-Object { $_.ThreatID })
        if ($ids.Count -eq 0) { return @() }
        return @(Get-MpThreat -ErrorAction Stop | Where-Object {
            $_.IsActive -eq $true -and $ids -contains $_.ThreatID -and
            [string]$_.ThreatName -match '^[A-Za-z0-9:/.!_-]{1,120}$'
        } | ForEach-Object { [string]$_.ThreatName } | Sort-Object -Unique)
    } catch { return @() }
}

function Assert-FrpEngineRecoveryReady {
    if (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath)) {
        throw 'ERROR: RECOVERY_REQUIRED: unfinished relay configuration reconciliation; run system synchronize before starting the relay.'
    }
    # The only exception is the engine updater's own locked apply/rollback
    # path in this process. No worker, reboot or operator start may race it.
    if ((Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) -and
        -not ($script:FrpEngineUpdateActive -and $script:FrpClientLockDepth -gt 0 -and
              [string]$script:FrpClientLockOwner -eq [string]$PID)) {
        throw 'ERROR: RECOVERY_REQUIRED: unfinished engine update; preserve journal and backup before restarting.'
    }
}

function Use-FrpUnit {
    # The names are unusual because the script block sees them in the place of the variables of its caller.
    param([AllowEmptyString()][string]$FrpUnitWanted, [Parameter(Mandatory = $true)][scriptblock]$FrpUnitBlock)
    $FrpUnitBefore = $script:FrpUnit
    $script:FrpUnit = $FrpUnitWanted
    try { & $FrpUnitBlock } finally { $script:FrpUnit = $FrpUnitBefore }
}

function Get-FrpUnitKey {
    param([Parameter(Mandatory = $true)][string]$Name)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Name))) -replace '-', '').Substring(0, 16).ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Split-FrpClientToml {
    <# The configuration of each service: the common part and its own [[proxies]]. Nothing without a service. #>
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $parts = @([regex]::Split($Text.Replace("`r`n", "`n"), '(?m)^\[\[proxies\]\][ \t]*$'))
    for ($n = 1; $n -lt $parts.Count; $n++) {
        $names = [regex]::Matches($parts[$n], '(?m)^name = "((?:[^"\\]|\\.)+)"[ \t]*$')
        if ($names.Count -ne 1) { throw 'ERROR: frpc.toml has a service without a name of its own' }
        $name = [regex]::Replace($names[0].Groups[1].Value, '\\([\\"])', '$1')
        $key = Get-FrpUnitKey -Name $name
        $common = foreach ($line in $parts[0].TrimEnd().Split("`n")) {
            if ($line.StartsWith('log.to = ')) { 'log.to = "{0}"' -f (Escape-FrpTomlString (Use-FrpUnit $key { Get-FrpLogPath })) } else { $line }
        }
        [pscustomobject]@{ Key = $key; Name = $name; Text = (($common -join "`n") + "`n`n[[proxies]]`n" + $parts[$n].Trim() + "`n") }
    }
}

function Get-FrpWantedUnits {
    if (-not (Test-Path -LiteralPath (Get-FrpTomlPath))) { return @() }
    return @(Split-FrpClientToml -Text ([System.IO.File]::ReadAllText((Get-FrpTomlPath))))
}

function Get-FrpKnownUnits {
    # Services that have, or had, a process of their own.
    $dir = Get-FrpUnitConfigDir
    if (-not (Test-Path -LiteralPath $dir)) { return @() }
    return @(Get-ChildItem -LiteralPath $dir -Filter '*.toml' -File | Where-Object { $_.BaseName -match '^[0-9a-f]{16}$' } | ForEach-Object { $_.BaseName })
}

function Get-FrpUnitPid {
    # The live process of one service, or 0. '' is one process for all, of a version before this one or without a service.
    param([AllowEmptyString()][string]$Key)
    return (Use-FrpUnit $Key {
        Clear-FrpStalePid
        $own = Read-FrpPidMetadata
        if ($null -ne $own -and (Test-FrpProcessAlive -ProcessId ([int]$own.pid) -ValidateOwnership -ExpectedExe $own.exe)) { [int]$own.pid } else { 0 }
    })
}

function Test-FrpUnitText {
    param([string]$Key, [string]$Text)
    $file = Use-FrpUnit $Key { Get-FrpRuntimeTomlPath }
    return ((Test-Path -LiteralPath $file) -and [System.IO.File]::ReadAllText($file) -ceq $Text)
}

function Remove-FrpUnitFiles {
    param([Parameter(Mandatory = $true)][string]$Key)
    $files = @(Use-FrpUnit $Key { (Get-FrpRuntimeTomlPath); (Get-FrpPidPath) })
    $files += @('v24-runtime-boundary-{0}.json', 'v24-runtime-evidence-{0}.json' | ForEach-Object { Join-Path (Get-FrpStateDir) ($_ -f $Key) })
    $files += @(Get-ChildItem -LiteralPath (Get-FrpLogsDir) -Filter ('frpc-{0}.*' -f $Key) -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($file in $files) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}

function Test-FrpWholeProcessCurrent {
    # One process for all services counts only while its configuration is the present one.
    try {
        $boundary = Get-Content -LiteralPath (Join-Path (Get-FrpStateDir) 'v24-runtime-boundary.json') -Raw | ConvertFrom-Json
        return ([string]$boundary.config_sha256 -ieq (Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath)))
    } catch { return $false }
}

function Stop-FrpWithdrawnUnits {
    <#
    .SYNOPSIS
      Ends what the new configuration changes or no longer has, before it is stored. The other services go on.
      Returns whether something was stopped; throws when something could not be.
    #>
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $wanted = @{}
    foreach ($unit in @(Split-FrpClientToml -Text $Text)) { $wanted[$unit.Key] = $unit.Text }
    $kept = 0
    $stopped = $false
    foreach ($key in @(Get-FrpKnownUnits)) {
        if (-not (Get-FrpUnitPid $key)) { continue }
        if ($wanted.ContainsKey($key) -and (Test-FrpUnitText -Key $key -Text $wanted[$key])) { $kept++; continue }
        Use-FrpUnit $key { Stop-FrpRunningProcess } | Out-Null
        if (Get-FrpUnitPid $key) { throw 'ERROR: stale relay did not stop' }
        $stopped = $true
    }
    if ($kept) {
        if (Get-FrpUnitPid '') {
            Use-FrpUnit '' { Stop-FrpRunningProcess } | Out-Null
            if (Get-FrpUnitPid '') { throw 'ERROR: stale relay did not stop' }
            $stopped = $true
        }
        return $stopped
    }
    if ((Get-FrpClientStatus).Running) {
        Stop-FrpClient | Out-Null
        if ((Get-FrpClientStatus).Running) { throw 'ERROR: stale relay did not stop' }
        $stopped = $true
    }
    return $stopped
}

function Start-FrpClient {
    <#
    .SYNOPSIS
      Bring frpc to what the configuration says, without a new enrollment. A service that runs as configured is
      left alone. -Force starts all again; -RestartUnproven those whose connection cannot be read.
    #>
    param(
        [switch]$Force,
        [switch]$RestartUnproven
    )
    Assert-FrpEngineRecoveryReady
    Initialize-FrpDirectories
    if (-not (Test-Path -LiteralPath (Get-FrpTomlPath))) {
        throw 'ERROR: frpc.toml is missing; enroll this client first (install-client.ps1 -ZeroTouch ...)'
    }
    if (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) {
        throw 'ERROR: frpc.exe is missing; run update or reinstall'
    }
    $units = @(Get-FrpWantedUnits)
    $whole = Get-FrpUnitPid ''
    $stop = @()
    if (-not $units.Count) {
        $units = @([pscustomobject]@{ Key = ''; Name = ''; Text = $null })
    } elseif ($whole) {
        if (-not $Force -and (Test-FrpWholeProcessCurrent) -and -not ($RestartUnproven -and $null -eq (Get-FrpUnitEvidence ''))) {
            Set-FrpClientRuntimeIntent -Intent active
            Write-Host ("frpc already running (pid {0})" -f $whole)
            return $whole
        }
        $stop += ''
    }
    $start = @()
    $first = 0
    foreach ($unit in $units) {
        $live = Get-FrpUnitPid $unit.Key
        if ($live) {
            if (-not $Force -and ($null -eq $unit.Text -or (Test-FrpUnitText -Key $unit.Key -Text $unit.Text)) -and
                -not ($RestartUnproven -and $null -eq (Get-FrpUnitEvidence $unit.Key))) {
                if (-not $first) { $first = $live }
                continue
            }
            $stop += $unit.Key
        }
        $start += $unit
    }
    $wanted = @($units | ForEach-Object { $_.Key })
    $gone = @(Get-FrpKnownUnits | Where-Object { $wanted -notcontains $_ })
    $stop += @($gone | Where-Object { Get-FrpUnitPid $_ })
    if (-not $start.Count -and -not $stop.Count) {
        foreach ($key in $gone) { Remove-FrpUnitFiles -Key $key }
        Set-FrpClientRuntimeIntent -Intent active
        Write-Host ("frpc already running (pid {0})" -f $first)
        return $first
    }
    # A known launch denial must never turn a working runtime into downtime.
    Assert-FrpEngineExecutable
    Set-FrpClientRuntimeIntent -Intent active
    foreach ($key in $stop) { Use-FrpUnit $key { Stop-FrpRunningProcess } | Out-Null }
    foreach ($key in $gone) { Remove-FrpUnitFiles -Key $key }

    # A service that does not start keeps no other one from starting.
    $failures = @()
    $started = @()
    foreach ($unit in $start) {
        try {
            $new = Use-FrpUnit $unit.Key {
                if ($null -ne $unit.Text) { Write-FrpUnitToml -Text $unit.Text }
                Initialize-FrpRuntimeLog | Out-Null
                Start-FrpRunningProcess
            }
            $started += [pscustomobject]@{ Key = $unit.Key; Pid = [int]$new }
            if (-not $first) { $first = [int]$new }
        } catch { $failures += $_.Exception.Message }
    }
    if ($started.Count -and (Test-FrpIsWindowsHost)) {
        Start-Sleep -Milliseconds 400
        foreach ($item in $started) {
            if (Test-FrpProcessAlive -ProcessId $item.Pid -ValidateOwnership -ExpectedExe (Get-FrpFrpcPath)) {
                Write-Host ("frpc started (pid {0})" -f $item.Pid)
                continue
            }
            $failures += Use-FrpUnit $item.Key {
                Clear-FrpPidFile
                foreach ($line in (Get-FrpSanitizedLogTail -Lines 20)) { Write-Host ("  {0}" -f $line) }
                'ERROR: frpc exited immediately; check {0}' -f (Get-FrpLogPath)
            }
        }
    }
    if ($failures.Count) { throw ($failures -join ' ') }
    return $first
}

function Write-FrpUnitToml {
    param([Parameter(Mandatory = $true)][string]$Text)
    $path = Get-FrpRuntimeTomlPath
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $tmp = '{0}.{1}.tmp' -f $path, $PID
    [System.IO.File]::WriteAllText($tmp, $Text)
    Restrict-FrpFileAcl -Path $tmp
    Move-FrpFileIntoPlace -Source $tmp -Destination $path
    Restrict-FrpFileAcl -Path $path
}

function Start-FrpRunningProcess {
    <# One frpc for the present unit. Returns its pid. #>
    if (-not (Test-FrpIsWindowsHost)) {
        # Linux CI: spawn a disposable sleep process so stop won't kill the test host.
        if ($env:FRP_WINDOWS_ALLOW_FAKE_PROCESS -eq '1') {
            $sleepBin = $null
            foreach ($c in @('sleep', '/bin/sleep')) {
                if (Get-Command $c -ErrorAction SilentlyContinue) { $sleepBin = $c; break }
                if (Test-Path -LiteralPath $c) { $sleepBin = $c; break }
            }
            if (-not $sleepBin) { throw 'ERROR: sleep not available for fake process test' }
            $fake = Start-Process -FilePath $sleepBin -ArgumentList @('120') -PassThru -NoNewWindow
            Write-FrpPidFile -ProcessId $fake.Id -ExePath $sleepBin
            Write-Host ("frpc fake-started under test pid {0}" -f $fake.Id)
            return $fake.Id
        }
        throw 'ERROR: starting frpc.exe requires Windows (or set FRP_WINDOWS_ALLOW_FAKE_PROCESS=1 for tests)'
    }

    $frpc = Get-FrpFrpcPath
    $runtimeLogOffset = (Get-Item -LiteralPath (Get-FrpLogPath)).Length
    # Win32_Process.Create starts outside the OpenSSH/WinRM job object, so
    # frpc keeps running after the install/start session disconnects.
    # Start-Process from an SSH session is killed with that session.
    $cmd = '"{0}" -c "{1}"' -f $frpc, (Get-FrpRuntimeTomlPath)
    $created = Start-FrpDetachedProcess -CommandLine $cmd -WorkingDirectory ([System.IO.Path]::GetDirectoryName($frpc))
    if ($null -eq $created -or [int]$created.ReturnValue -ne 0 -or [int]$created.ProcessId -le 0) {
        throw ('ERROR: failed to start drlink-client (Win32_Process.Create rc={0})' -f $(if ($created) { $created.ReturnValue } else { 'null' }))
    }
    $procId = [int]$created.ProcessId
    Write-FrpPidFile -ProcessId $procId -ExePath $frpc
    Save-FrpV24RuntimeBoundary -ProcessId $procId -LogOffset $runtimeLogOffset
    return $procId
}

function Stop-FrpClient {
    $stopped = $false
    foreach ($key in @('') + @(Get-FrpKnownUnits)) {
        if (Use-FrpUnit $key { Stop-FrpRunningProcess }) { $stopped = $true }
    }
    if (-not $stopped) { Write-Host 'frpc is not running' }
    return $stopped
}

function Stop-FrpRunningProcess {
    $meta = Read-FrpPidMetadata
    if ($null -eq $meta) { Restore-FrpPidFile; $meta = Read-FrpPidMetadata }
    if ($null -eq $meta) { return $false }
    $pidVal = [int]$meta.pid
    $exe = $meta.exe
    if (-not (Test-FrpProcessAlive -ProcessId $pidVal)) {
        Clear-FrpPidFile
        return $false
    }
    if (-not (Test-FrpProcessOwned -ProcessId $pidVal -ExpectedExe $exe)) {
        Clear-FrpPidFile
        Write-Host 'frpc pid metadata mismatched; cleared without killing unrelated process'
        return $false
    }
    # Kill only the project-managed frpc matching recorded exe path/name.
    try {
        Stop-Process -Id $pidVal -Force -ErrorAction Stop
    } catch {
        throw ("ERROR: failed to stop drlink-client pid {0}" -f $pidVal)
    }
    # The port of the service is free, and the pid gone, only when the process has ended.
    for ($i = 0; $i -lt 50 -and (Test-FrpProcessAlive -ProcessId $pidVal); $i++) { Start-Sleep -Milliseconds 100 }
    Clear-FrpPidFile
    Write-Host ("frpc stopped (pid {0})" -f $pidVal)
    return $true
}

# -- the launcher that runs this very command -------------------------------
function Install-FrpProjectLauncherDeferred {
    <# cmd.exe goes on reading a running drlink.cmd, so it is replaced when this command has ended. Until the worker
       has seen the new file in its place, the replacement stays on record. #>
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Destination)
    Clear-FrpLauncherUpdate
    $staged = $Destination + '.pending-' + [guid]::NewGuid().ToString('N')
    $digest = Get-FrpSha256HexOfFile -Path $Source
    if ((Test-Path -LiteralPath $Destination) -and (Get-FrpSha256HexOfFile -Path $Destination) -ceq $digest) { return }
    Copy-Item -LiteralPath $Source -Destination $staged -Force
    try {
        $record = [ordered]@{ schema_version = 1; staged = $staged; destination = $Destination; sha256 = $digest }
        $path = Get-FrpLauncherUpdatePath
        [System.IO.File]::WriteAllText("$path.tmp", ($record | ConvertTo-Json -Compress))
        Restrict-FrpFileAcl -Path "$path.tmp"
        Move-FrpFileIntoPlace -Source "$path.tmp" -Destination $path
        $cmd = 'ping -n 4 127.0.0.1 >nul & move /y "{0}" "{1}" >nul' -f $staged, $Destination
        Start-FrpDeferredCommand -CommandLine $cmd
    } catch {
        Clear-FrpLauncherUpdate
        Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        throw 'ERROR: could not schedule the Windows launcher replacement after the current command exits.'
    }
}

function Get-FrpLauncherUpdate {
    $path = Get-FrpLauncherUpdatePath
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try { $record = Read-FrpUtf8File -Path $path | ConvertFrom-Json } catch { return [pscustomobject]@{ staged = ''; destination = ''; sha256 = '' } }
    # Nothing in this file may send the worker to another place.
    $launcher = Join-Path (Get-FrpToolsDir) 'drlink.cmd'
    if ([string]$record.destination -ine $launcher -or -not ([string]$record.staged).StartsWith($launcher + '.pending-', [StringComparison]::OrdinalIgnoreCase) -or
        [string]$record.sha256 -notmatch '^[0-9a-f]{64}$') { return [pscustomobject]@{ staged = ''; destination = ''; sha256 = '' } }
    return $record
}

function Clear-FrpLauncherUpdate {
    # Without its staged copy the scheduled replacement does nothing.
    $record = Get-FrpLauncherUpdate
    if ($null -eq $record) { return }
    if ($record.staged) { Remove-Item -LiteralPath $record.staged -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath (Get-FrpLauncherUpdatePath) -Force
}

function Complete-FrpLauncherUpdate {
    <# '' when the launcher is the one of this version. Otherwise why it is not yet; a later call tries again. #>
    $record = Get-FrpLauncherUpdate
    if ($null -eq $record) { return '' }
    if (-not $record.destination) { return 'the record of the launcher replacement is damaged; run the product update again' }
    try {
        if (-not (Test-Path -LiteralPath $record.destination) -or (Get-FrpSha256HexOfFile -Path $record.destination) -cne $record.sha256) {
            if (-not (Test-Path -LiteralPath $record.staged)) { return 'the new launcher is missing; run the product update again' }
            if ((Get-FrpSha256HexOfFile -Path $record.staged) -cne $record.sha256) { return 'the new launcher is damaged; run the product update again' }
            Move-FrpFileIntoPlace -Source $record.staged -Destination $record.destination
            if ((Get-FrpSha256HexOfFile -Path $record.destination) -cne $record.sha256) { return 'the launcher could not be verified after its replacement' }
        }
        Clear-FrpLauncherUpdate
        return ''
    } catch { return 'the launcher is still in use: ' + $_.Exception.Message }
}

function Set-FrpAutostartIntent {
    param([Parameter(Mandatory=$true)][ValidateSet('enabled','disabled')][string]$Intent)
    Initialize-FrpDirectories
    $path = Join-Path (Get-FrpStateDir) 'autostart-intent.json'
    $tmp = "$path.$PID.tmp"
    try {
        [System.IO.File]::WriteAllText($tmp, ((@{intent=$Intent} | ConvertTo-Json -Compress) + "`n"))
        Restrict-FrpFileAcl -Path $tmp
        Move-FrpFileIntoPlace -Source $tmp -Destination $path
        Restrict-FrpFileAcl -Path $path
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
}

function Get-FrpAutostartIntent {
    try {
        $path = Join-Path (Get-FrpStateDir) 'autostart-intent.json'
        if (Test-Path -LiteralPath $path) {
            $saved = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            if ($saved.intent -is [string] -and $saved.intent -cin @('enabled','disabled')) { return $saved.intent }
        }
    } catch { }
    return 'unknown'
}

function Set-FrpClientRuntimeIntent {
    param([Parameter(Mandatory=$true)][ValidateSet('active','paused')][string]$Intent)
    Initialize-FrpDirectories
    $path = Join-Path (Get-FrpStateDir) 'runtime-intent.json'
    $tmp = "$path.$PID.tmp"
    try {
        [System.IO.File]::WriteAllText($tmp, ((@{intent=$Intent} | ConvertTo-Json -Compress) + "`n"))
        Restrict-FrpFileAcl -Path $tmp
        Move-FrpFileIntoPlace -Source $tmp -Destination $path
        Restrict-FrpFileAcl -Path $path
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
}

function Get-FrpClientRuntimeIntent {
    # Absence on older installations is unknown. Read only; do not clear
    # PID files, inspect unrelated processes, or mutate operator intent.
    try {
        $intentPath = Join-Path (Get-FrpStateDir) 'runtime-intent.json'
        if (Test-Path -LiteralPath $intentPath) {
            $item=Get-Item -LiteralPath $intentPath -ErrorAction Stop
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                return 'unknown'
            }
            $saved = Get-Content -LiteralPath $intentPath -Raw | ConvertFrom-Json
            if ($saved.intent -is [string] -and $saved.intent -cin @('active','paused')) { return $saved.intent }
        }
    } catch { }
    return 'unknown'
}

function Get-FrpClientStatus {
    $whole = Get-FrpUnitPid ''
    $units = @(try { Get-FrpWantedUnits } catch { @() })
    $live = @(@($units | ForEach-Object { $_.Key }) + @(Get-FrpKnownUnits) | Select-Object -Unique | ForEach-Object {
        $one = Get-FrpUnitPid $_
        if ($one) { [pscustomobject]@{ Key = $_; Pid = $one } }
    })
    $running = [bool]($whole -or $live.Count)
    $pidVal = $(if ($whole) { $whole } elseif ($live.Count) { $live[0].Pid } else { $null })
    # Services whose own process ended while others go on.
    $liveKeys = @($live | ForEach-Object { $_.Key })
    $missing = $(if ($whole) { 0 } else { @($units | Where-Object { $liveKeys -notcontains $_.Key }).Count })
    $enrolled = Test-FrpIsEnrolled
    $state = $null
    if (Test-Path -LiteralPath (Get-FrpStatePath)) {
        try { $state = Read-FrpClientState } catch { }
    }
    $intent = Get-FrpClientRuntimeIntent
    $noRelay = $false
    if ($enrolled -and $state -and (Test-FrpObjectHasProperty -Object $state -Name 'services') -and $null -ne $state.services) {
        try { $noRelay = (Get-FrpEnabledServiceCount -Services $state.services) -eq 0 } catch { }
    }
    $runtimeState = if ($running -and $missing) { 'Active, but {0} of {1} services do not run' -f $missing, $units.Count }
        elseif ($running) { 'Active' }
        elseif (-not $enrolled) { 'Not enrolled' }
        elseif ($intent -eq 'paused') { 'Paused (intentional)' }
        elseif ($noRelay) { 'Inactive (no enabled relay services)' }
        elseif ($intent -eq 'active') { 'Stopped (unexpected)' }
        else { 'Stopped (intent unknown)' }
    $runtimeLevel = if ($running -and $missing) { 'Warning' }
        elseif ($running) { 'Healthy' }
        elseif (-not $enrolled) { 'Unknown' }
        elseif ($intent -eq 'paused') { 'Paused' }
        elseif ($noRelay) { 'Healthy' }
        elseif ($intent -eq 'active') { 'Critical' }
        else { 'Warning' }
    # A registered task can be disabled, and the worker behind the lifecycle task can have ended.
    $autostart = (Get-FrpAutostartIntent) -ne 'disabled' -and (Test-FrpAutostartTaskExists) -and (Get-FrpTaskState -TaskName (Get-FrpAutostartTaskName)) -ne 1
    $lifecycleName = Get-FrpLifecycleTaskName
    $lifecycleState = Get-FrpTaskState -TaskName $lifecycleName
    $lifecycle = (Test-FrpAutostartTaskExists -TaskName $lifecycleName) -and $lifecycleState -ne 1
    return [pscustomobject]@{
        Running   = $running
        MissingUnits = $missing
        RuntimeIntent = $intent
        RuntimeState = $runtimeState
        RuntimeLevel = $runtimeLevel
        RelayRequired = (-not $noRelay)
        Hostname = $(if ($state) { $state.hostname } else { $null })
        MachineId = $(if ($state) { $state.machine_id } else { $null })
        AutostartEnabled = $autostart
        LifecycleEnabled = $lifecycle
        LifecycleStopped = ($lifecycle -and $lifecycleState -eq 3)
        Pid       = $pidVal
        Enrolled  = $enrolled
        StatePath = (Get-FrpStatePath)
        TomlPath  = (Get-FrpTomlPath)
        FrpcPath  = (Get-FrpFrpcPath)
        Server    = $(if ($state) { $state.frp_server } else { $null })
        Transport = $(if ($state) { $state.frp_transport } else { $null })
    }
}

function Write-FrpSupervisionEvent {
    <#
    .SYNOPSIS
      Append one line to the Agent supervision log (bounded; never throws).
    #>
    param([Parameter(Mandatory = $true)][string]$Event)
    try {
        $path = Join-Path (Get-FrpLogsDir) 'agent-supervision.log'
        if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path).Length -gt 262144)) {
            $tail = @(Get-Content -LiteralPath $path -Tail 200)
            Set-Content -LiteralPath $path -Value $tail
        }
        Add-Content -LiteralPath $path -Value ('{0} {1}' -f [DateTimeOffset]::UtcNow.ToString('o'), $Event)
    } catch { }
}

function Invoke-FrpAgentSupervisionStep {
    <#
    .SYNOPSIS
      Restart frpc when it stopped unexpectedly. Returns a status class:
      SUPERVISION_RUNNING | SUPERVISION_IDLE | SUPERVISION_NOT_ENROLLED |
      SUPERVISION_LOCK_BUSY | SUPERVISION_RESTARTED | SUPERVISION_RESTART_FAILED.
    .DESCRIPTION
      Only an explicit active runtime intent with a required relay is restarted. An intentional
      pause, an unknown intent (never invented), no enabled relay service, or a host that is not
      enrolled is left alone. The decision is re-checked under the client lock so an update or
      stop that holds the lock is never raced.
    #>
    try {
        $meta = Read-FrpPidMetadata
        if ($null -ne $meta -and (Test-FrpProcessAlive -ProcessId ([int]$meta.pid) -ValidateOwnership -ExpectedExe $meta.exe)) {
            return 'SUPERVISION_RUNNING'
        }
        $st = Get-FrpClientStatus
        if (-not $st.Enrolled) { return 'SUPERVISION_NOT_ENROLLED' }
        if ($st.Running -and -not $st.MissingUnits) { return 'SUPERVISION_RUNNING' }
        if ((Get-FrpAutostartIntent) -eq 'disabled' -or $st.RuntimeIntent -ne 'active' -or -not $st.RelayRequired) { return 'SUPERVISION_IDLE' }
        $result = Invoke-FrpWithClientLock {
            $again = Get-FrpClientStatus
            if ($again.Running -and -not $again.MissingUnits) { return 'SUPERVISION_RUNNING' }
            if ((Get-FrpAutostartIntent) -eq 'disabled' -or $again.RuntimeIntent -ne 'active' -or -not $again.RelayRequired) { return 'SUPERVISION_IDLE' }
            Start-FrpClient | Out-Null
            return 'SUPERVISION_RESTARTED'
        }
        if ($result -is [string]) {
            if ($result -eq 'SUPERVISION_RESTARTED') { Write-FrpSupervisionEvent 'agent stopped unexpectedly; frpc restarted' }
            return $result
        }
        return 'SUPERVISION_LOCK_BUSY'
    } catch {
        $msg = [string]$_.Exception.Message
        if ($msg.Length -gt 160) { $msg = $msg.Substring(0, 160) }
        Write-FrpSupervisionEvent ('restart failed: ' + ($msg -replace '[\r\n]+', ' '))
        return 'SUPERVISION_RESTART_FAILED'
    }
}
