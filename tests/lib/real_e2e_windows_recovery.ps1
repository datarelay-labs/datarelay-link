# Real E2E Windows recovery helper, run as: powershell -File <this> -Action <name>
# No credentials are read or printed; only process ids, task states and the boot time.
param([string]$Action)
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'
$AgentExe = 'C:\ProgramData\drlink\bin\frpc.exe'
$Drlink = 'C:\ProgramData\drlink\tools\drlink.cmd'

function Get-Agent {
    Get-CimInstance Win32_Process -Filter "Name='frpc.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath -eq $AgentExe } | Select-Object -First 1
}

function Wait-NewAgent([int]$OldPid, [int]$Seconds) {
    for ($i = 0; $i -lt $Seconds; $i++) {
        Start-Sleep -Seconds 1
        $n = Get-Agent
        if ($n -and [int]$n.ProcessId -ne $OldPid) { return $n }
    }
    return $null
}

switch ($Action) {
    'state' {
        $a = Get-Agent
        if (-not $a) { 'AGENT_DOWN'; exit 1 }
        "AGENT_PID=$($a.ProcessId)"
        $count = @(Get-CimInstance Win32_Process -Filter "Name='frpc.exe'" | Where-Object { $_.ExecutablePath -eq $AgentExe }).Count
        "AGENT_COUNT=$count"
        if ($count -ne 1) { 'AGENT_COUNT_NOT_ONE'; exit 1 }
        $s = (& $Drlink show status 2>&1 | Out-String)
        if ($s -notmatch 'running=True') { 'STATUS_NOT_RUNNING'; exit 1 }
        'STATUS_RUNNING'
        foreach ($t in 'DataRelayLinkClient', 'DataRelayLinkLifecycle') {
            $task = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
            if (-not $task) { "TASK_MISSING=$t"; exit 1 }
            "TASK_$t=$($task.State)"
        }
        $lc = Get-ScheduledTask -TaskName 'DataRelayLinkLifecycle'
        if ($lc.State -ne 'Running') { 'LIFECYCLE_NOT_RUNNING'; exit 1 }
        'WINDOWS_AGENT_STATE_OK'
    }
    'kill-agent' {
        # Observation only: the product has no process supervisor on Windows, so a killed
        # frpc.exe is expected to stay down until the autostart task runs again.
        $a = Get-Agent
        if (-not $a) { 'AGENT_DOWN'; exit 1 }
        $old = [int]$a.ProcessId
        "OLD_PID=$old"
        Stop-Process -Id $old -Force
        $n = Wait-NewAgent $old 60
        if ($n) { "NEW_PID=$($n.ProcessId)"; 'AGENT_RESPAWNED_BY_SUPERVISOR'; exit 0 }
        'NO_AUTORESPAWN_WITHIN_60S'
        exit 0
    }
    'restart-task' {
        $a = Get-Agent
        $old = 0
        if ($a) { $old = [int]$a.ProcessId; Stop-Process -Id $old -Force }
        "OLD_PID=$old"
        Stop-ScheduledTask -TaskName 'DataRelayLinkClient' -ErrorAction SilentlyContinue
        Start-ScheduledTask -TaskName 'DataRelayLinkClient'
        $n = Wait-NewAgent $old 120
        if (-not $n) { 'TIMEOUT_NO_RESTART'; exit 3 }
        "NEW_PID=$($n.ProcessId)"
        'AGENT_RESTARTED_BY_AUTOSTART_TASK'
    }
    'boot-id' {
        'BOOT_ID=' + (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')
    }
    'reboot' {
        & shutdown.exe /r /t 5 /c 'drlink real e2e recovery'
        if ($LASTEXITCODE -ne 0) { "SHUTDOWN_RC=$LASTEXITCODE"; exit 1 }
        'REBOOT_SCHEDULED'
    }
    default { "UNKNOWN_ACTION=$Action"; exit 2 }
}
