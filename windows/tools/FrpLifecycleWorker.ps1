#Requires -Version 5.1
# Internal Agent lifecycle heartbeat/synchronization worker.
$ErrorActionPreference = 'Stop'
$toolDir = $PSScriptRoot
$libDir = Join-Path (Split-Path -Parent $toolDir) 'lib'
$modules = foreach ($mod in @(
    'FrpPaths.ps1', 'FrpLock.ps1', 'FrpCrypto.ps1', 'FrpTls.ps1',
    'FrpState.ps1', 'FrpConfig.ps1', 'FrpProcess.ps1',
    'FrpShim.ps1', 'FrpAutostart.ps1', 'FrpCustomerProxy.ps1', 'FrpWeb.ps1', 'FrpBootstrap.ps1', 'FrpV24.ps1', 'FrpAiExecutor.ps1'
)) {
    $path = Join-Path $libDir $mod
    if (-not (Test-Path -LiteralPath $path)) { throw "ERROR: missing module $path" }
    $path
}
foreach ($path in $modules) { . $path }
# A command of the user comes first; the worker tries again in its next round.
$script:FrpClientLockWaitSeconds = 0

# AI commands run in lanes of their own. Supervision and lifecycle share this loop with
# independent clocks.
$idle = 30
$retry = 5
$lifecycleBackoff = $retry
$nextLifecycle = [DateTimeOffset]::MinValue
$nextReceipt = [DateTimeOffset]::MinValue
$lastLifecycle = 'NOT_TESTED'
$lastAi = 'NOT_TESTED'
$lastLauncher = ''
$aiLanes = New-FrpAiLanes -Modules $modules
# Agent process supervision: independent clock so a slow management sync cannot
# delay restarting an unexpectedly stopped frpc. Failed restarts back off to 120s.
$superviseInterval = 15
$superviseBackoff = $superviseInterval
$nextSupervise = [DateTimeOffset]::MinValue
while ($true) {
    $now = [DateTimeOffset]::UtcNow
    if ($now -ge $nextSupervise) {
        $sup = Invoke-FrpAgentSupervisionStep
        $null = Invoke-FrpWebSupervisionStep
        $now = [DateTimeOffset]::UtcNow
        if ($sup -in @('SUPERVISION_RESTARTED','SUPERVISION_RESTART_FAILED')) {
            $nextSupervise = $now.AddSeconds($superviseBackoff)
            $superviseBackoff = [Math]::Min(120, $superviseBackoff * 2)
        } else {
            $superviseBackoff = $superviseInterval
            $nextSupervise = $now.AddSeconds($superviseInterval)
        }
    }
    $ai = Update-FrpAiLanes -Set $aiLanes
    $changed = $ai -ne $lastAi
    $lastAi = $ai
    if ($now -ge $nextLifecycle) {
        $cycle = Invoke-FrpLifecycleWorkerCycle -LifecycleDue
        $now = [DateTimeOffset]::UtcNow
        $changed = $changed -or ($lastLifecycle -ne $cycle.Lifecycle)
        $lastLifecycle = $cycle.Lifecycle
        if ($lastLifecycle -eq 'SYNC_OK') {
            $lifecycleBackoff = $retry
            $nextLifecycle = $now.AddSeconds($idle)
        } else {
            $nextLifecycle = $now.AddSeconds($lifecycleBackoff)
            $lifecycleBackoff = [Math]::Min(60, $lifecycleBackoff * 2)
        }
    }
    if ($now -ge $nextReceipt -and (Test-Path -LiteralPath (Get-FrpLauncherUpdatePath))) {
        # A product update that ran through drlink.cmd could not replace that file itself.
        $left = Invoke-FrpWithClientLock { Complete-FrpLauncherUpdate }
        if ($left -is [string] -and $left -and $left -ne $lastLauncher) { Write-FrpSupervisionEvent ('launcher: ' + $left) }
        $lastLauncher = $left
    }
    if ($changed -or $now -ge $nextReceipt) {
        Write-FrpWorkerStatus -Lifecycle $lastLifecycle -Ai $lastAi
        $nextReceipt = $now.AddSeconds($idle)
    }
    Start-Sleep -Milliseconds 250
}
