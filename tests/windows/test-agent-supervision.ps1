# test-agent-supervision.ps1 - the lifecycle worker restarts frpc only after an unexpected stop.
# A killed frpc (intent active) must come back; an intentional pause, an unknown intent, no
# enabled relay service, or a host that is not enrolled must never be restarted.
. (Join-Path $PSScriptRoot '_import.ps1')

$script:Status = $null
$script:Starts = 0
$script:StartFails = $false
function Read-FrpPidMetadata { return $null }
function Get-FrpClientStatus { return $script:Status }
function Start-FrpClient {
    $script:Starts++
    if ($script:StartFails) { throw 'ERROR: simulated engine start failure' }
    return 4242
}
function New-Status {
    param([bool]$Enrolled = $true, [bool]$Running = $false, [string]$Intent = 'active', [bool]$Relay = $true)
    return [pscustomobject]@{ Enrolled = $Enrolled; Running = $Running; RuntimeIntent = $Intent; RelayRequired = $Relay }
}
try {
    $script:Status = New-Status -Enrolled $false
    Assert-FrpEqual 'SUPERVISION_NOT_ENROLLED' (Invoke-FrpAgentSupervisionStep) 'not enrolled is left alone'

    $script:Status = New-Status -Running $true
    Assert-FrpEqual 'SUPERVISION_RUNNING' (Invoke-FrpAgentSupervisionStep) 'running agent is left alone'

    foreach ($intent in @('paused', 'unknown')) {
        $script:Status = New-Status -Intent $intent
        Assert-FrpEqual 'SUPERVISION_IDLE' (Invoke-FrpAgentSupervisionStep) ("intent '$intent' is never restarted")
    }
    $script:Status = New-Status -Relay $false
    Assert-FrpEqual 'SUPERVISION_IDLE' (Invoke-FrpAgentSupervisionStep) 'no enabled relay service is left alone'
    $script:Status = New-Status
    Set-FrpAutostartIntent -Intent disabled
    Assert-FrpEqual 'SUPERVISION_IDLE' (Invoke-FrpAgentSupervisionStep) 'disabled system autostart prevents boot worker from restarting frpc'
    Assert-FrpEqual 0 $script:Starts 'disabled system autostart keeps the runtime stopped'
    Set-FrpAutostartIntent -Intent enabled
    Assert-FrpEqual 0 $script:Starts 'no restart for paused/unknown/no-relay/not-enrolled/running'

    $script:Status = New-Status
    Assert-FrpEqual 'SUPERVISION_RESTARTED' (Invoke-FrpAgentSupervisionStep) 'unexpected stop with active intent restarts frpc'
    Assert-FrpEqual 1 $script:Starts 'exactly one restart'
    $log = Join-Path (Get-FrpLogsDir) 'agent-supervision.log'
    Assert-FrpTrue ((Get-Content -LiteralPath $log -Raw) -match 'frpc restarted') 'restart recorded in supervision log'

    $script:StartFails = $true
    Assert-FrpEqual 'SUPERVISION_RESTART_FAILED' (Invoke-FrpAgentSupervisionStep) 'start failure is reported, not thrown'
    Assert-FrpTrue ((Get-Content -LiteralPath $log -Raw) -match 'restart failed') 'failure recorded in supervision log'
    $script:StartFails = $false

    # Static guard: the worker loop runs the step on its own clock with a bounded backoff.
    $worker = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'windows/tools/FrpLifecycleWorker.ps1') -Raw
    $runtime = Get-Content -LiteralPath (Join-Path $script:WindowsLib 'FrpV24.ps1') -Raw
    Assert-FrpTrue ($worker -match 'Invoke-FrpAgentSupervisionStep') 'worker calls the supervision step'
    Assert-FrpTrue ($worker -match 'nextSupervise') 'worker keeps an independent supervision clock'
    Assert-FrpTrue ($worker -match '\[Math\]::Min\(120, \$superviseBackoff \* 2\)') 'failed restarts back off to 120s'
    Assert-FrpTrue ($runtime -match "Get-FrpAutostartIntent\) -ne 'disabled'") 'runtime sync preserves an explicit autostart disable'
    Write-FrpTestPass 'agent-supervision'
} finally { Remove-FrpWindowsTestRoot }
