# A long AI command holds up neither a second request nor the worker itself.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
$set = $null
try {
    # The lanes load these files: the real module, then a Server with one long and one short job.
    $fixture = Join-Path (Get-FrpWindowsRoot) 'lane-fixture.ps1'
    $global:FrpLaneFixture = [hashtable]::Synchronized(@{ Claims = 0; Asking = 0; MostAsking = 0; Done = @(); Fail = $false })
    [AppDomain]::CurrentDomain.SetData('frp-lane-fixture', $global:FrpLaneFixture)
    Set-Content -LiteralPath $fixture -Value @'
$script:Fixture = [AppDomain]::CurrentDomain.GetData('frp-lane-fixture')
function Test-FrpIsEnrolled { return $true }
function Get-FrpAiExecutorProfile { return [pscustomobject]@{Patterns=@();AllowCommandExec=$true} }
function Invoke-FrpV24MgmtRequest {
    param($Method, $Path, $Body, $TimeoutSec)
    if ($Path -match 'complete') { $script:Fixture.Done += @([string]$Body.id); return @{ok=$true} }
    if ($script:Fixture.Fail) { $script:Fixture.Fail = $false; [Environment]::SetEnvironmentVariable('X_LANE','1'); exit 3 }
    $script:Fixture.Asking++
    $script:Fixture.MostAsking = [Math]::Max($script:Fixture.MostAsking, $script:Fixture.Asking)
    $script:Fixture.Claims++
    $number = $script:Fixture.Claims
    Start-Sleep -Milliseconds 100
    $script:Fixture.Asking--
    if ($number -gt 2) { return @{jobs=@()} }
    return @{jobs=@(@{id=('job_{0}' -f $number);claim_token='atk_x';attempt_id='att_0';capability='exec'})}
}
function Invoke-FrpNativeAiJob {
    param($Job, $Profile)
    if ([string]$Job.id -eq 'job_1') { Start-Sleep -Milliseconds 6000 }
    return @{result='ALLOW'}
}
'@
    $set = New-FrpAiLanes -Modules @(@($script:FrpTestModules) + @((Join-Path $script:WindowsLib 'FrpAiExecutor.ps1'), $fixture) | Where-Object { $_ })
    $timer = [Diagnostics.Stopwatch]::StartNew()
    Assert-FrpEqual 'NOT_TESTED' (Update-FrpAiLanes -Set $set) 'the worker goes on at once'
    Assert-FrpTrue ($timer.ElapsedMilliseconds -lt 3000) 'starting the lanes does not wait for a command'
    while ($global:FrpLaneFixture.Done.Count -lt 1 -and $timer.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 50 }
    Assert-FrpEqual 'job_2' ([string]$global:FrpLaneFixture.Done[0]) 'the short request finishes while the long command runs'
    while ($global:FrpLaneFixture.Done.Count -lt 2 -and $timer.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 50 }
    Assert-FrpEqual 'job_1' ([string]$global:FrpLaneFixture.Done[1]) 'the long command completes'
    Assert-FrpEqual 1 $global:FrpLaneFixture.MostAsking 'a Managed Host asks the Server with one request at a time'
    Assert-FrpEqual 'CLAIM_OK' (Update-FrpAiLanes -Set $set) 'the last result is reported'

    # A lane that ended is started again and gives the turn back.
    $global:FrpLaneFixture.Fail = $true
    $timer.Restart()
    while (-not @($set.Lanes.Values | Where-Object { $_.Handle.IsCompleted }).Count -and $timer.Elapsed.TotalSeconds -lt 30) { Start-Sleep -Milliseconds 50 }
    Assert-FrpEqual 'WORKER_FAILED' (Update-FrpAiLanes -Set $set) 'the end of a lane is reported'
    $before = $global:FrpLaneFixture.Claims
    $timer.Restart()
    while ($global:FrpLaneFixture.Claims -lt $before + 2 -and $timer.Elapsed.TotalSeconds -lt 30) { Start-Sleep -Milliseconds 50 }
    Assert-FrpTrue ($global:FrpLaneFixture.Claims -ge $before + 2) 'the lanes go on asking'
    Write-FrpTestPass 'test-ai-lanes'
} finally {
    if ($null -ne $set) { Stop-FrpAiLanes -Set $set }
    Remove-FrpWindowsTestRoot
}
