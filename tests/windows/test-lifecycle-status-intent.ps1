. (Join-Path $PSScriptRoot '_import.ps1')
# Isolate process/task observations; persist actual intent in the test root.
function Test-FrpIsEnrolled { return $true }
function Test-FrpAutostartTaskExists { param([string]$TaskName) return $script:TasksEnabled }
function Get-FrpTaskState { param([string]$TaskName) return $script:TaskState }
$script:TasksEnabled = $false
$script:TaskState = 0
try {
    $status = Get-FrpClientStatus
    Assert-FrpEqual 'unknown' $status.RuntimeIntent 'legacy absence does not invent pause intent'
    Assert-FrpEqual 'Stopped (intent unknown)' $status.RuntimeState 'legacy stopped state is explicit'
    Set-FrpClientRuntimeIntent -Intent paused
    $status = Get-FrpClientStatus
    Assert-FrpEqual 'Paused (intentional)' $status.RuntimeState 'deliberate pause differs from crash'
    Assert-FrpEqual $false $status.AutostartEnabled 'disabled autostart visible'
    $script:TasksEnabled = $true
    Set-FrpClientRuntimeIntent -Intent active
    $status = Get-FrpClientStatus
    Assert-FrpEqual 'Stopped (unexpected)' $status.RuntimeState 'active intent with missing process is unexpected'
    Assert-FrpEqual $true $status.AutostartEnabled 'enabled autostart visible'
    Assert-FrpEqual $false $status.LifecycleStopped 'an unknown task state invents nothing'

    # Registered is not the same as enabled or running.
    $script:TaskState = 1
    $status = Get-FrpClientStatus
    Assert-FrpEqual $false $status.AutostartEnabled 'a disabled boot task is not enabled'
    Assert-FrpEqual $false $status.LifecycleEnabled 'a disabled lifecycle task is not enabled'
    $script:TaskState = 3
    $status = Get-FrpClientStatus
    Assert-FrpEqual $true $status.AutostartEnabled 'a boot task waits for the next boot'
    Assert-FrpEqual $true $status.LifecycleStopped 'a lifecycle task that does not run is stopped'
    $script:TaskState = 4
    Assert-FrpEqual $false (Get-FrpClientStatus).LifecycleStopped 'a running lifecycle task'

    # What schtasks answers for the boot task, without a Task Scheduler.
    $actualHost = ${function:Test-FrpIsWindowsHost}
    $enabledXml = New-FrpAutostartTaskXml -Command (Get-FrpAutostartRunCommand)
    $script:TaskXml = $enabledXml
    function Invoke-FrpSchtasks { param([string]$ArgString) return @{ ExitCode = 0; Detail = ''; Output = $script:TaskXml } }
    function Test-FrpIsWindowsHost { return $true }
    try {
        Assert-FrpTrue (Test-FrpAutostartHealthy) 'an enabled boot task is healthy'
        $script:TaskXml = $enabledXml.Replace('<Enabled>true</Enabled>', '<Enabled>false</Enabled>')
        Assert-FrpTrue ($script:TaskXml -ne $enabledXml) 'the fixture is disabled'
        Assert-FrpTrue (-not (Test-FrpAutostartHealthy)) 'a disabled boot task needs repair'
        Assert-FrpTrue (Test-FrpAutostartTaskProductOwned -TaskName 'legacy') 'a disabled task is still the product''s own'
    } finally { ${function:Test-FrpIsWindowsHost} = $actualHost }

    Set-Content -LiteralPath (Join-Path (Get-FrpStateDir) 'runtime-intent.json') -Value 'invalid-json'
    Assert-FrpEqual 'unknown' (Get-FrpClientStatus).RuntimeIntent 'corrupt marker never invents intent'
    Write-FrpTestPass 'lifecycle-status-intent'
} finally { Remove-FrpWindowsTestRoot }
