# A live FRP process is not proof of successful management synchronization.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    foreach ($path in @((Get-FrpTomlPath),(Get-FrpStatePath),(Get-FrpAllocatorCaPath),(Get-FrpIdentityPubPath),(Get-FrpFrpcPath),(Get-FrpLogPath))) {
        Set-Content -LiteralPath $path -Value 'disposable fixture'
    }
    $source = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1') -Raw
    $function = [regex]::Match($source,'(?ms)^function Get-FrpClientDoctorReport \{.*?^\}')
    Assert-FrpTrue $function.Success 'diagnostics report function'
    Invoke-Expression $function.Value
    function Test-FrpIsEnrolled { return $true }
    function Get-FrpClientStatus { return @{Enrolled=$true;RelayRequired=$true;RuntimeIntent='active';RuntimeLevel='Healthy';RuntimeState='Active';Running=$true;Pid=42;AutostartEnabled=$true;LifecycleEnabled=$true} }
    function Get-FrpCommandShimStatus { return @{ResolvesToProduct=$true;Resolved='fixture'} }
    function Get-FrpAiExecutorStatusText { return 'Locally opted in' }
    function Test-FrpAiProfileAcl { return $true }
    $actualWindows = Test-FrpIsWindowsHost
    if (-not $actualWindows) {
        function Restrict-FrpFileAcl { param([string]$Path) Set-FrpPosixMode -Path $Path -Mode '600' }
    }
    function Test-FrpIsWindowsHost { return $true }
    function Test-FrpExecutionTreeAcl { return $true }
    $script:blocked = $false
    function Assert-FrpEngineExecutable {
        if ($script:blocked) { throw 'ERROR: FRP_EXECUTION_BLOCKED: fixture denial' }
    }
    function Get-MpThreatDetection {
        return @(
            @{ThreatID=335323;Resources=@("file:_$(Get-FrpFrpcPath)")},
            @{ThreatID=999;Resources=@('file:_C:\unrelated.exe')})
    }
    function Get-MpThreat {
        return @(
            @{ThreatID=335323;ThreatName='PUA:Win32/FRProxy';IsActive=$true},
            @{ThreatID=999;ThreatName='PUA:Win32/Unrelated';IsActive=$true})
    }
    Write-FrpWorkerStatus -Lifecycle 'SYNC_FAILED' -Ai 'CLAIM_OK'
    $report = Get-FrpClientDoctorReport
    Assert-FrpEqual 1 $report.ExitCode 'fresh sync failure must not pass doctor'
    Assert-FrpTrue ($report.Text -match 'Management sync\s+:\s+FAIL') 'management failure distinct from process'
    Assert-FrpTrue ($report.Text -match 'Agent runtime\s+:\s+Healthy') 'existing runtime observation retained'
    Write-FrpWorkerStatus -Lifecycle 'SYNC_OK' -Ai 'CLAIM_OK'
    $script:blocked=$true
    $report = Get-FrpClientDoctorReport
    Assert-FrpEqual 1 $report.ExitCode 'blocked executable must not pass doctor'
    Assert-FrpTrue ($report.Text -match 'FRP_EXECUTION_BLOCKED') 'typed execution denial'
    Assert-FrpTrue ($report.Text -match 'PUA:Win32/FRProxy') 'exact active Defender file evidence'
    Assert-FrpTrue ($report.Text -notmatch 'Unrelated') 'no unrelated Defender detection disclosure'
    $script:blocked=$false
    $report = Get-FrpClientDoctorReport
    Assert-FrpEqual 0 $report.ExitCode 'healthy local checks and fresh sync receipt'
    Write-FrpTestPass 'test-doctor-readiness'
} finally { Remove-FrpWindowsTestRoot }
