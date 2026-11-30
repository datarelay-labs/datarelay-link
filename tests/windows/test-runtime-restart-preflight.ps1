# A Windows security/OS launch denial must not destroy the existing runtime.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    Set-Content -LiteralPath (Get-FrpTomlPath) -Value 'test config'
    Set-Content -LiteralPath (Get-FrpFrpcPath) -Value 'test executable placeholder'
    $script:stops = 0
    $script:launches = 0
    $script:probes = 0
    $script:mutations = 0
    function Initialize-FrpDirectories {}
    function Initialize-FrpRuntimeLog {}
    function Clear-FrpStalePid {}
    function Set-FrpClientRuntimeIntent { param($Intent) $script:mutations++ }
    function Read-FrpPidMetadata { return @{pid=1234;exe=(Get-FrpFrpcPath)} }
    function Test-FrpProcessAlive { param($ProcessId,[switch]$ValidateOwnership,$ExpectedExe) return $true }
    $script:actualWindows = Test-FrpIsWindowsHost
    function Test-FrpIsWindowsHost { return $true }
    # Mock only the OS ACL adapter in this disposable cross-platform fixture.
    # The real ACL implementation has its own native regression tests.
    if (-not $script:actualWindows) {
        function Restrict-FrpFileAcl { param([string]$Path) Set-FrpPosixMode -Path $Path -Mode '600' }
    }
    function Stop-FrpClient { $script:stops++; throw 'unexpected stop of working runtime' }
    function Start-FrpDetachedProcess { $script:launches++; throw 'unexpected launch' }
    function Invoke-FrpEngineVersionProbe {
        param($Path)
        $script:probes++
        throw [System.ComponentModel.Win32Exception]::new(5)
    }

    Set-Content -LiteralPath (Get-FrpEngineUpdateJournalPath) -Value '{"phase":"APPLYING"}'
    $failure = ''
    try { Start-FrpClient -Force | Out-Null } catch { $failure = $_.Exception.Message }
    Assert-FrpTrue ($failure -match 'RECOVERY_REQUIRED') 'unresolved engine journal blocks restart'
    Assert-FrpEqual 0 $script:probes 'unresolved journal blocks launch probe'
    Assert-FrpEqual 0 $script:stops 'unresolved journal leaves existing process'
    Remove-Item -LiteralPath (Get-FrpEngineUpdateJournalPath) -Force
    $existing = Start-FrpClient
    Assert-FrpEqual 1234 $existing 'idempotent start preserves live PID'
    Assert-FrpEqual 0 $script:probes 'no unnecessary probe on no-op'
    $script:mutations = 0
    $failure = ''
    try { Start-FrpClient -Force | Out-Null } catch { $failure = $_.Exception.Message }
    Assert-FrpTrue ($failure -match 'FRP_EXECUTION_BLOCKED') 'clear OS launch denial'
    Assert-FrpEqual 1 $script:probes 'execute probe before restart'
    Assert-FrpEqual 0 $script:stops 'denied executable must not stop live runtime'
    Assert-FrpEqual 0 $script:launches 'no replacement launch after probe denial'
    Assert-FrpEqual 0 $script:mutations 'runtime intent unchanged on preflight failure'

    # A synchronization/reconcile of the same effective relay configuration
    # must not stop the running engine before the common execution preflight.
    $services = [ordered]@{rdp = @{id='rdp';name='RDP';preset='rdp';local_ip='127.0.0.1';local_port=3389;remote_port=6004;enabled=$true}}
    New-FrpClientToml -ServerAddr 'relay.example.test' -ServerPort 7000 -Token 'fixture' -HostId 'fixture' -Services $services | Out-Null
    $beforeHash = (Get-FileHash -LiteralPath (Get-FrpTomlPath)).Hash
    function Read-FrpClientState { return @{frp_server='relay.example.test';frp_server_port=7000;host_id='fixture';frp_transport='tcp';services=$services} }
    function Test-FrpLifecycleTaskHealthy { return $true }
    function Install-FrpAutostartTask {}
    function Set-FrpInstallStatus { param($Status) }
    function Get-FrpClientStatus { return @{Running=$true;Pid=1234} }
    $failure = ''
    try { Update-FrpV24Runtime } catch { $failure = $_.Exception.Message }
    Assert-FrpTrue ($failure -match 'FRP_EXECUTION_BLOCKED') 'unchanged reconcile reaches common execution preflight'
    Assert-FrpEqual 2 $script:probes 'reconcile probes before stopping'
    Assert-FrpEqual 0 $script:stops 'unchanged reconcile preserves runtime'
    Assert-FrpEqual $beforeHash (Get-FileHash -LiteralPath (Get-FrpTomlPath)).Hash 'unchanged config preserved'
    Assert-FrpEqual 0 @(Get-ChildItem -LiteralPath (Get-FrpConfigDir) -Filter '*.candidate.*').Count 'no staged config residue'

    function Test-FrpIsEnrolled { return $true }
    function Get-FrpV24RemoteRecord { return @{id='rdp';destination='this-host';service_object='enrolled-tcp-3389';enabled=$true;remote_port=6004} }
    function Get-FrpV24Catalog { return @{serviceObjects=@(@{name='rdp';type='tcp';port=3389});networkObjects=@();managedHosts=@()} }
    function Get-FrpClientStatus { return @{Running=$true;Pid=1234} }
    function ConvertTo-FrpV24RemoteMap { return [ordered]@{} }
    function Assert-FrpV24UniqueBinding {}
    function Invoke-FrpV24MgmtRequest { $script:mutations++; throw 'unexpected Server mutation' }
    function Update-FrpV24Runtime { throw 'unexpected runtime apply' }
    $failure = ''
    try { Invoke-FrpV24SetRemoteService -Name rdp -Destination this-host -Service rdp -Enabled $true | Out-Null } catch { $failure = $_.Exception.Message }
    Assert-FrpTrue ($failure -match 'FRP_EXECUTION_BLOCKED') 'service change detects blocked engine before Server mutation'
    Assert-FrpEqual 3 $script:probes 'service change probes existing active engine'
    Assert-FrpEqual 0 $script:mutations 'no Server or runtime intent mutation'
    Assert-FrpEqual 0 $script:stops 'working runtime kept'

    # Restrictive disable must not be prevented by an execution probe.
    $failure = ''
    try { Invoke-FrpV24SetRemoteService -Name rdp -Destination this-host -Service rdp -Enabled $false | Out-Null } catch { $failure = $_.Exception.Message }
    Assert-FrpEqual 'unexpected Server mutation' $failure 'disable reaches authorized Server operation'
    Assert-FrpEqual 3 $script:probes 'disable not blocked by probe'

    Write-FrpTestPass 'test-runtime-restart-preflight'
} finally { Remove-FrpWindowsTestRoot }
