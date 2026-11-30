# A restrictive desired-state transition must not retain a stale live relay.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $old = [ordered]@{
        rdp = @{id='rdp';name='RDP';preset='rdp';local_ip='127.0.0.1';local_port=3389;remote_port=6004;enabled=$true}
        ssh = @{id='ssh';name='SSH';preset='ssh';local_ip='127.0.0.1';local_port=22;remote_port=6005;enabled=$true}
    }
    New-FrpClientToml -ServerAddr 'relay.example.test' -ServerPort 7000 -Token 'fixture' -HostId 'fixture' -Services $old | Out-Null
    $oldHash=Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath)
    $old.rdp.enabled=$false
    $script:running=$true
    $script:events=[System.Collections.Generic.List[string]]::new()
    function Read-FrpClientState { return @{frp_server='relay.example.test';frp_server_port=7000;host_id='fixture';frp_transport='tcp';services=$old} }
    function Get-FrpClientStatus { return @{Running=$script:running;Pid=42} }
    function Assert-FrpEngineExecutable { $script:events.Add('probe'); throw 'ERROR: FRP_EXECUTION_BLOCKED: fixture denied' }
    function Stop-FrpClient { $script:events.Add('stop'); $script:running=$false; return $true }
    function Start-FrpClient { $script:events.Add('launch'); throw 'unexpected blocked launch' }
    function Test-FrpLifecycleTaskHealthy { return $true }
    function Install-FrpAutostartTask {}
    function Uninstall-FrpAutostartTask {}
    function Set-FrpInstallStatus { param($Status) }
    $failure=''
    try { Update-FrpV24Runtime } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'FRP_EXECUTION_BLOCKED') 'preserve specific OS denial'
    Assert-FrpTrue ($failure -match 'RECOVERY_REQUIRED') 'changed configuration with blocked runtime explicitly degraded'
    Assert-FrpEqual 'probe,stop' ($script:events -join ',') 'preflight before stopping stale relay, no blocked launch'
    Assert-FrpTrue (-not $script:running) 'stale relay stopped despite blocked replacement'
    Assert-FrpTrue ((Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath)) -ne $oldHash) 'restrictive config committed'
    Assert-FrpTrue ((Get-Content -LiteralPath (Get-FrpTomlPath) -Raw) -notmatch 'remotePort = 6004') 'disabled service absent from relay config'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath))) 'verified config commit clears pending journal'
    # A render failure leaves old bytes, so neither boot nor an ordinary
    # operator start can relaunch those stale bindings.
    $script:running=$true
    $script:events.Clear()
    $realRender = ${function:New-FrpClientToml}
    function New-FrpClientToml { throw 'fixture config render failed' }
    $failure=''
    try { Update-FrpV24Runtime } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'RECOVERY_REQUIRED') 'failed render is recoverable failure'
    Assert-FrpTrue (-not $script:running) 'unverified stale runtime stopped'
    Assert-FrpTrue (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath)) 'pending config journal retained'
    $failure=''
    try { Assert-FrpEngineRecoveryReady } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'RECOVERY_REQUIRED') 'pending config journal blocks ordinary launch'
    Set-Item Function:New-FrpClientToml -Value $realRender
    $script:statusCalls=0
    function Update-FrpV24RuntimeStatus { $script:statusCalls++; return $true }
    function Invoke-FrpV24Synchronize { return 7 }
    Assert-FrpEqual 7 (Invoke-FrpV24LifecycleSync) 'pending journal forces reconcile'
    Assert-FrpEqual 0 $script:statusCalls 'stale healthy receipt cannot skip recovery'
    $failure=''
    try { Update-FrpV24Runtime } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'FRP_EXECUTION_BLOCKED') 'reconcile retries config commit while engine remains blocked'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath))) 'recovery verifies current config before clearing journal'
    # A paused operator intent stays paused even when a new conflict or
    # unacknowledged versioned binding changes the configuration.
    $old.rdp.enabled=$true
    $old.rdp['v24_remote_service']=$true
    $old.rdp['publication_conflict']=$true
    $old.ssh['v24_remote_service']=$true
    $old.ssh['pending_publication']=$true
    $old.ssh['publication_id']='fixture-publication'
    $old.ssh['publication_generation']=1
    $script:events.Clear()
    function Get-FrpClientStatus { return @{Running=$script:running;Pid=42;RuntimeIntent='paused'} }
    Update-FrpV24Runtime
    $config=Get-Content -LiteralPath (Get-FrpTomlPath) -Raw
    Assert-FrpTrue ($config -notmatch 'remotePort = 6004|remotePort = 6005') 'conflict and pending intent absent from relay'
    Assert-FrpEqual 0 $script:events.Count 'paused reconciliation does not probe or launch'
    Assert-FrpTrue (-not $script:running) 'paused relay remains stopped'
    # An older reader must not rewrite or clear an unknown transaction schema.
    $journalPath=Get-FrpRuntimeReconcileJournalPath
    foreach ($raw in @('{"schema_version":2,"phase":"CONFIG_PENDING"}',
                       '{"schema_version":"1","phase":"CONFIG_PENDING"}',
                       '{"schema_version":1,"phase":"FUTURE_PHASE"}',
                       '{"schema_version":1,"phase":"CONFIG_PENDING","candidate_sha256":"invalid"}',
                       'not-json')) {
        [IO.File]::WriteAllText($journalPath,$raw)
        Restrict-FrpFileAcl -Path $journalPath
        $journalHash=Get-FrpSha256HexOfFile -Path $journalPath
        $configHash=Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath)
        $script:events.Clear()
        foreach ($operation in @(
            { Update-FrpV24Runtime },
            { Set-FrpV24ConfigPending },
            { Invoke-FrpV24LifecycleSync },
            { Write-FrpRuntimeTransactionJournal -Reconcile -Journal @{schema_version=1;phase='CONFIG_PENDING'} }
        )) {
            $failure=''
            try { & $operation | Out-Null } catch { $failure=$_.Exception.Message }
            Assert-FrpTrue ($failure -match 'RECOVERY_REQUIRED.*JOURNAL_SCHEMA_UNSUPPORTED') 'unknown journal refuses reconciliation and writes'
            Assert-FrpEqual $journalHash (Get-FrpSha256HexOfFile -Path $journalPath) 'unknown journal bytes retained'
            Assert-FrpEqual $configHash (Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath)) 'relay configuration unchanged'
            Assert-FrpEqual 0 $script:events.Count 'no runtime mutation'
        }
    }
    Remove-Item -LiteralPath $journalPath -Force
    Write-FrpTestPass 'test-restrictive-runtime-transition'
} finally { Remove-FrpWindowsTestRoot }
