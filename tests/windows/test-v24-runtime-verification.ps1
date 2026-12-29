# Verify native runtime evidence and signed acknowledgement before HEALTHY.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()  # the published target answers
try {
    Set-Content -LiteralPath (Get-FrpTomlPath) -Value '# runtime fixture'
    $script:ProcessTicks = 123456
    function Get-FrpRuntimeProcessIdentity { return $script:ProcessTicks }
    function Get-FrpClientStatus { return [pscustomobject]@{Running=$true;Pid=42} }
    $map = [ordered]@{ ssh = [ordered]@{id='ssh';enabled=$true;remote_port=6002;v24_remote_service=$true;status='DEGRADED';pending_allocation=$false;local_ip='127.0.0.1';local_port=$listener.LocalEndpoint.Port} }
    $log = Get-FrpLogPath
    Set-Content -LiteralPath $log -Value '[old] login to server success [old]'
    Add-Content -LiteralPath $log -Value '[old] [agent-ssh] start proxy success'
    Save-FrpV24RuntimeBoundary -ProcessId 42
    Assert-FrpTrue (-not (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent')) 'old log success cannot verify fresh process'
    Add-Content -LiteralPath $log -Value '[current] login to server success, get run id [new]'
    Add-Content -LiteralPath $log -Value '[current] [agent-ssh] start proxy success'
    Assert-FrpTrue (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent') 'owned current process and current connection proxy success verify'
    $script:ProcessTicks++
    Assert-FrpTrue (-not (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent')) 'PID reuse fails closed'
    $script:ProcessTicks--
    Add-Content -LiteralPath $log -Value 'control worker is closed'
    Assert-FrpTrue (-not (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent')) 'closed connection invalidates success'
    Add-Content -LiteralPath $log -Value 'login to server success, get run id [next]'
    Assert-FrpTrue (-not (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent')) 'new connection needs new proxy success'
    Add-Content -LiteralPath $log -Value '[agent-ssh] start proxy success'
    Add-Content -LiteralPath $log -Value '[agent-ssh] start proxy error: denied'
    Assert-FrpTrue (-not (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent')) 'last proxy event failure invalidates success'
    Add-Content -LiteralPath $log -Value '[agent-ssh] start proxy success'
    Add-Content -LiteralPath (Get-FrpTomlPath) -Value '# changed config'
    Assert-FrpTrue (-not (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent')) 'changed config invalidates generation'
    Save-FrpV24RuntimeBoundary -ProcessId 42
    Assert-FrpTrue ($null -ne (Get-FrpV24RuntimeEvidence)) 'a process that has just started is known, not unknown'
    Add-Content -LiteralPath $log -Value 'login to server success, get run id [final]'
    Add-Content -LiteralPath $log -Value '[agent-ssh] start proxy success'
    # frpc moves the file away at the end of a day and goes on in a new one, or writes a very long one.
    foreach ($cached in $true, $false) {
        Assert-FrpTrue (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent') 'connected before the rotation'
        Move-Item -LiteralPath $log -Destination (Join-Path (Split-Path -Parent $log) ('frpc.2026-12-24-{0}.log' -f $cached))
        Set-Content -LiteralPath $log -Value ('2026-12-25 00:00:01 [W] connect to local service error ' + $cached)
        if (-not $cached) { $script:FrpRuntimeEvidence = $null }
        Assert-FrpTrue (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent') 'a rotated log leaves the connection verified'
    }
    # A worker that starts days later finds only the newest file: frpc has deleted the others.
    Get-ChildItem -LiteralPath (Split-Path -Parent $log) -File | Where-Object { $_.Name -like 'frpc.*log*' -and $_.FullName -ne $log } | Remove-Item -Force
    $script:FrpRuntimeEvidence = $null
    Assert-FrpTrue (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent') 'the connection stays known after the log that reported it is gone'
    $script:FrpRuntimeEvidence = $null
    $script:ProcessTicks++
    Assert-FrpTrue ($null -eq (Get-FrpV24RuntimeEvidence)) 'the saved place belongs to one frpc process only'
    $script:ProcessTicks--
    $savedPlace = Join-Path (Get-FrpStateDir) 'v24-runtime-evidence.json'
    $savedText = [System.IO.File]::ReadAllText($savedPlace)
    [System.IO.File]::WriteAllText($savedPlace, '{')
    Assert-FrpTrue ($null -eq (Get-FrpV24RuntimeEvidence)) 'a damaged saved place says nothing'
    [System.IO.File]::WriteAllText($savedPlace, $savedText)
    [System.IO.File]::AppendAllText($log, (('x' * 99) + "`n") * 100000)
    Assert-FrpTrue (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent') 'the length of the log does not matter'
    Add-Content -LiteralPath $log -Value '[other-agent-ssh] start proxy error: port already used'
    Assert-FrpTrue (Test-FrpV24RuntimeService -Item $map.ssh -HostId 'agent') 'another proxy with a similar name is another proxy'
    function Read-FrpClientState { return [pscustomobject]@{host_id='agent'} }
    function ConvertTo-FrpV24RemoteMap { return $map }
    function Save-FrpV24ServiceMap { param($Map) $script:Saved = $Map }
    function Invoke-FrpV24MgmtRequest {
        param($Method,$Path,$Body)
        Assert-FrpEqual '/v1/remote-services-status' $Path 'signed status report path'
        Assert-FrpTrue $Body.services[0].runtime_verified 'claim requires native runtime verification'
        return [pscustomobject]@{services=@([pscustomobject]@{name='ssh';status='HEALTHY';runtime_verified=$true;endpoint_port=6002;pending_allocation=0;reason=''})}
    }
    Assert-FrpTrue (Update-FrpV24RuntimeStatus) 'validated matching Server ACK accepted'
    Assert-FrpEqual 'HEALTHY' $script:Saved.ssh.status 'local state follows acknowledged health'
    $script:ProcessTicks++
    Assert-FrpTrue ((Format-FrpV24RemoteRecord -Item $script:Saved.ssh) -match 'State\s+: DEGRADED') 'read view never trusts stale persisted HEALTHY'
    $script:ProcessTicks--
    function Invoke-FrpV24Synchronize { throw 'stable heartbeat must not restart runtime' }
    Assert-FrpEqual 0 (Invoke-FrpV24LifecycleSync) 'stable heartbeat avoids synchronize/restart'
    function Invoke-FrpV24MgmtRequest { return [pscustomobject]@{services=@([pscustomobject]@{name='ssh';status='HEALTHY';runtime_verified=$true;endpoint_port=6099})} }
    Assert-FrpTrue (-not (Update-FrpV24RuntimeStatus)) 'different endpoint ACK rejected'
    Assert-FrpEqual 'DEGRADED' $script:Saved.ssh.status 'endpoint mismatch never leaves stale healthy'
    $map.ssh['publication_id']='fixture-publication'
    $map.ssh['publication_generation']=3
    $script:ackGeneration=4
    function Invoke-FrpV24MgmtRequest {
        param($Method,$Path,$Body)
        Assert-FrpEqual 'fixture-publication' $Body.services[0].publication_id 'claim binds publication'
        Assert-FrpEqual 3 $Body.services[0].publication_generation 'claim binds generation'
        return [pscustomobject]@{services=@([pscustomobject]@{
            name='ssh';status='HEALTHY';runtime_verified=$true;endpoint_port=6002
            publication_id='fixture-publication';publication_generation=$script:ackGeneration
        })}
    }
    Assert-FrpTrue (-not (Update-FrpV24RuntimeStatus)) 'different generation ACK rejected even with same endpoint'
    Assert-FrpEqual 'DEGRADED' $script:Saved.ssh.status 'stale generation cannot verify current publication'
    Assert-FrpEqual 3 $script:Saved.ssh.publication_generation 'health ACK cannot silently advance desired-state version'
    $script:ackGeneration=3
    Assert-FrpTrue (Update-FrpV24RuntimeStatus) 'matching publication generation accepted'
    function Invoke-FrpV24MgmtRequest { throw 'tampered signed response' }
    $rejected = $false
    try { Update-FrpV24RuntimeStatus | Out-Null } catch { $rejected = $_.Exception.Message -eq 'tampered signed response' }
    Assert-FrpTrue $rejected 'integrity failure propagates'
    Assert-FrpEqual 'DEGRADED' $script:Saved.ssh.status 'failed integrity never leaves stale healthy'
    $endpointItem = @{endpoint_host='remote.example.test';remote_port=6000;local_port=22;preset='ssh';service_object='ssh'}
    Assert-FrpEqual 'ssh -p 6000 <username>@remote.example.test' (Format-FrpV24ConnectionEndpoint -Item $endpointItem) 'copy-ready legacy SSH'
    $endpointItem.service_object='custom'
    $catalog = [pscustomobject]@{serviceObjects=@([pscustomobject]@{name='custom';type='tcp';application='https';port=8443})}
    Assert-FrpEqual 'https://remote.example.test:6000' (Format-FrpV24ConnectionEndpoint -Item $endpointItem -Catalog $catalog) 'application metadata takes precedence'
    $catalog.serviceObjects[0].application='tcp'
    Assert-FrpEqual 'remote.example.test:6000' (Format-FrpV24ConnectionEndpoint -Item $endpointItem -Catalog $catalog) 'explicit generic TCP remains raw endpoint'
    $catalog.serviceObjects[0].application='http'
    $endpointItem.endpoint_host='2001:db8::1'
    Assert-FrpEqual 'http://[2001:db8::1]:6000' (Format-FrpV24ConnectionEndpoint -Item $endpointItem -Catalog $catalog) 'IPv6 URL authority'
    $endpointItem.endpoint_host='example.test;whoami'
    Assert-FrpEqual '-' (Format-FrpV24ConnectionEndpoint -Item $endpointItem -Catalog $catalog) 'unsafe host never copied'
    $endpointItem.pending_allocation=$true
    Assert-FrpEqual 'Pending allocation' (Format-FrpV24ConnectionEndpoint -Item $endpointItem -Catalog $catalog) 'pending allocation is not an endpoint'
    Write-FrpTestPass 'test-v24-runtime-verification'
} finally { Remove-FrpWindowsTestRoot }
