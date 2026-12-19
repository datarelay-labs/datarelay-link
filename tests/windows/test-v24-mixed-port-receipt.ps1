# Epoch-bound port receipts are owned before local projection writes.
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $script:mode='valid'
    $script:writes=0
    $script:localWrites=0
    $script:catalog=[pscustomobject]@{
        publicationVersionCAS=1;portPublicationEpochCAS=1;portPublicationSelectorCAS=1
        pendingWebPublicationCAS=1;pendingWebPublicationEpoch='epoch-1';pendingWebSelectorCAS=1
        ownedRemoteServices=@();ownedPendingWebPublications=@()
        serviceObjects=@([pscustomobject]@{id='ssh-1';name='ssh';generation=1;type='tcp';port=22;application='tcp'})
        pendingWebDestinations=@([pscustomobject]@{name='this-host';review=[pscustomobject]@{
            object_id=$null;object_generation=$null;object_type=$null;target_host='127.0.0.1'
            target_mode='self';destination_client_id='agent-1'}})
    }
    function Test-FrpIsEnrolled { return $true }
    function Assert-FrpV24EngineTransactionClear {}
    function Read-FrpV24ReviewCatalog { return $null }
    function Read-FrpClientState { return [pscustomobject]@{machine_id='agent-1';services=@{}} }
    function Get-FrpV24RemoteRecord { param($Name) return $null }
    function Get-FrpV24PendingDeletes { return @() }
    function ConvertTo-FrpV24RemoteMap { return @{} }
    function Get-FrpV24Catalog { param([switch]$ReadOnly,[switch]$RequireLive) return $script:catalog }
    function Set-FrpV24ConfigPending {}
    function Save-FrpV24ServiceMap {
        param($Map)
        $script:localWrites++
        throw 'injected local projection failure'
    }
    function Invoke-FrpV24MgmtRequest {
        param($Method,$Path,$Body)
        $script:writes++
        Assert-FrpEqual 'epoch-1' $Body.expected_server_epoch 'mixed port write carries reviewed epoch'
        Assert-FrpEqual 'ssh-1' $Body.expected_selector.service.id 'mixed port write carries reviewed selector'
        $ack=@{name='shell';server_epoch='epoch-1';publication_id='port-1';publication_generation=1;
            destination='this-host';service='ssh';enabled=$true;target_host='127.0.0.1';target_port=22;
            target_mode='self';destination_client_id='agent-1';pool_class='normal';endpoint_port=6001;
            endpoint_host='server.example.com';public_hostname=$null;status='DEGRADED'}
        if ($script:mode -eq 'bad') { $ack['server_epoch']='other-epoch' }
        return [pscustomobject]$ack
    }
    $selector=Get-FrpV24PendingWebSelectorReview -Body @{destination='this-host';service='ssh'} -Catalog $script:catalog
    function New-Effect {return [pscustomobject]@{attempted=$false;verified=$false;after=$null}}
    $effect=New-Effect
    $params=@{Name='shell';Destination='this-host';Service='ssh';Enabled=$true;SkipRuntime=$true;Quiet=$true;
        RequireServer=$true;ExpectedEpoch='epoch-1';ExpectedVersion=@{id=$null;generation=$null};ExpectedSelector=$selector;Effect=$effect}
    $failed=$false
    try {Invoke-FrpV24SetRemoteService @params | Out-Null} catch {$failed=$_.Exception.Message -match 'injected local projection'}
    Assert-FrpTrue $failed 'local projection failure propagated'
    Assert-FrpTrue ($effect.attempted -and $effect.verified -and $effect.after.id -ceq 'port-1') 'acknowledged version survives local failure'
    Assert-FrpEqual 1 $script:localWrites 'projection was attempted after verified receipt'
    $effect=New-Effect; $params.Effect=$effect; $script:mode='bad'
    $failed=$false
    try {Invoke-FrpV24SetRemoteService @params | Out-Null} catch {$failed=$_.Exception.Message -match 'invalid epoch-bound port acknowledgment'}
    Assert-FrpTrue ($failed -and $effect.attempted -and -not $effect.verified) 'invalid acknowledgment never records ownership'
    Assert-FrpEqual 1 $script:localWrites 'invalid acknowledgment cannot write local projection'
    $effect=New-Effect; $params.Effect=$effect; $script:catalog.serviceObjects[0].generation=2
    $failed=$false
    try {Invoke-FrpV24SetRemoteService @params | Out-Null} catch {$failed=$_.Exception.Message -match 'selector changed'}
    Assert-FrpTrue ($failed -and -not $effect.attempted) 'stale selector rejected before remote attempt'
    Assert-FrpEqual 2 $script:writes 'no extra remote write on stale review'
    Write-FrpTestPass 'test-v24-mixed-port-receipt'
} finally { Remove-FrpWindowsTestRoot }
