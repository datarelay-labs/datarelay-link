# Legacy Windows migration must consume the authenticated existing publication.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $script:map = [ordered]@{rdp=@{id='rdp';name='RDP';preset='rdp';local_ip='127.0.0.1';local_port=3389;remote_port=6004;enabled=$true}}
    $script:catalog = [pscustomobject]@{
        serviceObjects=@(
            @{id='service-existing';name='enrolled-tcp-3389';type='tcp';port=3389},
            @{id='service-other';name='rdp';type='tcp';port=3389})
        ownedRemoteServices=@([pscustomobject]@{
            name='rdp';machine_id='fixture-machine';publication_id='publication-existing';generation=1
            service='enrolled-tcp-3389';service_object_id='service-existing';destination='this-host'
            target_host='127.0.0.1';target_port=3389;target_mode='self'
            enabled=$true;endpoint_host='relay.example.test';endpoint_port=6004;pool_class='normal';pending_allocation=0
        })
    }
    function Test-FrpIsEnrolled { return $true }
    function Read-FrpClientState { return @{machine_id='fixture-machine'} }
    function ConvertTo-FrpV24RemoteMap { return $script:map }
    function Save-FrpV24ServiceMap { param($Map) $script:map=$Map }
    function Save-FrpV24CatalogCache {}
    function Get-FrpV24PendingDeletes { return @() }
    function Invoke-FrpV24MgmtRequest { param($Method,$Path,$Body) if ($Method -ne 'GET') { throw 'unexpected Server mutation' }; return $script:catalog }
    function Update-FrpV24Runtime {}
    $rc = Invoke-FrpV24Synchronize
    Assert-FrpEqual 0 $rc 'existing authority resolves duplicate port objects'
    Assert-FrpEqual 'enrolled-tcp-3389' $script:map.rdp.service_object 'actual reference retained'
    Assert-FrpEqual 6004 $script:map.rdp.remote_port 'original public port retained'
    Assert-FrpTrue $script:map.rdp.v24_remote_service 'canonical record saved'
    $normalized = ConvertTo-FrpServiceRecord -Item $script:map.rdp
    Assert-FrpEqual 'publication-existing' $normalized.publication_id 'publication identity survives normalization'
    Assert-FrpEqual 1 $normalized.publication_generation 'publication generation survives normalization'
    # Contradictory or cross-host receipts must fail, never select by port/name.
    foreach ($field in @('machine_id','endpoint_port','service_object_id')) {
        $script:map = [ordered]@{rdp=@{id='rdp';preset='rdp';local_ip='127.0.0.1';local_port=3389;remote_port=6004;enabled=$true}}
        $receipt=$script:catalog.ownedRemoteServices[0]
        $original=$receipt.$field
        $receipt.$field = $(if ($field -eq 'endpoint_port') { 6005 } else { 'wrong' })
        Assert-FrpEqual 1 (Invoke-FrpV24Synchronize) "$field mismatch rejected"
        Assert-FrpTrue (-not $script:map.rdp.v24_remote_service) 'legacy record preserved on conflict'
        $receipt.$field=$original
    }
    Write-FrpTestPass 'test-legacy-service-authority'
} finally { Remove-FrpWindowsTestRoot }
