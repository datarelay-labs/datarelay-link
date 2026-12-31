# Offline intent must keep its original observation, never refresh it silently.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $script:catalog = [pscustomobject]@{
        publicationVersionCAS=1
        serviceObjects=@(@{id='ssh-object';name='ssh';type='tcp';port=22})
        ownedRemoteServices=@([pscustomobject]@{
            name='ssh';machine_id='fixture-machine';publication_id='pub-1';generation=3
            destination='this-host';service='ssh';service_object_id='ssh-object'
            target_host='127.0.0.1';target_port=22;enabled=$true;endpoint_port=6004;pool_class='normal'
        })
    }
    $script:map=[ordered]@{ssh=@{id='ssh';v24_remote_service=$true;destination='this-host';service_object='ssh';local_port=22;local_ip='127.0.0.1';remote_port=6004;enabled=$true;publication_id='pub-1';publication_generation=3}}
    $script:offline=$true
    $script:requests=[System.Collections.Generic.List[object]]::new()
    function Test-FrpIsEnrolled { return $true }
    function Read-FrpClientState { return @{machine_id='fixture-machine';frp_server='relay.example.test'} }
    function ConvertTo-FrpV24RemoteMap { return $script:map }
    function Save-FrpV24ServiceMap {
        param($Map)
        Assert-FrpTrue (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath)) 'start guard persisted before desired state'
        $normalized=[ordered]@{}
        foreach ($key in $Map.Keys) { $normalized[$key]=ConvertTo-FrpServiceRecord -Item $Map[$key] }
        $script:map=$normalized
    }
    function Get-FrpV24Catalog { return $script:catalog }
    function Save-FrpV24CatalogCache {}
    function Update-FrpV24Runtime {}
    function Invoke-FrpV24MgmtRequest {
        param($Method,$Path,$Body)
        if ($Method -eq 'GET') { return $script:catalog }
        $script:requests.Add($Body)
        if ($script:offline) { throw 'ERROR: the request to the Link Server failed: simulated offline' }
        if ($Body.expected_publication_version.generation -ne 4 -or -not $script:acceptReview) { throw 'ERROR: PUBLICATION_CONFLICT' }
        if ($Method -eq 'DELETE') { return @{status='DELETED'} }
        return @{name=$Body.name;destination=$Body.destination;service=$Body.service;enabled=$Body.enabled
            endpoint_port=6004;endpoint_host='relay.example.test';target_host='127.0.0.1';target_port=22
            pool_class='normal';status='DEGRADED';publication_id='pub-1';publication_generation=5}
    }
    Assert-FrpEqual 0 (Invoke-FrpV24SetRemoteService -Name ssh -Enabled $false -SkipRuntime -Quiet) 'offline disable'
    Assert-FrpEqual 3 $script:requests[0].expected_publication_version.generation 'first write CAS base'
    Assert-FrpEqual 3 $script:map.ssh.publication_generation 'offline state retains original generation'
    Assert-FrpTrue $script:map.ssh.pending_publication 'unacknowledged intent persisted'
    $script:catalog.ownedRemoteServices[0].generation=4
    $script:catalog.ownedRemoteServices[0].enabled=$false
    Assert-FrpEqual 0 (Invoke-FrpV24SetRemoteService -Name ssh -Enabled $true -SkipRuntime -Quiet) 'offline second edit'
    Assert-FrpEqual 3 $script:requests[1].expected_publication_version.generation 'never refresh offline base from catalog'
    Assert-FrpEqual 3 $script:map.ssh.publication_generation 'second edit retains original generation'
    $script:offline=$false
    Assert-FrpEqual 1 (Invoke-FrpV24Synchronize) 'stale queued edit rejected'
    Assert-FrpTrue $script:map.ssh.pending_publication 'conflict retains intent'
    Assert-FrpTrue $script:map.ssh.publication_conflict 'conflict visible in persisted record'
    $script:offline=$true
    Assert-FrpEqual 0 (Invoke-FrpV24UnsetRemoteService -Name ssh -NoConfirm -SkipRuntime -Quiet) 'offline delete'
    $queued=@(Get-FrpV24PendingDeletes)[0]
    Assert-FrpEqual 3 $queued.expected_publication_version.generation 'delete queue retains original generation'
    Assert-FrpEqual 'pub-1' $queued.expected_publication_version.id 'delete queue retains identity'
    $script:offline=$false
    Assert-FrpEqual 1 (Invoke-FrpV24Synchronize) 'stale queued delete rejected'
    Assert-FrpEqual 1 @(Get-FrpV24PendingDeletes).Count 'conflicted deletion retained'
    Assert-FrpTrue (@(Get-FrpV24PendingDeletes)[0].conflict) 'delete conflict persisted'
    $script:acceptReview=$true
    $script:confirmReview=$false
    function Confirm-FrpV24Destructive { return $script:confirmReview }
    $count=$script:requests.Count
    $failure=''
    try { Invoke-FrpV24UnsetRemoteService -Name ssh | Out-Null } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'cancelled') 'explicit review cancellation'
    Assert-FrpEqual $count $script:requests.Count 'cancelled review sends no mutation'
    Assert-FrpEqual 1 @(Get-FrpV24PendingDeletes).Count 'cancelled review retains delete'
    $script:confirmReview=$true
    Assert-FrpEqual 0 (Invoke-FrpV24UnsetRemoteService -Name ssh -Quiet) 'explicit reviewed deletion'
    Assert-FrpEqual 4 $script:requests[-1].expected_publication_version.generation 'reviewed delete uses fresh version'
    Assert-FrpEqual 0 @(Get-FrpV24PendingDeletes).Count 'verified reviewed delete clears queue'
    $script:map=[ordered]@{ssh=@{id='ssh';v24_remote_service=$true;destination='this-host';service_object='ssh';local_port=22;local_ip='127.0.0.1';remote_port=6004;enabled=$false;publication_id='pub-1';publication_generation=3;pending_publication=$true}}
    $count=$script:requests.Count
    Assert-FrpEqual 0 (Invoke-FrpV24Synchronize) 'matching signed authority acknowledges lost write response'
    Assert-FrpEqual $count $script:requests.Count 'no duplicate server mutation'
    Assert-FrpEqual 4 $script:map.ssh.publication_generation 'adopt exact server generation'
    Assert-FrpTrue (-not $script:map.ssh.pending_publication) 'acknowledged intent clears pending flag'
    $script:catalog.publicationVersionCAS=0
    $failure=''
    try { Invoke-FrpV24SetRemoteService -Name ssh -Enabled $true -SkipRuntime -Quiet | Out-Null } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'PUBLICATION_CONFLICT') 'versioned intent cannot downgrade to unguarded write'
    Assert-FrpEqual $count $script:requests.Count 'downgrade sends no mutation'
    Assert-FrpTrue (-not (Test-FrpV24OfflineEligibleError 'the request to the Link Server failed: certificate trust relationship')) 'TLS failure is not offline permission'
    $script:catalog.publicationVersionCAS=1
    $script:confirmReview=$false
    $failure=''
    try { Invoke-FrpV24SetRemoteService -Name ssh -Destination this-host -Service ssh -Enabled $true -Quiet | Out-Null } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'cancelled') 'declined explicit set leaves prior intent'
    Assert-FrpEqual $count $script:requests.Count 'declined set sends no mutation'
    $script:confirmReview=$true
    Assert-FrpEqual 0 (Invoke-FrpV24SetRemoteService -Name ssh -Destination this-host -Service ssh -Enabled $true -Quiet) 'explicit reviewed set'
    Assert-FrpEqual 4 $script:requests[-1].expected_publication_version.generation 'reviewed set uses current version'
    Assert-FrpEqual 5 $script:map.ssh.publication_generation 'verified review persists new generation'
    Assert-FrpTrue (-not $script:map.ssh.publication_conflict) 'verified review clears conflict'
    # Both records present after interruption: do not issue any delete or set.
    Add-FrpV24PendingDelete -Name ssh -ExpectedVersion @{id='pub-1';generation=5}
    $count=$script:requests.Count
    Assert-FrpEqual 1 (Invoke-FrpV24Synchronize) 'overlapping local intents are not replayed'
    Assert-FrpEqual $count $script:requests.Count 'no mutation from overlapping records'
    Assert-FrpTrue $script:map.ssh.publication_conflict 'overlap suppresses local runtime'
    # An offline explicit alias clear must survive normalization and later edits,
    # and a stale signed catalog must not acknowledge that change.
    Remove-FrpV24PendingDelete -Name ssh
    $script:catalog.ownedRemoteServices[0].generation=5
    $script:catalog.ownedRemoteServices[0].enabled=$true
    $script:catalog.ownedRemoteServices[0] | Add-Member -NotePropertyName public_hostname -NotePropertyValue 'old.example.com' -Force
    $script:map=[ordered]@{ssh=@{id='ssh';v24_remote_service=$true;destination='this-host';service_object='ssh';local_port=22;local_ip='127.0.0.1';remote_port=6004;enabled=$true;publication_id='pub-1';publication_generation=5;public_hostname='old.example.com'}}
    $script:offline=$true
    Assert-FrpEqual 0 (Invoke-FrpV24SetRemoteService -Name ssh -PublicHostname '' -SkipRuntime -Quiet) 'offline hostname clear'
    Assert-FrpTrue (Test-FrpObjectHasProperty -Object $script:map.ssh -Name 'public_hostname') 'explicit clear persisted'
    Assert-FrpEqual '' $script:map.ssh.public_hostname 'clear survives normalization'
    Assert-FrpEqual 0 (Invoke-FrpV24SetRemoteService -Name ssh -Enabled $true -SkipRuntime -Quiet) 'unrelated offline edit'
    Assert-FrpTrue ($script:requests[-1].Contains('public_hostname')) 'unacknowledged clear still sent'
    Assert-FrpEqual '' $script:requests[-1].public_hostname 'clear not replaced by stale alias'
    Assert-FrpEqual 5 $script:requests[-1].expected_publication_version.generation 'original CAS base preserved'
    Assert-FrpTrue ($null -eq (Get-FrpV24MatchingPublication -Item $script:map.ssh -Catalog $script:catalog)) 'stale alias is not a matching receipt'
    $script:catalog.ownedRemoteServices[0].public_hostname=$null
    $script:catalog.ownedRemoteServices[0].generation=6
    $script:offline=$false
    $count=$script:requests.Count
    Assert-FrpEqual 0 (Invoke-FrpV24Synchronize) 'signed clear acknowledges queued edit'
    Assert-FrpEqual $count $script:requests.Count 'no duplicate write after matching hostname ACK'
    Assert-FrpEqual 6 $script:map.ssh.publication_generation 'new generation persisted'
    Assert-FrpEqual '' $script:map.ssh.public_hostname 'confirmed clear persisted'
    Assert-FrpTrue (-not $script:map.ssh.pending_publication) 'pending intent acknowledged'
    $script:offline=$true
    $failure=''
    try { Invoke-FrpV24SetRemoteService -Name ssh -PublicHostname 'faß.example' -SkipRuntime -Quiet | Out-Null } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'live Server IDNA validation') 'offline Unicode not rewritten by platform-specific IDNA'
    Assert-FrpEqual '' $script:map.ssh.public_hostname 'unvalidated Unicode did not change saved state'
    Assert-FrpEqual 'faß.example' $script:requests[-1].public_hostname 'raw Unicode reaches authoritative Server'
    Write-FrpTestPass 'test-publication-version-intent'
} finally { Remove-FrpWindowsTestRoot }
