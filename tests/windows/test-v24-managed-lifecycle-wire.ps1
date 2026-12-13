. (Join-Path $PSScriptRoot '_import.ps1')
# Wire-level and worker routing checks for Server-managed Remote Service
# requests: the signed lifecycle body carries results, the verified response
# carries requests, and the worker applies them under the client lock.
try {
    function Test-FrpIsEnrolled { return $true }
    function Read-FrpClientState { return [pscustomobject]@{machine_id='agent-id'; allocator_url='https://srv.example.test:8443'} }
    function Read-FrpIdentityKey { return 'pem' }
    function Protect-FrpSignMessage { param($PrivatePem, $Message) return 'sig' }
    function Read-FrpIdentityMac { return 'macsecret' }
    [System.IO.File]::WriteAllText((Get-FrpIdentityMacPath), 'macsecret')

    $script:bodies = New-Object System.Collections.ArrayList
    $script:payload = [ordered]@{
        status = 'ok'
        remote_service_requests = @(
            [ordered]@{
                id = 'rsreq_00000000000000a1'; client_id = 'agent-id'; name = 'web'; operation = 'set'; epoch = 'e0a1b2c3d4e5f607'
                desired = [ordered]@{ destination = 'this-host'; service = 'ssh'; enabled = $true }
                expected = $null
            })
    }
    function Invoke-FrpHttpsJson {
        param([string]$Method, [string]$Url, $Body, $Headers)
        [void]$script:bodies.Add([string]$Body)
        $wire = [ordered]@{}
        foreach ($k in $script:payload.Keys) { $wire[$k] = $script:payload[$k] }
        $wire['response_hmac'] = Get-FrpHmacHex -Secret 'macsecret' -Message (Get-FrpCanonicalJson -Object $script:payload)
        return ($wire | ConvertTo-Json -Depth 8 -Compress)
    }

    # Additive request capabilities remain compatible with an older response.
    $hb = Invoke-FrpAgentLifecycle -State 'connected'
    $advertised = $script:bodies[0] | ConvertFrom-Json
    Assert-FrpEqual 'connected' $advertised.state 'legacy state field retained'
    Assert-FrpEqual 4 @($advertised.remote_service_capabilities).Count 'advertise four capabilities'
    Assert-FrpTrue ($advertised.remote_service_capabilities -contains 'epoch_v1') 'advertise epoch support'
    Assert-FrpTrue ($advertised.remote_service_capabilities -contains 'hostname_v1') 'advertise service hostname request support'
    Assert-FrpEqual 1 @($hb['remote_service_requests']).Count 'verified response exposes the queued request'
    $req = @($hb['remote_service_requests'])[0]
    Assert-FrpTrue ($req -is [System.Collections.IDictionary]) 'production request shape is a dictionary'
    Assert-FrpTrue $req.Contains('expected') 'a null expected definition keeps its key'

    # Results ride in the signed body as canonical JSON.
    $res = @([ordered]@{ id = 'rsreq_00000000000000a1'; status = 'APPLIED'; reason = '' })
    Invoke-FrpAgentLifecycle -State 'connected' -RemoteServiceResults $res | Out-Null
    $sent = $script:bodies[1] | ConvertFrom-Json
    Assert-FrpEqual 'connected' $sent.state 'state still reported with results'
    Assert-FrpEqual 1 @($sent.remote_service_results).Count 'one result reported'
    Assert-FrpEqual 'APPLIED' $sent.remote_service_results[0].status 'result status on the wire'
    Assert-FrpEqual 'rsreq_00000000000000a1' $sent.remote_service_results[0].id 'result id on the wire'

    # A tampered response is rejected before any request can be applied.
    $good = Get-FrpHmacHex -Secret 'macsecret' -Message (Get-FrpCanonicalJson -Object ([ordered]@{status='ok'}))
    function Invoke-FrpHttpsJson {
        param([string]$Method, [string]$Url, $Body, $Headers)
        return ('{"status":"ok","remote_service_requests":[{"id":"rsreq_00000000000000a1"}],"response_hmac":"' + $good + '"}')
    }
    $rejected = $false
    try { Invoke-FrpAgentLifecycle -State 'connected' | Out-Null } catch { $rejected = $_.Exception.Message -match 'HMAC' }
    Assert-FrpTrue $rejected 'response with a mismatching HMAC is rejected'

    # A negotiated envelope must carry matching epoch even with a valid HMAC.
    $script:payload.remote_service_negotiated = @('epoch_v1')
    $script:payload.server_epoch = 'different-epoch'
    # Dictionary-shaped request from the verified response applies end to end.
    function Invoke-FrpHttpsJson {
        param([string]$Method, [string]$Url, $Body, $Headers)
        [void]$script:bodies.Add([string]$Body)
        $wire = [ordered]@{}
        foreach ($k in $script:payload.Keys) { $wire[$k] = $script:payload[$k] }
        $wire['response_hmac'] = Get-FrpHmacHex -Secret 'macsecret' -Message (Get-FrpCanonicalJson -Object $script:payload)
        return ($wire | ConvertTo-Json -Depth 8 -Compress)
    }
    $rejected = $false
    try { Invoke-FrpAgentLifecycle -State 'connected' | Out-Null } catch { $rejected = $_.Exception.Message -match 'epoch' }
    Assert-FrpTrue $rejected 'valid HMAC with inconsistent epoch is rejected'
    $script:payload.server_epoch = 'e0a1b2c3d4e5f607'
    $script:map = [ordered]@{}
    function Get-FrpV24RemoteRecord { param($Name) foreach ($k in @($script:map.Keys)) { if ([string]$k -ieq $Name) { return $script:map[$k] } } return $null }
    function Invoke-FrpV24SetRemoteService {
        param([string]$Name, [string]$Destination, [string]$Service, $Enabled = $null, [switch]$SkipRuntime, [switch]$Quiet, [switch]$RequireServer, $ManagedRequest)
        Assert-FrpEqual 'rsreq_00000000000000a1' $ManagedRequest.id 'publication carries request id'
        Assert-FrpEqual 'e0a1b2c3d4e5f607' $ManagedRequest.epoch 'publication carries delivery epoch'
        $script:map[$Name.ToLowerInvariant()] = [pscustomobject]@{name=$Name; destination=$Destination; service_object=$Service; enabled=[bool]$Enabled; remote_port=6001; pending_allocation=$false}
        return 0
    }
    $before = $script:bodies.Count
    $hb = Invoke-FrpAgentLifecycle -State 'connected'
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @($hb['remote_service_requests'])
    Assert-FrpEqual 0 $rc 'dictionary-shaped request applies'
    Assert-FrpTrue ($script:map.Contains('web')) 'service created from the verified response'
    $lastBody = $script:bodies[$script:bodies.Count - 1] | ConvertFrom-Json
    Assert-FrpEqual 'APPLIED' $lastBody.remote_service_results[0].status 'applied result reported on the next lifecycle POST'
    Assert-FrpEqual 'e0a1b2c3d4e5f607' $lastBody.remote_service_results[0].epoch 'receipt echoes the Server epoch of the delivery (O9)'
    Assert-FrpEqual ($before + 2) $script:bodies.Count 'one heartbeat plus one result report'

    # The original receipt epoch is immutable and lost ACKs can be retried without application.
    $store = Read-FrpV24ManagedRequestReceipts
    Assert-FrpEqual 'e0a1b2c3d4e5f607' $store['rsreq_00000000000000a1'].epoch 'original epoch persisted'
    Assert-FrpTrue (-not $store['rsreq_00000000000000a1'].acked_at) 'no implicit ACK'
    $script:payload.remote_service_acks = @([ordered]@{
        id='rsreq_00000000000000a1'; epoch='e0a1b2c3d4e5f607'; disposition='ALREADY_FINAL'
    })
    $script:payload.remote_service_requests = @()
    $retry = Retry-FrpV24ManagedRequestReceipts
    Assert-FrpEqual 'ALREADY_FINAL' $retry['remote_service_acks'][0]['disposition'] 'lost ACK explicitly reconciled'
    $store = Read-FrpV24ManagedRequestReceipts
    Assert-FrpTrue ([bool]$store['rsreq_00000000000000a1'].acked_at) 'ACK persisted'
    Assert-FrpTrue ($null -eq (Retry-FrpV24ManagedRequestReceipts)) 'confirmed receipt not retried'

    # Worker routing: requests present => apply under the lock; absent => ordinary sync.
    $script:applied = 0; $script:synced = 0; $script:managedRc = 0
    $script:heartbeat = @{ remote_service_requests = @(@{id='rsreq_00000000000000b1'}) }
    function Invoke-FrpAgentLifecycle { param([string]$State = 'connected', $RemoteServiceResults = $null) return $script:heartbeat }
    function Invoke-FrpV24ManagedRemoteServiceRequests { param($Requests) $script:applied += @($Requests).Count; return $script:managedRc }
    function Invoke-FrpV24LifecycleSync { $script:synced++; return 0 }
    $cycle = Invoke-FrpLifecycleWorkerCycle -LifecycleDue
    Assert-FrpEqual 1 $script:applied 'worker applies the heartbeat requests'
    Assert-FrpEqual 0 $script:synced 'worker skips the ordinary sync while requests are applied'
    Assert-FrpEqual 'SYNC_OK' $cycle.Lifecycle 'worker lifecycle class on success'
    $script:managedRc = 1
    $cycle = Invoke-FrpLifecycleWorkerCycle -LifecycleDue
    Assert-FrpEqual 'SYNC_FAILED' $cycle.Lifecycle 'a failed managed apply is reported as a failed sync'
    $script:applied = 0
    $script:heartbeat = @{ remote_service_requests = @() }
    $cycle = Invoke-FrpLifecycleWorkerCycle -LifecycleDue
    Assert-FrpEqual 0 $script:applied 'no requests: nothing applied'
    Assert-FrpEqual 1 $script:synced 'no requests: ordinary sync runs'
    $script:heartbeat = $null
    $cycle = Invoke-FrpLifecycleWorkerCycle -LifecycleDue
    Assert-FrpEqual 2 $script:synced 'legacy heartbeat without a response body still syncs'
    Assert-FrpEqual 'SYNC_OK' $cycle.Lifecycle 'legacy heartbeat lifecycle class'

    Write-FrpTestPass 'v24-managed-lifecycle-wire'
} finally { Remove-FrpWindowsTestRoot }
