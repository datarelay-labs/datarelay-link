param([switch]$CancelOnly, [switch]$HostnameOnly)
. (Join-Path $PSScriptRoot '_import.ps1')
# Server-managed Remote Service requests on the Windows Agent. Mirrors the
# Linux/macOS contract: typed, host-bound requests delivered in the signed
# lifecycle response, applied through the ordinary local set/unset operations
# with optimistic `expected` checks and a STARTED receipt written first.
try {
    $machine = 'agent-id'
    function Test-FrpIsEnrolled { return $true }
    function Read-FrpClientState { return [pscustomobject]@{machine_id='agent-id'; allocator_url='https://srv.example.test:8443'} }
    [System.IO.File]::WriteAllText((Get-FrpIdentityMacPath), 'macsecret')

    $script:map = [ordered]@{}
    $script:setCalls = New-Object System.Collections.ArrayList
    $script:unsetCalls = New-Object System.Collections.ArrayList
    $script:reported = New-Object System.Collections.ArrayList
    $script:failApply = $false
    $script:queueDelete = $false
    function Get-FrpV24RemoteRecord { param($Name) foreach ($k in @($script:map.Keys)) { if ([string]$k -ieq $Name) { return $script:map[$k] } } return $null }
    function Invoke-FrpV24SetRemoteService {
        param([string]$Name, [string]$Destination, [string]$Service, $Enabled = $null,
              [switch]$SkipRuntime, [switch]$Quiet, [switch]$RequireServer,
              [AllowNull()][AllowEmptyString()][string]$PublicHostname)
        [void]$script:setCalls.Add([pscustomobject]@{Name=$Name; Destination=$Destination; Service=$Service; Enabled=$Enabled; RequireServer=[bool]$RequireServer; PublicHostname=$PublicHostname})
        if ($script:failApply) { throw 'ERROR: simulated activation failure C:\secret\path token=abc' }
        $existing = Get-FrpV24RemoteRecord -Name $Name
        $port = 6001
        if ($existing -and $existing.remote_port) { $port = [int]$existing.remote_port }
        $record = [ordered]@{
            name=$Name; destination=$Destination; service_object=$Service; enabled=[bool]$Enabled
            v24_remote_service=$true; remote_port=$port; pending_allocation=$false }
        if ($PSBoundParameters.ContainsKey('PublicHostname')) { $record['public_hostname'] = $PublicHostname }
        $script:map[$Name.ToLowerInvariant()] = [pscustomobject]$record
        return 0
    }
    function Invoke-FrpV24UnsetRemoteService {
        param([string]$Name, [switch]$NoConfirm, [switch]$SkipRuntime, [switch]$Quiet)
        [void]$script:unsetCalls.Add([pscustomobject]@{Name=$Name; NoConfirm=[bool]$NoConfirm})
        if ($script:failApply) { throw 'ERROR: simulated delete failure' }
        foreach ($k in @($script:map.Keys)) { if ([string]$k -ieq $Name) { $script:map.Remove($k) } }
        # Offline Server: the real unset removes the local record and queues the Server release.
        if ($script:queueDelete) { Add-FrpV24PendingDelete -Name $Name }
        return 0
    }
    function Invoke-FrpAgentLifecycle {
        param([string]$State = 'connected', $RemoteServiceResults = $null)
        [void]$script:reported.Add(@($RemoteServiceResults))
        return @{ status = 'ok' }
    }
    function New-Req {
        param([string]$Id, [string]$Op, [string]$Name, $Desired, $Expected)
        return [pscustomobject]@{ id=$Id; client_id=$machine; name=$Name; operation=$Op; desired=$Desired; expected=$Expected }
    }
    function Reset-Run { $script:setCalls.Clear(); $script:unsetCalls.Clear(); $script:reported.Clear(); $script:failApply = $false; $script:queueDelete = $false }
    function Expect-Throw { param([scriptblock]$Action, [string]$Label)
        $threw = $false
        try { & $Action | Out-Null } catch { $threw = $true }
        Assert-FrpTrue $threw $Label
    }

    # Step 3 common transition contract: expected-state CAS and the same receipt edges as Linux.
    $transitionStore = [ordered]@{}
    if (Get-Command Set-FrpV24ManagedReceiptState -ErrorAction SilentlyContinue) {
        Set-FrpV24ManagedReceiptState -Store $transitionStore -Id 'rsreq_00000000000000e1' `
            -ExpectedStatus $null -Status 'STARTED' -Reason '' -Epoch 'epoch-one' -DesiredHash 'digest' -AckedAt $null | Out-Null
        Expect-Throw { Set-FrpV24ManagedReceiptState -Store $transitionStore -Id 'rsreq_00000000000000e1' `
            -ExpectedStatus 'FAILED' -Status 'APPLIED' -Reason '' -Epoch 'epoch-one' -DesiredHash 'digest' -AckedAt $null } 'stale expected state rejected'
        Expect-Throw { Set-FrpV24ManagedReceiptState -Store $transitionStore -Id 'rsreq_00000000000000e1' `
            -ExpectedStatus 'STARTED' -Status 'PENDING' -Reason '' -Epoch 'epoch-one' -DesiredHash 'digest' -AckedAt $null } 'illegal receipt edge rejected'
        Set-FrpV24ManagedReceiptState -Store $transitionStore -Id 'rsreq_00000000000000e1' `
            -ExpectedStatus 'STARTED' -Status 'APPLIED' -Reason '' -Epoch 'epoch-one' -DesiredHash 'digest' -AckedAt $null | Out-Null
        Expect-Throw { Set-FrpV24ManagedReceiptState -Store $transitionStore -Id 'rsreq_00000000000000e1' `
            -ExpectedStatus 'APPLIED' -Status 'FAILED' -Reason 'APPLY_FAILED' -Epoch 'epoch-one' -DesiredHash 'digest' -AckedAt $null } 'terminal receipt cannot change'
    }

    # 1. create (expected null): applied through the ordinary set operation, server required.
    $d = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true}
    if ($CancelOnly) {
        # Keep the retro verifier focused on the cancellation invariant even when
        # replaying against a pre-transition Agent that lacks the newer receipt helper.
        $script:receiptStore = @{}
        function Read-FrpV24ManagedRequestReceipts { return $script:receiptStore }
        function Save-FrpV24ManagedRequestReceipts { param($Store) $script:receiptStore = $Store }
        function Set-FrpV24ManagedReceiptState {
            param($Store, [string]$Id, $ExpectedStatus, [string]$Status, [string]$Reason,
                  $Epoch, [string]$DesiredHash, $AckedAt)
            if ($Store.Contains($Id) -and $Store[$Id].status -ne $ExpectedStatus) { throw 'stale receipt' }
            $Store[$Id] = [pscustomobject]@{status=$Status; reason=$Reason; epoch=$Epoch; desired_hash=$DesiredHash; acked_at=$AckedAt}
        }
        function Confirm-FrpV24ManagedReceiptAcks { param($Store, $Sent, $Response) }
        Reset-Run
        $cancelReq = New-Req 'rsreq_00000000000000d1' 'set' 'cancelme' $d $null
        $cancelReq | Add-Member -NotePropertyName cancel_requested -NotePropertyValue $true
        $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @($cancelReq)
        Assert-FrpEqual 1 $rc 'delivered cancellation returns failure'
        Assert-FrpEqual 0 $script:setCalls.Count 'ASSERT: delivered cancellation applies nothing'
        Assert-FrpEqual 'FAILED' $script:reported[0][0].status 'ASSERT: delivered cancellation status is FAILED'
        Assert-FrpEqual 'CANCELLED' $script:reported[0][0].reason 'ASSERT: delivered cancellation reason is CANCELLED'
        Assert-FrpTrue ($null -eq (Get-FrpV24RemoteRecord -Name 'cancelme')) 'ASSERT: delivered cancellation creates no service'
        Write-FrpTestPass 'v24-managed-remote-service-cancel-only'
        return
    }
    # The Server normalizes hostnames before queuing and its ACK is persisted.
    # Run in the standard suite on Windows PowerShell 5.1 and 7 as well as on
    # the focused HostnameOnly path; never recompute IDNA with local APIs.
    $idnaVectorsPath = Join-Path $PSScriptRoot '..\fixtures\f012-idna-vectors.json'
    $idnaVectors = Get-Content -LiteralPath $idnaVectorsPath -Raw | ConvertFrom-Json
    $validIdnaVectorCount = 0
    foreach ($vector in $idnaVectors.valid) {
        $canonicalHost = [string]$vector.canonical
        $serverCanonical = [pscustomobject]@{destination='this-host'; service_object='ssh'; enabled=$true; remote_port=6001; public_hostname=$canonicalHost}
        $currentCanonical = ConvertTo-FrpV24ManagedDefinition -Record $serverCanonical
        $expectedCanonical = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; endpoint_port=6001; public_hostname=$canonicalHost}
        Assert-FrpTrue (Test-FrpV24ManagedDefinitionEqual -Current $currentCanonical -Expected $expectedCanonical) "Server IDNA canonical echo is unchanged: $canonicalHost"
        if ([string]$vector.input -cne $canonicalHost) {
            $legacyLocal = [pscustomobject]@{destination='this-host'; service_object='ssh'; enabled=$true; remote_port=6001; public_hostname=[string]$vector.input}
            $legacyCurrent = ConvertTo-FrpV24ManagedDefinition -Record $legacyLocal
            Assert-FrpTrue (-not (Test-FrpV24ManagedDefinitionEqual -Current $legacyCurrent -Expected $expectedCanonical)) "noncanonical local value must request server canonical migration: $($vector.input)"
        }
        $inputHex = [System.BitConverter]::ToString(
            [System.Text.Encoding]::UTF8.GetBytes([string]$vector.input)
        ).Replace('-', '')
        Write-Host ("F012_IDNA_VECTOR_PASS input_utf8_hex={0} server_canonical={1}" -f $inputHex, $canonicalHost)
        $validIdnaVectorCount++
    }
    Write-Host ("F012_IDNA_VECTOR_SUMMARY passed={0}" -f $validIdnaVectorCount)
    $expectedCanonical = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; endpoint_port=6001; public_hostname='fass.de'}
    $divergentLocal = [pscustomobject]@{destination='this-host'; service_object='ssh'; enabled=$true; remote_port=6001; public_hostname='FASS.DE.'}
    $divergentCurrent = ConvertTo-FrpV24ManagedDefinition -Record $divergentLocal
    Assert-FrpTrue (-not (Test-FrpV24ManagedDefinitionEqual -Current $divergentCurrent -Expected $expectedCanonical)) 'noncanonical local spelling is not treated as the Server canonical echo'
    if ($HostnameOnly) {
        $dHost = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; public_hostname='app.example.com'}
        $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000011' 'set' 'web-host' $dHost $null))
        Assert-FrpEqual 0 $rc 'hostname request applies'
        Assert-FrpEqual 'app.example.com' $script:setCalls[0].PublicHostname 'hostname reaches ordinary Agent setter'
        Assert-FrpEqual 'app.example.com' $script:map['web-host'].public_hostname 'hostname persists in Agent record'
        Write-FrpTestPass 'v24-managed-remote-service-hostname'
        return
    }
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000001' 'set' 'web' $d $null))
    Assert-FrpEqual 0 $rc 'create returns success'
    Assert-FrpEqual 1 $script:setCalls.Count 'create applies once'
    Assert-FrpTrue $script:setCalls[0].RequireServer 'managed apply requires the live Server'
    Assert-FrpEqual 'this-host' $script:setCalls[0].Destination 'create destination'
    Assert-FrpEqual 1 $script:reported.Count 'create result reported in the next lifecycle POST'
    Assert-FrpEqual 'APPLIED' $script:reported[0][0].status 'create status'
    Assert-FrpEqual '' $script:reported[0][0].reason 'create reason is empty'
    Assert-FrpEqual 'rsreq_0000000000000001' $script:reported[0][0].id 'create id echoed'

    # Per-service hostname is an optional, typed desired field and must survive
    # the ordinary Agent apply and persisted record path.
    Reset-Run
    $dHost = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; public_hostname='app.example.com'}
    Reset-Run
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000011' 'set' 'web-host' $dHost $null))
    Assert-FrpEqual 0 $rc 'hostname request applies'
    Assert-FrpEqual 'app.example.com' $script:setCalls[0].PublicHostname 'hostname reaches ordinary Agent setter'
    Assert-FrpEqual 'app.example.com' $script:map['web-host'].public_hostname 'hostname persists in Agent record'

    # 2. edit preserves the public endpoint port; matching expected definition.
    Reset-Run
    $exp = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; endpoint_port=6001}
    $d2 = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$false}
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000002' 'set' 'web' $d2 $exp))
    Assert-FrpEqual 0 $rc 'edit returns success'
    Assert-FrpEqual 6001 ([int]$script:map['web'].remote_port) 'edit keeps public port'
    Assert-FrpEqual $false ([bool]$script:map['web'].enabled) 'edit disabled'

    # 3. conflict: Agent changed locally; nothing is applied.
    Reset-Run
    $stale = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; endpoint_port=6001}
    $d3 = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true}
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000003' 'set' 'web' $d3 $stale))
    Assert-FrpEqual 1 $rc 'conflict returns failure'
    Assert-FrpEqual 0 $script:setCalls.Count 'conflict applies nothing'
    Assert-FrpEqual 'FAILED' $script:reported[0][0].status 'conflict status'
    Assert-FrpEqual 'CONFLICT' $script:reported[0][0].reason 'conflict reason'
    Assert-FrpEqual $false ([bool]$script:map['web'].enabled) 'conflict preserves local edit'

    # 4. replay of an already-applied request id never re-applies over later local edits.
    Reset-Run
    $script:map['web'].enabled = $true
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000002' 'set' 'web' $d2 $exp))
    Assert-FrpEqual 0 $script:setCalls.Count 'replay does not re-apply'
    Assert-FrpEqual $true ([bool]$script:map['web'].enabled) 'replay preserves later local edit'
    Assert-FrpEqual 'APPLIED' $script:reported[0][0].status 'replay re-reports the recorded APPLIED'
    Assert-FrpEqual 0 $rc 'replay of APPLIED is success'

    # 5. STARTED receipt (crash after start, before result) whose effect is NOT in place is
    # reported INTERRUPTED and not retried.
    Reset-Run
    $script:map['web'].enabled = $false
    $receiptPath = Get-FrpV24ManagedRequestReceiptPath
    $store = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
    $started = [ordered]@{}
    foreach ($p in $store.PSObject.Properties) { $started[$p.Name] = [ordered]@{status=[string]$p.Value.status; reason=[string]$p.Value.reason} }
    $started['rsreq_0000000000000005'] = [ordered]@{status='STARTED'; reason=''}
    [System.IO.File]::WriteAllText($receiptPath, ($started | ConvertTo-Json -Depth 4))
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000005' 'set' 'web' $d3 $exp))
    Assert-FrpEqual 0 $script:setCalls.Count 'interrupted request is never retried'
    Assert-FrpEqual 'INTERRUPTED' $script:reported[0][0].reason 'interrupted reason'
    Assert-FrpEqual 1 $rc 'interrupted is failure'
    $script:map['web'].enabled = $true

    # 5b. STARTED receipt whose effect was already saved (crash after apply, before the result)
    # reports the real outcome and is still never re-applied; a delete that is gone is APPLIED.
    Reset-Run
    $script:map['web'] = [pscustomobject]@{name='web'; destination='this-host'; service_object='ssh'; enabled=$true
        v24_remote_service=$true; remote_port=6001; pending_allocation=$false}
    $store = Read-FrpV24ManagedRequestReceipts
    $store['rsreq_00000000000000b1'] = [ordered]@{status='STARTED'; reason=''}
    Save-FrpV24ManagedRequestReceipts -Store $store
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_00000000000000b1' 'set' 'web' $d3 $exp))
    Assert-FrpEqual 0 $script:setCalls.Count 'recovered request is never re-applied'
    Assert-FrpEqual 'FAILED' $script:reported[0][0].status 'saved set requires runtime evidence before APPLIED'
    Assert-FrpEqual 'ACTIVATION_PENDING' $script:reported[0][0].reason 'saved set awaits runtime evidence'
    Assert-FrpEqual 1 $rc 'recovered set awaits verification'
    Reset-Run
    $store = Read-FrpV24ManagedRequestReceipts
    $store['rsreq_00000000000000b2'] = [ordered]@{status='STARTED'; reason=''}
    Save-FrpV24ManagedRequestReceipts -Store $store
    $script:map.Remove('web')
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_00000000000000b2' 'delete' 'web' $null $exp))
    Assert-FrpEqual 0 $script:unsetCalls.Count 'recovered delete is never re-applied'
    Assert-FrpEqual 'APPLIED' $script:reported[0][0].status 'completed delete is reported APPLIED'
    $script:map['web'] = [pscustomobject]@{name='web'; destination='this-host'; service_object='ssh'; enabled=$true
        v24_remote_service=$true; remote_port=6001; pending_allocation=$false}

    # F-21: the record can be gone while the release remains queued after a crash.
    Reset-Run
    $store = Read-FrpV24ManagedRequestReceipts
    $store['rsreq_00000000000000b3'] = [ordered]@{status='STARTED'; reason=''}
    Save-FrpV24ManagedRequestReceipts -Store $store
    Add-FrpV24PendingDelete -Name 'recover-delete'
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_00000000000000b3' 'delete' 'recover-delete' $null $exp))
    Assert-FrpEqual 1 $rc 'pending release must not report completion'
    Assert-FrpEqual 'ACTIVATION_PENDING' $script:reported[0][0].reason 'recovery remains pending until Server release evidence'
    Assert-FrpEqual 0 $script:unsetCalls.Count 'recovery does not replay delete'
    Assert-FrpTrue (@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq 'recover-delete' }).Count -eq 1) 'queued release retained'
    Remove-FrpV24PendingDelete -Name 'recover-delete'

    # 6. delete with matching expected removes the service through ordinary unset (no prompt).
    Reset-Run
    $script:map['web'].enabled = $false
    $expDel = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$false; endpoint_port=6001}
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000006' 'delete' 'web' $null $expDel))
    Assert-FrpEqual 0 $rc 'delete returns success'
    Assert-FrpEqual 1 $script:unsetCalls.Count 'delete applies once'
    Assert-FrpTrue $script:unsetCalls[0].NoConfirm 'managed delete does not prompt'
    Assert-FrpTrue ($null -eq (Get-FrpV24RemoteRecord -Name 'web')) 'service removed'

    # 7. apply failure reports a bounded class and never leaks exception text.
    Reset-Run
    $script:failApply = $true
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000007' 'set' 'db' $d $null))
    Assert-FrpEqual 1 $rc 'apply failure is failure'
    Assert-FrpEqual 'APPLY_FAILED' $script:reported[0][0].reason 'apply failure reason'
    $wire = ($script:reported[0][0] | ConvertTo-Json -Compress)
    Assert-FrpTrue ($wire -notmatch 'secret|token|simulated') 'no raw exception text in the result'
    $script:failApply = $false

    # 8. a name queued for local deletion is a conflict, not an apply.
    Reset-Run
    Add-FrpV24PendingDelete -Name 'queued'
    $script:map['queued'] = [pscustomobject]@{name='queued'; destination='this-host'; service_object='ssh'; enabled=$true; v24_remote_service=$true; remote_port=6002; pending_allocation=$false}
    $expQ = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; endpoint_port=6002}
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000008' 'set' 'queued' $d $expQ))
    Assert-FrpEqual 'CONFLICT' $script:reported[0][0].reason 'pending local delete conflicts'
    Assert-FrpEqual 0 $script:setCalls.Count 'pending local delete applies nothing'
    Remove-FrpV24PendingDelete -Name 'queued'

    # 9. malformed or foreign requests are rejected as a whole before anything runs.
    Reset-Run
    $ok = New-Req 'rsreq_0000000000000009' 'set' 'ok' $d $null
    $foreign = New-Req 'rsreq_000000000000000a' 'set' 'ok' $d $null; $foreign.client_id = 'other-agent'
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @($ok, $foreign) } 'foreign client_id rejected'
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'bad' 'set' 'ok' $d $null)) } 'bad id rejected'
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_000000000000000b' 'set' 'bad name;rm' $d $null)) } 'bad name rejected'
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_000000000000000c' 'set' 'policy' $d $null)) } 'reserved name rejected'
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_000000000000000d' 'exec' 'ok' $d $null)) } 'unknown operation rejected'
    $extra = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; command='calc.exe'}
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_000000000000000e' 'set' 'ok' $extra $null)) } 'untyped desired field rejected'
    $strEnabled = [pscustomobject]@{destination='this-host'; service='ssh'; enabled='true'}
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_000000000000000f' 'set' 'ok' $strEnabled $null)) } 'non-boolean enabled rejected'
    $nine = @(1..9 | ForEach-Object { New-Req ('rsreq_{0:x16}' -f (100 + $_)) 'set' ('n' + $_) $d $null })
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests $nine } 'more than 8 requests rejected'
    Assert-FrpEqual 0 $script:setCalls.Count 'rejected batches apply nothing'
    Assert-FrpEqual 0 $script:reported.Count 'rejected batches report nothing'

    # 10. without management response authentication nothing is applied.
    Reset-Run
    Remove-Item -LiteralPath (Get-FrpIdentityMacPath) -Force
    Expect-Throw { Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_0000000000000010' 'set' 'ok' $d $null)) } 'unenrolled response authentication rejected'
    Assert-FrpEqual 0 $script:setCalls.Count 'no apply without response authentication'
    [System.IO.File]::WriteAllText((Get-FrpIdentityMacPath), 'macsecret')

    # 11. F-13: a delete whose Server release is only queued locally (Server unreachable) is a
    # local delete intent, not a synchronized completion: never report APPLIED, keep the
    # pending delete so `system synchronize` can finish it.
    Reset-Run
    $script:map['qdel'] = [pscustomobject]@{name='qdel'; destination='this-host'; service_object='ssh'; enabled=$true
        v24_remote_service=$true; remote_port=6001; pending_allocation=$false}
    $script:queueDelete = $true
    $expDel = [pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; endpoint_port=6001}
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @((New-Req 'rsreq_00000000000000c1' 'delete' 'qdel' $null $expDel))
    Assert-FrpEqual 1 $rc 'queued-only delete is not a success'
    Assert-FrpEqual 'FAILED' $script:reported[0][0].status 'queued-only delete is reported FAILED'
    Assert-FrpEqual 'ACTIVATION_PENDING' $script:reported[0][0].reason 'queued-only delete remains promotable'
    Assert-FrpTrue (@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq 'qdel' }).Count -eq 1) 'pending Server release is retained'
    Remove-FrpV24PendingDelete -Name 'qdel'

    # F-16: a request the Server cancelled after delivery is answered FAILED/CANCELLED and never applied.
    Reset-Run
    $cancelReq = New-Req 'rsreq_00000000000000d1' 'set' 'cancelme' $d $null
    $cancelReq | Add-Member -NotePropertyName cancel_requested -NotePropertyValue $true
    $rc = Invoke-FrpV24ManagedRemoteServiceRequests -Requests @($cancelReq)
    Assert-FrpEqual 1 $rc 'cancelled request is not a success'
    Assert-FrpEqual 0 $script:setCalls.Count 'cancelled request applies nothing'
    Assert-FrpEqual 'FAILED' $script:reported[0][0].status 'delivered cancellation status is FAILED'
    Assert-FrpEqual 'CANCELLED' $script:reported[0][0].reason 'cancelled reason'
    Assert-FrpTrue ($null -eq (Get-FrpV24RemoteRecord -Name 'cancelme')) 'cancelled request creates no service'

    Write-FrpTestPass 'v24-managed-remote-service-requests'
} finally { Remove-FrpWindowsTestRoot }
