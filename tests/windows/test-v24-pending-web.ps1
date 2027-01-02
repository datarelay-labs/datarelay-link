# Pending FQDN lifecycle uses only signed management/catalog, never FRP state.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $script:pending=$null
    $script:epoch='epoch-1'
    $script:writes=0
    $script:offline=$false
    $script:oldServer=$false
    $script:badAck=$false
    $script:failProjectionAfterWrite=$false
    $script:failNextCatalog=$false
    $script:nextId=0
    $script:domain='example.com'
    $script:selectorGeneration=1
    function Read-FrpClientState { return [pscustomobject]@{machine_id='fixture-agent';hostname='fixture-agent';services=@{}} }
    function ConvertTo-FrpV24RemoteMap { return @{} }
    function Confirm-FrpV24Destructive { return $true }
    function Test-FrpIsEnrolled { return $true }
    function Get-FrpV24RemoteRecord { return $null }
    function Get-FrpV24PendingDeletes { return @() }
    function Publish-FrpWebNow { }     # covered by test-web-connection.ps1
    function Update-FrpV24Runtime { throw 'pending FQDN must not activate runtime' }
    function Save-FrpV24ServiceMap { throw 'pending FQDN must not write FRP desired state' }
    function Get-CatalogFixture {
        $rows=@()
        if ($script:pending) { $rows+= (ConvertFrom-FrpJson -Json (Get-FrpCanonicalJson $script:pending)) }
        $catalog=@{serviceObjects=@(@{id='service-https';generation=$script:selectorGeneration;name='https';type='tcp';port=443;application='https'});ownedRemoteServices=@()}
        if (-not $script:oldServer) {
            $catalog['pendingWebPublicationCAS']=1
            $catalog['pendingWebAssignedHostname']=1
            $catalog['pendingWebSelectorCAS']=1
            $catalog['pendingWebPriorSelectorCAS']=1
            $catalog['pendingWebOriginIntent']=1
            $catalog['pendingWebDestinations']=@(@{name='this-host';review=@{
                object_id=$null;object_generation=$null;object_type=$null;target_host='127.0.0.1';
                target_mode='self';destination_client_id='fixture-agent'}})
            $catalog['publicationVersionCAS']=1
            $catalog['portPublicationEpochCAS']=1
            $catalog['portPublicationSelectorCAS']=1
            $catalog['pendingWebPublicationEpoch']=$script:epoch
            $catalog['ownedPendingWebPublications']=$rows
        }
        return (ConvertFrom-FrpJson -Json (Get-FrpCanonicalJson $catalog))
    }
    function Invoke-FrpV24MgmtRequest {
        param($Method,$Path,$Body)
        if ($script:offline) { throw 'ERROR: the request to the Link Server failed: offline fixture' }
        if ($Method -eq 'GET') {
            if ($script:failNextCatalog) {$script:failNextCatalog=$false;throw 'injected projection refresh failure'}
            Assert-FrpEqual '/v1/catalog' $Path 'only catalog reads'
            return (Get-CatalogFixture)
        }
        $script:writes++
        Assert-FrpEqual $script:epoch $Body.expected_server_epoch 'write is epoch bound'
        Assert-FrpEqual 1 $Body.protocol_version 'protocol version'
        $expected=Get-FrpV24PendingWebVersion -Record $script:pending
        Assert-FrpTrue (Test-FrpV24PendingWebVersionEqual -Left $expected -Right $Body.expected_publication_version) 'write uses reviewed publication CAS'
        if ($Body.expected_prior_selector) {
            Assert-FrpEqual (Get-FrpV24PendingWebSelectorReview -Body $script:pending -Catalog (Get-CatalogFixture)) (Get-FrpCanonicalJson $Body.expected_prior_selector) 'write carries reviewed prior selector'
        }
        if ($Method -eq 'DELETE') {
            Assert-FrpEqual '/v1/web-publications/portal' $Path 'dedicated cancellation path'
            $ack=@{name='portal';state='CANCELLED';id=$script:pending.id}
            $script:pending=$null
            return [pscustomobject]$ack
        }
        Assert-FrpEqual '/v1/web-publications' $Path 'dedicated reservation path'
        Assert-FrpEqual (Get-FrpV24PendingWebSelectorReview -Body $Body -Catalog (Get-CatalogFixture)) (Get-FrpCanonicalJson $Body.expected_selector) 'write carries exact reviewed selector'
        $gen=if ($script:pending) {$script:pending.generation+1} else {1}
        $id=if ($script:pending) {$script:pending.id} else {$script:nextId++; 'svc-'+$script:nextId}
        $intent=if ($Body.hostname -ceq 'auto') {'auto'} else {'explicit'}
        $hostValue=if ($intent -ceq 'explicit') {$Body.hostname}
            elseif ($Body.assigned_hostname) {$Body.assigned_hostname}
            elseif ($script:pending -and $script:pending.hostname_intent -ceq 'auto') {$script:pending.public_hostname}
            else {$Body.name+'.'+$script:domain}
        $oldOrigin=Get-FrpV24OriginFields -Record $script:pending
        if ($oldOrigin.Count -or $Body.origin_fields) {Assert-FrpEqual 1 $Body.origin_contract 'negotiated origin intent'}
        $script:pending=@{id=$id;name=$Body.name;generation=$gen;server_epoch=$script:epoch
            state='PENDING_INGRESS';publication_mode='fqdn';public_port=$null
            destination=$Body.destination;service=$Body.service;desired_enabled=$Body.enabled
            application=$Body.application;public_scheme=$Body.public_scheme;tls_mode=$Body.tls_mode
            hostname_intent=$intent;public_hostname=$hostValue}
        foreach ($key in $oldOrigin.Keys) {$script:pending[$key]=$oldOrigin[$key]}
        if ($Body.origin_fields) {
            foreach ($key in $Body.origin_fields.Keys) {
                if ($null -eq $Body.origin_fields[$key] -or $Body.origin_fields[$key] -ceq 'none') {$script:pending.Remove($key)}
                else {$script:pending[$key]=$Body.origin_fields[$key]}
            }
        }
        if ($script:failProjectionAfterWrite) {
            $script:failProjectionAfterWrite=$false
            $script:failNextCatalog=$true
        }
        $ack=ConvertTo-FrpPlainObject $script:pending
        if ($script:badAck) { $ack['generation']=999 }
        return [pscustomobject]$ack
    }
    $fields=@{service='https';enabled=$true;tls_mode='passthrough'}
    Assert-FrpEqual 0 (Invoke-FrpV24PendingWebChange -Name portal -Fields $fields -Quiet) 'create pending FQDN'
    $observed=Get-FrpV24PendingWebRecord -Name portal -Catalog (Read-FrpV24ReviewCatalog)
    Assert-FrpEqual 'this-host' $observed.destination 'new destination defaults to this-host'
    Assert-FrpEqual 'portal.example.com' $observed.public_hostname 'assigned FQDN persisted only in catalog'
    $savedPending=$script:pending
    $script:pending=$null
    Save-FrpV24CatalogCache -Catalog (Get-CatalogFixture)
    $script:pending=$savedPending
    $cacheBefore=Get-Content -Raw -LiteralPath (Get-FrpV24CatalogCachePath)
    $writesBefore=$script:writes
    $found=Resolve-FrpV24PendingWebForEdit -Name PORTAL
    Assert-FrpEqual $observed.id $found.id 'discover server-created FQDN before local sync'
    Assert-FrpEqual $cacheBefore (Get-Content -Raw -LiteralPath (Get-FrpV24CatalogCachePath)) 'discovery does not write cache'
    Assert-FrpEqual $writesBefore $script:writes 'discovery is read-only'
    $reviewed=@{epoch=$found.server_epoch;version=(Get-FrpV24PendingWebVersion -Record $found)}
    $display=Format-FrpV24PendingWebRecord -Row $observed
    Assert-FrpTrue ($display -match 'PENDING_INGRESS' -and $display -match 'not verified from outside yet' -and $display -notmatch 'HEALTHY') 'pending display never claims route availability'
    Assert-FrpEqual 0 (Invoke-FrpV24PendingWebChange -Name portal -Fields @{enabled=$false} -Reviewed $reviewed -Quiet) 'patch pending desired state'
    Assert-FrpTrue (-not $script:pending.desired_enabled) 'disabled intent persisted'
    Assert-FrpEqual 'passthrough' $script:pending.tls_mode 'unrelated edit preserves TLS'
    $script:pending.generation++
    $before=$script:writes
    $rejected=$false
    try { Invoke-FrpV24PendingWebChange -Name portal -Fields @{enabled=$true} -Quiet | Out-Null }
    catch { $rejected=$_.Exception.Message -match 'PUBLICATION_CONFLICT' }
    Assert-FrpTrue $rejected 'changed observed version requires review'
    Assert-FrpEqual $before $script:writes 'conflict never retries mutation'
    $script:oldServer=$true
    Save-FrpV24CatalogCache -Catalog (Get-CatalogFixture)
    Assert-FrpTrue ($null -ne (Get-FrpV24PendingWebRecord -Name portal -Catalog (Read-FrpV24ReviewCatalog) -AllowRetained)) 'older Server retains pending projection'
    $rejected=$false
    try { Assert-FrpV24NoPendingWebPortMutation -Name portal -Catalog (Get-CatalogFixture) } catch { $rejected=$_.Exception.Message -match 'PUBLICATION_CONFLICT' }
    Assert-FrpTrue $rejected 'legacy port mutation cannot discard pending FQDN'
    $rejected=$false
    try { Invoke-FrpV24PendingWebChange -Name portal -Fields @{enabled=$true} -Quiet | Out-Null } catch { $rejected=$_.Exception.Message -match 'does not support' }
    Assert-FrpTrue $rejected 'old Server does not fall back'
    Assert-FrpEqual $before $script:writes 'old Server receives no mutation'
    $script:oldServer=$false
    $script:offline=$true
    $rejected=$false
    try { Invoke-FrpV24PendingWebChange -Name portal -Fields @{enabled=$true} -Quiet | Out-Null } catch { $rejected=$true }
    Assert-FrpTrue $rejected 'offline pending FQDN fails closed'
    Assert-FrpEqual $before $script:writes 'offline does not queue or send write'
    $script:offline=$false
    $script:badAck=$true
    $rejected=$false
    try { Invoke-FrpV24PendingWebChange -Name portal -Fields @{enabled=$true} -Quiet | Out-Null } catch { $rejected=$_.Exception.Message -match 'RECOVERY_REQUIRED' }
    Assert-FrpTrue $rejected 'malformed acknowledgment is not success'
    Assert-FrpEqual ($before+1) $script:writes 'uncertain mutation not automatically retried'
    $script:badAck=$false
    Save-FrpV24CatalogCache -Catalog (Get-CatalogFixture)
    Assert-FrpEqual 0 (Invoke-FrpV24PendingWebChange -Name portal -Cancel -NoConfirm -Quiet) 'cancel pending FQDN using CAS'
    Assert-FrpTrue ($null -eq $script:pending) 'Server reservation removed'
    Assert-FrpEqual 0 @(Get-FrpV24PendingWebRecords -Catalog (Read-FrpV24ReviewCatalog) -AllowRetained).Count 'signed absence clears retained projection'
    # Real Bundle parse/plan/apply/export with mocked signed catalog transport.
    $file=Join-Path $env:FRP_WINDOWS_ROOT 'fqdn.yaml'
    @'
configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      publication: fqdn
      service: https
      hostnameIntent: auto
      tlsMode: passthrough
      enabled: true
'@ | Set-Content -LiteralPath $file
    $before=$script:writes
    $plan=Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $file)
    Assert-FrpEqual 'CREATE' $plan[0].op 'Bundle stages new pending FQDN'
    Assert-FrpEqual $before $script:writes 'plan is read-only'
    Assert-FrpEqual 0 (Invoke-FrpV24AgentBundleApply -Path $file) 'Bundle creates without activating FRP'
    $export=Join-Path $env:FRP_WINDOWS_ROOT 'export.yaml'
    $snapshot=Export-FrpV24AgentBundleText
    Set-Content -LiteralPath $export -Value $snapshot
    Assert-FrpTrue ($snapshot -match "hostnameIntent: 'auto'" -and $snapshot -match "publicHostname: 'portal.example.com'") 'export keeps auto assignment'
    Assert-FrpEqual 'NO_CHANGE' (Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $export))[0].op 'export roundtrip is no-op'
    $oldId=$script:pending.id
    $delete=Join-Path $env:FRP_WINDOWS_ROOT 'delete.yaml'
    @'
configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      state: absent
      publication: fqdn
'@ | Set-Content -LiteralPath $delete
    $deleteReview=Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $delete)
    Assert-FrpEqual 'fqdn' $deleteReview[0].item.publication 'absence preserves reviewed FQDN mode'
    $wrong=Join-Path $env:FRP_WINDOWS_ROOT 'wrong-mode.yaml'
    (Get-Content -Raw $delete).Replace('publication: fqdn','publication: port') | Set-Content -LiteralPath $wrong
    $rejected=$false
    try { Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $wrong) | Out-Null }
    catch {$rejected=$_.Exception.Message -match 'requires separate review'}
    Assert-FrpTrue $rejected 'explicit Port absence cannot cancel an FQDN'
    (Get-Content -Raw $delete).Replace('publication: fqdn','publication: fqdn' + [Environment]::NewLine + '      service: https') | Set-Content -LiteralPath $wrong
    $rejected=$false
    try { Read-FrpV24AgentBundle -Path $wrong | Out-Null }
    catch {$rejected=$_.Exception.Message -match 'present-state'}
    Assert-FrpTrue $rejected 'typed absence still forbids present-state fields'
    $script:selectorGeneration++
    $before=$script:writes
    $rejected=$false
    try { Assert-FrpV24PendingWebBundleReview -Changes $deleteReview } catch {$rejected=$_.Exception.Message -match 'prior FQDN selector changed'}
    Assert-FrpTrue $rejected 'prior-only deletion selector is fenced'
    Assert-FrpEqual $before $script:writes 'stale cancellation sends no write'
    Assert-FrpEqual 0 (Invoke-FrpV24AgentBundleApply -Path $delete) 'Bundle cancels pending FQDN'
    Assert-FrpTrue ($null -eq $script:pending) 'cancel removed reservation'
    Assert-FrpEqual 'NO_CHANGE' (Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $delete))[0].op 'typed FQDN absence is idempotent'
    $script:domain='new.example.com'
    Assert-FrpEqual 0 (Invoke-FrpV24AgentBundleApply -Path $export) 'reapplying prior snapshot restores exact auto hostname'
    Assert-FrpEqual 'portal.example.com' $script:pending.public_hostname 'domain change does not replace assigned name'
    Assert-FrpTrue ($oldId -ne $script:pending.id) 'cancel/restore receives new publication identity'
    $patch=Join-Path $env:FRP_WINDOWS_ROOT 'patch.yaml'
    @'
configurationBundle:
  context: agent
  remoteServices:
    - name: portal
      enabled: false
'@ | Set-Content -LiteralPath $patch
    $stale=Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $patch)
    $script:pending.generation++
    $before=$script:writes
    $rejected=$false
    try { Assert-FrpV24PendingWebBundleReview -Changes $stale } catch {$rejected=$_.Exception.Message -match 'PUBLICATION_CONFLICT'}
    Assert-FrpTrue $rejected 'stale reviewed Bundle rejected'
    Assert-FrpEqual $before $script:writes 'review conflict sends no write'
    Save-FrpV24CatalogCache -Catalog (Get-CatalogFixture)
    $stale=Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $patch)
    $script:selectorGeneration++
    $before=$script:writes
    $rejected=$false
    try { Assert-FrpV24PendingWebBundleReview -Changes $stale } catch {$rejected=$_.Exception.Message -match 'PUBLICATION_CONFLICT'}
    Assert-FrpTrue $rejected 'selector generation changes invalidate reviewed Bundle'
    Assert-FrpEqual $before $script:writes 'stale selector never sends write'
    $script:failProjectionAfterWrite=$true
    $output=@(& {Invoke-FrpV24AgentBundleApply -Path $patch} 6>&1)
    Assert-FrpTrue (($output -join [Environment]::NewLine) -match 'Previous configuration was restored') 'acknowledged write compensated on refresh failure'
    Assert-FrpTrue $script:pending.desired_enabled 'compensated original desired state'
    $script:badAck=$true
    $output=@(& {Invoke-FrpV24AgentBundleApply -Path $patch} 6>&1)
    Assert-FrpTrue (($output -join [Environment]::NewLine) -match 'RECOVERY_REQUIRED') 'unknown write outcome requires review'
    $script:badAck=$false
    Save-FrpV24CatalogCache -Catalog (Get-CatalogFixture)
    # Wizard reuses reviewed mutation; cancellation and selective edit preserve intent.
    . (Join-Path $script:WindowsLib 'FrpInteractive.ps1')
    function Invoke-FrpWithClientLock {param($Action) & $Action}
    $script:answers=New-Object System.Collections.Queue
    function Read-FrpInteractiveLine {param($Prompt,[switch]$NoCompletion) if ($script:answers.Count) {return [string]$script:answers.Dequeue()} return $null}
    $current=Get-FrpV24PendingWebRecord -Name portal -Catalog (Get-CatalogFixture)
    $before=$script:writes
    $script:answers.Enqueue('0')
    Invoke-FrpInteractivePendingWebWizard -Name portal -Catalog (Get-CatalogFixture) -Current $current -Initial @{name='portal';publication='fqdn'}
    Assert-FrpEqual $before $script:writes 'Wizard cancel sends no write'
    foreach ($answer in @('2','3','enabled','1')) {$script:answers.Enqueue($answer)}
    Invoke-FrpInteractivePendingWebWizard -Name portal -Catalog (Get-CatalogFixture) -Current $current -Initial @{name='portal';publication='fqdn'}
    Assert-FrpTrue $script:pending.desired_enabled 'Wizard selective edit sets desired state'
    Assert-FrpEqual 'portal.example.com' $script:pending.public_hostname 'Wizard preserves assigned hostname'
    Assert-FrpEqual 'passthrough' $script:pending.tls_mode 'Wizard preserves unrelated TLS intent'
    Assert-FrpEqual 0 (Invoke-FrpV24PendingWebChange -Name portal -Fields @{
        tls_mode='server';origin_host='backend.internal:8443';origin_tls_name='backend.internal';origin_trust_ref='private-origin'} -Quiet) 'set advanced origin intent'
    $snapshot=Export-FrpV24AgentBundleText
    Assert-FrpTrue ($snapshot -match 'originHost:' -and $snapshot -match 'originTlsName:' -and $snapshot -match 'originTrustRef:') 'export preserves advanced origin'
    Set-Content -LiteralPath $export -Value $snapshot
    Assert-FrpEqual 'NO_CHANGE' (Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $export))[0].op 'advanced origin export roundtrip'
    Assert-FrpEqual 0 (Invoke-FrpV24PendingWebChange -Name portal -Fields @{
        tls_mode='passthrough';origin_host='none';origin_tls_name='none';origin_trust_ref='none'} -Quiet) 'explicit clear before passthrough'
    Assert-FrpEqual 0 (Get-FrpV24OriginFields -Record $script:pending).Count 'origin fields cleared'
    # A new Web service is published by hostname, by the same rule as on the other platforms.
    $catalog=Get-CatalogFixture
    foreach ($field in @('pendingWebFqdnFirst','pendingWebNames')) {$catalog | Add-Member -NotePropertyName $field -NotePropertyValue 1}
    $catalog.serviceObjects+=[pscustomobject]@{id='service-ssh';generation=1;name='ssh';type='tcp';port=22;application='ssh'}
    Assert-FrpTrue (Test-FrpV24NewWebFqdnFirst -Name fresh -Service https -Catalog $catalog) 'a new Web service gets a hostname'
    Assert-FrpTrue (Test-FrpV24NewWebFqdnFirst -Name fresh -Service https -Fields @{hostname='shop'} -Catalog $catalog) 'so does one with a chosen name'
    Assert-FrpTrue (-not (Test-FrpV24NewWebFqdnFirst -Name fresh -Service https -Fields @{hostname='none'} -Catalog $catalog)) 'hostname none asks for a Port'
    Assert-FrpTrue (-not (Test-FrpV24NewWebFqdnFirst -Name fresh -Service ssh -Catalog $catalog)) 'other services keep a Port'
    Assert-FrpTrue (-not (Test-FrpV24NewWebFqdnFirst -Name fresh -Service https -Catalog (Get-CatalogFixture))) 'an older Server keeps its Port default'
    foreach ($case in @(@('name: fresh, service: https, enabled: true',$true),@('name: fresh, service: https, enabled: true, publicHostname: shop',$true),
            @('name: fresh, service: https, enabled: true, publicHostname: null',$false),@('name: fresh, service: https, enabled: true, publication: port',$false),
            @('name: fresh, service: ssh, enabled: true',$false),@('name: fresh, service: https, state: absent, enabled: true',$false))) {
        $item=[ordered]@{state='present'}
        foreach ($pair in ($case[0] -split ', ')) {$key,$value=$pair -split ': '; $item[$key]=if ($value -ceq 'null') {$null} elseif ($value -ceq 'true') {$true} else {$value}}
        Assert-FrpEqual $case[1] (Test-FrpV24BundleNewWebItem -Item ([pscustomobject]$item) -Catalog $catalog) ('Bundle item: '+$case[0])
    }
    Save-FrpV24CatalogCache -Catalog (Get-CatalogFixture)
    $script:offline=$true
    $refused=''
    try {$null=Test-FrpV24NewWebFqdnFirst -Name fresh -Service https} catch {$refused=$_.Exception.Message}
    $script:offline=$false
    Assert-FrpTrue ($refused -match 'The Server does not answer' -and $refused -match 'No changes were applied') 'no silent Port while the Server is away'
    # The state is what is known of it from outside, not that the Agent is connected.
    $row=ConvertFrom-FrpJson -Json (Get-FrpCanonicalJson $script:pending)
    $row.desired_enabled=$true
    $row | Add-Member -NotePropertyName external -NotePropertyValue ([pscustomobject]@{state='TLS_FAILED';detail='x';advice='y'})
    Assert-FrpTrue ((Format-FrpV24PendingWebRecord -Row $row -Running (Get-FrpWebRunningNames)) -match 'State       : PENDING_INGRESS') 'no connection yet'
    function Test-FrpWebServiceRunning { return $true }
    Assert-FrpTrue ((Format-FrpV24PendingWebRecord -Row $row) -match 'State       : UNVERIFIED' ) 'a name with a TLS error is not shown as ready'
    $row.external=[pscustomobject]@{state='VERIFIED';detail='';advice=''}
    Assert-FrpTrue ((Format-FrpV24PendingWebRecord -Row $row) -match 'State       : INGRESS_READY' ) 'a verified name is'
    Write-FrpTestPass 'test-v24-pending-web'
} finally { Remove-FrpWindowsTestRoot }
