# FrpV24.ps1 — canonical v2.4 Windows Agent public surface.
# Windows keeps its native process implementation, while public state and
# management operations follow the shared Remote Service / Bundle contract.
if ((Test-Path variable:script:FrpV24Loaded) -and $script:FrpV24Loaded) { return }
$script:FrpV24Loaded = $true

function Get-FrpV24MgmtBaseUrl {
    if ($env:DRLINK_MGMT_URL) { return ([string]$env:DRLINK_MGMT_URL).TrimEnd('/') }
    if (-not (Test-Path -LiteralPath (Get-FrpStatePath))) { return $null }
    $state = Read-FrpClientState
    foreach ($name in @('mgmt_url','management_url','allocator_url','allocator_public_url')) {
        if (-not (Test-FrpObjectHasProperty -Object $state -Name $name)) { continue }
        $value = ([string]$state.$name).Trim()
        if (-not $value) { continue }
        try {
            $u = [Uri]$value
            return ('{0}://{1}' -f $u.Scheme, $u.Authority)
        } catch {
            return $value.TrimEnd('/')
        }
    }
    return $null
}
function Get-FrpV24MgmtOperation {
    param([string]$Method, [string]$Path)
    $m = ([string]$Method).ToUpperInvariant()
    if ($m -eq 'GET' -and $Path -eq '/v1/catalog') { return 'catalog.read' }
    if ($m -eq 'POST' -and $Path -eq '/v1/remote-services') { return 'remote-service.set' }
    if ($m -eq 'POST' -and $Path -eq '/v1/remote-services-status') { return 'remote-service.status' }
    if ($m -eq 'POST' -and $Path -eq '/v1/agent-lifecycle') { return 'agent.lifecycle' }
    if ($m -eq 'POST' -and $Path -eq '/v1/ai-jobs/claim') { return 'ai-job.claim' }
    if ($m -eq 'POST' -and $Path -eq '/v1/ai-jobs/complete') { return 'ai-job.complete' }
    if ($m -eq 'DELETE' -and $Path -match '^/v1/remote-services/[^/]+$') { return 'remote-service.delete' }
    throw 'ERROR: unsupported management operation'
}

function Get-FrpV24FixtureResponse {
    param([string]$Method, [string]$Path, $Body)
    $root = [string]$env:FRP_WINDOWS_V24_FIXTURE_DIR
    if (-not $root) { return $null }
    if ($env:FRP_WINDOWS_V24_FIXTURE_OFFLINE -eq '1') {
        throw 'ERROR: allocator request failed: simulated Server offline'
    }
    if ($Method -eq 'GET' -and $Path -eq '/v1/catalog') {
        $raw = Get-Content -LiteralPath (Join-Path $root 'catalog.json') -Raw
        return ($raw | ConvertFrom-Json)
    }
    if ($Method -eq 'DELETE') {
        return [pscustomobject]@{ status = 'DELETED'; name = [Uri]::UnescapeDataString(($Path -split '/')[-1]) }
    }
    if ($Method -eq 'POST' -and $Path -eq '/v1/remote-services') {
        $port = 6001
        if ($Body.preserve_endpoint_port) { $port = [int]$Body.preserve_endpoint_port }
        return [pscustomobject]@{
            name = [string]$Body.name
            destination = [string]$Body.destination
            destination_client_id = $Body.destination_client_id
            service = [string]$Body.service
            enabled = [bool]$Body.enabled
            status = $(if ([bool]$Body.enabled) { 'DEGRADED' } else { 'DISABLED' })
            endpoint_host = 'fixture.example.test'
            endpoint_port = $port
            pool_class = [string]$Body.pool_class
            pending_allocation = 0
            reason = $(if ([bool]$Body.enabled) { 'Runtime activation pending.' } else { '' })
            runtime_verified = $false
            target_host = [string]$Body.target_host
            target_port = [int]$Body.target_port
            target_mode = [string]$Body.target_mode
        }
    }
    throw 'ERROR: unsupported v2.4 fixture request'
}
function Invoke-FrpV24MgmtRequest {
    param([string]$Method, [string]$Path, $Body = $null, [int]$TimeoutSec = 30)
    $op = Get-FrpV24MgmtOperation -Method $Method -Path $Path
    $aiJob = $op -in @('ai-job.claim', 'ai-job.complete')
    # A job response must never use the unsigned local fixture adapter.
    if (-not $aiJob) {
        $fixture = Get-FrpV24FixtureResponse -Method $Method -Path $Path -Body $Body
        if ($null -ne $fixture) { return $fixture }
    }
    if (-not (Test-FrpIsEnrolled)) { throw 'ERROR: Agent is not enrolled' }
    $base = Get-FrpV24MgmtBaseUrl
    if (-not $base) { throw 'ERROR: Server management URL is not configured' }
    $state = Read-FrpClientState
    $machineId = [string]$state.machine_id
    if (-not $machineId) { throw 'ERROR: management identity is incomplete' }
    $bodyText = ''
    if ($null -ne $Body) { $bodyText = Get-FrpCanonicalJson -Object $Body }
    $ts = [int64]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    $nonce = New-FrpNonce
    $message = Get-FrpSignedMessage -MachineId $machineId -Body $bodyText -Timestamp $ts -Nonce $nonce -Op $op -Method $Method -Path $Path
    $privatePem = Read-FrpIdentityKey
    $signature = Protect-FrpSignMessage -PrivatePem $privatePem -Message $message
    $privatePem = $null
    $headers = @{
        'X-Machine-Id' = $machineId
        'X-Mgmt-Auth' = '1'
        'X-Timestamp' = [string]$ts
        'X-Mgmt-Nonce' = $nonce
        'X-Mgmt-Signature' = $signature
    }
    $url = $base.TrimEnd('/') + $Path
    $wireBody = $bodyText
    if ($Method -eq 'GET') { $wireBody = $null }
    $raw = Invoke-FrpHttpsJson -Method $Method -Url $url -Body $wireBody -Headers $headers -TimeoutSec $TimeoutSec
    if (-not $raw) {
        if ($aiJob) { throw 'ERROR: missing signed AI job response' }
        return [pscustomobject]@{}
    }
    $data = ConvertFrom-FrpJson -Json $raw
    if ($data.error) { throw ('ERROR: Server management request failed: {0}' -f [string]$data.error) }
    $props = @($data.PSObject.Properties.Name)
    if ($aiJob -and $props -notcontains 'response_hmac') { throw 'ERROR: missing signed AI job response HMAC' }
    if ((Test-FrpObjectHasProperty -Object $Body -Name 'expected_publication_version') -and $props -notcontains 'response_hmac') {
        throw 'ERROR: missing signed publication mutation acknowledgment'
    }
    if ($op -eq 'catalog.read' -and ($props -contains 'ownedRemoteServices' -or $props -contains 'publicationVersionCAS') -and $props -notcontains 'response_hmac') {
        throw 'ERROR: missing signed Server publication authority HMAC'
    }
    if ($props -contains 'response_hmac') {
        $received = [string]$data.response_hmac
        $plain = ConvertTo-FrpPlainObject $data
        $plain.Remove('response_hmac')
        $mac = Read-FrpIdentityMac
        $expected = Get-FrpHmacHex -Secret $mac -Message (Get-FrpCanonicalJson -Object $plain)
        if (-not (Test-FrpFixedTimeEquals -Left $received -Right $expected -IgnoreCase)) {
            throw 'ERROR: Server management response failed integrity verification'
        }
        $data.PSObject.Properties.Remove('response_hmac')
    }
    return $data
}

function Get-FrpV24CatalogCachePath {
    return (Join-Path (Get-FrpStateDir) 'v24-catalog.json')
}

function Save-FrpV24CatalogCache {
    param([Parameter(Mandatory=$true)]$Catalog)
    Initialize-FrpDirectories
    $path = Get-FrpV24CatalogCachePath
    $tmp = $path + '.tmp'
    [System.IO.File]::WriteAllText($tmp, ($Catalog | ConvertTo-Json -Depth 12) + [Environment]::NewLine)
    Restrict-FrpFileAcl -Path $tmp
    Move-Item -LiteralPath $tmp -Destination $path -Force
    Restrict-FrpFileAcl -Path $path
}

function Get-FrpV24Catalog {
    try {
        $catalog = Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
        Save-FrpV24CatalogCache -Catalog $catalog
        return $catalog
    } catch {
        if (-not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { throw }
        $path = Get-FrpV24CatalogCachePath
        if (Test-Path -LiteralPath $path) {
            return ((Get-Content -LiteralPath $path -Raw) | ConvertFrom-Json)
        }
        throw
    }
}

function Get-FrpV24ServiceObject {
    param([Parameter(Mandatory=$true)][string]$Name, $Catalog)
    if ($null -eq $Catalog) { $Catalog = Get-FrpV24Catalog }
    foreach ($item in @($Catalog.serviceObjects)) {
        if ([string]$item.name -ieq $Name) {
            $type = ([string]$item.type).ToLowerInvariant()
            if ($type -eq 'udp') { throw 'ERROR: UDP Service Object cannot be used by a Remote Service' }
            if ($type -ne 'tcp' -and $type -ne 'fixed-tcp') {
                throw 'ERROR: unsupported Service Object type for Remote Service'
            }
            return $item
        }
    }
    throw ('ERROR: Service Object not found: {0}' -f $Name)
}
function Get-FrpV24LegacyPublication {
    param($Item, $Catalog)
    $matches = @($Catalog.ownedRemoteServices | Where-Object { $_ -and [string]$_.name -ieq [string]$Item.id })
    if ($matches.Count -eq 0) { return $null }
    if ($matches.Count -ne 1) { throw 'ERROR: duplicate Server publication authority; no legacy binding inferred' }
    $record = $matches[0]
    $state = Read-FrpClientState
    $expectedPool = ''
    $objects = @($Catalog.serviceObjects | Where-Object {
        [string]$_.id -ceq [string]$record.service_object_id -and
        [string]$_.name -ieq [string]$record.service -and
        [string]$_.type -in @('tcp','fixed-tcp') -and [int]$_.port -eq [int]$record.target_port
    })
    if ($objects.Count -eq 1) {
        $expectedPool = $(if ($objects[0].type -eq 'fixed-tcp') { 'fixed-tcp' } else { 'normal' })
    }
    if (-not $record.publication_id -or [int]$record.generation -lt 1 -or
        [string]$record.machine_id -cne [string]$state.machine_id -or
        -not $record.service_object_id -or -not $record.service -or -not $record.destination -or
        -not $record.target_host -or [int]$record.target_port -ne [int]$Item.local_port -or
        [int]$record.endpoint_port -ne [int]$Item.remote_port -or
        [int]$record.endpoint_port -lt 1 -or $record.pending_allocation -or $record.delete_pending -or
        $objects.Count -ne 1 -or [string]$record.pool_class -ne $expectedPool) {
        throw ('ERROR: Server publication authority conflicts with legacy service {0}; inspect existing reference and reservation. No binding inferred.' -f $Item.id)
    }
    # Local runtime health cannot be established by a configuration receipt.
    $record | Add-Member -NotePropertyName status -NotePropertyValue $(if ($record.enabled) { 'DEGRADED' } else { 'DISABLED' }) -Force
    $record | Add-Member -NotePropertyName reason -NotePropertyValue 'Runtime activation pending.' -Force
    return $record
}

function Resolve-FrpV24LegacyServiceName {
    param([Parameter(Mandatory=$true)]$Item, [Parameter(Mandatory=$true)]$Catalog)
    $preset = ([string]$Item.preset).Trim().ToLowerInvariant()
    $port = 0
    try { $port = [int]$Item.local_port } catch { $port = 0 }

    if ($preset -in @('ssh','http','https','tcp')) {
        foreach ($sobj in @($Catalog.serviceObjects)) {
            if ([string]$sobj.name -ieq $preset -and [string]$sobj.type -in @('tcp','fixed-tcp')) {
                if ($port -le 0 -or [int]$sobj.port -eq $port) { return [string]$sobj.name }
            }
        }
    }

    $matches = @($Catalog.serviceObjects | Where-Object {
        ([string]$_.type -in @('tcp','fixed-tcp')) -and $port -gt 0 -and [int]$_.port -eq $port
    })
    if ($matches.Count -eq 1) { return [string]$matches[0].name }

    $name = [string]$Item.id
    throw (
        "ERROR: legacy service '{0}' cannot be mapped unambiguously to a Server Service Object (local port {1}). " +
        "Create one matching TCP/Fixed TCP Service Object on the Server, then run: system synchronize"
    ) -f $name, $port
}

function Resolve-FrpV24LegacyDestinationName {
    param([Parameter(Mandatory=$true)]$Item, [Parameter(Mandatory=$true)]$Catalog)
    $target = [string]$Item.local_ip
    if ([string]$Item.target_mode -ieq 'routed' -and [string]$Item.target_host) {
        $target = [string]$Item.target_host
    }
    $target = $target.Trim()
    if (-not $target -or $target -ieq '127.0.0.1' -or $target -ieq 'localhost') { return 'this-host' }
    $targetIp = $null
    $isIp = [System.Net.IPAddress]::TryParse($target, [ref]$targetIp)
    $targetObjects = @()
    foreach ($obj in @($Catalog.networkObjects)) {
        if ([string]$obj.type -notin @('host','ip','fqdn')) { continue }
        $values = @($obj.values)
        if ($values.Count -ne 1) { continue }
        $same = $false
        if ($isIp) {
            $candidateIp = $null
            if ([System.Net.IPAddress]::TryParse([string]$values[0], [ref]$candidateIp)) {
                $same = $targetIp.Equals($candidateIp)
            }
        } else {
            $same = ([string]$values[0]).TrimEnd('.') -ieq $target.TrimEnd('.')
        }
        if ($same) { $targetObjects += $obj }
    }
    $enrolledObjects = @($targetObjects | Where-Object { [string]$_.name -like 'enrolled-target-*' })
    if ($enrolledObjects.Count -eq 1) { return [string]$enrolledObjects[0].name }
    if ($targetObjects.Count -eq 1) { return [string]$targetObjects[0].name }
    throw ('ERROR: bootstrap LAN target for service {0} requires one matching canonical Network Object. Inspect Server network-objects, then run: system synchronize' -f [string]$Item.id)
}

function ConvertTo-FrpV24RemoteMap {
    $state = Read-FrpClientState
    return (ConvertTo-FrpServiceMap -Services $state.services)
}

function Save-FrpV24ServiceMap {
    param([Parameter(Mandatory=$true)]$Map)
    $state = Read-FrpClientState
    $args = @{
        AllocatorUrl = [string]$state.allocator_url
        FrpServer = [string]$state.frp_server
        FrpServerPort = [int]$state.frp_server_port
        Hostname = [string]$state.hostname
        MachineId = [string]$state.machine_id
        HostId = [string]$state.host_id
        Services = $Map
        Transport = [string]$state.frp_transport
        ProjectVersion = [string]$state.project_version
        FrpVersion = [string]$state.frp_version
        InstallStatus = [string]$state.install_status
    }
    if (Test-FrpObjectHasProperty -Object $state -Name 'public_hostname') {
        $args['PublicHostname'] = [string]$state.public_hostname
    }
    Save-FrpClientState @args | Out-Null
}
function Get-FrpRuntimeProcessIdentity {
    param([int]$ProcessId)
    if (-not (Test-FrpProcessAlive -ProcessId $ProcessId -ValidateOwnership -ExpectedExe (Get-FrpFrpcPath))) { return $null }
    try { return (Get-Process -Id $ProcessId -ErrorAction Stop).StartTime.ToUniversalTime().Ticks }
    catch { return $null }
}
function Save-FrpV24RuntimeBoundary {
    param([int]$ProcessId, [int64]$LogOffset = -1)
    $identity = Get-FrpRuntimeProcessIdentity -ProcessId $ProcessId
    if ($null -eq $identity) { return }
    $log = Get-Item -LiteralPath (Get-FrpLogPath) -ErrorAction Stop
    $record = [ordered]@{
        pid = $ProcessId; process_ticks = $identity
        log_offset = $(if ($LogOffset -ge 0) { $LogOffset } else { $log.Length }); log_created_ticks = $log.CreationTimeUtc.Ticks
        config_sha256 = (Get-FileHash -LiteralPath (Get-FrpTomlPath) -Algorithm SHA256).Hash
    }
    $path = Join-Path (Get-FrpStateDir) 'v24-runtime-boundary.json'
    [System.IO.File]::WriteAllText($path, ($record | ConvertTo-Json -Compress))
    Restrict-FrpFileAcl -Path $path
}
function Test-FrpV24RuntimeService {
    param($Item, [string]$HostId)
    try {
        if ($Item.enabled -eq $false -or $Item.pending_allocation -or $Item.pending_publication -or $Item.publication_conflict -or -not $Item.remote_port) { return $false }
        $boundary = Get-Content -LiteralPath (Join-Path (Get-FrpStateDir) 'v24-runtime-boundary.json') -Raw | ConvertFrom-Json
        $status = Get-FrpClientStatus
        if (-not $status.Running -or [int]$status.Pid -ne [int]$boundary.pid) { return $false }
        $identity = Get-FrpRuntimeProcessIdentity -ProcessId ([int]$status.Pid)
        if ($null -eq $identity -or $identity -ne $boundary.process_ticks) { return $false }
        if ((Get-FileHash -LiteralPath (Get-FrpTomlPath) -Algorithm SHA256).Hash -ne $boundary.config_sha256) { return $false }
        $log = Get-Item -LiteralPath (Get-FrpLogPath)
        if ($log.Length -lt $boundary.log_offset) { return $false }
        # Windows creation time identifies the file across rotation; Unix .NET
        # may expose ctime here, which changes on append in cross-platform tests.
        if ((Test-FrpIsWindowsHost) -and $log.CreationTimeUtc.Ticks -ne $boundary.log_created_ticks) { return $false }
        # Read only bounded evidence written after this process's launch boundary.
        # Rotation/truncation or an oversized epoch cannot establish continuity.
        $length = $log.Length - [int64]$boundary.log_offset
        if ($length -gt 8388608) { return $false }
        $stream = [System.IO.File]::Open($log.FullName, 'Open', 'Read', 'ReadWrite')
        try {
            [void]$stream.Seek([int64]$boundary.log_offset, 'Begin')
            $reader = New-Object System.IO.StreamReader($stream)
            try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
        } finally { $stream.Dispose() }
        $connected = $false; $success = $false
        $proxy = '[' + $HostId + '-' + [string]$Item.id + ']'
        foreach ($line in ($text -split "`n")) {
            if ($line -match 'login to server success') { $connected = $true; $success = $false }
            elseif ($line -match 'login (to )?server failed|session closed|control worker is closed|try to reconnect|try to connect to server|connect to server error|read from control stream closed') { $connected = $false; $success = $false }
            elseif ($connected -and $line.Contains($proxy) -and $line -match 'start proxy|stop proxy') { $success = $line -match 'start proxy success' }
            elseif ($connected -and $line -match 'proxy removed:' -and $line.Contains($HostId + '-' + [string]$Item.id)) { $success = $false }
        }
        return ($connected -and $success)
    } catch { return $false }
}
function Update-FrpV24RuntimeStatus {
    $state = Read-FrpClientState
    $map = ConvertTo-FrpV24RemoteMap
    $claims = @(); $allAcknowledged = $true
    foreach ($key in @($map.Keys)) {
        $item = $map[$key]
        if (-not $item.v24_remote_service) { continue }
        if ($item.pending_publication -or $item.publication_conflict) { $allAcknowledged=$false; continue }
        $verified = Test-FrpV24RuntimeService -Item $item -HostId ([string]$state.host_id)
        $status = if ($item.enabled -eq $false) { 'DISABLED' } elseif ($verified) { 'HEALTHY' } else { 'DEGRADED' }
        # Demote before transport: an unavailable/tampered ACK cannot retain stale HEALTHY.
        $item.status = $(if ($item.enabled -eq $false) { 'DISABLED' } else { 'DEGRADED' })
        $item['runtime_verified'] = $false
        $claim = [ordered]@{name=[string]$item.id;status=$status;runtime_verified=$verified;endpoint_port=$item.remote_port;reason=$(if ($status -eq 'DEGRADED') {'Current Agent runtime is not verified.'} else {''})}
        if ($item.publication_id -and [int64]$item.publication_generation -gt 0) {
            $claim['publication_id'] = [string]$item.publication_id
            $claim['publication_generation'] = [int64]$item.publication_generation
        }
        $claims += $claim
    }
    if (-not $claims.Count) { return $false }
    Save-FrpV24ServiceMap -Map $map
    $ack = Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/remote-services-status' -Body ([ordered]@{services=$claims})
    foreach ($claim in $claims) {
        $matches = @($ack.services | Where-Object { [string]$_.name -ieq $claim.name })
        $item = $map[$claim.name.ToLowerInvariant()]
        if ($matches.Count -ne 1 -or [int]$matches[0].endpoint_port -ne [int]$item.remote_port) { $allAcknowledged = $false; continue }
        $result = $matches[0]
        if ($claim.publication_id -and
            ([string]$result.publication_id -cne [string]$claim.publication_id -or
             [int64]$result.publication_generation -ne [int64]$claim.publication_generation)) {
            $item.reason = 'Publication generation changed or unverified; synchronize before reporting runtime.'
            $allAcknowledged = $false
            continue
        }
        $item.status = $(if ($item.enabled -eq $false) { 'DISABLED' } elseif ($claim.runtime_verified -and $result.status -eq 'HEALTHY' -and $result.runtime_verified -eq $true -and -not $result.pending_allocation) { 'HEALTHY' } else { 'DEGRADED' })
        $item['runtime_verified'] = ($item.status -eq 'HEALTHY')
        $item.reason = [string]$result.reason
        if ($item.enabled -ne $false -and $item.status -ne 'HEALTHY') { $allAcknowledged = $false }
    }
    Save-FrpV24ServiceMap -Map $map
    return $allAcknowledged
}
function Invoke-FrpV24LifecycleSync {
    param([switch]$ForceReconcile)
    if (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) {
        throw 'ERROR: RECOVERY_REQUIRED: retry system update engine before background relay reconciliation.'
    }
    Assert-FrpRuntimeReconcileJournalCompatible
    if ($ForceReconcile) { return (Invoke-FrpV24Synchronize) }
    # A pending config commit cannot be satisfied by a status receipt from
    # the prior runtime. Reconcile actual desired configuration first.
    # A healthy acknowledged status must not hide an outstanding local delete intent: a
    # queued Server release is completed only by the explicit synchronization.
    if (-not (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath)) -and
        @(Get-FrpV24PendingDeletes).Count -eq 0 -and
        (Update-FrpV24RuntimeStatus)) { return 0 }
    return (Invoke-FrpV24Synchronize)
}
function Get-FrpV24ManagedRequestReceiptPath {
    return (Join-Path (Get-FrpStateDir) 'v24-managed-request-receipts.json')
}
function Read-FrpV24ManagedRequestReceipts {
    $store = [ordered]@{}
    $path = Get-FrpV24ManagedRequestReceiptPath
    if (-not (Test-Path -LiteralPath $path)) { return $store }
    try {
        $raw = Get-Content -LiteralPath $path -Raw
        if ([string]::IsNullOrWhiteSpace($raw)) { return $store }
        $parsed = $raw | ConvertFrom-Json
        foreach ($p in $parsed.PSObject.Properties) {
            $entry = [ordered]@{ status = [string]$p.Value.status; reason = [string]$p.Value.reason }
            foreach ($key in @('epoch','desired_hash','acked_at')) {
                $prop = $p.Value.PSObject.Properties[$key]
                if ($null -ne $prop) { $entry[$key] = $prop.Value }
            }
            $store[[string]$p.Name] = $entry
        }
    } catch {
        throw 'ERROR: managed Remote Service request receipts are unreadable'
    }
    return $store
}
function Save-FrpV24ManagedRequestReceipts {
    param([Parameter(Mandatory=$true)]$Store)
    Initialize-FrpDirectories
    $path = Get-FrpV24ManagedRequestReceiptPath
    $tmp = $path + '.tmp'
    [System.IO.File]::WriteAllText($tmp, ($Store | ConvertTo-Json -Depth 4) + [Environment]::NewLine)
    Restrict-FrpFileAcl -Path $tmp
    Move-Item -LiteralPath $tmp -Destination $path -Force
    Restrict-FrpFileAcl -Path $path
}
function Set-FrpV24ManagedReceiptState {
    param($Store, [string]$Id, [AllowNull()][object]$ExpectedStatus,
          [string]$Status, [string]$Reason, $Epoch, [string]$DesiredHash, $AckedAt)
    $exists = $Store.Contains($Id)
    $current = if ($exists) { [string]$Store[$Id].status } else { $null }
    if ($current -cne $ExpectedStatus) {
        throw 'ERROR: managed Remote Service receipt changed during transition'
    }
    $allowed = if (-not $exists) {
        ($Status -ceq 'STARTED' -and $Reason -ceq '') -or
            ($Status -ceq 'FAILED' -and $Reason -ceq 'CANCELLED')
    } elseif ($current -ceq 'STARTED') {
        $Status -cin @('APPLIED','FAILED')
    } else {
        # Replays may report a terminal receipt, but can never change it.
        $Status -ceq $current -and $Reason -ceq [string]$Store[$Id].reason
    }
    if (-not $allowed) { throw 'ERROR: illegal managed Remote Service receipt transition' }
    if ($exists -and $current -cne 'STARTED') { return $false }
    $Store[$Id] = [ordered]@{ status=$Status; reason=$Reason; epoch=$Epoch;
        desired_hash=$DesiredHash; acked_at=$AckedAt }
    return $true
}
# Requests arrive as hashtables from the verified lifecycle response; tests and
# other callers may pass objects. Read both shapes the same way.
function Get-FrpV24ManagedFieldNames {
    param($Object)
    if ($Object -is [System.Collections.IDictionary]) { return @($Object.Keys | ForEach-Object { [string]$_ }) }
    return @($Object.PSObject.Properties | ForEach-Object { [string]$_.Name })
}
function Get-FrpV24ManagedField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}
function ConvertTo-FrpV24ManagedDefinition {
    param($Record)
    if ($null -eq $Record) { return $null }
    $port = $null
    if ($Record.remote_port) { $port = [int64]$Record.remote_port }
    $definition = [ordered]@{
        destination = [string]$Record.destination
        service = [string]$Record.service_object
        enabled = ([bool]($Record.enabled -ne $false))
        endpoint_port = $port
    }
    $hasPublicHostname = Test-FrpObjectHasProperty -Object $Record -Name 'public_hostname'
    if ($hasPublicHostname -and -not [string]::IsNullOrWhiteSpace([string]$Record.public_hostname)) {
        # The Server owns IDNA normalization. Managed records are populated from
        # its acknowledgement, so preserve that canonical spelling verbatim.
        $definition['public_hostname'] = [string]$Record.public_hostname
    }
    return $definition
}
function Test-FrpV24ManagedDefinitionEqual {
    param($Current, $Expected)
    if ($null -eq $Current -or $null -eq $Expected) { return ($null -eq $Current -and $null -eq $Expected) }
    $names = @(Get-FrpV24ManagedFieldNames $Expected | Sort-Object)
    if (($names -join ',') -notin @('destination,enabled,endpoint_port,service',
            'destination,enabled,endpoint_port,public_hostname,service')) { return $false }
    foreach ($key in @('destination', 'service')) {
        $want = Get-FrpV24ManagedField $Expected $key
        if ($want -isnot [string] -or $want -cne [string]$Current[$key]) { return $false }
    }
    $enabled = Get-FrpV24ManagedField $Expected 'enabled'
    if ($enabled -isnot [bool] -or $enabled -ne [bool]$Current['enabled']) { return $false }
    $port = Get-FrpV24ManagedField $Expected 'endpoint_port'
    if ($null -eq $port -or $null -eq $Current['endpoint_port']) { return ($null -eq $port -and $null -eq $Current['endpoint_port']) }
    if ($port -is [bool] -or $port -isnot [ValueType]) { return $false }
    if ([int64]$port -ne [int64]$Current['endpoint_port']) { return $false }
    if ($names -contains 'public_hostname') {
        # Compare the canonical Server echo to the persisted Server echo. Local
        # IDNA APIs differ across Windows PowerShell/.NET and can create churn.
        $wantHost = [string](Get-FrpV24ManagedField $Expected 'public_hostname')
        $haveHost = [string]$Current['public_hostname']
        if ($wantHost -cne $haveHost) { return $false }
    }
    return $true
}
function Assert-FrpV24ManagedRequest {
    param($Request, [string]$MachineId)
    if ($null -eq $Request -or $Request -is [string] -or $Request -is [ValueType]) {
        throw 'ERROR: invalid Remote Service request'
    }
    $names = @(Get-FrpV24ManagedFieldNames $Request)
    if ([string](Get-FrpV24ManagedField $Request 'client_id') -cne $MachineId) {
        throw 'ERROR: Remote Service request does not target this Agent'
    }
    $rid = Get-FrpV24ManagedField $Request 'id'
    if ($rid -isnot [string] -or $rid -cnotmatch '^rsreq_[0-9a-f]{16}\z') {
        throw 'ERROR: invalid Remote Service request identity'
    }
    $name = Get-FrpV24ManagedField $Request 'name'
    if ($name -isnot [string] -or $name -cnotmatch '^[A-Za-z][A-Za-z0-9._-]{0,63}\z' -or
        $name -iin @('enabled', 'disabled', 'policy')) {
        throw 'ERROR: invalid Remote Service name'
    }
    $operation = Get-FrpV24ManagedField $Request 'operation'
    if ($operation -isnot [string] -or $operation -cnotin @('set', 'delete') -or $names -notcontains 'expected') {
        throw 'ERROR: unsupported Remote Service request operation'
    }
    if ($operation -eq 'set') {
        $desired = Get-FrpV24ManagedField $Request 'desired'
        $desiredNames = @(Get-FrpV24ManagedFieldNames $desired | Sort-Object)
        if ($null -eq $desired -or $desired -is [string] -or $desired -is [ValueType] -or
            ($desiredNames -join ',') -notin @('destination,enabled,service', 'destination,enabled,public_hostname,service')) {
            throw 'ERROR: invalid typed Remote Service request'
        }
        foreach ($key in @('destination', 'service')) {
            $value = Get-FrpV24ManagedField $desired $key
            if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) { throw 'ERROR: invalid typed Remote Service request' }
        }
        if ((Get-FrpV24ManagedField $desired 'enabled') -isnot [bool]) { throw 'ERROR: invalid typed Remote Service request' }
        if ($desiredNames -contains 'public_hostname') {
            $hostname = Get-FrpV24ManagedField $desired 'public_hostname'
            if ($null -ne $hostname -and $hostname -isnot [string]) { throw 'ERROR: invalid typed Remote Service request' }
        }
    }
}
function Resolve-FrpV24StartedManagedRequest {
    <#
    .SYNOPSIS
      Resolve a STARTED receipt (apply began, result never recorded) from the real
      local state. The request is never re-applied; a crash after the effect was
      saved is reported as it is, anything else as INTERRUPTED. Returns status, reason.
    #>
    param($Request, [string]$Name, [string]$Operation)
    $saved = Get-FrpV24RemoteRecord -Name $Name
    if ($Operation -eq 'delete') {
        if (@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $Name }).Count -gt 0) {
            return @('FAILED', 'ACTIVATION_PENDING')
        }
        if ($null -eq $saved) { return @('APPLIED', '') }
        return @('FAILED', 'INTERRUPTED')
    }
    $desired = Get-FrpV24ManagedField $Request 'desired'
    if ($null -eq $saved -or $null -eq $desired -or $saved.pending_allocation -eq $true -or -not $saved.remote_port -or
        (Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $Name })) {
        return @('FAILED', 'INTERRUPTED')
    }
    $selfAliases = @('this-host', 'this_host', 'self')
    $savedDest = [string]$saved.destination
    $wantDest = [string](Get-FrpV24ManagedField $desired 'destination')
    $sameDest = ($savedDest -ieq $wantDest) -or
        (($selfAliases -contains $savedDest.ToLowerInvariant()) -and ($selfAliases -contains $wantDest.ToLowerInvariant()))
    $sameHostname = $true
    if ((Get-FrpV24ManagedFieldNames $desired) -contains 'public_hostname') {
        $sameHostname = ([string]$saved.public_hostname) -ceq
            ([string](Get-FrpV24ManagedField $desired 'public_hostname'))
    }
    if ($sameDest -and ([string]$saved.service_object -ieq [string](Get-FrpV24ManagedField $desired 'service')) -and
        ([bool]($saved.enabled -ne $false) -eq [bool](Get-FrpV24ManagedField $desired 'enabled')) -and $sameHostname) {
        return @('FAILED', 'ACTIVATION_PENDING')
    }
    return @('FAILED', 'INTERRUPTED')
}
function Get-FrpV24ManagedRequestDigest {
    param($Request)
    $intent = [ordered]@{}
    foreach ($key in @('id','client_id','name','operation','desired','expected')) {
        $intent[$key] = Get-FrpV24ManagedField $Request $key
    }
    return (Get-FrpSha256Hex -Bytes ([Text.Encoding]::UTF8.GetBytes((Get-FrpCanonicalJson -Object $intent))))
}
function Confirm-FrpV24ManagedReceiptAcks {
    param($Store, [object[]]$Sent, $Response)
    if ($null -eq $Response -or -not ((Get-FrpV24ManagedFieldNames $Response) -contains 'remote_service_acks')) { return }
    $acks = @(Get-FrpV24ManagedField $Response 'remote_service_acks')
    if ($acks.Count -gt $Sent.Count) { throw 'ERROR: invalid managed receipt acknowledgement count' }
    $confirmed = @{}
    foreach ($ack in $acks) {
        $rid = [string](Get-FrpV24ManagedField $ack 'id')
        $transmitted = @($Sent | Where-Object { $_.id -ceq $rid })
        if ($transmitted.Count -ne 1 -or $confirmed.ContainsKey($rid) -or
            (Get-FrpV24ManagedField $ack 'epoch') -cne (Get-FrpV24ManagedField $transmitted[0] 'epoch') -or
            (Get-FrpV24ManagedField $ack 'disposition') -notin @('RECORDED','ALREADY_FINAL','STALE_EPOCH')) {
            throw 'ERROR: invalid managed receipt acknowledgement identity'
        }
        $confirmed[$rid] = $transmitted[0]
    }
    $changed = $false
    foreach ($rid in $confirmed.Keys) {
        if (-not $Store.Contains($rid)) { continue }
        $entry = $Store[$rid]; $receipt = $confirmed[$rid]
        if ($entry.epoch -ceq (Get-FrpV24ManagedField $receipt 'epoch') -and
            $entry.status -ceq $receipt.status -and $entry.reason -ceq $receipt.reason -and -not $entry.acked_at) {
            $entry['acked_at'] = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
            $changed = $true
        }
    }
    if ($changed) { Save-FrpV24ManagedRequestReceipts -Store $Store }
}
function Retry-FrpV24ManagedRequestReceipts {
    $store = Read-FrpV24ManagedRequestReceipts
    $results = New-Object System.Collections.ArrayList
    foreach ($rid in $store.Keys) {
        $entry = $store[$rid]
        if ($entry.status -in @('APPLIED','FAILED') -and $entry.epoch -and -not $entry.acked_at) {
            [void]$results.Add([ordered]@{id=$rid; status=$entry.status; reason=$entry.reason; epoch=$entry.epoch})
            if ($results.Count -ge 8) { break }
        }
    }
    if ($results.Count -eq 0) { return $null }
    $response = Invoke-FrpAgentLifecycle -State 'connected' -RemoteServiceResults @($results)
    Confirm-FrpV24ManagedReceiptAcks -Store $store -Sent @($results) -Response $response
    return $response
}

function Invoke-FrpV24ManagedRemoteServiceRequests {
    <#
    .SYNOPSIS
      Apply Server-queued typed Remote Service requests through the ordinary
      local set/unset operations (caller holds the client lock). Mirrors the
      Linux/macOS Agent: a STARTED receipt is saved before applying so a lost
      acknowledgement can never replay an old request over a later local edit.
    #>
    param([Parameter(Mandatory=$true)][AllowEmptyCollection()][object[]]$Requests)
    if (-not (Test-Path -LiteralPath (Get-FrpIdentityMacPath))) {
        throw 'ERROR: Remote Service requests require enrolled management response authentication'
    }
    $items = @($Requests)
    if ($items.Count -gt 8) { throw 'ERROR: too many Remote Service requests' }
    $machineId = [string](Read-FrpClientState).machine_id
    if (-not $machineId) { throw 'ERROR: management identity is incomplete' }
    # Validate the whole batch before any request can change local state.
    foreach ($request in $items) { Assert-FrpV24ManagedRequest -Request $request -MachineId $machineId }

    $store = Read-FrpV24ManagedRequestReceipts
    $results = New-Object System.Collections.ArrayList
    foreach ($request in $items) {
        $rid = [string](Get-FrpV24ManagedField $request 'id')
        $name = [string](Get-FrpV24ManagedField $request 'name')
        $operation = [string](Get-FrpV24ManagedField $request 'operation')
        $requestEpoch = Get-FrpV24ManagedField $request 'epoch'
        if ($null -ne $requestEpoch -and $requestEpoch -isnot [string]) { throw 'ERROR: invalid managed request epoch' }
        $digest = Get-FrpV24ManagedRequestDigest -Request $request
        $receiptEpoch = $requestEpoch
        $ackedAt = $null
        if ($store.Contains($rid)) {
            $receiptEpoch = $store[$rid].epoch
            $ackedAt = $store[$rid].acked_at
            if ($store[$rid].desired_hash -and $store[$rid].desired_hash -cne $digest) {
                throw 'ERROR: managed request identity was reused with different intent'
            }
        }
        $requestContext = @{}
        if ($requestEpoch -is [string] -and $requestEpoch) {
            $requestContext['ManagedRequest'] = @{id=$rid; epoch=$requestEpoch}
        }
        if ($store.Contains($rid)) {
            $status = [string]$store[$rid].status
            $reason = [string]$store[$rid].reason
            if ($status -eq 'STARTED') {
                $status, $reason = Resolve-FrpV24StartedManagedRequest -Request $request -Name $name -Operation $operation
            }
        } elseif ((Get-FrpV24ManagedField $request 'cancel_requested') -eq $true) {
            # The Server cancelled after delivery. Nothing was started, so record a final
            # receipt and do not apply the request.
            $status = 'FAILED'; $reason = 'CANCELLED'
        } else {
            $current = Get-FrpV24RemoteRecord -Name $name
            $currentDef = ConvertTo-FrpV24ManagedDefinition -Record $current
            $queuedDelete = (@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $name }).Count -gt 0)
            [void](Set-FrpV24ManagedReceiptState -Store $store -Id $rid -ExpectedStatus $null `
                -Status 'STARTED' -Reason '' -Epoch $receiptEpoch -DesiredHash $digest -AckedAt $null)
            Save-FrpV24ManagedRequestReceipts -Store $store
            $status = 'FAILED'; $reason = 'CONFLICT'
            if ((Test-FrpV24ManagedDefinitionEqual -Current $currentDef -Expected (Get-FrpV24ManagedField $request 'expected')) -and -not $queuedDelete) {
                try {
                    if ($operation -eq 'delete') {
                        Invoke-FrpV24UnsetRemoteService -Name $name -NoConfirm -Quiet @requestContext | Out-Null
                    } else {
                        $desired = Get-FrpV24ManagedField $request 'desired'
                        $hostnameArgs = @{}
                        if ((Get-FrpV24ManagedFieldNames $desired) -contains 'public_hostname') {
                            $hostnameArgs['PublicHostname'] = [string](Get-FrpV24ManagedField $desired 'public_hostname')
                        }
                        Invoke-FrpV24SetRemoteService -Name $name `
                            -Destination ([string](Get-FrpV24ManagedField $desired 'destination')) `
                            -Service ([string](Get-FrpV24ManagedField $desired 'service')) `
                            -Enabled ([bool](Get-FrpV24ManagedField $desired 'enabled')) `
                            -RequireServer -Quiet @requestContext @hostnameArgs | Out-Null
                    }
                    $saved = Get-FrpV24RemoteRecord -Name $name
                    if ($operation -eq 'delete') {
                        if ($null -ne $saved) { throw 'Agent deletion is not synchronized' }
                        # A delete whose Server release is only queued (Server unreachable) is a
                        # local intent, not a synchronized completion; the queue stays retryable.
                        if (@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $name }).Count -gt 0) {
                            $status = 'FAILED'; $reason = 'ACTIVATION_PENDING'
                        } else {
                            $status = 'APPLIED'; $reason = ''
                        }
                    } elseif ($null -eq $saved -or $saved.pending_allocation -eq $true -or -not $saved.remote_port) {
                        throw 'Agent publication is not synchronized'
                    }
                    if ($operation -ne 'delete') { $status = 'APPLIED'; $reason = '' }
                } catch {
                    # Never return raw exception text or local paths to the Server.
                    $status = 'FAILED'; $reason = 'APPLY_FAILED'
                }
            }
        }
        $expectedStatus = if ($store.Contains($rid)) { [string]$store[$rid].status } else { $null }
        [void](Set-FrpV24ManagedReceiptState -Store $store -Id $rid -ExpectedStatus $expectedStatus `
            -Status $status -Reason $reason -Epoch $receiptEpoch -DesiredHash $digest -AckedAt $ackedAt)
        Save-FrpV24ManagedRequestReceipts -Store $store
        $receiptResult = [ordered]@{ id = $rid; status = $status; reason = $reason }
        if ($receiptEpoch -is [string] -and $receiptEpoch) { $receiptResult['epoch'] = $receiptEpoch }
        [void]$results.Add($receiptResult)
    }
    if ($results.Count -gt 0) {
        $response = Invoke-FrpAgentLifecycle -State 'connected' -RemoteServiceResults @($results)
        Confirm-FrpV24ManagedReceiptAcks -Store $store -Sent @($results) -Response $response
    }
    foreach ($r in $results) { if ([string]$r.status -ne 'APPLIED') { return 1 } }
    return 0
}
function Update-FrpV24Runtime {
    Assert-FrpRuntimeReconcileJournalCompatible
    if (-not (Test-Path -LiteralPath (Get-FrpTomlPath))) {
        throw 'ERROR: frpc.toml is missing; cannot activate Remote Service runtime'
    }
    $token = Get-FrpTokenFromToml
    if (-not $token) { throw 'ERROR: cannot regenerate frpc.toml; FRP token is unavailable' }
    $state = Read-FrpClientState
    $map = ConvertTo-FrpServiceMap -Services $state.services
    $runtimeMap = [ordered]@{}
    $desiredEnabledAny = $false
    $runtimeEnabledAny = $false
    foreach ($sid in @($map.Keys)) {
        $item = $map[$sid]
        $enabled = ($item.enabled -ne $false)
        if ($enabled) { $desiredEnabledAny = $true }
        $pending = ($item.v24_remote_service -and ($item.pending_allocation -eq $true -or -not $item.remote_port))
        if ($pending -or ($item.pending_publication -and ($item.publication_id -or $item.publication_expected_absent)) -or $item.publication_conflict) { continue }
        $runtimeMap[$sid] = $item
        if ($enabled) { $runtimeEnabledAny = $true }
    }
    $tomlArgs = @{
        ServerAddr = [string]$state.frp_server
        ServerPort = [int]$state.frp_server_port
        Token = $token
        HostId = [string]$state.host_id
        Services = $runtimeMap
        Transport = [string]$state.frp_transport
    }
    # Fixture mode validates desired state/config only; it must never start host processes.
    if ($env:FRP_WINDOWS_V24_FIXTURE_DIR) {
        New-FrpClientToml @tomlArgs | Out-Null
        Set-FrpInstallStatus -Status $(if ($desiredEnabledAny) { 'installed' } else { 'management_only' })
        return
    }

    # A changed effective configuration can revoke or redirect a binding.
    # Probe first, then stop the stale runtime even if execution is blocked.
    # A journal prevents boot/operator launch of stale bytes after interruption.
    $candidate = (Get-FrpTomlPath) + '.candidate.' + [guid]::NewGuid().ToString('N')
    $journalPath = Get-FrpRuntimeReconcileJournalPath
    $configurationChanged = $true
    $committed = $false
    $probeFailure = $null
    $stoppedForChange = $false
    try {
        New-FrpClientToml @tomlArgs -DestinationPath $candidate | Out-Null
        $candidateHash = Get-FrpSha256HexOfFile -Path $candidate
        $configurationChanged = ($candidateHash -cne (Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath)))
        if ($configurationChanged -or (Test-Path -LiteralPath $journalPath)) {
            if ($runtimeEnabledAny -and (Get-FrpClientStatus).RuntimeIntent -ne 'paused') {
                try { Assert-FrpEngineExecutable } catch { $probeFailure = $_.Exception.Message }
            }
            Write-FrpRuntimeTransactionJournal -Reconcile -Journal @{
                schema_version=1; phase='CONFIG_PENDING'; candidate_sha256=$candidateHash
            }
            if ((Get-FrpClientStatus).Running) {
                Stop-FrpClient | Out-Null
                if ((Get-FrpClientStatus).Running) { throw 'ERROR: stale relay did not stop' }
                $stoppedForChange = $true
            }
            if ($configurationChanged) {
                Move-Item -LiteralPath $candidate -Destination (Get-FrpTomlPath) -Force -ErrorAction Stop
                Restrict-FrpFileAcl -Path (Get-FrpTomlPath)
            }
            if ((Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath)) -cne $candidateHash) { throw 'ERROR: relay config commit digest mismatch' }
            Remove-Item -LiteralPath $journalPath -Force -ErrorAction Stop
        }
        $committed = $true
    } catch {
        $original = $_.Exception.Message
        # If rendering failed before comparison, cannot prove the old config
        # still represents the desired state. Fail closed rather than leave
        # a disabled or redirected tunnel active.
        if (-not $committed -and ($configurationChanged -or (Test-Path -LiteralPath $journalPath))) {
            try {
                Write-FrpRuntimeTransactionJournal -Reconcile -Journal @{
                    schema_version=1; phase='RECOVERY_REQUIRED'
                }
            } catch { Write-Host 'ERROR: could not persist relay configuration recovery journal.' }
            try {
                if ((Get-FrpClientStatus).Running) { Stop-FrpClient | Out-Null }
                if ((Get-FrpClientStatus).Running) { throw 'stale relay still running' }
            } catch { Write-Host 'ERROR: stale relay shutdown could not be verified.' }
            # If storage failure prevented the start guard, also remove the
            # product-owned boot task to prevent retrying stale configuration.
            if (-not (Test-Path -LiteralPath $journalPath) -and $env:FRP_WINDOWS_SKIP_AUTOSTART -ne '1') {
                try { Uninstall-FrpAutostartTask | Out-Null } catch { Write-Host 'ERROR: relay autostart could not be disabled.' }
            }
            throw ('ERROR: RECOVERY_REQUIRED: relay configuration reconciliation failed. ' + $original)
        }
        throw
    } finally {
        Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
    }
    if ($probeFailure) {
        # Desired config is now committed; do not launch a known-blocked
        # executable. The next synchronize can retry under normal OS policy.
        throw ('ERROR: RECOVERY_REQUIRED: desired relay configuration committed; runtime not activated. ' + $probeFailure)
    }

    $observed=Get-FrpClientStatus
    if ($observed.RuntimeIntent -eq 'paused') {
        Set-FrpInstallStatus -Status $(if ($desiredEnabledAny) { 'installed' } else { 'management_only' })
        if ($observed.Running) { Stop-FrpClient | Out-Null }
        if ((Get-FrpClientStatus).Running) { throw 'ERROR: paused relay shutdown not verified' }
        return
    }
    # Lifecycle heartbeat remains present for active, pending, and management-only Agents.
    # A running lifecycle worker can itself reconcile. Re-registering its
    # healthy task here would terminate that worker in the middle of apply.
    if (-not (Test-FrpLifecycleTaskHealthy)) { Install-FrpLifecycleTask | Out-Null }
    $running = (Get-FrpClientStatus).Running
    if ($runtimeEnabledAny) {
        Set-FrpInstallStatus -Status 'installed'
        if ($env:FRP_WINDOWS_SKIP_AUTOSTART -ne '1') {
            Install-FrpAutostartTask | Out-Null
        }
        # Changed bindings already stopped the stale runtime before commit.
        # Unchanged configuration retains the common restart preflight.
        # Start-FrpClient records a boundary before spawning the new process;
        # status uses only that process's connection/proxy events and signed ACK.
        try { Start-FrpClient -Force:$true | Out-Null } catch {
            if ($stoppedForChange) { throw ('ERROR: RECOVERY_REQUIRED: desired relay configuration committed; runtime not activated. ' + $_.Exception.Message) }
            throw
        }
        for ($attempt = 0; $attempt -lt 10; $attempt++) {
            try { if (Update-FrpV24RuntimeStatus) { break } }
            catch { if (-not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { throw } }
            Start-Sleep -Milliseconds 200
        }
        return
    }

    Set-FrpInstallStatus -Status $(if ($desiredEnabledAny) { 'installed' } else { 'management_only' })
    if ($running) { Stop-FrpClient | Out-Null }
    if ($env:FRP_WINDOWS_SKIP_AUTOSTART -ne '1') {
        Uninstall-FrpAutostartTask | Out-Null
    }
}
function Get-FrpV24RemoteRecord {
    param([Parameter(Mandatory=$true)][string]$Name)
    $map = ConvertTo-FrpV24RemoteMap
    foreach ($key in @($map.Keys)) {
        if ([string]$key -ieq $Name) { return $map[$key] }
    }
    return $null
}

function Format-FrpV24RemoteRecord {
    param($Item)
    if ($null -eq $Item) { return '' }
    $endpoint = '-'
    if ($Item.pending_allocation -eq $true) { $endpoint = 'Pending allocation' }
    elseif ($Item.remote_port) {
        $endpoint = $(if ($Item.endpoint_host) { ('{0}:{1}' -f $Item.endpoint_host, $Item.remote_port) } else { [string]$Item.remote_port })
    }
    $destination = [string]$Item.destination
    if (-not $destination) { $destination = [string]$Item.local_ip }
    $service = [string]$Item.service_object
    if (-not $service) { $service = [string]$Item.preset }
    $status = [string]$Item.status
    if (-not $status) { $status = $(if ($Item.enabled -eq $false) { 'DISABLED' } else { 'DEGRADED' }) }
    if ($status -eq 'HEALTHY' -and -not $env:FRP_WINDOWS_V24_FIXTURE_DIR) {
        $state = Read-FrpClientState
        if (-not $Item.runtime_verified -or -not (Test-FrpV24RuntimeService -Item $Item -HostId ([string]$state.host_id))) { $status = 'DEGRADED' }
    }
    $lines = @(
        ('Remote Service: {0}' -f [string]$Item.id)
        ('  Destination : {0}' -f $destination)
        ('  Service     : {0}' -f $service)
        ('  State       : {0}' -f $status)
        ('  Endpoint    : {0}' -f $endpoint)
    )
    if ($Item.publication_conflict) { $lines += '  Publication : CONFLICT (review Server state; intent retained)' }
    elseif ($Item.pending_publication) { $lines += '  Publication : Pending Server acknowledgment' }
    return ($lines -join [Environment]::NewLine)
}
function Show-FrpV24RemoteServices {
    if (-not (Test-Path -LiteralPath (Get-FrpStatePath))) {
        Write-Host 'No Remote Services configured.'
        return 0
    }
    $map = ConvertTo-FrpV24RemoteMap
    if ($map.Count -eq 0) {
        Write-Host 'No Remote Services configured.'
    }
    foreach ($key in @($map.Keys | Sort-Object)) {
        $item = $map[$key]
        Write-Host (Format-FrpV24RemoteRecord -Item $item)
        Write-Host ''
    }
    foreach ($entry in @(Get-FrpV24PendingDeletes)) {
        Write-Host ('Pending Server release: {0} ({1})' -f $entry.name,$(if ($entry.conflict) {'CONFLICT; review before retrying'} else {'retained until acknowledged'}))
    }
    return 0
}

function Show-FrpV24RemoteService {
    param([Parameter(Mandatory=$true)][string]$Name)
    if (-not (Test-Path -LiteralPath (Get-FrpStatePath))) {
        Write-Host ('ERROR: Remote Service not found: {0}' -f $Name)
        return 1
    }
    $item = Get-FrpV24RemoteRecord -Name $Name
    if ($null -eq $item) {
        Write-Host ('ERROR: Remote Service not found: {0}' -f $Name)
        return 1
    }
    Write-Host (Format-FrpV24RemoteRecord -Item $item)
    return 0
}
function Convert-FrpV24AckToRecord {
    param($Ack)
    $preset = 'custom'
    if ([string]$Ack.service -in @('ssh','http','https')) { $preset = [string]$Ack.service }
    $rec = [ordered]@{
        id = ([string]$Ack.name).ToLowerInvariant()
        name = [string]$Ack.name
        preset = $preset
        protocol = 'tcp'
        local_ip = [string]$Ack.target_host
        local_port = [int]$Ack.target_port
        enabled = [bool]$Ack.enabled
        v24_remote_service = $true
        destination = [string]$Ack.destination
        service_object = [string]$Ack.service
        pool_class = [string]$Ack.pool_class
        status = [string]$Ack.status
        reason = [string]$Ack.reason
        pending_allocation = [bool]$Ack.pending_allocation
    }
    if ($Ack.endpoint_host) { $rec['endpoint_host'] = [string]$Ack.endpoint_host }
    if ($Ack.endpoint_port) { $rec['remote_port'] = [int]$Ack.endpoint_port }
    if ($Ack.destination_client_id) { $rec['destination_client_id'] = [string]$Ack.destination_client_id }
    # The signed catalog adoption path has generation; the upsert response
    # advertises publication_generation only on supporting Servers.
    $generation = if ($Ack.publication_generation) { $Ack.publication_generation } else { $Ack.generation }
    if ($Ack.publication_id -and [int64]$generation -gt 0) {
        $rec['publication_id'] = [string]$Ack.publication_id
        $rec['publication_generation'] = [int64]$generation
    }
    if (Test-FrpObjectHasProperty -Object $Ack -Name 'public_hostname') {
        $rec['public_hostname'] = [string]$Ack.public_hostname
    }
    return $rec
}
function Get-FrpV24BindingKey {
    param([string]$Destination, [string]$Service, $Catalog)
    $target = Resolve-FrpV24DestinationTarget -Destination $Destination -Catalog $Catalog
    $identity = [string]$target.ClientId
    if ([string]$target.Mode -eq 'local') { $identity = [string](Read-FrpClientState).machine_id }
    $address = ([string]$target.Host).Trim()
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($address, [ref]$parsed)) { $address = $parsed.ToString() }
    else { $address = $address.TrimEnd('.').ToLowerInvariant() }
    if (-not $identity -and $address -eq '127.0.0.1') { $identity = [string](Read-FrpClientState).machine_id }
    $selector = if ($identity) { 'client:' + $identity } else { 'address:' + $address }
    return ($selector.ToLowerInvariant() + '|' + $Service.ToLowerInvariant())
}

function Assert-FrpV24UniqueBinding {
    param([string]$Name, [string]$Destination, [string]$Service, $Catalog, $Map, [switch]$CheckDesired)
    $key = Get-FrpV24BindingKey -Destination $Destination -Service $Service -Catalog $Catalog
    $current = $Map[$Name.ToLowerInvariant()]
    if (-not $CheckDesired -and $current -and $current.v24_remote_service -and [string]$current.service_object) {
        $currentKey = Get-FrpV24BindingKey -Destination ([string]$current.destination) -Service ([string]$current.service_object) -Catalog $Catalog
        if ($currentKey -eq $key) { return }
    }
    foreach ($otherName in @($Map.Keys)) {
        if ([string]$otherName -ieq $Name) { continue }
        $other = $Map[$otherName]
        if (-not $other.v24_remote_service -or -not [string]$other.service_object) { continue }
        if ([string]$other.service_object -ine $Service) { continue }
        $otherKey = Get-FrpV24BindingKey -Destination ([string]$other.destination) -Service ([string]$other.service_object) -Catalog $Catalog
        if ($otherKey -eq $key) {
            throw ('ERROR: Destination and Service binding already uses Remote Service {0}. No changes were applied.' -f $otherName)
        }
    }
}

function Get-FrpV24ExpectedPublicationVersion {
    param([string]$Name,$Existing,$Catalog)
    # A saved observation takes precedence over any subsequently fetched
    # catalog; refreshing a queued write's base would defeat compare-and-set.
    $queued = @(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $Name })
    if ($Existing.publication_id -and [int64]$Existing.publication_generation -gt 0) {
        return @{id=[string]$Existing.publication_id;generation=[int64]$Existing.publication_generation}
    }
    if ($Existing.publication_expected_absent) { return @{id=$null;generation=$null} }
    if ($queued.Count -eq 1 -and $null -ne $queued[0].expected_publication_version) {
        return (ConvertTo-FrpPlainObject $queued[0].expected_publication_version)
    }
    if ($Catalog.publicationVersionCAS -ne 1) { return $null }
    $matches = @($Catalog.ownedRemoteServices | Where-Object { $_ -and [string]$_.name -ieq $Name })
    if ($matches.Count -gt 1) { throw 'ERROR: PUBLICATION_CONFLICT: duplicate Server publication authority' }
    if ($queued.Count -gt 0 -or $Existing.pending_publication) {
        throw 'ERROR: PUBLICATION_CONFLICT: queued legacy intent has no verified base version; review Server state'
    }
    if ($matches.Count -eq 0) {
        if ($Existing -and $Existing.remote_port) { throw 'ERROR: PUBLICATION_CONFLICT: previous publication absent on Server; review before recreating' }
        return @{id=$null;generation=$null}
    }
    $pub=$matches[0]
    # Mixed-version transition: only bootstrap an existing acknowledged
    # record when the signed Server projection agrees with its local binding.
    if (-not $Existing -or $pub.machine_id -cne (Read-FrpClientState).machine_id -or
        -not $pub.publication_id -or [int64]$pub.generation -lt 1 -or
        $pub.pending_allocation -or $pub.delete_pending -or
        [int]$pub.endpoint_port -ne [int]$Existing.remote_port -or
        [int]$pub.target_port -ne [int]$Existing.local_port -or
        [string]$pub.target_host -ine [string]$Existing.local_ip -or
        [bool]$pub.enabled -ne [bool]$Existing.enabled -or
        ((Test-FrpObjectHasProperty -Object $Existing -Name 'public_hostname') -and
            ((-not (Test-FrpObjectHasProperty -Object $pub -Name 'public_hostname')) -or
             [string]$pub.public_hostname -cne [string]$Existing.public_hostname)) -or
        ($Existing.v24_remote_service -and
            ([string]$pub.destination -ine [string]$Existing.destination -or
             [string]$pub.service -ine [string]$Existing.service_object))) {
        throw 'ERROR: PUBLICATION_CONFLICT: local binding disagrees with Server; review before changing'
    }
    return @{id=[string]$pub.publication_id;generation=[int64]$pub.generation}
}

function Get-FrpV24MatchingPublication {
    param($Item,$Catalog)
    if ($Catalog.publicationVersionCAS -ne 1) { return $null }
    $matches=@($Catalog.ownedRemoteServices | Where-Object { $_ -and [string]$_.name -ieq [string]$Item.id })
    if ($matches.Count -ne 1) { return $null }
    $pub=$matches[0]
    if ($pub.machine_id -cne (Read-FrpClientState).machine_id -or
        -not $pub.publication_id -or [int64]$pub.generation -lt 1 -or
        -not $pub.service_object_id -or $pub.delete_pending -or $pub.pending_allocation -or
        [string]$pub.service -ine [string]$Item.service_object -or
        [string]$pub.destination -ine [string]$Item.destination -or
        [string]$pub.destination_client_id -ine [string]$Item.destination_client_id -or
        [bool]$pub.enabled -ne [bool]$Item.enabled -or
        [int]$pub.target_port -ne [int]$Item.local_port -or
        [string]$pub.target_host -ine [string]$Item.local_ip -or
        ($Item.remote_port -and [int]$pub.endpoint_port -ne [int]$Item.remote_port) -or
        ([bool]$Item.enabled -and [int]$pub.endpoint_port -lt 1)) { return $null }
    # Never treat a stale alias as acknowledgement of a queued hostname edit.
    if (Test-FrpObjectHasProperty -Object $Item -Name 'public_hostname') {
        if (-not (Test-FrpObjectHasProperty -Object $pub -Name 'public_hostname') -or
            [string]$pub.public_hostname -cne [string]$Item.public_hostname) { return $null }
    }
    if ($Item.publication_id -and [string]$pub.publication_id -cne [string]$Item.publication_id) { return $null }
    if ($Item.publication_generation -and [int64]$pub.generation -lt [int64]$Item.publication_generation) { return $null }
    $objects=@($Catalog.serviceObjects | Where-Object {
        [string]$_.id -ceq [string]$pub.service_object_id -and
        [string]$_.name -ieq [string]$pub.service -and
        [int]$_.port -eq [int]$pub.target_port -and
        [string]$_.type -in @('tcp','fixed-tcp')
    })
    if ($objects.Count -ne 1) { return $null }
    $pool=if ($objects[0].type -eq 'fixed-tcp') { 'fixed-tcp' } else { 'normal' }
    if ([string]$pub.pool_class -ne $pool) { return $null }
    $record=Convert-FrpV24AckToRecord -Ack $pub
    $record['status']=if ($pub.enabled) { 'DEGRADED' } else { 'DISABLED' }
    $record['reason']='Server publication acknowledged; runtime verification pending.'
    $record['runtime_verified']=$false
    if (-not $record.endpoint_host) { $record['endpoint_host']=[string]$Item.endpoint_host }
    if ($Item.health_check) { $record['health_check']=$Item.health_check }
    return $record
}

function Get-FrpV24ReviewedPublicationVersion {
    param([string]$Name,[string]$Action)
    $catalog=Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
    if ($catalog.publicationVersionCAS -ne 1) { throw 'ERROR: PUBLICATION_CONFLICT: live Server version verification required' }
    $matches=@($catalog.ownedRemoteServices | Where-Object { $_ -and [string]$_.name -ieq $Name })
    if ($matches.Count -gt 1) { throw 'ERROR: duplicate Server publication authority' }
    $version=@{id=$null;generation=$null}
    $port=$null
    if ($matches.Count -eq 1) {
        $pub=$matches[0]
        if ($pub.machine_id -cne (Read-FrpClientState).machine_id -or -not $pub.publication_id -or [int64]$pub.generation -lt 1) {
            throw 'ERROR: invalid Server publication authority'
        }
        $version=@{id=[string]$pub.publication_id;generation=[int64]$pub.generation}
        $port=$pub.endpoint_port
        Write-Host ('Current Server publication: {0}; generation={1}; destination={2}; service={3}; target={4}:{5}; enabled={6}; endpoint={7}' -f
            $Name,$version.generation,$pub.destination,$pub.service,$pub.target_host,$pub.target_port,$pub.enabled,$port)
    } else {
        Write-Host ('Current Server publication: {0}; absent' -f $Name)
    }
    if (-not (Confirm-FrpV24Destructive -Prompt ('Resolve conflict: {0} against this current Server publication?' -f $Action))) {
        throw 'ERROR: conflict resolution cancelled. Queued intent retained.'
    }
    return [pscustomobject]@{Version=$version;EndpointPort=$port;Catalog=$catalog}
}

function Assert-FrpV24EngineTransactionClear {
    if (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) {
        throw 'ERROR: RECOVERY_REQUIRED: retry system update engine before changing relay configuration.'
    }
    Assert-FrpRuntimeReconcileJournalCompatible
}

function Set-FrpV24ConfigPending {
    Assert-FrpV24EngineTransactionClear
    # Persist the start guard before changing a local intent that could revoke
    # or redirect an existing tunnel. Fixture mode never runs a real relay.
    if ($env:FRP_WINDOWS_V24_FIXTURE_DIR) { return }
    $path=Get-FrpRuntimeReconcileJournalPath
    if (-not (Test-Path -LiteralPath $path)) {
        Write-FrpRuntimeTransactionJournal -Reconcile -Journal @{schema_version=1;phase='CONFIG_PENDING'}
    }
}

function Set-FrpV24PublicationConflict {
    param([string]$Name,[switch]$DeferRuntime)
    $map=ConvertTo-FrpV24RemoteMap
    $key=$Name.ToLowerInvariant()
    if ($map.Contains($key)) {
        $map[$key]['publication_conflict']=$true
        $map[$key]['status']='DEGRADED'
        $map[$key]['runtime_verified']=$false
        $map[$key]['reason']='PUBLICATION_CONFLICT: review current Server publication; queued intent retained.'
        Set-FrpV24ConfigPending
        Save-FrpV24ServiceMap -Map $map
        # Even a failed sync must remove the stale proxy from the runtime.
        if (-not $DeferRuntime) { Update-FrpV24Runtime }
    }
}

# Local schema validation for a DNS alias; the Server remains authoritative
# for reservation conflicts and canonical acknowledged identity.
function ConvertTo-FrpV24StoredHostname {
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $name = ([string]$Value).Trim().TrimEnd('.').ToLowerInvariant()
    if (-not $name) { return '' }
    # Unicode input must reach the Server unchanged: its IDNA contract
    # differs from platform-dependent .NET IDNA (F012). Preview may retain
    # raw intent, but only the authoritative Server can canonicalize it.
    if ($Value -cmatch '[^\x00-\x7F]') {
        if ($Value.Trim() -match '[\s/:*?#@]' -or $Value.Contains('\')) { throw 'ERROR: public hostname must be a valid DNS name' }
        return $Value.Trim()
    }
    $ip = $null
    if ($name.Length -gt 253 -or -not $name.Contains('.') -or
        [System.Net.IPAddress]::TryParse($name, [ref]$ip)) {
        throw 'ERROR: public hostname must be a fully qualified DNS name, not an IP address'
    }
    foreach ($label in $name.Split('.')) {
        if ($label.Length -gt 63 -or $label -cnotmatch '^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z') {
            throw 'ERROR: public hostname must be a valid DNS name'
        }
    }
    return $name
}

function ConvertTo-FrpV24PublicHostnameChange {
    param([AllowNull()][AllowEmptyString()][string]$Stored,
          [AllowNull()][AllowEmptyString()][string]$Candidate)
    $previous = [string]$Stored
    $invalidPrevious = $false
    try { $previous = ConvertTo-FrpV24StoredHostname -Value $Stored }
    catch { $invalidPrevious = $true }
    if ($invalidPrevious -and $Candidate -ceq $Stored) { return $previous }
    $name = ConvertTo-FrpV24StoredHostname -Value $Candidate
    if ($name -ceq $previous) { return $previous }
    if ($name -match '\.(localhost|local|test|invalid|onion)\z') {
        throw 'ERROR: public hostname uses a reserved DNS suffix'
    }
    return $name
}

function Invoke-FrpV24SetRemoteService {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [string]$Destination,
        [string]$Service,
        $Enabled = $null,
        [switch]$SkipRuntime,
        [switch]$Quiet,
        [switch]$RequireServer,
        $ManagedRequest = $null,
        [AllowNull()][AllowEmptyString()][string]$PublicHostname
    )
    if (-not (Test-FrpIsEnrolled)) { throw 'ERROR: Agent is not enrolled' }
    Assert-FrpV24EngineTransactionClear
    $existing = Get-FrpV24RemoteRecord -Name $Name
    $hostnameExplicit = $PSBoundParameters.ContainsKey('PublicHostname')
    # A later unrelated offline edit must not discard an earlier unacknowledged
    # hostname change (including an explicit clear).
    $sendHostname = $hostnameExplicit -or ($existing.pending_publication -and
        (Test-FrpObjectHasProperty -Object $existing -Name 'public_hostname'))
    if ($hostnameExplicit) {
        $PublicHostname = ConvertTo-FrpV24PublicHostnameChange -Stored ([string]$existing.public_hostname) -Candidate $PublicHostname
    } elseif ($sendHostname) {
        $PublicHostname = [string]$existing.public_hostname
    }
    $explicitBinding=($Destination -and $Service -and $null -ne $Enabled)
    $queuedConflict=@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $Name -and $_.conflict }).Count -gt 0
    $reviewed=$null
    if (($existing.publication_conflict -or $queuedConflict) -and -not $RequireServer -and -not $SkipRuntime -and $explicitBinding) {
        $reviewed=Get-FrpV24ReviewedPublicationVersion -Name $Name -Action ('set destination={0}; service={1}; enabled={2}' -f $Destination,$Service,$Enabled)
    }
    if ($null -ne $existing) {
        if (-not $Destination) { $Destination = [string]$existing.destination }
        if (-not $Service) { $Service = [string]$existing.service_object }
        if ($null -eq $Enabled) { $Enabled = [bool]$existing.enabled }
    }
    if (-not $Destination -or -not $Service) {
        throw 'ERROR: new Remote Service requires destination and service'
    }
    if ($null -eq $Enabled) { $Enabled = $true }
    $catalog = if ($reviewed) { $reviewed.Catalog } else { Get-FrpV24Catalog }
    try { $baseVersion = if ($reviewed) { $reviewed.Version } else { Get-FrpV24ExpectedPublicationVersion -Name $Name -Existing $existing -Catalog $catalog } }
    catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') { Set-FrpV24PublicationConflict -Name $Name -DeferRuntime:$RequireServer }
        throw
    }
    if ($null -ne $baseVersion -and $catalog.publicationVersionCAS -ne 1) {
        Set-FrpV24PublicationConflict -Name $Name -DeferRuntime:$RequireServer
        throw 'ERROR: PUBLICATION_CONFLICT: Server version check unavailable; versioned intent retained'
    }
    $sobj = Get-FrpV24ServiceObject -Name $Service -Catalog $catalog
    $target = Resolve-FrpV24DestinationTarget -Destination $Destination -Catalog $catalog
    Assert-FrpV24UniqueBinding -Name $Name -Destination $Destination -Service ([string]$sobj.name) -Catalog $catalog -Map (ConvertTo-FrpV24RemoteMap)
    # Preflight an enabling edit before either Server or Agent desired-state mutation.
    # Do not block a restrictive disable/delete or offline desired-state recording.
    if ($Enabled -and -not $SkipRuntime -and -not $env:FRP_WINDOWS_V24_FIXTURE_DIR -and (Test-FrpIsWindowsHost) -and (Get-FrpClientStatus).Running) {
        Assert-FrpEngineExecutable
    }
    $pool = $(if ([string]$sobj.type -eq 'fixed-tcp') { 'fixed-tcp' } else { 'normal' })
    $preserve = $null
    if ($reviewed) {
        if ($reviewed.EndpointPort) { $preserve=[int]$reviewed.EndpointPort }
    } elseif ($null -ne $existing -and $existing.remote_port) { $preserve = [int]$existing.remote_port }
    $body = [ordered]@{
        name = $Name
        destination = $Destination
        service = [string]$sobj.name
        enabled = $Enabled
        pool_class = $pool
        target_host = [string]$target.Host
        target_port = [int]$sobj.port
        target_mode = [string]$target.Mode
        runtime_verified = $false
    }
    if ($target.ClientId) { $body['destination_client_id'] = [string]$target.ClientId }
    if ($null -ne $preserve) { $body['preserve_endpoint_port'] = $preserve }
    if ($null -ne $baseVersion) { $body['expected_publication_version']=$baseVersion }
    if ($sendHostname) { $body['public_hostname'] = [string]$PublicHostname }
    if ($null -ne $ManagedRequest) { $body['managed_request'] = $ManagedRequest }
    $offline=$false
    try {
        $ack = Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/remote-services' -Body $body
        if ($sendHostname) {
            if (-not (Test-FrpObjectHasProperty -Object $ack -Name 'public_hostname')) {
                throw 'ERROR: missing hostname acknowledgment; synchronize before retrying'
            }
            if ($null -ne $ack.public_hostname -and $ack.public_hostname -isnot [string]) {
                throw 'ERROR: invalid hostname acknowledgment; synchronize before retrying'
            }
            if ($PublicHostname -cnotmatch '[^\x00-\x7F]' -and
                [string]$ack.public_hostname -cne [string]$PublicHostname) {
                throw 'ERROR: hostname acknowledgment differs from requested intent; synchronize before retrying'
            }
        }
        if ($null -ne $baseVersion -and (-not $ack.publication_id -or [int64]$ack.publication_generation -lt 1)) {
            throw 'ERROR: missing versioned publication acknowledgment; synchronize before retrying'
        }
    } catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') {
            Set-FrpV24PublicationConflict -Name $Name -DeferRuntime:$RequireServer
            throw
        }
        if ($reviewed -or $RequireServer -or $null -ne $ManagedRequest -or -not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { throw }
        if ($sendHostname -and $PublicHostname -cmatch '[^\x00-\x7F]') {
            throw 'ERROR: Unicode hostname requires live Server IDNA validation; no local intent changed'
        }
        $offline=$true
        $state = Read-FrpClientState
        $ack = [pscustomobject]@{
            name = $Name
            destination = $Destination
            destination_client_id = $target.ClientId
            service = [string]$sobj.name
            enabled = [bool]$Enabled
            status = $(if ($Enabled) { 'DEGRADED' } else { 'DISABLED' })
            endpoint_host = $(if ($existing.endpoint_host) { [string]$existing.endpoint_host } else { [string]$state.frp_server })
            endpoint_port = $preserve
            pool_class = $pool
            pending_allocation = $(if ($Enabled -and $null -eq $preserve) { 1 } else { 0 })
            reason = $(if ($Enabled -and $null -eq $preserve) { 'Server unavailable; endpoint allocation pending.' } elseif ($Enabled) { 'Server unavailable; existing endpoint reservation preserved.' } else { '' })
            runtime_verified = $false
            target_host = [string]$target.Host
            target_port = [int]$sobj.port
            target_mode = [string]$target.Mode
        }
    }
    $map = ConvertTo-FrpV24RemoteMap
    $key = ([string]$Name).ToLowerInvariant()
    $map[$key] = Convert-FrpV24AckToRecord -Ack $ack
    if ($offline) {
        if ($sendHostname) { $map[$key]['public_hostname'] = [string]$PublicHostname }
        elseif (Test-FrpObjectHasProperty -Object $existing -Name 'public_hostname') {
            $map[$key]['public_hostname'] = [string]$existing.public_hostname
        }
        $map[$key]['pending_publication']=$true
        if ($null -ne $baseVersion) {
            if ($baseVersion.id) {
                $map[$key]['publication_id']=$baseVersion.id
                $map[$key]['publication_generation']=$baseVersion.generation
            } else { $map[$key]['publication_expected_absent']=$true }
        }
    }
    Set-FrpV24ConfigPending
    Save-FrpV24ServiceMap -Map $map
    # Desired state is present again, so any older queued delete for this name
    # is obsolete and must not release the service on the next synchronize.
    Remove-FrpV24PendingDelete -Name $Name
    if (-not $SkipRuntime) { Update-FrpV24Runtime }
    if (-not $Quiet) { Write-Host (Format-FrpV24RemoteRecord -Item (Get-FrpV24RemoteRecord -Name $Name)) }
    return 0
}

function Confirm-FrpV24Destructive {
    param([string]$Prompt)
    if ($env:FRP_WINDOWS_TEST_CONFIRM -eq 'yes') { return $true }
    if ($env:FRP_WINDOWS_TEST_CONFIRM -eq 'no') { return $false }
    if ([Console]::IsInputRedirected) { return $false }
    $answer = Read-Host ($Prompt + ' [y/N]')
    return ([string]$answer).Trim().ToLowerInvariant() -eq 'y'
}
function Invoke-FrpV24UnsetRemoteService {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [switch]$NoConfirm,
        [switch]$SkipRuntime,
        [switch]$Quiet,
        $ManagedRequest = $null
    )
    Assert-FrpV24EngineTransactionClear
    $existing = Get-FrpV24RemoteRecord -Name $Name
    $queuedConflict=@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $Name -and $_.conflict }).Count -gt 0
    $reviewed=$null
    if (($existing.publication_conflict -or $queuedConflict) -and -not $NoConfirm -and -not $SkipRuntime) {
        $reviewed=Get-FrpV24ReviewedPublicationVersion -Name $Name -Action 'delete'
    }
    if ($null -eq $existing -and -not $reviewed) { throw ('ERROR: Remote Service not found: {0}' -f $Name) }
    if (-not $NoConfirm -and -not $reviewed) {
        if (-not (Confirm-FrpV24Destructive -Prompt ('Delete Remote Service {0}?' -f $Name))) {
            Write-Host 'Cancelled. No changes were applied.'
            return 0
        }
    }
    $catalog=if ($reviewed) { $reviewed.Catalog } else { Get-FrpV24Catalog }
    try { $baseVersion=if ($reviewed) { $reviewed.Version } else { Get-FrpV24ExpectedPublicationVersion -Name $Name -Existing $existing -Catalog $catalog } }
    catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') { Set-FrpV24PublicationConflict -Name $Name }
        throw
    }
    if ($null -ne $baseVersion -and $catalog.publicationVersionCAS -ne 1) {
        Set-FrpV24PublicationConflict -Name $Name
        throw 'ERROR: PUBLICATION_CONFLICT: Server version check unavailable; versioned intent retained'
    }
    $body=$null
    if ($null -ne $baseVersion) { $body=@{expected_publication_version=$baseVersion} }
    $escaped = [Uri]::EscapeDataString($Name)
    $queued = $false
    try {
        if ($null -ne $ManagedRequest) {
            if ($null -eq $body) { $body=@{} }
            $body['managed_request']=$ManagedRequest
        }
        $ack=Invoke-FrpV24MgmtRequest -Method DELETE -Path ('/v1/remote-services/' + $escaped) -Body $body
        if ($null -ne $baseVersion -and $ack.status -notin @('ABSENT','DELETED')) { throw 'ERROR: deletion acknowledgment not verified' }
        Remove-FrpV24PendingDelete -Name $Name
    } catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') { Set-FrpV24PublicationConflict -Name $Name; throw }
        if ($reviewed -or $null -ne $ManagedRequest -or -not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { throw }
        Set-FrpV24ConfigPending
        Add-FrpV24PendingDelete -Name $Name -ExpectedVersion $baseVersion
        $queued = $true
    }
    $map = ConvertTo-FrpV24RemoteMap
    $removeKey = $null
    foreach ($key in @($map.Keys)) {
        if ([string]$key -ieq $Name) { $removeKey = $key; break }
    }
    if ($null -ne $removeKey) { $map.Remove($removeKey) }
    Set-FrpV24ConfigPending
    Save-FrpV24ServiceMap -Map $map
    if (-not $SkipRuntime) { Update-FrpV24Runtime }
    if (-not $Quiet) {
        if ($queued) {
            Write-Host ('Remote Service deleted locally: {0}' -f $Name)
            Write-Host 'Server release is queued and will be completed by: system synchronize'
        } else {
            Write-Host ('Remote Service deleted: {0}' -f $Name)
        }
    }
    return 0
}
function Invoke-FrpV24Synchronize {
    if (-not (Test-FrpIsEnrolled)) {
        Write-Host 'ERROR: Agent is not enrolled'
        return 1
    }
    try {
        Assert-FrpV24EngineTransactionClear
        # Synchronize is an explicit reconnect operation: require a live Server.
        $catalog = Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
        Save-FrpV24CatalogCache -Catalog $catalog
    } catch {
        Write-Host $_.Exception.Message
        return 1
    }

    $deleted = 0
    $conflicts=0
    $conflictNames=@{}
    $runtimeAttempted=$false
    try {
    foreach ($entry in @(Get-FrpV24PendingDeletes)) {
        try {
            $name=[string]$entry.name
            # Both a present intent and a queued delete can survive a crash
            # between two durable writes. Neither wins by accident.
            if ($null -ne (Get-FrpV24RemoteRecord -Name $name)) {
                throw 'ERROR: PUBLICATION_CONFLICT: both present intent and queued deletion exist; explicit review required'
            }
            $baseVersion=$entry.expected_publication_version
            if ($catalog.publicationVersionCAS -eq 1 -and $null -eq $baseVersion -and
                @($catalog.ownedRemoteServices | Where-Object { $_ -and [string]$_.name -ieq $name }).Count -eq 0) {
                Remove-FrpV24PendingDelete -Name $name
                $deleted++
                continue
            }
            if (($null -ne $baseVersion -and $catalog.publicationVersionCAS -ne 1) -or
                ($null -eq $baseVersion -and $catalog.publicationVersionCAS -eq 1)) {
                throw 'ERROR: PUBLICATION_CONFLICT: queued delete has no compatible verified base version; review Server state'
            }
            $body=$null
            if ($null -ne $baseVersion) { $body=@{expected_publication_version=$baseVersion} }
            $escaped = [Uri]::EscapeDataString($name)
            $ack=Invoke-FrpV24MgmtRequest -Method DELETE -Path ('/v1/remote-services/' + $escaped) -Body $body
            if ($null -ne $baseVersion -and $ack.status -notin @('ABSENT','DELETED')) { throw 'ERROR: deletion acknowledgment not verified' }
            Remove-FrpV24PendingDelete -Name $name
            $deleted++
        } catch {
            Write-Host $_.Exception.Message
            if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') {
                Set-FrpV24PendingDeleteConflict -Name $name
                $conflictNames[$name.ToLowerInvariant()]=$true
                Set-FrpV24PublicationConflict -Name $name -DeferRuntime
                $conflicts++
                continue
            }
            return 1
        }
    }

    $map = ConvertTo-FrpV24RemoteMap
    $changed = 0
    $migrated = @{}

    # Upgrade convergence: promote pre-v2.4 Windows service records into the
    # canonical Remote Service model while preserving their existing endpoint.
    foreach ($key in @($map.Keys)) {
        if ($conflictNames.ContainsKey(([string]$key).ToLowerInvariant())) { continue }
        $item = $map[$key]
        if ($item.v24_remote_service) { continue }
        try {
            $publication = Get-FrpV24LegacyPublication -Item $item -Catalog $catalog
            if ($null -ne $publication) {
                # The Server already owns this publication: adopt its exact
                # reference and reservation without re-POSTing inferred state.
                $record = Convert-FrpV24AckToRecord -Ack $publication
                if (-not $record.endpoint_host) {
                    $state = Read-FrpClientState
                    $record['endpoint_host'] = $(if ($item.endpoint_host) { [string]$item.endpoint_host } elseif ($state.public_hostname) { [string]$state.public_hostname } else { [string]$state.frp_server })
                }
                if ($item.health_check) { $record['health_check'] = $item.health_check }
                $map = ConvertTo-FrpV24RemoteMap
                $map[[string]$key] = $record
                Set-FrpV24ConfigPending
                Save-FrpV24ServiceMap -Map $map
                $migrated[[string]$key] = $true
                $changed++
                continue
            }
            $service = Resolve-FrpV24LegacyServiceName -Item $item -Catalog $catalog
            $setArgs = @{
                Name = [string]$item.id
                Destination = (Resolve-FrpV24LegacyDestinationName -Item $item -Catalog $catalog)
                Service = $service
                Enabled = [bool]($item.enabled -ne $false)
                SkipRuntime = $true
                Quiet = $true
                RequireServer = $true
            }
            Invoke-FrpV24SetRemoteService @setArgs | Out-Null
            $migrated[[string]$key] = $true
            $changed++
        } catch {
            Write-Host $_.Exception.Message
            return 1
        }
    }

    $map = ConvertTo-FrpV24RemoteMap
    foreach ($key in @($map.Keys)) {
        if ($migrated.ContainsKey([string]$key) -or $conflictNames.ContainsKey(([string]$key).ToLowerInvariant())) { continue }
        $item = $map[$key]
        if (-not $item.v24_remote_service) { continue }
        $service = [string]$item.service_object
        if (-not $service) { continue }
        try {
            $matching=Get-FrpV24MatchingPublication -Item $item -Catalog $catalog
            if ($null -ne $matching) {
                $map=ConvertTo-FrpV24RemoteMap
                $map[[string]$key]=$matching
                Set-FrpV24ConfigPending
                Save-FrpV24ServiceMap -Map $map
                $changed++
                continue
            }
            if ($catalog.publicationVersionCAS -eq 1) {
                $baseVersion=Get-FrpV24ExpectedPublicationVersion -Name ([string]$item.id) -Existing $item -Catalog $catalog
                $actual=@($catalog.ownedRemoteServices | Where-Object { $_ -and [string]$_.name -ieq [string]$item.id })
                if ($actual.Count -gt 1 -or
                    ($actual.Count -eq 0 -and $baseVersion.id) -or
                    ($actual.Count -eq 1 -and ([string]$actual[0].publication_id -cne [string]$baseVersion.id -or [int64]$actual[0].generation -ne [int64]$baseVersion.generation))) {
                    throw 'ERROR: PUBLICATION_CONFLICT: current Server publication differs from saved intent'
                }
            }
            Get-FrpV24ServiceObject -Name $service -Catalog $catalog | Out-Null
            $setArgs = @{
                Name = [string]$item.id
                Destination = [string]$item.destination
                Service = $service
                Enabled = [bool]$item.enabled
                SkipRuntime = $true
                Quiet = $true
                RequireServer = $true
            }
            if (Test-FrpObjectHasProperty -Object $item -Name 'public_hostname') {
                $setArgs['PublicHostname'] = [string]$item.public_hostname
            }
            Invoke-FrpV24SetRemoteService @setArgs | Out-Null
            $changed++
        } catch {
            Write-Host $_.Exception.Message
            if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') {
                Set-FrpV24PublicationConflict -Name ([string]$item.id) -DeferRuntime
                $conflicts++
                continue
            }
            return 1
        }
    }
    $runtimeAttempted=$true
    try { Update-FrpV24Runtime } catch {
        Write-Host $_.Exception.Message
        return 1
    }
    if ($conflicts) {
        Write-Host ('Agent Remote Service synchronization incomplete. Reconciled: {0}; deleted: {1}; conflicts: {2}' -f $changed,$deleted,$conflicts)
        Write-Host 'Review Server publication. Use explicit set (destination/service/enabled) or unset to resolve a conflicting intent.'
        return 1
    }
    Write-Host ('Agent Remote Service synchronization complete. Reconciled: {0}; deleted: {1}' -f $changed, $deleted)
    return 0
    } finally {
        if ($conflicts -gt 0 -and -not $runtimeAttempted) {
            try { Update-FrpV24Runtime }
            catch { Write-Host ('ERROR: conflict runtime reconciliation failed: ' + $_.Exception.Message) }
        }
    }
}
function ConvertFrom-FrpV24YamlScalar {
    param([string]$Text)
    $v = ([string]$Text).Trim()
    if ($v.Length -ge 2 -and $v.StartsWith("'") -and $v.EndsWith("'")) {
        return $v.Substring(1, $v.Length - 2).Replace("''", "'")
    }
    if ($v.Length -ge 2 -and $v.StartsWith('"') -and $v.EndsWith('"')) {
        return $v.Substring(1, $v.Length - 2)
    }
    if ($v -ieq 'true') { return $true }
    if ($v -ieq 'false') { return $false }
    return $v
}

function ConvertFrom-FrpV24BundleHostnameScalar {
    param([AllowEmptyString()][string]$Text)
    $v = $Text.Trim()
    # Do not turn a quoted literal "null" into an alias clear.
    if ($v -eq '' -or $v -cin @('null','Null','NULL','~')) { return '' }
    return ConvertFrom-FrpV24YamlScalar -Text $Text
}

function ConvertTo-FrpV24YamlScalar {
    param([string]$Text)
    $v = [string]$Text
    return "'" + $v.Replace("'", "''") + "'"
}

# Reject a repeated key inside any JSON object. ConvertFrom-Json keeps the last
# value silently, while the Python parser rejects the document (F-10).
function Assert-FrpV24JsonUniqueKeys {
    param([string]$Text)
    $stack = New-Object System.Collections.ArrayList
    $i = 0
    $n = $Text.Length
    while ($i -lt $n) {
        $ch = $Text[$i]
        if ($ch -eq '"') {
            $j = $i + 1
            while ($j -lt $n) {
                if ($Text[$j] -eq '\') { $j += 2; continue }
                if ($Text[$j] -eq '"') { break }
                $j++
            }
            $raw = $Text.Substring($i + 1, [Math]::Max(0, [Math]::Min($j, $n) - $i - 1))
            $top = $(if ($stack.Count -gt 0) { $stack[$stack.Count - 1] } else { $null })
            if ($null -ne $top -and $top.type -eq 'obj' -and $top.expectKey) {
                $key = $raw
                try { $key = [regex]::Unescape($raw) } catch { $key = $raw }
                if ($top.keys.Contains($key)) { throw ('ERROR: duplicate key in ConfigurationBundle: {0}' -f $key) }
                [void]$top.keys.Add($key)
                $top.expectKey = $false
            }
            $i = $j + 1
            continue
        }
        if ($ch -eq '{') { [void]$stack.Add(@{ type='obj'; keys=(New-Object 'System.Collections.Generic.HashSet[string]'); expectKey=$true }) }
        elseif ($ch -eq '[') { [void]$stack.Add(@{ type='arr' }) }
        elseif (($ch -eq '}' -or $ch -eq ']') -and $stack.Count -gt 0) { $stack.RemoveAt($stack.Count - 1) }
        elseif ($ch -eq ',' -and $stack.Count -gt 0 -and $stack[$stack.Count - 1].type -eq 'obj') { $stack[$stack.Count - 1].expectKey = $true }
        $i++
    }
}

# sourceRevision follows the Python rule: absent/null/empty means "not supplied";
# otherwise a non-negative integer (a quoted integer is accepted; booleans,
# floats and other types are rejected). A Windows Agent has no local revision
# counter, so the value is validated and carried but never compared (F-11).
function ConvertTo-FrpV24SourceRevision {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -and $Value -eq '') { return $null }
    $message = 'ERROR: configurationBundle.sourceRevision must be a non-negative integer.'
    if ($Value -is [bool]) { throw $message }
    if ($Value -is [int] -or $Value -is [long]) {
        if ([long]$Value -lt 0) { throw $message }
        return [long]$Value
    }
    if ($Value -isnot [string]) { throw $message }
    $parsed = [long]0
    if ($Value.Trim() -cnotmatch '^[+-]?[0-9]+$' -or -not [long]::TryParse($Value.Trim(), [System.Globalization.NumberStyles]::AllowLeadingSign, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -or $parsed -lt 0) { throw $message }
    return $parsed
}

function ConvertTo-FrpV24ValidatedAgentBundle {
    param($Body)
    if ($null -eq $Body -or $Body -isnot [pscustomobject]) { throw 'ERROR: configurationBundle must be a mapping' }
    if (([string]$Body.context).Trim() -ne 'agent') { throw 'ERROR: ConfigurationBundle context must be agent on a Windows Agent Host' }
    foreach ($field in @($Body.PSObject.Properties.Name)) {
        if ($field -cnotin @('context','sourceRevision','remoteServices')) { throw ('ERROR: unknown Agent Bundle section: {0}' -f $field) }
    }
    $revision = $null
    if ('sourceRevision' -cin @($Body.PSObject.Properties.Name)) { $revision = ConvertTo-FrpV24SourceRevision -Value $Body.sourceRevision }
    $items = @()
    if ($null -ne $Body.remoteServices) {
        if ($Body.remoteServices -isnot [array]) { throw 'ERROR: remoteServices must be a list' }
        $items = @($Body.remoteServices)
    }
    foreach ($item in $items) {
        if ($null -eq $item -or $item -isnot [pscustomobject]) { throw 'ERROR: remoteServices entry must be a mapping' }
        $fields = @($item.PSObject.Properties.Name)
        foreach ($field in $fields) {
            if ($field -cnotin @('name','destination','service','enabled','publicHostname','state')) { throw ('ERROR: unknown Remote Service field: {0}' -f $field) }
        }
        if ($item.name -isnot [string] -or [string]::IsNullOrWhiteSpace($item.name)) { throw 'ERROR: Remote Service name is required' }
        $item.name = $item.name.Trim()
        if ('state' -cin $fields) {
            if ($item.state -isnot [string] -or $item.state.Trim().ToLowerInvariant() -ne 'absent') { throw 'ERROR: Remote Service state must be absent when supplied' }
            if (@($fields | Where-Object { $_ -cnotin @('name','state') }).Count) { throw 'ERROR: absent Remote Service cannot contain present-state fields' }
            $item.state = 'absent'
            continue
        }
        foreach ($field in @('destination','service')) {
            if ($field -cin $fields) {
                if ($item.$field -isnot [string] -or [string]::IsNullOrWhiteSpace($item.$field)) { throw ('ERROR: Remote Service {0} {1} must be a nonempty name' -f $item.name,$field) }
                $item.$field = $item.$field.Trim()
            }
        }
        if ('publicHostname' -cin $fields) {
            if ($null -ne $item.publicHostname -and $item.publicHostname -isnot [string]) {
                throw 'ERROR: Remote Service public hostname must be a string or null'
            }
            $item.publicHostname = [string]$item.publicHostname
        }
        if ('enabled' -cin $fields) {
            $value = $item.enabled
            if ($value -is [bool]) { continue }
            if (($value -is [int] -or $value -is [long]) -and $value -in @(0,1)) { $item.enabled = [bool]$value; continue }
            if ($value -is [string]) {
                $token = $value.Trim().ToLowerInvariant()
                if ($token -in @('true','yes','1','enabled')) { $item.enabled = $true; continue }
                if ($token -in @('false','no','0','disabled')) { $item.enabled = $false; continue }
            }
            throw 'ERROR: invalid enabled value; expected true or false'
        }
    }
    $result = [pscustomobject]@{context='agent';remoteServices=$items}
    if ($null -ne $revision) { $result | Add-Member -NotePropertyName sourceRevision -NotePropertyValue $revision }
    return $result
}

function Read-FrpV24AgentBundle {
    param([Parameter(Mandatory=$true)][string]$Path)
    if ($Path -eq '-') {
        # Match the public interactive contract while retaining EOF-terminated pipes.
        if (-not [Console]::IsInputRedirected) { Write-Host 'Paste ConfigurationBundle; finish with :end on its own line.' }
        $lines = New-Object System.Collections.Generic.List[string]
        while ($null -ne ($line = [Console]::In.ReadLine())) {
            if ($line -eq ':end') { break }
            $lines.Add($line)
        }
        $text = $lines -join "`n"
    }
    else { $text = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop }
    if ([string]::IsNullOrWhiteSpace($text)) { throw 'ERROR: ConfigurationBundle is empty' }
    $trim = $text.TrimStart()
    if ($trim.StartsWith('{')) {
        Assert-FrpV24JsonUniqueKeys -Text $text
        $doc = $text | ConvertFrom-Json
        $rootNames = @($doc.PSObject.Properties.Name)
        if ('configurationBundle' -cnotin $rootNames) { throw 'ERROR: configurationBundle root is required' }
        if ($rootNames.Count -ne 1) { throw 'ERROR: ConfigurationBundle must contain only the top-level key configurationBundle' }
        $body = $doc.configurationBundle
        if ($null -eq $body) { throw 'ERROR: configurationBundle root is required' }
        return ConvertTo-FrpV24ValidatedAgentBundle -Body $body
    }
    $rootSeen = $false
    $contextSeen = $false
    $revisionSeen = $false
    $remoteSeen = $false
    $context = $null
    $revisionText = $null
    $items = New-Object System.Collections.ArrayList
    $current = $null
    $inRemote = $false
    $sequenceIndent = $null
    foreach ($rawLine in ($text -split "[$([char]13)$([char]10)]+")) {
        $line = $rawLine
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line.TrimStart().StartsWith('#')) { continue }
        if ($line -match '^configurationBundle:[ ]*$') {
            if ($rootSeen) { throw 'ERROR: duplicate key in ConfigurationBundle: configurationBundle' }
            $rootSeen = $true
            continue
        }
        if (-not $rootSeen) { throw 'ERROR: configurationBundle root is required' }
        if ($line -match '^[ ]{2}context:[ ]*(.+?)[ ]*$') {
            if ($contextSeen) { throw 'ERROR: duplicate key in ConfigurationBundle: context' }
            $contextSeen = $true
            $context = [string](ConvertFrom-FrpV24YamlScalar -Text $Matches[1])
            if ($null -ne $current) { [void]$items.Add([pscustomobject]$current); $current = $null }
            $inRemote = $false
            continue
        }
        if ($line -match '^[ ]{2}sourceRevision:[ ]*(?<value>.*?)[ ]*$') {
            if ($revisionSeen) { throw 'ERROR: duplicate key in ConfigurationBundle: sourceRevision' }
            $revisionSeen = $true
            $revisionText = ConvertFrom-FrpV24YamlScalar -Text $Matches['value']
            if ($revisionText -is [string] -and $revisionText -in @('null','~')) { $revisionText = $null }
            if ($null -ne $current) { [void]$items.Add([pscustomobject]$current); $current = $null }
            $inRemote = $false
            continue
        }
        if ($line -match '^[ ]{2}remoteServices:[ ]*(\[\])?[ ]*$') {
            if ($remoteSeen) { throw 'ERROR: duplicate key in ConfigurationBundle: remoteServices' }
            $remoteSeen = $true
            $inRemote = $true
            continue
        }
        if ($inRemote -and $line -match '^[ ]{4}\[\][ ]*$') { continue }
        if ($inRemote -and $line -match '^(?<indent>[ ]{2}|[ ]{4})-[ ]+(?<field>name|destination|service|enabled|publicHostname|state):[ ]*(?<value>.*?)[ ]*$') {
            $itemIndent = $Matches['indent'].Length
            if ($null -ne $sequenceIndent -and $sequenceIndent -ne $itemIndent) {
                throw 'ERROR: remoteServices sequence items must use the same indentation'
            }
            $sequenceIndent = $itemIndent
            if ($null -ne $current) { [void]$items.Add([pscustomobject]$current) }
            $current = [ordered]@{}
            $field = $Matches['field']
            $value = if ($field -ceq 'publicHostname') { ConvertFrom-FrpV24BundleHostnameScalar -Text $Matches['value'] }
                     else { ConvertFrom-FrpV24YamlScalar -Text $Matches['value'] }
            if ($field -eq 'name') { $value = [string]$value }
            $current[$field] = $value
            continue
        }
        if ($inRemote -and $line -match '^(?<indent>[ ]+)(?<field>destination|service|enabled|publicHostname|state|name):[ ]*(?<value>.*?)[ ]*$') {
            if ($null -eq $current) { throw 'ERROR: remoteServices item must start with a list entry' }
            if ($Matches['indent'].Length -ne ($sequenceIndent + 2)) {
                throw 'ERROR: remoteServices fields must align with their item'
            }
            $field = $Matches['field']
            if ($current.Contains($field)) { throw ('ERROR: duplicate key in Remote Service: {0}' -f $field) }
            $value = if ($field -ceq 'publicHostname') { ConvertFrom-FrpV24BundleHostnameScalar -Text $Matches['value'] }
                     else { ConvertFrom-FrpV24YamlScalar -Text $Matches['value'] }
            if ($field -eq 'name') { $value = [string]$value }
            $current[$field] = $value
            continue
        }
        throw ('ERROR: unsupported ConfigurationBundle YAML line: {0}' -f $line.Trim())
    }
    if ($null -ne $current) { [void]$items.Add([pscustomobject]$current) }
    if (-not $rootSeen) { throw 'ERROR: configurationBundle root is required' }
    $body = [ordered]@{ context = $context }
    if ($revisionSeen) { $body['sourceRevision'] = $revisionText }
    $body['remoteServices'] = @($items)
    return ConvertTo-FrpV24ValidatedAgentBundle -Body ([pscustomobject]$body)
}
function Export-FrpV24AgentBundleText {
    $lines = New-Object System.Collections.ArrayList
    [void]$lines.Add('configurationBundle:')
    [void]$lines.Add('  context: agent')
    [void]$lines.Add('  remoteServices:')
    $remoteLineIndex = $lines.Count - 1
    $map = ConvertTo-FrpV24RemoteMap
    $legacy = @($map.Keys | Where-Object { -not $map[$_].v24_remote_service })
    if ($legacy.Count -gt 0) {
        throw (
            "ERROR: legacy Windows service state has not been converged to v2.4 Remote Services. " +
            "Run: system synchronize, then export again."
        )
    }
    $count = 0
    foreach ($key in @($map.Keys | Sort-Object)) {
        $item = $map[$key]
        $count++
        [void]$lines.Add(('    - name: {0}' -f (ConvertTo-FrpV24YamlScalar -Text ([string]$item.id))))
        [void]$lines.Add(('      destination: {0}' -f (ConvertTo-FrpV24YamlScalar -Text ([string]$item.destination))))
        [void]$lines.Add(('      service: {0}' -f (ConvertTo-FrpV24YamlScalar -Text ([string]$item.service_object))))
        [void]$lines.Add(('      enabled: {0}' -f $(if ($item.enabled -eq $false) { 'false' } else { 'true' })))
        if (Test-FrpObjectHasProperty -Object $item -Name 'public_hostname') {
            if ([string]$item.public_hostname) {
                [void]$lines.Add(('      publicHostname: {0}' -f (ConvertTo-FrpV24YamlScalar -Text ([string]$item.public_hostname))))
            } else { [void]$lines.Add('      publicHostname: null') }
        }
    }
    if ($count -eq 0) { $lines[$remoteLineIndex] = '  remoteServices: []' }
    return (($lines -join [Environment]::NewLine) + [Environment]::NewLine)
}

function Export-FrpV24AgentBundle {
    param([Parameter(Mandatory=$true)][string]$Path)
    $text = Export-FrpV24AgentBundleText
    [System.IO.File]::WriteAllText($Path, $text, [System.Text.UTF8Encoding]::new($false))
    Write-Host ('Configuration exported (redacted): {0}' -f $Path)
    return 0
}
function Get-FrpV24BundlePlan {
    param($Bundle)
    $catalog = Get-FrpV24Catalog
    $changes = New-Object System.Collections.ArrayList
    foreach ($item in @($Bundle.remoteServices)) {
        $name = [string]$item.name
        $existing = Get-FrpV24RemoteRecord -Name $name
        $state = ([string]$item.state).Trim().ToLowerInvariant()
        if ($state -eq 'absent') {
            $op = $(if ($null -eq $existing) { 'NO_CHANGE' } else { 'DELETE' })
            [void]$changes.Add([pscustomobject]@{ op=$op; name=$name; item=$item; before=$existing })
            continue
        }
        # A Bundle patches existing desired state. Omitted selectors and enabled
        # preserve existing values; only new resources require both selectors.
        foreach ($field in @('destination','service','enabled')) {
            if (Test-FrpObjectHasProperty -Object $item -Name $field) { continue }
            $value = $null
            if ($null -ne $existing) {
                $value = if ($field -eq 'service') { $existing.service_object } else { $existing.$field }
            } elseif ($field -eq 'enabled') { $value = $true }
            if ($null -eq $value -or ($field -ne 'enabled' -and -not [string]$value)) { throw ('ERROR: new Remote Service {0} requires destination and service' -f $name) }
            $item | Add-Member -NotePropertyName $field -NotePropertyValue $value -Force
        }
        Get-FrpV24ServiceObject -Name ([string]$item.service) -Catalog $catalog | Out-Null
        if (Test-FrpObjectHasProperty -Object $item -Name 'publicHostname') {
            $item.publicHostname = ConvertTo-FrpV24PublicHostnameChange -Stored ([string]$existing.public_hostname) -Candidate $item.publicHostname
        }
        $op = 'CREATE'
        if ($null -ne $existing) {
            if (-not $existing.v24_remote_service -or -not [string]$existing.service_object) {
                throw ('ERROR: existing legacy service {0} must be converged first. Run: system synchronize' -f $name)
            }
            $same = ([string]$existing.destination -ieq [string]$item.destination) -and
                ([string]$existing.service_object -ieq [string]$item.service) -and
                ([bool]$existing.enabled -eq [bool]$item.enabled) -and
                ((-not (Test-FrpObjectHasProperty -Object $item -Name 'publicHostname')) -or
                    ((Test-FrpObjectHasProperty -Object $existing -Name 'public_hostname') -and
                        ([string]$existing.public_hostname -ceq [string]$item.publicHostname)))
            $op = $(if ($same) { 'NO_CHANGE' } else { 'UPDATE' })
        }
        [void]$changes.Add([pscustomobject]@{ op=$op; name=$name; item=$item; before=$existing })
    }
    # Validate the complete desired map before confirmation or any mutation.
    $desired = @{}
    $currentMap = ConvertTo-FrpV24RemoteMap
    foreach ($key in @($currentMap.Keys)) { $desired[([string]$key).ToLowerInvariant()] = $currentMap[$key] }
    $names = @{}
    foreach ($change in @($changes)) {
        $key = ([string]$change.name).ToLowerInvariant()
        if ($names.ContainsKey($key)) { throw ('ERROR: duplicate Remote Service name: {0}' -f $change.name) }
        $names[$key] = $true
        if ($change.op -eq 'DELETE' -or [string]$change.item.state -eq 'absent') { $desired.Remove($key) | Out-Null }
        else {
            $desired[$key] = [pscustomobject]@{destination=[string]$change.item.destination;service_object=[string]$change.item.service;v24_remote_service=$true}
        }
    }
    foreach ($change in @($changes | Where-Object { $_.op -in @('CREATE','UPDATE') })) {
        Assert-FrpV24UniqueBinding -Name ([string]$change.name) -Destination ([string]$change.item.destination) -Service ([string]$change.item.service) -Catalog $catalog -Map $desired -CheckDesired
    }
    return ,$changes.ToArray()
}
function Write-FrpV24BundlePlan {
    param($Changes)
    $create = @($Changes | Where-Object { $_.op -eq 'CREATE' }).Count
    $update = @($Changes | Where-Object { $_.op -eq 'UPDATE' }).Count
    $delete = @($Changes | Where-Object { $_.op -eq 'DELETE' }).Count
    $same = @($Changes | Where-Object { $_.op -eq 'NO_CHANGE' }).Count
    Write-Host ''
    Write-Host 'Planned changes:'
    Write-Host ('  + {0} CREATE' -f $create)
    Write-Host ('  ~ {0} UPDATE' -f $update)
    Write-Host ('  - {0} DELETE' -f $delete)
    Write-Host ('  = {0} NO CHANGE' -f $same)
    foreach ($c in @($Changes)) {
        Write-Host ('  [{0}] remoteServices/{1}' -f $c.op, $c.name)
    }
}

function Test-FrpV24AgentBundle {
    param([Parameter(Mandatory=$true)][string]$Path, [switch]$Diff)
    try {
        $bundle = Read-FrpV24AgentBundle -Path $Path
        $changes = Get-FrpV24BundlePlan -Bundle $bundle
        Write-Host 'VALID'
        Write-FrpV24BundlePlan -Changes $changes
        Write-Host ''
        Write-Host 'No changes were applied.'
        if ($Diff) {
            $mut = @($changes | Where-Object { $_.op -ne 'NO_CHANGE' }).Count
            Write-Host ('Diff result: {0}' -f $(if ($mut -eq 0) { 'NO CHANGE' } else { 'CHANGES' }))
        }
        return 0
    } catch {
        Write-Host $_.Exception.Message
        Write-Host 'No changes were applied.'
        return 1
    }
}
function Restore-FrpV24BundleChange {
    param($Change)
    $before = $Change.before
    $name = [string]$Change.name
    if ($null -eq $before) {
        $current = Get-FrpV24RemoteRecord -Name $name
        if ($null -ne $current) {
            Invoke-FrpV24UnsetRemoteService -Name $name -NoConfirm -SkipRuntime -Quiet | Out-Null
        }
        return
    }
    $service = [string]$before.service_object
    $destination = [string]$before.destination
    if (-not $service -or -not $destination) {
        throw ('ERROR: cannot compensate legacy Remote Service: {0}' -f $name)
    }
    $args = @{
        Name = [string]$before.id
        Destination = $destination
        Service = $service
        Enabled = [bool]$before.enabled
        SkipRuntime = $true
        Quiet = $true
    }
    # Restore exact prior alias when compensating a hostname mutation.
    if ((Test-FrpObjectHasProperty -Object $before -Name 'public_hostname') -or
        (Test-FrpObjectHasProperty -Object $Change.item -Name 'publicHostname')) {
        $args['PublicHostname'] = [string]$before.public_hostname
    }
    Invoke-FrpV24SetRemoteService @args | Out-Null
}

function Invoke-FrpV24AgentBundleApply {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $bundle = Read-FrpV24AgentBundle -Path $Path
        $changes = Get-FrpV24BundlePlan -Bundle $bundle
    } catch {
        Write-Host $_.Exception.Message
        Write-Host 'No changes were applied.'
        return 1
    }
    Write-Host 'VALID'
    Write-FrpV24BundlePlan -Changes $changes
    $mutating = @($changes | Where-Object { $_.op -ne 'NO_CHANGE' })
    if ($mutating.Count -eq 0) {
        Write-Host ''
        Write-Host 'NO CHANGE'
        return 0
    }
    if (-not (Confirm-FrpV24Destructive -Prompt 'Apply this ConfigurationBundle?')) {
        Write-Host 'Cancelled. No changes were applied.'
        return 0
    }
    $applied = New-Object System.Collections.ArrayList
    try {
        foreach ($c in @($mutating | Where-Object { $_.op -eq 'DELETE' }) + @($mutating | Where-Object { $_.op -ne 'DELETE' })) {
            # Register before applying: an operation that fails after it changed local state
            # must be compensated too (the restore is idempotent for an untouched record).
            [void]$applied.Add($c)
            if ($c.op -eq 'DELETE') {
                Invoke-FrpV24UnsetRemoteService -Name ([string]$c.name) -NoConfirm -SkipRuntime -Quiet | Out-Null
            } else {
                $args = @{
                    Name = [string]$c.name
                    Destination = [string]$c.item.destination
                    Service = [string]$c.item.service
                    Enabled = [bool]$c.item.enabled
                    SkipRuntime = $true
                    Quiet = $true
                }
                if (Test-FrpObjectHasProperty -Object $c.item -Name 'publicHostname') {
                    $args['PublicHostname'] = [string]$c.item.publicHostname
                }
                Invoke-FrpV24SetRemoteService @args | Out-Null
            }
        }
        Update-FrpV24Runtime
    } catch {
        $original = $_.Exception.Message
        $rollbackOk = $true
        for ($i = $applied.Count - 1; $i -ge 0; $i--) {
            try { Restore-FrpV24BundleChange -Change $applied[$i] }
            catch { $rollbackOk = $false }
        }
        try { Update-FrpV24Runtime } catch { $rollbackOk = $false }
        if ($rollbackOk) {
            Write-Host 'ERROR: ConfigurationBundle apply failed.'
            Write-Host 'Previous configuration was restored.'
            Write-Host $original
        } else {
            Write-Host 'ERROR: ConfigurationBundle apply failed and automatic rollback was incomplete.'
            Write-Host 'RECOVERY_REQUIRED'
            Write-Host $original
        }
        return 1
    }
    Write-Host ''
    Write-Host 'ConfigurationBundle applied.'
    return 0
}
function Show-FrpV24Agent {
    if (-not (Test-FrpIsEnrolled)) {
        Write-Host 'Agent Host'
        Write-Host '  Enrollment : Not enrolled'
        return 0
    }
    $state = Read-FrpClientState
    $status = Get-FrpClientStatus
    Write-Host 'Agent Host'
    Write-Host ('  Machine ID : {0}' -f [string]$state.machine_id)
    Write-Host ('  Hostname   : {0}' -f [string]$state.hostname)
    Write-Host ('  Server     : {0}' -f [string]$state.frp_server)
    Write-Host ('  Runtime    : {0}' -f $(if ($status.Running) { 'active' } else { 'stopped' }))
    Write-Host ('  Autostart  : {0}' -f $(if (Test-FrpAutostartTaskExists) { 'enabled' } else { 'disabled' }))
    return 0
}
function Test-FrpV24OfflineEligibleError {
    param([string]$Message)
    $m = ([string]$Message).ToLowerInvariant()
    # Transport unavailability is not authorization, TLS or integrity failure.
    if ($m -match 'certificate|trust relationship|secure channel|integrity|hmac|authentication|unauthorized|forbidden|publication_conflict|access is denied|\b40[13]\b') { return $false }
    return (
        $m -match 'allocator request failed' -or
        $m -match 'server management url is not configured' -or
        $m -match 'timed out' -or
        $m -match 'name or service not known' -or
        $m -match 'no such host' -or
        $m -match 'connection refused'
    )
}

function Resolve-FrpV24DestinationTarget {
    param([Parameter(Mandatory=$true)][string]$Destination, [Parameter(Mandatory=$true)]$Catalog)
    $dest = $Destination.Trim()
    if ($dest -ieq 'this-host' -or $dest -ieq 'self' -or $dest -ieq 'this_host') {
        return [pscustomobject]@{ Host='127.0.0.1'; Mode='local'; ClientId=$null }
    }
    foreach ($obj in @($Catalog.networkObjects)) {
        if ([string]$obj.name -ine $dest) { continue }
        $values = @($obj.values)
        if ($values.Count -gt 0 -and [string]$values[0]) {
            return [pscustomobject]@{ Host=[string]$values[0]; Mode='host'; ClientId=$obj.client_id }
        }
    }
    foreach ($managedHost in @($Catalog.managedHosts)) {
        if ([string]$managedHost.name -ine $dest -and [string]$managedHost.hostname -ine $dest) { continue }
        $addresses = @($managedHost.addresses)
        if ($addresses.Count -gt 0 -and [string]$addresses[0]) {
            return [pscustomobject]@{ Host=[string]$addresses[0]; Mode='host'; ClientId=$managedHost.id }
        }
    }
    throw ('ERROR: Destination Network Object or Managed Host not found in synchronized catalog: {0}' -f $Destination)
}

function Get-FrpV24PendingDeletePath {
    return (Join-Path (Get-FrpStateDir) 'v24-pending-deletes.json')
}

function ConvertTo-FrpV24PendingDeleteEntry {
    param($Entry)
    if ($Entry -is [string]) {
        if (-not $Entry.Trim()) { throw 'empty queued name' }
        return [pscustomobject]@{name=$Entry;expected_publication_version=$null}
    }
    if ($Entry -isnot [pscustomobject] -and $Entry -isnot [System.Collections.IDictionary]) { throw 'invalid queued entry' }
    $keys=if ($Entry -is [System.Collections.IDictionary]) { @($Entry.Keys) } else { @($Entry.PSObject.Properties.Name) }
    if (@($keys | Where-Object { $_ -cnotin @('name','expected_publication_version','conflict') }).Count -gt 0 -or
        $Entry.name -isnot [string] -or -not $Entry.name.Trim() -or
        'expected_publication_version' -cnotin $keys) { throw 'invalid queued delete schema' }
    if ('conflict' -cin $keys -and $Entry.conflict -isnot [bool]) { throw 'invalid conflict flag' }
    $version=$Entry.expected_publication_version
    if ($null -ne $version) {
        if ($version -isnot [pscustomobject] -and $version -isnot [System.Collections.IDictionary]) { throw 'invalid queued publication version' }
        $fields=if ($version -is [System.Collections.IDictionary]) { @($version.Keys) } else { @($version.PSObject.Properties.Name) }
        if ($fields.Count -ne 2 -or 'id' -cnotin $fields -or 'generation' -cnotin $fields) { throw 'invalid queued publication version fields' }
        if ($null -ne $version.id -or $null -ne $version.generation) {
            if ($version.id -isnot [string] -or -not $version.id.Trim() -or
                ($version.generation -isnot [int] -and $version.generation -isnot [long]) -or
                $version.generation -lt 1) { throw 'invalid queued publication version values' }
        }
    }
    $normalized=[ordered]@{name=[string]$Entry.name;expected_publication_version=$null}
    if ($null -ne $version) { $normalized.expected_publication_version=[pscustomobject]@{id=$version.id;generation=$version.generation} }
    if ($Entry.conflict) { $normalized['conflict']=$true }
    return [pscustomobject]$normalized
}

function Get-FrpV24PendingDeletes {
    $path=Get-FrpV24PendingDeletePath
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try {
        $raw=[IO.File]::ReadAllText($path)
        # ConvertFrom-Json emits arrays differently on Windows PowerShell 5.1.
        # The common parser preserves the array; assignment before enumeration
        # also avoids treating a single-element array as a queue entry.
        $decoded=ConvertFrom-FrpJson -Json $raw
        if ($decoded -is [string]) { $decoded=@($decoded) } # legacy singleton
        if ($decoded -isnot [array]) { throw 'invalid queued delete root' }
        $seen=@{}
        $entries=@(foreach ($entry in $decoded) {
            $record=ConvertTo-FrpV24PendingDeleteEntry -Entry $entry
            if ($seen.ContainsKey($record.name)) { throw 'duplicate queued delete name' }
            $seen[$record.name]=$true
            $record
        })
        return $entries
    } catch { throw 'ERROR: PENDING_DELETE_SCHEMA_UNSUPPORTED: pending Remote Service delete queue is unreadable; preserve for recovery' }
}
function Save-FrpV24PendingDeletes {
    param($Entries)
    # Never overwrite evidence from an unknown/malformed queue.
    $null=Get-FrpV24PendingDeletes
    $unique=[ordered]@{}
    foreach ($entry in @($Entries)) {
        $record=ConvertTo-FrpV24PendingDeleteEntry -Entry $entry
        if ($unique.Contains($record.name)) { throw 'ERROR: duplicate queued delete name' }
        $unique[$record.name]=$record
    }
    Initialize-FrpDirectories
    $path=Get-FrpV24PendingDeletePath
    if ($unique.Count -eq 0) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
        return
    }
    $tmp=$path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    $wire=@(foreach ($entry in $unique.Values) {
        if ($null -eq $entry.expected_publication_version -and -not $entry.conflict) { [string]$entry.name }
        else { $entry }
    })
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $wire -Depth 8)+[Environment]::NewLine)
        $stream=[IO.File]::Open($tmp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        Restrict-FrpFileAcl -Path $tmp
        if (Test-Path -LiteralPath $path) {
            [IO.File]::Replace($tmp,$path,[System.Management.Automation.Language.NullString]::Value)
        } else { [IO.File]::Move($tmp,$path) }
    } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}
function Add-FrpV24PendingDelete {
    param([Parameter(Mandatory=$true)][string]$Name,$ExpectedVersion)
    $all=@(Get-FrpV24PendingDeletes)
    if (@($all | Where-Object { [string]$_.name -ieq $Name }).Count -gt 0) { return }
    $all+=@([pscustomobject]@{name=$Name;expected_publication_version=$ExpectedVersion})
    Save-FrpV24PendingDeletes -Entries $all
}
function Set-FrpV24PendingDeleteConflict {
    param([string]$Name)
    $entries=@(Get-FrpV24PendingDeletes)
    foreach ($entry in $entries) {
        if ([string]$entry.name -ieq $Name) { $entry | Add-Member -NotePropertyName conflict -NotePropertyValue $true -Force }
    }
    Save-FrpV24PendingDeletes -Entries $entries
}
function Remove-FrpV24PendingDelete {
    param([Parameter(Mandatory=$true)][string]$Name)
    Save-FrpV24PendingDeletes -Entries @((Get-FrpV24PendingDeletes) | Where-Object { [string]$_.name -ine $Name })
}
