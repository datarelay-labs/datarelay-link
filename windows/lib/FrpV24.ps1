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
    if ($m -eq 'POST' -and $Path -in @('/v1/remote-services','/v1/web-publications')) { return 'remote-service.set' }
    if ($m -eq 'POST' -and $Path -eq '/v1/remote-services-status') { return 'remote-service.status' }
    if ($m -eq 'POST' -and $Path -eq '/v1/web-connection') { return 'web.connection' }
    if ($m -eq 'POST' -and $Path -eq '/v1/agent-lifecycle') { return 'agent.lifecycle' }
    if ($m -eq 'POST' -and $Path -eq '/v1/ai-jobs/claim') { return 'ai-job.claim' }
    if ($m -eq 'POST' -and $Path -eq '/v1/ai-jobs/complete') { return 'ai-job.complete' }
    if ($m -eq 'DELETE' -and $Path -match '^/v1/(remote-services|web-publications)/[^/]+$') { return 'remote-service.delete' }
    throw 'ERROR: unsupported management operation'
}

function Get-FrpV24FixtureResponse {
    param([string]$Method, [string]$Path, $Body)
    $root = [string]$env:FRP_WINDOWS_V24_FIXTURE_DIR
    if (-not $root) { return $null }
    if ($env:FRP_WINDOWS_V24_FIXTURE_OFFLINE -eq '1') {
        throw 'ERROR: the request to the Link Server failed: simulated Server offline'
    }
    if ($Method -eq 'GET' -and $Path -eq '/v1/catalog') {
        $raw = Read-FrpUtf8File (Join-Path $root 'catalog.json')
        $fixture = $raw | ConvertFrom-Json
        if (Test-FrpV24PendingWebCatalogMarker -Catalog $fixture) {
            throw 'ERROR: pending FQDN catalog requires a dedicated signed protocol fixture'
        }
        return $fixture
    }
    if ($Path -match '^/v1/web-publications(?:/|$)') { throw 'ERROR: pending FQDN requires a dedicated protocol fixture' }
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
    $webWrite = $Path -match '^/v1/web-publications(?:/|$)'
    $epochWrite = Test-FrpObjectHasProperty -Object $Body -Name 'expected_server_epoch'
    $webConnection = $op -eq 'web.connection'
    $boundWrite = $webWrite -or $epochWrite -or $webConnection
    # A job response must never use the unsigned local fixture adapter.
    if (-not $aiJob -and -not $webConnection) {
        $fixture = Get-FrpV24FixtureResponse -Method $Method -Path $Path -Body $Body
        if ($null -ne $fixture) {
            if ($boundWrite) { throw 'ERROR: versioned publication requires a dedicated signed protocol fixture' }
            return $fixture
        }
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
    if ($boundWrite -and -not (Read-FrpIdentityMac)) { throw 'ERROR: pending FQDN requires enrolled response key' }
    $raw = Invoke-FrpHttpsJson -Method $Method -Url $url -Body $wireBody -Headers $headers -TimeoutSec $TimeoutSec
    if (-not $raw) {
        if ($aiJob) { throw 'ERROR: missing signed AI job response' }
        if ($boundWrite) { throw 'ERROR: missing signed versioned publication response' }
        return [pscustomobject]@{}
    }
    $data = ConvertFrom-FrpJson -Json $raw
    if ($data.error) {
        $refusal = New-Object System.InvalidOperationException(('ERROR: Server management request failed: {0}' -f [string]$data.error))
        $refusal.Data['FrpErrorClass'] = [string]$data.error_class
        throw $refusal
    }
    $props = @($data.PSObject.Properties.Name)
    $webCatalog = $op -eq 'catalog.read' -and ($props -contains 'pendingWebPublicationCAS' -or
        $props -contains 'pendingWebPublicationEpoch' -or $props -contains 'ownedPendingWebPublications' -or
        $props -contains 'pendingWebAssignedHostname')
    if (($boundWrite -or $webCatalog) -and $props -notcontains 'response_hmac') {
        throw 'ERROR: missing signed pending FQDN response HMAC'
    }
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
        if (($boundWrite -or $webCatalog) -and ($data.request_nonce -isnot [string] -or
            -not (Test-FrpFixedTimeEquals -Left $data.request_nonce -Right $nonce))) {
            throw 'ERROR: pending FQDN response nonce integrity verification failed'
        }
        $data.PSObject.Properties.Remove('response_hmac')
        if ($boundWrite -or $webCatalog) { $data.PSObject.Properties.Remove('request_nonce') }
    }
    if ($webCatalog) { @(Get-FrpV24PendingWebRecords -Catalog $data) | Out-Null }
    return $data
}

function Get-FrpV24CatalogCachePath {
    return (Join-Path (Get-FrpStateDir) 'v24-catalog.json')
}

function Test-FrpV24PositiveInteger {
    param($Value)
    return (($Value -is [int] -or $Value -is [long]) -and $Value -gt 0)
}

function Test-FrpV24PendingWebCatalogMarker {
    param($Catalog)
    foreach ($field in @('pendingWebPublicationCAS','pendingWebPublicationEpoch','ownedPendingWebPublications','pendingWebAssignedHostname')) {
        if (Test-FrpObjectHasProperty -Object $Catalog -Name $field) { return $true }
    }
    return $false
}

function Get-FrpV24PendingWebRecords {
    param($Catalog, [switch]$AllowRetained)
    if (-not (Test-FrpV24PendingWebCatalogMarker -Catalog $Catalog)) {
        if ($AllowRetained -and (Test-FrpObjectHasProperty -Object $Catalog -Name 'lastObservedPendingWebCatalog')) {
            $Catalog = $Catalog.lastObservedPendingWebCatalog
        } else { return }
    }
    if (-not (Test-FrpV24PositiveInteger $Catalog.pendingWebPublicationCAS) -or $Catalog.pendingWebPublicationCAS -ne 1 -or
        $Catalog.pendingWebPublicationEpoch -isnot [string] -or -not $Catalog.pendingWebPublicationEpoch -or
        $Catalog.ownedPendingWebPublications -isnot [System.Collections.IList]) {
        throw 'ERROR: invalid pending FQDN Server catalog'
    }
    $seen = @{}
    $records = @()
    foreach ($row in $Catalog.ownedPendingWebPublications) {
        if ($null -eq $row -or $row.name -isnot [string] -or -not $row.name -or $seen.ContainsKey($row.name) -or
            $row.id -isnot [string] -or -not $row.id -or -not (Test-FrpV24PositiveInteger $row.generation) -or
            $row.server_epoch -cne $Catalog.pendingWebPublicationEpoch -or $row.state -cne 'PENDING_INGRESS' -or
            $row.publication_mode -cne 'fqdn' -or -not (Test-FrpObjectHasProperty -Object $row -Name 'public_port') -or
            $null -ne $row.public_port -or $row.desired_enabled -isnot [bool] -or
            $row.public_hostname -isnot [string] -or -not $row.public_hostname -or
            $row.application -cnotin @('http','https') -or $row.public_scheme -cnotin @('http','https') -or
            $row.hostname_intent -cnotin @('auto','explicit') -or -not (Test-FrpObjectHasProperty -Object $row -Name 'tls_mode') -or
            ($row.public_scheme -ceq 'http' -and $null -ne $row.tls_mode) -or
            ($row.public_scheme -ceq 'https' -and $row.tls_mode -cnotin @('server','passthrough')) -or
            ($row.tls_mode -ceq 'passthrough' -and $row.application -cne 'https')) {
            throw 'ERROR: invalid pending FQDN Server catalog record'
        }
        foreach ($field in @('destination','service')) {
            if (-not (Test-FrpObjectHasProperty -Object $row -Name $field) -or
                ($null -ne $row.$field -and $row.$field -isnot [string])) { throw 'ERROR: invalid pending FQDN definition' }
        }
        if ($row.public_hostname -cmatch '[^\x00-\x7F]' -or
            (ConvertTo-FrpV24StoredHostname -Value $row.public_hostname) -cne $row.public_hostname -or
            $row.public_hostname -match '\.(localhost|local|test|invalid|onion)\z') {
            throw 'ERROR: invalid canonical pending FQDN hostname'
        }
        foreach ($key in (Get-FrpV24OriginFieldNames)) {
            if ((Test-FrpObjectHasProperty -Object $row -Name $key) -and
                ($row.$key -isnot [string] -or -not $row.$key -or $row.$key -ceq 'none')) {
                throw 'ERROR: invalid pending FQDN origin intent'
            }
        }
        $origin=Get-FrpV24OriginFields -Record $row
        $canonical=ConvertTo-FrpV24OriginFields -Values $origin -Application $row.application -TlsMode $row.tls_mode
        if ((Get-FrpCanonicalJson $canonical) -cne (Get-FrpCanonicalJson $origin)) {throw 'ERROR: invalid pending FQDN origin intent'}
        $seen[$row.name] = $true
        $records += $row
    }
    return $records
}

function Get-FrpV24PendingWebRecord {
    param([string]$Name,$Catalog,[switch]$AllowRetained)
    foreach ($row in @(Get-FrpV24PendingWebRecords -Catalog $Catalog -AllowRetained:$AllowRetained)) {
        if ($row.name -ieq $Name) { return $row }
    }
    return $null
}

function Assert-FrpV24NoPendingWebPortMutation {
    param([string]$Name,$Catalog)
    if ((Get-FrpV24PendingWebRecord -Name $Name -Catalog $Catalog -AllowRetained) -or
        (Get-FrpV24PendingWebRecord -Name $Name -Catalog (Read-FrpV24ReviewCatalog) -AllowRetained)) {
        throw 'ERROR: PUBLICATION_CONFLICT: pending FQDN cannot be interpreted as a legacy port Remote Service; review publication mode'
    }
}

function Save-FrpV24CatalogCache {
    param([Parameter(Mandatory=$true)]$Catalog)
    Initialize-FrpDirectories
    $path = Get-FrpV24CatalogCachePath
    # Keep the last observed FQDN projection in the existing catalog file
    # across an older Server/downgrade response, without advertising its
    # cached version as fresh Server authority.
    $stored = ConvertTo-FrpPlainObject $Catalog
    $stored.Remove('lastObservedPendingWebCatalog')
    if (Test-FrpV24PendingWebCatalogMarker -Catalog $Catalog) {
        @(Get-FrpV24PendingWebRecords -Catalog $Catalog) | Out-Null
    } elseif (Test-Path -LiteralPath $path) {
        $prior = ConvertFrom-FrpJson -Json (Read-FrpUtf8File $path)
        $old = @(Get-FrpV24PendingWebRecords -Catalog $prior -AllowRetained)
        if ($old.Count -gt 0) {
            $stored['lastObservedPendingWebCatalog'] = @{
                pendingWebPublicationCAS=1;pendingWebPublicationEpoch=[string]$old[0].server_epoch
                ownedPendingWebPublications=$old
            }
        }
    }
    $tmp = $path + '.tmp'
    [System.IO.File]::WriteAllText($tmp, ($stored | ConvertTo-Json -Depth 12) + [Environment]::NewLine)
    Restrict-FrpFileAcl -Path $tmp
    Move-FrpFileIntoPlace -Source $tmp -Destination $path
    Restrict-FrpFileAcl -Path $path
}

function Get-FrpV24Catalog {
    param([switch]$ReadOnly,[switch]$RequireLive)
    try {
        $catalog = Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
        if (-not $ReadOnly) { Save-FrpV24CatalogCache -Catalog $catalog }
        return $catalog
    } catch {
        if ($RequireLive -or -not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { throw }
        $path = Get-FrpV24CatalogCachePath
        if (Test-Path -LiteralPath $path) {
            return ((Read-FrpUtf8File $path) | ConvertFrom-Json)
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
        log_offset = $(if ($LogOffset -ge 0) { $LogOffset } else { $log.Length }); log_head = (Get-FrpLogHead -Path $log.FullName)
        config_sha256 = (Get-FileHash -LiteralPath (Get-FrpRuntimeTomlPath) -Algorithm SHA256).Hash
    }
    $path = Join-Path (Get-FrpStateDir) ('v24-runtime-boundary{0}.json' -f (Get-FrpUnitSuffix))
    [System.IO.File]::WriteAllText($path, ($record | ConvertTo-Json -Compress))
    Restrict-FrpFileAcl -Path $path
}
# What frpc itself has reported since it started. A file is read once: the worker goes on where it
# stopped, also when frpc has moved the file away at the end of a day.
$script:FrpRuntimeEvidence = $null  # unit suffix -> what is known
$script:FrpRuntimeLines = New-Object System.Text.RegularExpressions.Regex(
    '(?m)^[^\n]*(?:login (?:to )?server|session closed|control worker is closed|try to reconnect|try to connect to server|connect to server error|read from control stream closed|start proxy|stop proxy|proxy removed:)[^\n]*$',
    [System.Text.RegularExpressions.RegexOptions]::Compiled)

function Get-FrpLogHead {
    # The first line has the time at which the file was begun. It names the file after a rotation too.
    param([string]$Path)
    $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $bytes = New-Object byte[] 160
        $count = $stream.Read($bytes, 0, $bytes.Length)
        return ([System.Text.Encoding]::UTF8.GetString($bytes, 0, $count) -split "`n")[0]
    } finally { $stream.Dispose() }
}

function Read-FrpRuntimeLines {
    # Complete lines from $Position on; returns the position after the last one.
    param([string]$Path, [int64]$Position, [scriptblock]$Use)
    $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        [void]$stream.Seek($Position, 'Begin')
        $buffer = New-Object byte[] 1048576
        while ($true) {
            $count = 0
            while ($count -lt $buffer.Length) {
                $read = $stream.Read($buffer, $count, $buffer.Length - $count)
                if ($read -le 0) { break }
                $count += $read
            }
            $end = [Array]::LastIndexOf($buffer, [byte]10, [Math]::Max(0, $count - 1), $count) + 1
            if ($end -le 0) { if ($count -lt $buffer.Length) { return $Position }; $end = $count }
            foreach ($match in $script:FrpRuntimeLines.Matches([System.Text.Encoding]::UTF8.GetString($buffer, 0, $end))) { & $Use $match.Value }
            $Position += $end
            if ($count -lt $buffer.Length) { return $Position }
            [void]$stream.Seek($Position, 'Begin')
        }
    } finally { $stream.Dispose() }
}

function Read-FrpV24SavedEvidence {
    # What an earlier worker had read of the log of this very run. frpc deletes a log after some days, and
    # with it the lines that say that the connection stands.
    param([string]$Run)
    try {
        $saved = Read-FrpUtf8File -Path (Join-Path (Get-FrpStateDir) ('v24-runtime-evidence{0}.json' -f (Get-FrpUnitSuffix))) | ConvertFrom-Json
        if ([string]$saved.run -cne $Run) { return $null }
        $ready = @{}
        foreach ($name in @($saved.ready)) { if ($name) { $ready[[string]$name] = $true } }
        return @{ Run = $Run; Head = [string]$saved.head; Position = [int64]$saved.position; Connected = [bool]$saved.connected
                  Ready = $ready; Saved = $null; SavedAt = [DateTime]::MinValue }
    } catch { return $null }
}

function Save-FrpV24Evidence {
    # At once when something else than the position changed, otherwise every ten minutes.
    param([hashtable]$Known)
    $ready = @($Known.Ready.Keys | Sort-Object)
    $what = '{0}|{1}|{2}|{3}' -f $Known.Run, $Known.Head, $Known.Connected, ($ready -join ',')
    if ($what -ceq $Known.Saved -and ([DateTime]::UtcNow - $Known.SavedAt).TotalMinutes -lt 10) { return }
    try {
        $path = Join-Path (Get-FrpStateDir) ('v24-runtime-evidence{0}.json' -f (Get-FrpUnitSuffix))
        $new = '{0}.{1}.tmp' -f $path, $PID
        $record = [ordered]@{ run = $Known.Run; head = $Known.Head; position = $Known.Position; connected = $Known.Connected; ready = $ready }
        [System.IO.File]::WriteAllText($new, ($record | ConvertTo-Json -Compress))
        Restrict-FrpFileAcl -Path $new
        Move-FrpFileIntoPlace -Source $new -Destination $path
        $Known.Saved = $what
        $Known.SavedAt = [DateTime]::UtcNow
    } catch { }  # the log still says it, as long as it is there
}

function Get-FrpV24RuntimeEvidence {
    <#
    .SYNOPSIS
      The connections and the proxies of the frpc processes that run with the current configuration; $null when unknown.
    #>
    $whole = Get-FrpUnitEvidence ''
    if ($null -ne $whole) { return $whole }
    $all = $null
    foreach ($unit in @(try { Get-FrpWantedUnits } catch { @() })) {
        if (-not (Test-FrpUnitText -Key $unit.Key -Text $unit.Text)) { continue }
        $one = Get-FrpUnitEvidence $unit.Key
        if ($null -eq $one) { continue }
        if ($null -eq $all) { $all = @{ Connected = $false; Ready = @{} } }
        if ($one.Connected) {
            $all.Connected = $true
            foreach ($name in @($one.Ready.Keys)) { $all.Ready[$name] = $true }
        }
    }
    return $all
}

function Get-FrpUnitEvidence {
    param([AllowEmptyString()][string]$Key)
    return (Use-FrpUnit $Key { Read-FrpRunningEvidence })
}

function Read-FrpRunningEvidence {
    try {
        $boundary = Get-Content -LiteralPath (Join-Path (Get-FrpStateDir) ('v24-runtime-boundary{0}.json' -f (Get-FrpUnitSuffix))) -Raw | ConvertFrom-Json
        $live = 0
        if ($script:FrpUnit) { $live = Get-FrpUnitPid $script:FrpUnit }
        else { $status = Get-FrpClientStatus; if ($status.Running) { $live = [int]$status.Pid } }
        if (-not $live -or $live -ne [int]$boundary.pid) { return $null }
        $identity = Get-FrpRuntimeProcessIdentity -ProcessId $live
        if ($null -eq $identity -or $identity -ne $boundary.process_ticks) { return $null }
        if ((Get-FileHash -LiteralPath (Get-FrpRuntimeTomlPath) -Algorithm SHA256).Hash -ne $boundary.config_sha256) { return $null }
        $run = '{0}|{1}|{2}|{3}' -f $boundary.pid, $boundary.process_ticks, $boundary.config_sha256, $boundary.log_offset
        if ($null -eq $script:FrpRuntimeEvidence) { $script:FrpRuntimeEvidence = @{} }
        $slot = 'unit' + (Get-FrpUnitSuffix)
        $known = $script:FrpRuntimeEvidence[$slot]
        if ($null -eq $known -or $known.Run -cne $run) { $known = Read-FrpV24SavedEvidence -Run $run }
        if ($null -eq $known) {
            $known = @{ Run = $run; Head = [string]$boundary.log_head; Position = [int64]$boundary.log_offset; Connected = $false
                        Ready = @{}; Saved = $null; SavedAt = [DateTime]::MinValue }
        }
        $current = Get-FrpLogPath
        $files = @(Get-ChildItem -LiteralPath (Split-Path -Parent $current) -File | Where-Object { $_.Name -like ('frpc{0}.*log*' -f (Get-FrpUnitSuffix)) } |
            Sort-Object @{Expression = { $_.FullName -eq $current }}, LastWriteTimeUtc)
        $first = -1
        for ($n = $files.Count - 1; $n -ge 0; $n--) {
            if ($files[$n].Length -ge $known.Position -and (Get-FrpLogHead -Path $files[$n].FullName) -ceq $known.Head) { $first = $n; break }
        }
        if ($first -lt 0) { return $null }
        $use = {
            param($line)
            if ($line -match 'login to server success') { $known.Connected = $true; $known.Ready = @{} }
            elseif ($line -match 'login (to )?server failed|session closed|control worker is closed|try to reconnect|try to connect to server|connect to server error|read from control stream closed') { $known.Connected = $false; $known.Ready = @{} }
            elseif ($line -match 'proxy removed:') { foreach ($name in @($known.Ready.Keys)) { if ($line.Contains($name)) { $known.Ready.Remove($name) } } }
            elseif ($line -match 'start proxy|stop proxy') {
                foreach ($name in [regex]::Matches($line, '\[([^\[\]]+)\]')) {
                    if ($line -match 'start proxy success') { $known.Ready[$name.Groups[1].Value] = $true } else { $known.Ready.Remove($name.Groups[1].Value) }
                }
            }
        }
        for ($n = $first; $n -lt $files.Count; $n++) {
            if ($n -ne $first) { $known.Head = Get-FrpLogHead -Path $files[$n].FullName; $known.Position = 0 }
            $known.Position = Read-FrpRuntimeLines -Path $files[$n].FullName -Position $known.Position -Use $use
        }
        $script:FrpRuntimeEvidence[$slot] = $known
        Save-FrpV24Evidence -Known $known
        return $known
    } catch { return $null }
}

function Test-FrpV24RuntimeService {
    param($Item, [string]$HostId)
    if ($Item.enabled -eq $false -or $Item.pending_allocation -or $Item.pending_publication -or $Item.publication_conflict -or -not $Item.remote_port) { return $false }
    $name = $HostId + '-' + [string]$Item.id
    $evidence = Get-FrpUnitEvidence ''
    if ($null -eq $evidence) {
        foreach ($unit in @(try { Get-FrpWantedUnits } catch { @() })) {
            if ($unit.Name -ceq $name -and (Test-FrpUnitText -Key $unit.Key -Text $unit.Text)) { $evidence = Get-FrpUnitEvidence $unit.Key }
        }
    }
    return ($null -ne $evidence -and $evidence.Connected -and $evidence.Ready.ContainsKey($name))
}
$script:FrpTargetAnswered = @{}
function Test-FrpV24Target {
    # The tunnel says nothing about its target. A target on this host is looked up, so its service sees no
    # connection; one on another host is connected to at most every five minutes while it answers.
    param([string]$TargetHost, [int]$TargetPort)
    try {
        $address = $null
        if ($TargetHost -ieq 'localhost') { $TargetHost = '127.0.0.1' }
        if ([Net.IPAddress]::TryParse($TargetHost, [ref]$address) -and [Net.IPAddress]::IsLoopback($address)) {
            foreach ($listener in [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()) {
                if ($listener.Port -eq $TargetPort -and ($listener.Address.Equals($address) -or
                    $listener.Address.Equals([Net.IPAddress]::Any) -or $listener.Address.Equals([Net.IPAddress]::IPv6Any))) { return $true }
            }
            return $false
        }
    } catch { }  # not listed: ask the target itself
    $key = '{0}|{1}' -f $TargetHost, $TargetPort
    $last = $script:FrpTargetAnswered[$key]
    if ($last -and ([DateTime]::UtcNow - $last).TotalSeconds -lt 300) { return $true }
    foreach ($attempt in 1, 2) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            if ($client.ConnectAsync($TargetHost, $TargetPort).Wait(1000) -and $client.Connected) {
                $script:FrpTargetAnswered[$key] = [DateTime]::UtcNow
                return $true
            }
        } catch { } finally { $client.Close() }
    }
    $script:FrpTargetAnswered.Remove($key)
    return $false
}
function Update-FrpV24RuntimeStatus {
    $state = Read-FrpClientState
    $map = ConvertTo-FrpV24RemoteMap
    $claims = @(); $allAcknowledged = $true; $targetGone = @()
    foreach ($key in @($map.Keys)) {
        $item = $map[$key]
        if (-not $item.v24_remote_service) { continue }
        if ($item.pending_publication -or $item.publication_conflict) { $allAcknowledged=$false; continue }
        $verified = Test-FrpV24RuntimeService -Item $item -HostId ([string]$state.host_id)
        $gone = $verified -and -not (Test-FrpV24Target -TargetHost ([string]$item.local_ip) -TargetPort ([int]$item.local_port))
        $status = if ($item.enabled -eq $false) { 'DISABLED' } elseif ($verified -and -not $gone) { 'HEALTHY' } else { 'DEGRADED' }
        $reason = if ($gone) { 'Destination is currently unreachable from Relay Host.' } elseif ($status -eq 'DEGRADED') { 'Current Agent runtime is not verified.' } else { '' }
        $verified = $verified -and -not $gone
        # Demote before transport: an unavailable/tampered ACK cannot retain stale HEALTHY.
        $item.status = $(if ($item.enabled -eq $false) { 'DISABLED' } else { 'DEGRADED' })
        $item['runtime_verified'] = $false
        $claim = [ordered]@{name=[string]$item.id;status=$status;runtime_verified=$verified;endpoint_port=$item.remote_port;reason=$reason}
        if ($gone) { $targetGone += [string]$item.id }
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
        # A new tunnel does not bring a target back.
        if ($item.enabled -ne $false -and $item.status -ne 'HEALTHY' -and [string]$item.id -notin $targetGone) { $allAcknowledged = $false }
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
        $raw = Read-FrpUtf8File $path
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
    Move-FrpFileIntoPlace -Source $tmp -Destination $path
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
    if (-not $token) { throw 'ERROR: cannot regenerate frpc.toml; Link Control token is unavailable' }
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
            # Only what this change withdraws or alters ends here. The other services keep their connections.
            if ((Get-FrpClientStatus).Running) {
                $stoppedForChange = Stop-FrpWithdrawnUnits -Text ([System.IO.File]::ReadAllText($candidate))
            }
            if ($configurationChanged) {
                Move-FrpFileIntoPlace -Source $candidate -Destination (Get-FrpTomlPath)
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
    Repair-FrpLifecycleTask
    $running = (Get-FrpClientStatus).Running
    if ($runtimeEnabledAny) {
        Set-FrpInstallStatus -Status 'installed'
        if ($env:FRP_WINDOWS_SKIP_AUTOSTART -ne '1' -and (Get-FrpAutostartIntent) -ne 'disabled') {
            Install-FrpAutostartTask | Out-Null
        }
        # Changed bindings already stopped the stale runtime before commit.
        # Unchanged configuration retains the common restart preflight.
        # Start-FrpClient records a boundary before spawning the new process;
        # status uses only that process's connection/proxy events and signed ACK.
        # With the same configuration a restart would only end the connections of the services that work.
        # frpc itself tries again to connect and to publish.
        $unproven = $null -eq (Get-FrpV24RuntimeEvidence)
        if ($configurationChanged -or $stoppedForChange -or $unproven -or (Get-FrpClientStatus).MissingUnits) { try { Start-FrpClient -RestartUnproven:$unproven | Out-Null } catch {
            if ($configurationChanged -or $stoppedForChange) { throw ('ERROR: RECOVERY_REQUIRED: desired relay configuration committed; runtime not activated. ' + $_.Exception.Message) }
            throw
        } }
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

function Format-FrpV24ConnectionEndpoint {
    param($Item, $Catalog)
    if ($Item.pending_allocation -eq $true -or $null -eq $Item.remote_port) { return 'Pending allocation' }
    $port = 0
    if (-not [int]::TryParse([string]$Item.remote_port, [ref]$port) -or $port -lt 1 -or $port -gt 65535) { return '-' }
    $address = ([string]$Item.endpoint_host).Trim()
    if ($address.StartsWith('[') -and $address.EndsWith(']')) { $address = $address.Substring(1,$address.Length-2) }
    if (-not $address -or $address -in @('-','pending','unconfigured') -or $address.Contains('%')) { return '-' }
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($address, [ref]$ip)) {
        $address = $ip.ToString()
    } else {
        $address = $address.TrimEnd('.').ToLowerInvariant()
        if (-not $address -or $address.Length -gt 253) { return '-' }
        foreach ($label in $address.Split('.')) {
            if ($label.Length -gt 63 -or $label -cnotmatch '^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z') { return '-' }
        }
    }
    $authority = if ($address.Contains(':')) { '[' + $address + ']' } else { $address }
    $endpoint = '{0}:{1}' -f $authority,$port
    $name = [string]$Item.service_object
    if (-not $name) { $name = [string]$Item.preset }
    $matches = @($Catalog.serviceObjects | Where-Object { $_ -and [string]$_.name -ieq $name })
    $protocol = ''
    if ($matches.Count -eq 1) {
        $obj = $matches[0]
        if ([string]$obj.type -notin @('tcp','fixed-tcp')) { return $endpoint }
        $application = [string]$obj.application
        if ($application -in @('http','https')) { $protocol = $application }
        elseif ([string]$obj.name -ieq 'ssh' -and [string]$obj.port -eq '22') { $protocol = 'ssh' }
        elseif ([string]$obj.name -ieq 'rdp' -and [string]$obj.port -eq '3389') { $protocol = 'rdp' }
        elseif (-not $application) {
            $protocol = switch ([string]$obj.port) { '22' {'ssh'} '80' {'http'} '443' {'https'} '3389' {'rdp'} }
        }
    } elseif ($matches.Count -eq 0) {
        # Legacy records without application metadata: display-only origin port hint.
        if ([string]$Item.preset -in @('ssh','http','https','rdp')) { $protocol = [string]$Item.preset }
        else { $protocol = switch ([string]$Item.local_port) { '22' {'ssh'} '80' {'http'} '443' {'https'} '3389' {'rdp'} } }
    }
    switch ($protocol) {
        'ssh' { return ('ssh -p {0} <username>@{1}' -f $port,$address) }
        'http' { return ('http://{0}' -f $endpoint) }
        'https' { return ('https://{0}' -f $endpoint) }
        'rdp' { return ('mstsc /v:{0}' -f $endpoint) }
        default { return $endpoint }
    }
}

function Read-FrpV24ReviewCatalog {
    $path = Get-FrpV24CatalogCachePath
    if (Test-Path -LiteralPath $path) {
        return (ConvertFrom-FrpJson -Json (Read-FrpUtf8File $path))
    }
    return $null
}

function Read-FrpV24DisplayCatalog {
    # Display only: no network request, cache mutation or authority claim.
    $path = Get-FrpV24CatalogCachePath
    if (Test-Path -LiteralPath $path) {
        try { return (Read-FrpUtf8File $path | ConvertFrom-Json -ErrorAction Stop) } catch { return $null }
    }
    return $null
}

function Get-FrpV24ObservedWebCatalog {
    param([switch]$ForDisplay)
    # Authenticated read only. Never rewrite the cache from show or interpret
    # a legacy/unavailable catalog as deletion of a retained FQDN.
    $cached=Read-FrpV24ReviewCatalog
    if (-not (Test-FrpIsEnrolled)) { return $cached }
    try {
        $live=Get-FrpV24Catalog -ReadOnly -RequireLive
        if (Test-FrpV24PendingWebCatalogMarker -Catalog $live) {
            @(Get-FrpV24PendingWebRecords -Catalog $live) | Out-Null
            return $live
        }
    } catch {
        if (-not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) {
            if (-not $ForDisplay) { throw }
            Write-Host ('WARNING: the Server refused or its answer could not be verified ({0}). This is what the Agent has stored.' -f
                ($_.Exception.Message -replace '[\r\n]+', ' '))
        }
    }
    return $cached
}

function Resolve-FrpV24PendingWebForEdit {
    param([Parameter(Mandatory=$true)][string]$Name)
    $cached=Get-FrpV24PendingWebRecord -Name $Name -Catalog (Read-FrpV24ReviewCatalog) -AllowRetained
    if ($cached) { return $cached }
    if (Get-FrpV24RemoteRecord -Name $Name) { return $null }
    return (Get-FrpV24PendingWebRecord -Name $Name -Catalog (Get-FrpV24ObservedWebCatalog) -AllowRetained)
}

function Format-FrpV24RemoteRecord {
    param($Item, $Catalog)
    if ($null -eq $Item) { return '' }
    $endpoint = Format-FrpV24ConnectionEndpoint -Item $Item -Catalog $Catalog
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
    if ($status -cnotin @('HEALTHY', 'DISABLED')) {
        $reason = [string]$Item.reason
        if (-not $reason) { $reason = 'The connection has not been checked yet.' }
        $lines += ('  Reason      : {0}' -f ($reason -replace '[\r\n]+', ' '))
        $lines += '  Next        : system synchronize; if the state stays, system diagnostics'
    }
    if ($Item.publication_conflict) { $lines += '  Publication : CONFLICT (review Server state; intent retained)' }
    elseif ($Item.pending_publication) { $lines += '  Publication : Pending Server acknowledgment' }
    return ($lines -join [Environment]::NewLine)
}
function Format-FrpV24OutsideCheck {
    # The same words as drlink_web_check.describe.
    param($Result)
    if (-not $Result) { return 'not checked yet' }
    $words=@{VERIFIED='verified from DNS to the service';NOT_READY='not ready';DNS_NOT_SET='DNS is not set';
        DNS_ELSEWHERE='DNS points elsewhere';DNS_UNKNOWN='DNS does not answer';UNREACHABLE='not reachable';
        TLS_FAILED='TLS fails';NOT_ALLOWED='not confirmed';SERVICE_FAILED='the service does not answer'}
    $text=if ($words.ContainsKey([string]$Result.state)) {$words[[string]$Result.state]} else {'not checked'}
    if ($Result.state -cne 'VERIFIED') { if ($Result.detail) { $text+=' - '+$Result.detail } }
    elseif ((Test-FrpObjectHasProperty -Object $Result -Name 'trusted') -and $Result.trusted -eq $false) {
        $text+='; the certificate is not from a public authority'
    }
    $age=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$Result.checked_at
    if ($age -gt 900) { $text+=' (no recent check)' }
    return $text
}

function Format-FrpV24PendingWebRecord {
    param($Row,$Running=@())
    $origin=Get-FrpV24OriginFields -Record $Row
    $outside=if (Test-FrpObjectHasProperty -Object $Row -Name 'external') {$Row.external} else {$null}
    $dns=if (Test-FrpObjectHasProperty -Object $Row -Name 'dns') {$Row.dns} else {$null}
    $ready=[bool]$Row.desired_enabled -and (Test-FrpWebServiceRunning -Name $Row.name -Running $Running)
    $verified=$ready -and -not $dns -and $outside -and $outside.state -ceq 'VERIFIED'
    $advice=if ($dns) {$dns.advice} elseif ($outside) {$outside.advice} else {$null}
    return (@(
        ('Remote Service: {0}' -f $Row.name)
        ('  Destination : {0}' -f $Row.destination)
        ('  Service     : {0}' -f $Row.service)
        ('  State       : {0}' -f $(if (-not $Row.desired_enabled) {'DISABLED'}
            elseif ($verified) {'INGRESS_READY (visitors reach the name; target health not verified)'}
            elseif ($ready) {'UNVERIFIED (connected for this hostname; not confirmed from outside yet)'}
            else {'PENDING_INGRESS (reserved; the Server shows why it is not published)'}))
        ('  Publication : FQDN ({0})' -f $(if ($Row.hostname_intent -ceq 'auto') {'automatic name'} else {'chosen name'}))
        ('  {0}: {1}://{2} ({3})' -f $(if ($verified) {'Endpoint    '} else {'Proposed URL'}),$Row.public_scheme,$Row.public_hostname,
            $(if ($verified) {'Remote Access policy applies'} else {'not verified from outside yet'}))
        if ($Row.desired_enabled) {
            if ($dns) {('  DNS         : {0}' -f $dns.detail)} else {('  From outside: {0}' -f (Format-FrpV24OutsideCheck $outside))}
            if ($advice) {('  To do       : {0}' -f $advice)}
        }
        if ((Test-FrpObjectHasProperty -Object $Row -Name 'previous_hostname') -and $Row.previous_hostname) {
            ('  Replaces    : {0} keeps working until the new hostname is verified; then it is withdrawn.' -f $Row.previous_hostname)
            ('                To keep it: set remote-service {0} hostname {1}' -f $Row.name,$Row.previous_hostname)
        } else {('  Change name : set remote-service {0} hostname <NAME|FQDN|auto>' -f $Row.name)}
        ('  Application : {0}' -f $Row.application)
        ('  TLS Mode    : {0}' -f $(if ($Row.tls_mode) {$Row.tls_mode} else {'none'}))
        foreach ($key in (Get-FrpV24OriginFieldNames)) {
            if ($origin.ContainsKey($key)) {('  {0}: {1}' -f $key,$origin[$key])}
        }
    ) -join [Environment]::NewLine)
}
function Show-FrpV24RemoteServices {
    if (-not (Test-Path -LiteralPath (Get-FrpStatePath))) {
        Write-Host 'No Remote Services configured.'
        return 0
    }
    $map = ConvertTo-FrpV24RemoteMap
    $catalog = Read-FrpV24DisplayCatalog
    $pending = @(Get-FrpV24PendingWebRecords -Catalog (Get-FrpV24ObservedWebCatalog -ForDisplay) -AllowRetained)
    if ($map.Count -eq 0 -and $pending.Count -eq 0) {
        Write-Host 'No Remote Services configured.'
    }
    $running = @(if ($pending.Count) { Get-FrpWebRunningNames })
    foreach ($row in $pending) {
        Write-Host (Format-FrpV24PendingWebRecord -Row $row -Running $running)
        Write-Host ''
        if ($map.Contains([string]$row.name)) { Write-Host 'WARNING: conflicting legacy local state; review before changing publication.' }
    }
    foreach ($key in @($map.Keys | Sort-Object)) {
        if (@($pending | Where-Object { $_.name -ieq $key }).Count -gt 0) { continue }
        $item = $map[$key]
        Write-Host (Format-FrpV24RemoteRecord -Item $item -Catalog $catalog)
        Write-Host ''
    }
    if ($map.Count -gt 0) { Write-Host 'Replace <username> with your SSH login name. Legacy standard-port hints do not verify target application availability.' }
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
    $catalog = Read-FrpV24DisplayCatalog
    $pending = Get-FrpV24PendingWebRecord -Name $Name -Catalog (Get-FrpV24ObservedWebCatalog -ForDisplay) -AllowRetained
    if ($pending) {
        Write-Host (Format-FrpV24PendingWebRecord -Row $pending -Running (Get-FrpWebRunningNames))
        if ($item) { Write-Host 'WARNING: conflicting legacy local state; review before changing publication.' }
        return 0
    }
    if ($null -eq $item) {
        Write-Host ('ERROR: Remote Service not found: {0}' -f $Name)
        return 1
    }
    Write-Host (Format-FrpV24RemoteRecord -Item $item -Catalog $catalog)
    Write-Host 'Replace <username> with your SSH login name. Legacy standard-port hints do not verify target application availability.'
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
    Assert-FrpV24NoPendingWebPortMutation -Name $Name -Catalog $Catalog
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
    Assert-FrpV24NoPendingWebPortMutation -Name $Name -Catalog $catalog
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
    # With Domain, one label such as portal means portal.<Domain>, as on the Server.
    param([AllowNull()][AllowEmptyString()][string]$Value,[AllowNull()][AllowEmptyString()][string]$Domain)
    $name = ([string]$Value).Trim().TrimEnd('.').ToLowerInvariant()
    if (-not $name) { return '' }
    if ($Domain -and -not $name.Contains('.')) { $name = "$name.$Domain" }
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
          [AllowNull()][AllowEmptyString()][string]$Candidate,
          [AllowNull()][AllowEmptyString()][string]$Domain)
    $previous = [string]$Stored
    $invalidPrevious = $false
    try { $previous = ConvertTo-FrpV24StoredHostname -Value $Stored }
    catch { $invalidPrevious = $true }
    if ($invalidPrevious -and $Candidate -ceq $Stored) { return $previous }
    $name = ConvertTo-FrpV24StoredHostname -Value $Candidate -Domain $Domain
    if ($name -ceq $previous) { return $previous }
    if ($name -match '\.(localhost|local|test|invalid|onion)\z') {
        throw 'ERROR: public hostname uses a reserved DNS suffix'
    }
    return $name
}

function Get-FrpV24PendingWebVersion {
    param($Record)
    if ($null -eq $Record) { return @{id=$null;generation=$null} }
    return @{id=[string]$Record.id;generation=[long]$Record.generation}
}

function Test-FrpV24PendingWebVersionEqual {
    param($Left,$Right)
    return ($Left.id -ceq $Right.id -and $Left.generation -eq $Right.generation)
}


function Get-FrpV24OriginFieldNames {
    return @('origin_host','origin_tls_name','origin_trust_ref')
}

function Get-FrpV24OriginFields {
    param($Record)
    $out=@{}
    foreach ($key in (Get-FrpV24OriginFieldNames)) {
        if ($null -ne $Record -and (Test-FrpObjectHasProperty -Object $Record -Name $key)) {
            if ($null -ne $Record.$key -and $Record.$key -cne 'none') {$out[$key]=$Record.$key}
        }
    }
    return $out
}

function ConvertTo-FrpV24OriginFields {
    param($Values,[string]$Application,$TlsMode)
    $result=@{}
    foreach ($key in $Values.Keys) {
        if ($key -cnotin (Get-FrpV24OriginFieldNames)) {throw 'ERROR: invalid origin override field'}
        $value=$Values[$key]
        if ($null -eq $value -or $value -ceq 'none') {continue}
        if ($value -isnot [string] -or -not $value) {throw 'ERROR: invalid origin override'}
        if ($key -ceq 'origin_trust_ref') {
            if ($value -cnotmatch '\A[a-z][a-z0-9-]{0,62}\z') {throw 'ERROR: origin trust requires a named Server reference'}
        } else {
            $hostPart=$value
            $portPart=$null
            if ($key -ceq 'origin_host' -and $value.StartsWith('[')) {
                if ($value -cnotmatch '\A\[([0-9a-f:]+)\](?::([1-9][0-9]{0,4}))?\z') {throw 'ERROR: invalid canonical IPv6 origin Host'}
                $ipText=$Matches[1]; $portPart=$Matches[2]
                $address=$null
                if (-not [System.Net.IPAddress]::TryParse($ipText,[ref]$address) -or
                    $address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6 -or
                    $address.ToString() -cne $ipText) {throw 'ERROR: invalid canonical IPv6 origin Host'}
                $hostPart=$null
            } elseif ($key -ceq 'origin_host' -and $value.Contains(':')) {
                if ($value -cnotmatch '\A([^:]+):([1-9][0-9]{0,4})\z') {throw 'ERROR: invalid origin Host port'}
                $hostPart=$Matches[1];$portPart=$Matches[2]
            }
            if ($hostPart) {
                if ($hostPart.Length -gt 253) {throw 'ERROR: invalid origin DNS name'}
                foreach ($label in $hostPart.Split('.')) {
                    if ($label -cnotmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z') {throw 'ERROR: invalid canonical origin DNS name'}
                }
                if ($key -ceq 'origin_tls_name' -and $hostPart -match '\A(?:[0-9]{1,3}\.){3}[0-9]{1,3}\z') {
                    $address=$null
                    if ([System.Net.IPAddress]::TryParse($hostPart,[ref]$address) -and $address.ToString() -ceq $hostPart) {
                        throw 'ERROR: origin TLS name must be DNS name'
                    }
                }
            }
            if ($portPart -and [int]$portPart -gt 65535) {throw 'ERROR: invalid origin Host port'}
        }
        $result[$key]=$value
    }
    if ($result.Count -and $TlsMode -ceq 'passthrough') {throw 'ERROR: origin overrides are not applicable to TLS passthrough'}
    if ($Application -cne 'https' -and ($result.ContainsKey('origin_tls_name') -or $result.ContainsKey('origin_trust_ref'))) {
        throw 'ERROR: origin TLS name/trust require HTTPS origin'
    }
    return $result
}

function Test-FrpV24OriginFieldsEqual {
    param($Record,$Body)
    $actual=Get-FrpV24OriginFields -Record $Record
    $wanted=Get-FrpV24OriginFields -Record $Body.origin_fields
    return ((Get-FrpCanonicalJson $actual) -ceq (Get-FrpCanonicalJson $wanted))
}

function Test-FrpV24NewWebFqdnFirst {
    <#
    .SYNOPSIS
      A new service whose Service Object says http or https is published by hostname, when the
      authenticated Server confirms that it can. The same rule as agent_new_web_fqdn_first.
    #>
    param([Parameter(Mandatory=$true)][string]$Name,[Parameter(Mandatory=$true)][string]$Service,$Fields=@{},$Catalog=$null)
    if ($Fields.Contains('hostname') -and [string]$Fields['hostname'] -ieq 'none') { return $false }
    if (Get-FrpV24RemoteRecord -Name $Name) { return $false }
    if ($null -eq $Catalog) {
        try { $Catalog=Get-FrpV24Catalog -ReadOnly -RequireLive }
        catch {
            if (-not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { return $false }
            $known=Read-FrpV24DisplayCatalog
            if ($known -and @($known.serviceObjects | Where-Object { $_ -and $_.name -ieq $Service -and $_.type -ceq 'tcp' -and
                    $_.application -cin @('http','https') }).Count -gt 0) {
                throw ('ERROR: The Server does not answer, and it names Web services. Run the command again when it does, ' +
                    'or add publication port. No changes were applied.')
            }
            return $false
        }
    }
    if (@($Catalog.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $Name }).Count -gt 0) { return $false }
    # An explicit name needs no publication domain on the Server; naming a service does.
    $support=if ($Fields.Count) {'pendingWebNames'} else {'pendingWebFqdnFirst'}
    foreach ($field in @('pendingWebPublicationCAS',$support)) {
        if (-not (Test-FrpObjectHasProperty -Object $Catalog -Name $field) -or -not (Test-FrpV24PositiveInteger $Catalog.$field) -or
            $Catalog.$field -ne 1) { return $false }
    }
    $objects=@($Catalog.serviceObjects | Where-Object { $_ -and $_.name -ieq $Service })
    return ($objects.Count -eq 1 -and $objects[0].type -ceq 'tcp' -and $objects[0].application -cin @('http','https'))
}

function Get-FrpV24WebNamePreview {
    # The name the Server would give now; nothing is taken. $null when this Server cannot say.
    param([Parameter(Mandatory=$true)][string]$Name,[string]$Hostname='auto',$Catalog)
    if (-not (Test-FrpObjectHasProperty -Object $Catalog -Name 'pendingWebNames') -or $Catalog.pendingWebNames -ne 1) { return $null }
    return (Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/web-publications' `
        -Body @{protocol_version=1;preview=@{name=$Name;hostname=$Hostname}})
}

function New-FrpV24PendingWebBody {
    param([string]$Name,$Fields,$Catalog,$Current,$Version,[string]$Epoch)
    $body = [ordered]@{protocol_version=1;expected_publication_version=$Version;expected_server_epoch=$Epoch}
    if (-not $current -and (-not $Fields.service -or -not $Fields.Contains('enabled'))) {
        throw 'ERROR: new FQDN requires service and enabled|disabled; destination defaults to this-host'
    }
    $dest = if ($Fields.Contains('destination')) { $Fields.destination } elseif ($current) {$current.destination} else {'this-host'}
    $service = if ($Fields.Contains('service')) {$Fields.service} else {$current.service}
    $enabled = if ($Fields.Contains('enabled')) {$Fields.enabled} else {$current.desired_enabled}
    if ($dest -isnot [string] -or -not $dest.Trim() -or $service -isnot [string] -or -not $service.Trim() -or $enabled -isnot [bool]) {
        throw 'ERROR: invalid pending FQDN destination, service or desired state'
    }
    $matches=@($catalog.serviceObjects | Where-Object { $_ -and $_.name -ieq $service })
    if ($matches.Count -ne 1) { throw 'ERROR: missing or duplicate Server Service Object for pending FQDN' }
    $obj = Get-FrpV24ServiceObject -Name $service -Catalog $catalog
    $app = if ($Fields.Contains('application')) {$Fields.application} elseif ($current) {$current.application} else {$obj.application}
    $scheme = if ($Fields.Contains('public_scheme')) {$Fields.public_scheme} elseif ($current) {$current.public_scheme} else {$app}
    $tls = if ($Fields.Contains('tls_mode')) {$Fields.tls_mode} elseif ($current -and $scheme -ceq $current.public_scheme) {$current.tls_mode} elseif ($scheme -ceq 'https') {'server'} else {$null}
    if ($obj.type -cne 'tcp' -or $app -cnotin @('http','https') -or $scheme -cnotin @('http','https') -or
        ($scheme -ceq 'http' -and $null -ne $tls) -or ($scheme -ceq 'https' -and $tls -cnotin @('server','passthrough')) -or
        ($tls -ceq 'passthrough' -and $app -cne 'https') -or
        ($app -ceq 'https' -and $scheme -ceq 'http' -and -not $Fields.Contains('public_scheme') -and
            -not ($current.application -ceq 'https' -and $current.public_scheme -ceq 'http'))) {
        throw 'ERROR: invalid or implicit FQDN application/public scheme/TLS mode'
    }
    $hostname = if ($Fields.Contains('hostname')) {$Fields.hostname} elseif ($current -and $current.hostname_intent -ceq 'explicit') {$current.public_hostname} else {'auto'}
    if ($hostname -isnot [string] -or -not $hostname.Trim() -or $hostname -ceq 'none') {
        throw 'ERROR: FQDN publication requires hostname auto or DNS name'
    }
    if ($hostname -ieq 'auto') { $hostname = 'auto' }
    else {
        $domain = if (Test-FrpObjectHasProperty -Object $catalog -Name 'pendingWebDomain') {[string]$catalog.pendingWebDomain} else {''}
        if (-not $domain -and -not $hostname.Contains('.')) {
            throw ('ERROR: hostname {0} needs a Server with a publication-domain; give a full DNS name instead' -f $hostname)
        }
        $hostname = ConvertTo-FrpV24PublicHostnameChange -Stored '' -Candidate $hostname -Domain $domain
    }
    if ($Fields.Contains('assigned_hostname')) {
        $assigned = $Fields.assigned_hostname
        if ($hostname -cne 'auto' -or -not (Test-FrpV24PositiveInteger $catalog.pendingWebAssignedHostname) -or
            $catalog.pendingWebAssignedHostname -ne 1 -or $assigned -isnot [string] -or -not $assigned -or
            $assigned -cmatch '[^\x00-\x7F]' -or
            (ConvertTo-FrpV24PublicHostnameChange -Stored '' -Candidate $assigned) -cne $assigned) {
            throw 'ERROR: exact automatic FQDN restoration unsupported or invalid'
        }
        $body['assigned_hostname']=$assigned
    }
    $body['name']=$Name
    $body['destination']=$dest
    $body['service']=[string]$obj.name
    $body['enabled']=$enabled
    $body['application']=$app
    $body['public_scheme']=$scheme
    if ($null -ne $tls) {$body['tls_mode']=$tls}
    $body['hostname']=$hostname
    $previous=Get-FrpV24OriginFields -Record $Current
    $origin=@{}+$previous
    $changed=$false
    foreach ($key in (Get-FrpV24OriginFieldNames)) {
        if ($Fields.Contains($key)) {$origin[$key]=$Fields[$key];$changed=$true}
    }
    if ($changed -or $previous.Count) {
        if (-not (Test-FrpV24PositiveInteger $Catalog.pendingWebOriginIntent) -or $Catalog.pendingWebOriginIntent -ne 1) {
            throw 'ERROR: Server does not support reviewed web origin intent'
        }
        $canonical=ConvertTo-FrpV24OriginFields -Values $origin -Application $app -TlsMode $tls
        $body['origin_contract']=1
        $body['origin_fields']=@{}
        foreach ($key in (Get-FrpV24OriginFieldNames)) {
            if ($origin.ContainsKey($key)) {$body.origin_fields[$key]=$canonical[$key]}
        }
    }
    return $body
}

function Get-FrpV24PendingWebSelectorReview {
    param($Body,$Catalog)
    if (-not (Test-FrpV24PositiveInteger $Catalog.pendingWebSelectorCAS) -or $Catalog.pendingWebSelectorCAS -ne 1) {
        throw 'ERROR: Server does not support atomic FQDN selector review'
    }
    $objects=@($Catalog.serviceObjects | Where-Object { $_ -and $_.name -ieq $Body.service })
    $targets=@($Catalog.pendingWebDestinations | Where-Object { $_ -and $_.name -ieq $Body.destination })
    if ($objects.Count -ne 1 -or $targets.Count -ne 1) { throw 'ERROR: FQDN selector missing or ambiguous in reviewed catalog' }
    $obj=$objects[0]
    $review=$targets[0].review
    if (-not $obj.id -or -not (Test-FrpV24PositiveInteger $obj.generation) -or -not $review.target_host -or
        $review.target_mode -cnotin @('self','routed')) { throw 'ERROR: invalid FQDN selector review' }
    return (Get-FrpCanonicalJson @{service=@{id=$obj.id;generation=$obj.generation;type=$obj.type;port=$obj.port;application=$obj.application};
        destination=$review})
}

function ConvertTo-FrpV24PendingWebRestoreFields {
    param($Record,$Catalog)
    if (-not $Record.destination -or -not $Record.service) { throw 'ERROR: cannot restore incomplete pending FQDN definition' }
    $fields=@{destination=$Record.destination;service=$Record.service;enabled=$Record.desired_enabled;
        application=$Record.application;public_scheme=$Record.public_scheme;tls_mode=$Record.tls_mode}
    if ($Record.hostname_intent -ceq 'auto') {
        if (-not (Test-FrpV24PositiveInteger $Catalog.pendingWebAssignedHostname) -or $Catalog.pendingWebAssignedHostname -ne 1) {
            throw 'ERROR: Server cannot restore exact automatic FQDN'
        }
        $fields['hostname']='auto'
        $fields['assigned_hostname']=$Record.public_hostname
    } else { $fields['hostname']=$Record.public_hostname }
    $origin=Get-FrpV24OriginFields -Record $Record
    foreach ($key in $origin.Keys) {$fields[$key]=$origin[$key]}
    return $fields
}

function Test-FrpV24PendingWebDesired {
    param($Record,$Body)
    if (-not $Record) { return $false }
    $intent = if ($Body.hostname -ceq 'auto') {'auto'} else {'explicit'}
    $hostValue = if ($intent -ceq 'auto') {$Body.assigned_hostname} else {$Body.hostname}
    if ($intent -ceq 'auto' -and -not $hostValue -and $Record.hostname_intent -ceq 'auto') { $hostValue=$Record.public_hostname }
    return ($Record.destination -ceq $Body.destination -and $Record.service -ieq $Body.service -and
        $Record.desired_enabled -eq $Body.enabled -and $Record.application -ceq $Body.application -and
        $Record.public_scheme -ceq $Body.public_scheme -and $Record.tls_mode -ceq $Body.tls_mode -and
        $Record.hostname_intent -ceq $intent -and $Record.public_hostname -ceq $hostValue -and
        (Test-FrpV24OriginFieldsEqual -Record $Record -Body $Body))
}

function Invoke-FrpV24PendingWebChange {
    # Caller holds the existing Windows Agent client lock. Never write FRP
    # state or enter the legacy offline queue for a pending web reservation.
    param([Parameter(Mandatory=$true)][string]$Name,$Fields=@{},[switch]$Cancel,
          [switch]$NoConfirm,$Reviewed=$null,[switch]$Quiet,$Effects=$null,[switch]$Connect)
    if (-not (Test-FrpIsEnrolled)) { throw 'ERROR: Agent is not enrolled' }
    Assert-FrpV24EngineTransactionClear
    if ($Name -notmatch '^[A-Za-z][A-Za-z0-9._-]*\z') { throw 'ERROR: invalid Remote Service name' }
    foreach ($key in $Fields.Keys) {
        if ($key -notin @('destination','service','enabled','application','hostname','public_scheme','tls_mode','assigned_hostname','origin_host','origin_tls_name','origin_trust_ref')) {
            throw 'ERROR: unsupported pending FQDN field'
        }
    }
    if ($Cancel -and $Fields.Count) { throw 'ERROR: cancellation cannot include present-state fields' }
    if ((Get-FrpV24RemoteRecord -Name $Name) -or
        @(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $Name }).Count -gt 0) {
        throw 'ERROR: existing or queued port Remote Service requires reviewed migration'
    }
    $observed = Get-FrpV24PendingWebRecord -Name $Name -Catalog (Read-FrpV24ReviewCatalog) -AllowRetained
    $catalog = Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
    if (-not (Test-FrpV24PendingWebCatalogMarker -Catalog $catalog)) {
        throw 'ERROR: Server does not support pending FQDN publication protocol'
    }
    $current = Get-FrpV24PendingWebRecord -Name $Name -Catalog $catalog
    $epoch = [string]$catalog.pendingWebPublicationEpoch
    if (@($catalog.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $Name }).Count -gt 0) {
        throw 'ERROR: existing Server port Remote Service requires reviewed migration'
    }
    $version = Get-FrpV24PendingWebVersion -Record $current
    # Refresh on conflict for explicit operator review, not automatic retry.
    Save-FrpV24CatalogCache -Catalog $catalog
    if ($null -ne $Reviewed) {
        if ($Reviewed.epoch -cne $epoch -or
            -not (Test-FrpV24PendingWebVersionEqual -Left $Reviewed.version -Right $version)) {
            throw 'ERROR: PUBLICATION_CONFLICT: FQDN changed after review'
        }
    } elseif (($observed -and ($observed.server_epoch -cne $epoch -or
                  -not (Test-FrpV24PendingWebVersionEqual -Left (Get-FrpV24PendingWebVersion $observed) -Right $version))) -or
              ($current -and -not $observed)) {
        throw 'ERROR: PUBLICATION_CONFLICT: review the current FQDN using show remote-service before retrying'
    }
    $body = [ordered]@{protocol_version=1;expected_publication_version=$version;expected_server_epoch=$epoch}
    if ($Cancel) {
        if (-not $current) { throw 'ERROR: no observed pending FQDN reservation to cancel' }
        if (-not $NoConfirm -and -not (Confirm-FrpV24Destructive -Prompt ('Delete Remote Service {0}? Visitors can then no longer reach {1}.' -f $Name,$current.public_hostname))) {
            if (-not $Quiet) { Write-Host 'Cancelled. No changes were applied.' }
            return 1
        }
        if ((Get-FrpV24OriginFields -Record $current).Count) {
            if (-not (Test-FrpV24PositiveInteger $catalog.pendingWebOriginIntent) -or $catalog.pendingWebOriginIntent -ne 1) {
                throw 'ERROR: Server does not support reviewed web origin intent'
            }
            $body['origin_contract']=1
        }
        $path = '/v1/web-publications/' + [Uri]::EscapeDataString($Name)
        $method = 'DELETE'
    } else {
        $body = New-FrpV24PendingWebBody -Name $Name -Fields $Fields -Catalog $catalog -Current $current -Version $version -Epoch $epoch
        $dest=$body.destination; $enabled=$body.enabled; $app=$body.application
        $scheme=$body.public_scheme; $tls=$body.tls_mode; $hostname=$body.hostname
        $selector=Get-FrpV24PendingWebSelectorReview -Body $body -Catalog $catalog
        if ($Reviewed -and (Test-FrpObjectHasProperty -Object $Reviewed -Name 'selector') -and
            $Reviewed.selector -cne $selector) {
            throw 'ERROR: PUBLICATION_CONFLICT: FQDN selector changed after review'
        }
        $body['expected_selector']=ConvertFrom-FrpJson -Json $selector
        $path='/v1/web-publications'
        $method='POST'
    }
    $effect = $null
    if ($null -ne $Effects) {
        $priorSelector=$null
        if ($current) {
            ConvertTo-FrpV24PendingWebRestoreFields -Record $current -Catalog $catalog | Out-Null
            $priorSelector=Get-FrpV24PendingWebSelectorReview -Body $current -Catalog $catalog
            if (-not (Test-FrpV24PositiveInteger $catalog.pendingWebPriorSelectorCAS) -or
                $catalog.pendingWebPriorSelectorCAS -ne 1 -or -not $Reviewed -or
                $Reviewed.priorSelector -cne $priorSelector) {
                throw 'ERROR: PUBLICATION_CONFLICT: prior FQDN selector changed or Server lacks atomic prior review'
            }
            $body['expected_prior_selector']=ConvertFrom-FrpJson -Json $priorSelector
        }
        $effect = [pscustomobject]@{name=$Name;epoch=$epoch;before=$current;priorSelector=$priorSelector;after=$null;acknowledged=$false;unchanged=$false}
        [void]$Effects.Add($effect)
    }
    try {
        $ack = Invoke-FrpV24MgmtRequest -Method $method -Path $path -Body $body
        if ($ack.name -ine $Name) { throw 'invalid acknowledgment name' }
        if ($Cancel) {
            if ($ack.state -cne 'CANCELLED' -or $ack.id -cne $current.id) { throw 'invalid cancellation acknowledgment' }
            $expected = Get-FrpV24PendingWebVersion -Record $null
        } else {
            if ($ack.state -cne 'PENDING_INGRESS' -or $ack.publication_mode -cne 'fqdn' -or
                $ack.server_epoch -cne $epoch -or $ack.id -isnot [string] -or -not $ack.id -or
                -not (Test-FrpV24PositiveInteger $ack.generation) -or
                -not (Test-FrpObjectHasProperty -Object $ack -Name 'public_port') -or $null -ne $ack.public_port -or
                ($current -and ($ack.id -cne $current.id -or $ack.generation -notin @($current.generation,($current.generation+1)))) -or
                (-not $current -and $ack.generation -ne 1)) { throw 'invalid reservation acknowledgment' }
            $expected = Get-FrpV24PendingWebVersion -Record $ack
        }
        if ($effect) {
            $effect.after=$expected
            $effect.acknowledged=$true
            $effect.unchanged=(-not $Cancel -and (Test-FrpV24PendingWebVersionEqual -Left $version -Right $expected))
        }
        $after = Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
        if (-not (Test-FrpV24PendingWebCatalogMarker -Catalog $after)) { throw 'FQDN capability disappeared' }
        $projected = Get-FrpV24PendingWebRecord -Name $Name -Catalog $after
        if ($after.pendingWebPublicationEpoch -cne $epoch -or
            -not (Test-FrpV24PendingWebVersionEqual -Left (Get-FrpV24PendingWebVersion $projected) -Right $expected) -or
            @($after.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $Name }).Count -gt 0) {
            throw 'PUBLICATION_CONFLICT: reservation changed after acknowledgment'
        }
        if (-not $Cancel) {
            $intent = if ($hostname -ceq 'auto') {'auto'} else {'explicit'}
            if ($projected.destination -cne $dest -or $projected.service -ine $body.service -or
                $projected.desired_enabled -ne $enabled -or $projected.application -cne $app -or
                $projected.public_scheme -cne $scheme -or $projected.tls_mode -cne $tls -or
                $projected.hostname_intent -cne $intent -or $projected.public_hostname -cne $ack.public_hostname -or
                ($body.Contains('assigned_hostname') -and $projected.public_hostname -cne $body.assigned_hostname) -or
                ($hostname -cne 'auto' -and $hostname -cnotmatch '[^\x00-\x7F]' -and $projected.public_hostname -cne $hostname) -or
                -not (Test-FrpV24OriginFieldsEqual -Record $projected -Body $body)) {
                throw 'pending FQDN desired-state acknowledgment differs'
            }
        }
        Save-FrpV24CatalogCache -Catalog $after
    } catch {
        # No automatic replay/fallback after a possible committed write.
        throw ('ERROR: RECOVERY_REQUIRED: pending FQDN write not fully verified; synchronize and review before retrying. {0}' -f $_.Exception.Message)
    }
    if ($Reviewed -and (Test-FrpObjectHasProperty -Object $Reviewed -Name 'appliedVersion')) { $Reviewed.appliedVersion=$expected }
    if (-not $Quiet) {
        if ($Cancel) { Write-Host ('Remote Service deleted: {0}' -f $Name) }
        else {
            if ($Connect) { Publish-FrpWebNow -Name $(if ($projected.desired_enabled) {$Name} else {''}) }
            if ((Test-FrpObjectHasProperty -Object $ack -Name 'dns') -and $ack.dns) {
                $projected | Add-Member -NotePropertyName dns -NotePropertyValue $ack.dns -Force
            }
            Write-Host (Format-FrpV24PendingWebRecord -Row $projected -Running (Get-FrpWebRunningNames))
        }
    }
    return 0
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
        $ExpectedVersion=$null,[string]$ExpectedEpoch,[string]$ExpectedSelector,
        $Effect=$null,[switch]$Recovery,
        [Nullable[int]]$ExactEndpointPort,
        [int]$PreferredEndpointPort,
        [AllowNull()][AllowEmptyString()][string]$PublicHostname
    )
    if (-not (Test-FrpIsEnrolled)) { throw 'ERROR: Agent is not enrolled' }
    Assert-FrpV24EngineTransactionClear
    Assert-FrpV24NoPendingWebPortMutation -Name $Name -Catalog (Read-FrpV24ReviewCatalog)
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
    $catalog = if ($reviewed) { $reviewed.Catalog } else { Get-FrpV24Catalog -RequireLive:$RequireServer }
    if ($Recovery -and (-not $RequireServer -or -not $ExpectedEpoch -or $null -eq $ExpectedVersion)) { throw 'ERROR: recovery requires reviewed Server authority' }
    try { $baseVersion = if ($Recovery) { Get-FrpV24MixedPortVersion -Name $Name -Catalog $catalog }
        elseif ($reviewed) { $reviewed.Version } else { Get-FrpV24ExpectedPublicationVersion -Name $Name -Existing $existing -Catalog $catalog } }
    catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') { if (-not $RequireServer) { Set-FrpV24PublicationConflict -Name $Name } }
        throw
    }
    if ($null -ne $baseVersion -and $catalog.publicationVersionCAS -ne 1) {
        if (-not $RequireServer) { Set-FrpV24PublicationConflict -Name $Name }
        throw 'ERROR: PUBLICATION_CONFLICT: Server version check unavailable; versioned intent retained'
    }
    if ($ExpectedEpoch) {
        if (-not $RequireServer -or $catalog.portPublicationEpochCAS -ne 1 -or $catalog.portPublicationSelectorCAS -ne 1 -or
            $catalog.pendingWebPublicationEpoch -cne $ExpectedEpoch -or $null -eq $ExpectedVersion -or
            -not (Test-FrpV24PendingWebVersionEqual -Left $baseVersion -Right $ExpectedVersion)) {
            throw 'ERROR: PUBLICATION_CONFLICT: reviewed port authority unavailable or changed'
        }
        $baseVersion=$ExpectedVersion
    }
    $sobj = Get-FrpV24ServiceObject -Name $Service -Catalog $catalog
    if ($ExpectedEpoch) {
        $selector=Get-FrpV24PendingWebSelectorReview -Body @{destination=$Destination;service=$Service} -Catalog $catalog
        if (-not $ExpectedSelector -or $ExpectedSelector -cne $selector) { throw 'ERROR: PUBLICATION_CONFLICT: reviewed port selector changed' }
        $selectorBody=ConvertFrom-FrpJson -Json $selector
        $target=[pscustomobject]@{Host=$selectorBody.destination.target_host;Mode=$selectorBody.destination.target_mode;ClientId=$selectorBody.destination.destination_client_id}
    } else { $target = Resolve-FrpV24DestinationTarget -Destination $Destination -Catalog $catalog }
    if (-not $Recovery) {
        Assert-FrpV24UniqueBinding -Name $Name -Destination $Destination -Service ([string]$sobj.name) -Catalog $catalog -Map (ConvertTo-FrpV24RemoteMap)
    }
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
    if ($null -eq $preserve -and $PreferredEndpointPort) { $preserve = $PreferredEndpointPort }
    if ($null -ne $preserve) { $body['preserve_endpoint_port'] = $preserve }
    if ($null -ne $baseVersion) { $body['expected_publication_version']=$baseVersion }
    if ($ExpectedEpoch) {
        $body['expected_server_epoch']=$ExpectedEpoch
        $body['expected_selector']=$selectorBody
    }
    if ($null -ne $ExactEndpointPort) {
        if (-not $ExpectedEpoch -or $ExactEndpointPort -lt 1 -or $ExactEndpointPort -gt 65535) { throw 'ERROR: exact port requires reviewed epoch/version' }
        $body['preserve_endpoint_port']=[int]$ExactEndpointPort
        $body['require_exact_endpoint_port']=$true
    }
    if ($sendHostname) { $body['public_hostname'] = [string]$PublicHostname }
    if ($null -ne $ManagedRequest) { $body['managed_request'] = $ManagedRequest }
    $offline=$false
    try {
        if ($Effect) { $Effect.attempted=$true }
        $ack = Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/remote-services' -Body $body
        if ($ExpectedEpoch) {
            $expectedAlias=if ($sendHostname) {[string]$PublicHostname} else {[string]$existing.public_hostname}
            if ($ack.server_epoch -cne $ExpectedEpoch -or $ack.name -ine $Name -or
                $ack.publication_id -isnot [string] -or -not $ack.publication_id -or
                -not (Test-FrpV24PositiveInteger $ack.publication_generation) -or
                ($baseVersion.id -and ($ack.publication_id -cne $baseVersion.id -or $ack.publication_generation -lt $baseVersion.generation)) -or
                $ack.destination -cne $Destination -or $ack.service -ine $Service -or
                $ack.enabled -isnot [bool] -or $ack.enabled -ne $Enabled -or
                $ack.target_host -cne $target.Host -or [int]$ack.target_port -ne [int]$sobj.port -or
                $ack.target_mode -cne $target.Mode -or [string]$ack.destination_client_id -cne [string]$target.ClientId -or
                $ack.pool_class -cne $pool -or -not (Test-FrpV24PositiveInteger $ack.endpoint_port) -or
                $ack.endpoint_port -gt 65535 -or
                -not (Test-FrpObjectHasProperty -Object $ack -Name 'public_hostname') -or
                ($expectedAlias -cnotmatch '[^\x00-\x7F]' -and [string]$ack.public_hostname -cne $expectedAlias) -or
                ($null -ne $ExactEndpointPort -and $ack.endpoint_port -ne $ExactEndpointPort)) {
                throw 'ERROR: invalid epoch-bound port acknowledgment; synchronize before retrying'
            }
            # Record the authenticated ownership receipt before local writes.
            if ($Effect) {
                $Effect.after=@{id=$ack.publication_id;generation=$ack.publication_generation}
                $Effect.verified=$true
            }
        }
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
        if ($null -ne $ExactEndpointPort -and [int]$ack.endpoint_port -ne [int]$ExactEndpointPort) {
            throw 'ERROR: exact port restoration was not acknowledged'
        }
        if ($null -ne $baseVersion -and (-not $ack.publication_id -or [int64]$ack.publication_generation -lt 1)) {
            throw 'ERROR: missing versioned publication acknowledgment; synchronize before retrying'
        }
    } catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') {
            if (-not $RequireServer) { Set-FrpV24PublicationConflict -Name $Name }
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
    if ($script:FrpAssumeYes) { return $true }
    if ([Console]::IsInputRedirected) {
        Write-Host ('ERROR: this needs a confirmation: {0}' -f $Prompt)
        Write-Host 'Add --yes to the command to give it without a console.'
        return $false
    }
    $answer = Read-Host ($Prompt + ' [y/N]')
    return ([string]$answer).Trim().ToLowerInvariant() -eq 'y'
}
function Invoke-FrpV24UnsetRemoteService {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [switch]$NoConfirm,
        [switch]$SkipRuntime,
        [switch]$Quiet,
        [switch]$RequireServer,
        $ManagedRequest = $null,
        $ExpectedVersion=$null,[string]$ExpectedEpoch,$Effect=$null,[switch]$Recovery
    )
    Assert-FrpV24EngineTransactionClear
    Assert-FrpV24NoPendingWebPortMutation -Name $Name -Catalog (Read-FrpV24ReviewCatalog)
    $existing = Get-FrpV24RemoteRecord -Name $Name
    $queuedConflict=@(Get-FrpV24PendingDeletes | Where-Object { [string]$_.name -ieq $Name -and $_.conflict }).Count -gt 0
    $reviewed=$null
    if (($existing.publication_conflict -or $queuedConflict) -and -not $NoConfirm -and -not $SkipRuntime) {
        $reviewed=Get-FrpV24ReviewedPublicationVersion -Name $Name -Action 'delete'
    }
    if ($Recovery -and (-not $RequireServer -or -not $ExpectedEpoch -or $null -eq $ExpectedVersion)) { throw 'ERROR: recovery requires reviewed Server authority' }
    if ($null -eq $existing -and -not $reviewed -and -not $Recovery) { throw ('ERROR: Remote Service not found: {0}' -f $Name) }
    if (-not $NoConfirm -and -not $reviewed) {
        if (-not (Confirm-FrpV24Destructive -Prompt ('Delete Remote Service {0}?' -f $Name))) {
            Write-Host 'Cancelled. No changes were applied.'
            return 1
        }
    }
    $catalog=if ($reviewed) { $reviewed.Catalog } else { Get-FrpV24Catalog -RequireLive:$RequireServer }
    try { $baseVersion=if ($Recovery) { Get-FrpV24MixedPortVersion -Name $Name -Catalog $catalog }
        elseif ($reviewed) { $reviewed.Version } else { Get-FrpV24ExpectedPublicationVersion -Name $Name -Existing $existing -Catalog $catalog } }
    catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') { if (-not $RequireServer) { Set-FrpV24PublicationConflict -Name $Name } }
        throw
    }
    if ($null -ne $baseVersion -and $catalog.publicationVersionCAS -ne 1) {
        if (-not $RequireServer) { Set-FrpV24PublicationConflict -Name $Name }
        throw 'ERROR: PUBLICATION_CONFLICT: Server version check unavailable; versioned intent retained'
    }
    if ($ExpectedEpoch) {
        if (-not $RequireServer -or $catalog.portPublicationEpochCAS -ne 1 -or $catalog.portPublicationSelectorCAS -ne 1 -or
            $catalog.pendingWebPublicationEpoch -cne $ExpectedEpoch -or $null -eq $ExpectedVersion -or
            -not (Test-FrpV24PendingWebVersionEqual -Left $baseVersion -Right $ExpectedVersion)) {
            throw 'ERROR: PUBLICATION_CONFLICT: reviewed port authority unavailable or changed'
        }
        $baseVersion=$ExpectedVersion
    }
    $body=$null
    if ($null -ne $baseVersion) { $body=@{expected_publication_version=$baseVersion} }
    if ($ExpectedEpoch) {$body['expected_server_epoch']=$ExpectedEpoch}
    $escaped = [Uri]::EscapeDataString($Name)
    $queued = $false
    try {
        if ($null -ne $ManagedRequest) {
            if ($null -eq $body) { $body=@{} }
            $body['managed_request']=$ManagedRequest
        }
        if ($Effect) { $Effect.attempted=$true }
        $ack=Invoke-FrpV24MgmtRequest -Method DELETE -Path ('/v1/remote-services/' + $escaped) -Body $body
        if ($ExpectedEpoch) {
            if ($ack.server_epoch -cne $ExpectedEpoch -or $ack.status -cne 'DELETED' -or $ack.name -ine $Name -or
                $ack.publication_id -cne $baseVersion.id -or $ack.publication_generation -ne $baseVersion.generation) {
                throw 'ERROR: invalid epoch-bound port deletion acknowledgment'
            }
            if ($Effect) { $Effect.after=@{id=$null;generation=$null};$Effect.verified=$true }
        }
        if ($null -ne $baseVersion -and $ack.status -notin @('ABSENT','DELETED')) { throw 'ERROR: deletion acknowledgment not verified' }
        Remove-FrpV24PendingDelete -Name $Name
    } catch {
        if ($_.Exception.Message -match 'PUBLICATION_CONFLICT') { if (-not $RequireServer) { Set-FrpV24PublicationConflict -Name $Name }; throw }
        if ($reviewed -or $RequireServer -or $null -ne $ManagedRequest -or -not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { throw }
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
            Assert-FrpV24NoPendingWebPortMutation -Name $name -Catalog $catalog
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

function Remove-FrpV24YamlInlineComment {
    param([AllowEmptyString()][string]$Line)
    $quote = [char]0
    $escaped = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $ch = $Line[$i]
        if ($quote -eq '"') {
            if ($escaped) { $escaped = $false; continue }
            if ($ch -eq '\') { $escaped = $true; continue }
            if ($ch -eq '"') { $quote = [char]0 }
            continue
        }
        if ($quote -eq "'") {
            if ($ch -eq "'") {
                if ($i + 1 -lt $Line.Length -and $Line[$i + 1] -eq "'") { $i++; continue }
                $quote = [char]0
            }
            continue
        }
        if ($ch -eq '"' -or $ch -eq "'") { $quote = $ch; continue }
        if ($ch -eq '#' -and ($i -eq 0 -or [char]::IsWhiteSpace($Line[$i - 1]))) {
            return $Line.Substring(0, $i).TrimEnd()
        }
    }
    return $Line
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
            if ($field -cnotin @('name','destination','service','enabled','publicHostname','state','publication','application','hostnameIntent','publicScheme','tlsMode','originHost','originTlsName','originTrustRef')) { throw ('ERROR: unknown Remote Service field: {0}' -f $field) }
        }
        if ($item.name -isnot [string] -or [string]::IsNullOrWhiteSpace($item.name)) { throw 'ERROR: Remote Service name is required' }
        $item.name = $item.name.Trim()
        if ('state' -cin $fields) {
            if ($item.state -isnot [string] -or $item.state.Trim().ToLowerInvariant() -ne 'absent') { throw 'ERROR: Remote Service state must be absent when supplied' }
            if (@($fields | Where-Object { $_ -cnotin @('name','state','publication') }).Count) { throw 'ERROR: absent Remote Service cannot contain present-state fields' }
            if ('publication' -cin $fields -and ($item.publication -isnot [string] -or $item.publication -cnotin @('port','fqdn'))) {
                throw 'ERROR: invalid Remote Service publication'
            }
            $item.state = 'absent'
            continue
        }
        foreach ($enum in @('publication','application','hostnameIntent','publicScheme','tlsMode')) {
            if ($enum -cnotin $fields) { continue }
            $accepted = switch ($enum) {
                'publication' { 'fqdn'; 'port' }
                'application' { 'http'; 'https' }
                'hostnameIntent' { 'auto'; 'explicit' }
                'publicScheme' { 'http'; 'https' }
                'tlsMode' { 'server'; 'passthrough' }
            }
            if ($enum -ceq 'tlsMode' -and $null -eq $item.$enum) { continue }
            if ($item.$enum -isnot [string] -or $item.$enum -cnotin $accepted) {
                throw ('ERROR: invalid Remote Service {0}' -f $enum)
            }
        }
        foreach ($originField in @('originHost','originTlsName','originTrustRef')) {
            if ($originField -cin $fields -and $null -ne $item.$originField -and
                ($item.$originField -isnot [string] -or -not $item.$originField)) {
                throw ('ERROR: invalid Remote Service {0}' -f $originField)
            }
        }
        if ($item.publication -ceq 'port' -and @($fields | Where-Object { $_ -cin @('application','hostnameIntent','publicScheme','tlsMode','originHost','originTlsName','originTrustRef') }).Count) {
            throw 'ERROR: pending web fields cannot be supplied for port publication'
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
    else { $text = Read-FrpUtf8File $Path }
    if ([string]::IsNullOrWhiteSpace($text)) { throw 'ERROR: ConfigurationBundle is empty' }
    if ([Text.Encoding]::UTF8.GetByteCount($text) -gt 1048576) { throw 'ERROR: ConfigurationBundle is larger than 1 MiB' }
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
        $line = Remove-FrpV24YamlInlineComment -Line $rawLine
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
        if ($line -cmatch '^[ ]{2}remoteServices:[ ]*(\[\]|null|Null|NULL|~)?[ ]*$') {
            if ($remoteSeen) { throw 'ERROR: duplicate key in ConfigurationBundle: remoteServices' }
            $remoteSeen = $true
            $inRemote = -not ($Matches[1] -and $Matches[1] -cne '[]')
            continue
        }
        if ($inRemote -and $line -match '^[ ]{4}\[\][ ]*$') { continue }
        if ($inRemote -and $line -match '^(?<indent>[ ]{2}|[ ]{4})-[ ]+(?<field>name|destination|service|enabled|publicHostname|state|publication|application|hostnameIntent|publicScheme|tlsMode|originHost|originTlsName|originTrustRef):[ ]*(?<value>.*?)[ ]*$') {
            $itemIndent = $Matches['indent'].Length
            if ($null -ne $sequenceIndent -and $sequenceIndent -ne $itemIndent) {
                throw 'ERROR: remoteServices sequence items must use the same indentation'
            }
            $sequenceIndent = $itemIndent
            if ($null -ne $current) { [void]$items.Add([pscustomobject]$current) }
            $current = [ordered]@{}
            $field = $Matches['field']
            $value = if ($field -ceq 'publicHostname') { ConvertFrom-FrpV24BundleHostnameScalar -Text $Matches['value'] }
                     elseif ($field -cin @('tlsMode','originHost','originTlsName','originTrustRef') -and $Matches['value'].Trim() -cin @('null','Null','NULL','~','')) { $null }
                     else { ConvertFrom-FrpV24YamlScalar -Text $Matches['value'] }
            if ($field -eq 'name') { $value = [string]$value }
            $current[$field] = $value
            continue
        }
        if ($inRemote -and $line -match '^(?<indent>[ ]+)(?<field>destination|service|enabled|publicHostname|state|name|publication|application|hostnameIntent|publicScheme|tlsMode|originHost|originTlsName|originTrustRef):[ ]*(?<value>.*?)[ ]*$') {
            if ($null -eq $current) { throw 'ERROR: remoteServices item must start with a list entry' }
            if ($Matches['indent'].Length -ne ($sequenceIndent + 2)) {
                throw 'ERROR: remoteServices fields must align with their item'
            }
            $field = $Matches['field']
            if ($current.Contains($field)) { throw ('ERROR: duplicate key in Remote Service: {0}' -f $field) }
            $value = if ($field -ceq 'publicHostname') { ConvertFrom-FrpV24BundleHostnameScalar -Text $Matches['value'] }
                     elseif ($field -cin @('tlsMode','originHost','originTlsName','originTrustRef') -and $Matches['value'].Trim() -cin @('null','Null','NULL','~','')) { $null }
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
    param($Catalog=$null)
    if (-not (Test-FrpV24PendingWebCatalogMarker -Catalog $Catalog)) { $Catalog=Read-FrpV24ReviewCatalog }
    $pending=@(Get-FrpV24PendingWebRecords -Catalog $Catalog -AllowRetained)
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
        [void]$lines.Add('      publication: port')
        [void]$lines.Add(('      destination: {0}' -f (ConvertTo-FrpV24YamlScalar -Text ([string]$item.destination))))
        [void]$lines.Add(('      service: {0}' -f (ConvertTo-FrpV24YamlScalar -Text ([string]$item.service_object))))
        [void]$lines.Add(('      enabled: {0}' -f $(if ($item.enabled -eq $false) { 'false' } else { 'true' })))
        if (Test-FrpObjectHasProperty -Object $item -Name 'public_hostname') {
            if ([string]$item.public_hostname) {
                [void]$lines.Add(('      publicHostname: {0}' -f (ConvertTo-FrpV24YamlScalar -Text ([string]$item.public_hostname))))
            } else { [void]$lines.Add('      publicHostname: null') }
        }
    }
    foreach ($row in @($pending | Sort-Object name)) {
        if (@($map.Keys | Where-Object { $_ -ieq $row.name }).Count -gt 0 -or -not $row.destination -or -not $row.service) {
            throw 'ERROR: conflicting or incomplete pending FQDN definition; no file written'
        }
        $count++
        [void]$lines.Add(('    - name: {0}' -f (ConvertTo-FrpV24YamlScalar -Text $row.name)))
        [void]$lines.Add('      publication: fqdn')
        foreach ($pair in @(@('destination','destination'),@('service','service'),@('application','application'),
                           @('hostnameIntent','hostname_intent'),@('publicHostname','public_hostname'),@('publicScheme','public_scheme'))) {
            [void]$lines.Add(('      {0}: {1}' -f $pair[0],(ConvertTo-FrpV24YamlScalar -Text $row.($pair[1]))))
        }
        if ($null -eq $row.tls_mode) { [void]$lines.Add('      tlsMode: null') }
        else { [void]$lines.Add(('      tlsMode: {0}' -f (ConvertTo-FrpV24YamlScalar -Text $row.tls_mode))) }
        foreach ($pair in @(@('originHost','origin_host'),@('originTlsName','origin_tls_name'),@('originTrustRef','origin_trust_ref'))) {
            if ($row.($pair[1])) {[void]$lines.Add(('      {0}: {1}' -f $pair[0],(ConvertTo-FrpV24YamlScalar -Text $row.($pair[1]))))}
        }
        [void]$lines.Add(('      enabled: {0}' -f $(if ($row.desired_enabled) {'true'} else {'false'})))
    }
    if ($count -eq 0) { $lines[$remoteLineIndex] = '  remoteServices: []' }
    return (($lines -join [Environment]::NewLine) + [Environment]::NewLine)
}

function Export-FrpV24AgentBundle {
    param([Parameter(Mandatory=$true)][string]$Path)
    # Check live authority when reachable; never omit a newly created Server
    # reservation from a legacy Windows-only export. Offline exports retain
    # the existing last-observed semantics.
    $catalog = $null
    if (Test-FrpIsEnrolled) {
        try { $catalog = Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog' }
        catch { if (-not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) { throw } }
    }
    $text = Export-FrpV24AgentBundleText -Catalog $catalog
    [System.IO.File]::WriteAllText($Path, $text, [System.Text.UTF8Encoding]::new($false))
    Write-Host ('Configuration exported (redacted): {0}' -f $Path)
    return 0
}
function Test-FrpV24BundleWebIntent {
    param($Item)
    return ($Item.publication -ceq 'fqdn' -or @(@('application','hostnameIntent','publicScheme','tlsMode','originHost','originTlsName','originTrustRef') |
        Where-Object { Test-FrpObjectHasProperty -Object $Item -Name $_ }).Count -gt 0)
}

function Test-FrpV24BundleNewWebItem {
    # A new item that leaves the publication to its Service Object, as on the command line.
    param($Item,$Catalog)
    if ((Test-FrpObjectHasProperty -Object $Item -Name 'publication') -or $Item.state -ceq 'absent' -or -not $Item.service -or
        -not (Test-FrpObjectHasProperty -Object $Item -Name 'enabled')) { return $false }
    $fields=@{}
    if (Test-FrpObjectHasProperty -Object $Item -Name 'publicHostname') {
        if (-not $Item.publicHostname) { return $false }       # null clears a Port service's hostname
        $fields['hostname']=[string]$Item.publicHostname
    }
    return (Test-FrpV24NewWebFqdnFirst -Name ([string]$Item.name) -Service ([string]$Item.service) -Fields $fields -Catalog $Catalog)
}

function New-FrpV24PendingWebBundleChange {
    param($Item,$Catalog,$Current)
    $name=[string]$Item.name
    if ($name -notmatch '^[A-Za-z][A-Za-z0-9._-]*\z') { throw 'ERROR: invalid Remote Service name' }
    if (-not (Test-FrpV24PendingWebCatalogMarker -Catalog $Catalog)) { throw 'ERROR: live pending FQDN protocol required' }
    if ($Item.publication -ceq 'port') { throw 'ERROR: pending FQDN to port migration requires separate review' }
    if ((Get-FrpV24RemoteRecord -Name $name) -or
        @(Get-FrpV24PendingDeletes | Where-Object { $_.name -ieq $name }).Count -gt 0 -or
        @($Catalog.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $name }).Count -gt 0) {
        throw 'ERROR: existing or queued port Remote Service requires reviewed migration'
    }
    $version=Get-FrpV24PendingWebVersion -Record $Current
    $review=[pscustomobject]@{epoch=$Catalog.pendingWebPublicationEpoch;version=$version;appliedVersion=$null}
    if ($Current) {
        if ((Get-FrpV24OriginFields -Record $Current).Count -and
            (-not (Test-FrpV24PositiveInteger $Catalog.pendingWebOriginIntent) -or $Catalog.pendingWebOriginIntent -ne 1)) {
            throw 'ERROR: Server does not support reviewed web origin intent'
        }
        if (-not (Test-FrpV24PositiveInteger $Catalog.pendingWebPriorSelectorCAS) -or $Catalog.pendingWebPriorSelectorCAS -ne 1) {
            throw 'ERROR: Server cannot fence prior FQDN selector during Bundle Apply'
        }
        ConvertTo-FrpV24PendingWebRestoreFields -Record $Current -Catalog $Catalog | Out-Null
        $review | Add-Member -NotePropertyName priorSelector -NotePropertyValue (Get-FrpV24PendingWebSelectorReview -Body $Current -Catalog $Catalog)
    }
    if ($Item.state -ceq 'absent') {
        $absence=[pscustomobject]@{name=$name;state='absent';publication='fqdn'}
        return [pscustomobject]@{kind='pending-web';name=$name;item=$absence;before=$Current;review=$review;fields=@{};
            op=$(if ($Current) {'DELETE'} else {'NO_CHANGE'})}
    }
    $fields=@{}
    foreach ($pair in @(@('destination','destination'),@('service','service'),@('enabled','enabled'),
                       @('application','application'),@('publicScheme','public_scheme'),@('tlsMode','tls_mode'),
                       @('originHost','origin_host'),@('originTlsName','origin_tls_name'),@('originTrustRef','origin_trust_ref'))) {
        if (Test-FrpObjectHasProperty -Object $Item -Name $pair[0]) { $fields[$pair[1]]=$Item.($pair[0]) }
    }
    if (-not $Current -and -not $fields.Contains('enabled')) { $fields['enabled']=$true }
    $hasHost=(Test-FrpObjectHasProperty -Object $Item -Name 'publicHostname') -and [string]$Item.publicHostname -ine 'auto'
    $intent=if (Test-FrpObjectHasProperty -Object $Item -Name 'hostnameIntent') {$Item.hostnameIntent}
            elseif ($hasHost) {'explicit'} elseif ($Current) {$Current.hostname_intent} else {'auto'}
    if ($hasHost -and -not $Item.publicHostname) { throw 'ERROR: pending FQDN cannot clear its hostname' }
    $hostname=if ($hasHost) {$Item.publicHostname} elseif ($Current -and $Current.hostname_intent -ceq $intent) {$Current.public_hostname} else {$null}
    if ($intent -ceq 'auto') {
        $fields['hostname']='auto'
        if ($hostname) { $fields['assigned_hostname']=$hostname }
    } elseif ($intent -ceq 'explicit' -and $hostname) { $fields['hostname']=$hostname }
    else { throw 'ERROR: explicit pending FQDN requires a DNS name' }
    $body=New-FrpV24PendingWebBody -Name $name -Fields $fields -Catalog $Catalog -Current $Current -Version $version -Epoch $review.epoch
    $review | Add-Member -NotePropertyName selector -NotePropertyValue (Get-FrpV24PendingWebSelectorReview -Body $body -Catalog $Catalog)
    # Materialize the exact reviewed intent, never recompute defaults at Apply.
    foreach ($key in @('destination','service','enabled','application','public_scheme','hostname')) { $fields[$key]=$body[$key] }
    $fields['tls_mode']=$body.tls_mode
    if ($body.Contains('origin_fields')) {
        foreach ($key in $body.origin_fields.Keys) {$fields[$key]=$body.origin_fields[$key]}
    }
    $op=if (-not $Current) {'CREATE'} elseif (Test-FrpV24PendingWebDesired -Record $Current -Body $body) {'NO_CHANGE'} else {'UPDATE'}
    $normalized=[pscustomobject]@{name=$name;publication='fqdn';destination=$body.destination;service=$body.service;enabled=$body.enabled;
        application=$body.application;publicScheme=$body.public_scheme;tlsMode=$body.tls_mode;hostnameIntent=$intent;
        publicHostname=$(if ($intent -ceq 'auto') {$body.assigned_hostname} else {$body.hostname})}
    if ($body.Contains('origin_fields')) {
        foreach ($pair in @(@('originHost','origin_host'),@('originTlsName','origin_tls_name'),@('originTrustRef','origin_trust_ref'))) {
            if ($body.origin_fields.ContainsKey($pair[1])) {
                $normalized | Add-Member -NotePropertyName $pair[0] -NotePropertyValue $body.origin_fields[$pair[1]]
            }
        }
    }
    return [pscustomobject]@{kind='pending-web';name=$name;item=$normalized;before=$Current;review=$review;fields=$fields;op=$op}
}

function Get-FrpV24BundlePlan {
    param($Bundle)
    $cached=Read-FrpV24ReviewCatalog
    $requireLive=$false
    foreach ($item in @($Bundle.remoteServices)) {
        if ((Test-FrpV24BundleWebIntent -Item $item) -or
            (Get-FrpV24PendingWebRecord -Name ([string]$item.name) -Catalog $cached -AllowRetained)) { $requireLive=$true }
    }
    $catalog = Get-FrpV24Catalog -ReadOnly -RequireLive:$requireLive
    if (-not $requireLive -and (Test-FrpV24PendingWebCatalogMarker -Catalog $catalog)) {
        # A catalog fetched from cache is never live review authority.
        $matches=@($Bundle.remoteServices | Where-Object {
            Get-FrpV24PendingWebRecord -Name ([string]$_.name) -Catalog $catalog })
        if ($matches.Count) { $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive }
    }
    $liveCatalog=$requireLive
    $changes = New-Object System.Collections.ArrayList
    foreach ($item in @($Bundle.remoteServices)) {
        $name = [string]$item.name
        $observed=Get-FrpV24PendingWebRecord -Name $name -Catalog $cached -AllowRetained
        $current=Get-FrpV24PendingWebRecord -Name $name -Catalog $catalog
        $explicit=Test-FrpV24BundleWebIntent -Item $item
        if (-not $current -and -not $explicit -and -not $observed -and (Test-FrpV24BundleNewWebItem -Item $item -Catalog $catalog)) {
            if (-not $liveCatalog) {
                # A name is reserved only against live, authenticated Server state.
                $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive; $liveCatalog=$true
                $current=Get-FrpV24PendingWebRecord -Name $name -Catalog $catalog
            }
            $explicit=$true
        }
        if ($current -or $explicit -or $observed) {
            if ($current -and -not $explicit -and -not $observed -and $item.state -cne 'absent') {
                throw 'ERROR: newly observed pending FQDN; explicitly select publication fqdn or synchronize and review'
            }
            if ($observed -and -not $current -and -not $explicit -and $item.state -cne 'absent') {
                throw 'ERROR: observed pending FQDN is no longer present; synchronize and review'
            }
            [void]$changes.Add((New-FrpV24PendingWebBundleChange -Item $item -Catalog $catalog -Current $current))
            continue
        }
        Assert-FrpV24NoPendingWebPortMutation -Name $name -Catalog $catalog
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
    foreach ($row in @(Get-FrpV24PendingWebRecords -Catalog $catalog)) {
        $key=$row.name.ToLowerInvariant()
        if ($desired.ContainsKey($key)) { throw 'ERROR: conflicting pending FQDN and local port desired state' }
        if ($row.destination -and $row.service) {
            $desired[$key]=[pscustomobject]@{destination=$row.destination;service_object=$row.service;v24_remote_service=$true}
        }
    }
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
    $web=@($changes | Where-Object { $_.kind -eq 'pending-web' })
    if ($web.Count) {
        foreach ($change in @($changes | Where-Object { $_.kind -ne 'pending-web' -and $_.op -ne 'NO_CHANGE' })) {
            $version=Get-FrpV24MixedPortVersion -Name $change.name -Catalog $catalog
            $expected=Get-FrpV24ExpectedPublicationVersion -Name $change.name -Existing $change.before -Catalog $catalog
            if (-not (Test-FrpV24PendingWebVersionEqual -Left $version -Right $expected)) {
                throw 'ERROR: PUBLICATION_CONFLICT: port publication differs from local desired state'
            }
            if ($change.before -and (-not (Get-FrpV24MatchingPublication -Item $change.before -Catalog $catalog))) {
                throw 'ERROR: mixed Bundle requires a fully acknowledged port definition before review'
            }
            $change | Add-Member -NotePropertyName portReview -NotePropertyValue $version
            $priorSelector=if ($change.before) {Get-FrpV24PendingWebSelectorReview -Body @{destination=$change.before.destination;service=$change.before.service_object} -Catalog $catalog}
            if ($change.before) {
                $prior=ConvertFrom-FrpJson -Json $priorSelector
                $signed=@($catalog.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $change.name })[0]
                if ($prior.destination.target_host -cne $change.before.local_ip -or
                    [int]$prior.service.port -ne [int]$change.before.local_port -or
                    [string]$signed.public_hostname -cne [string]$change.before.public_hostname -or
                    [string]$signed.destination_client_id -cne [string]$prior.destination.destination_client_id) {
                    throw 'ERROR: prior port binding differs from reviewed selector'
                }
            }
            $change | Add-Member -NotePropertyName priorPortSelector -NotePropertyValue $priorSelector
            if ($change.op -ne 'DELETE') {
                $change | Add-Member -NotePropertyName portSelector -NotePropertyValue (Get-FrpV24PendingWebSelectorReview -Body $change.item -Catalog $catalog)
            }
        }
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
        if ($c.kind -eq 'pending-web' -and $c.op -ne 'DELETE' -and $c.item.state -ne 'absent') {
            Write-Host ('      {0} {1} -> {2}/{3} (published by hostname)' -f
                $c.item.publicScheme,$(if ($c.item.publicHostname) {$c.item.publicHostname} else {'auto'}),$c.item.destination,$c.item.service)
        }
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
    param($Change,[switch]$RequireServer,$ExpectedVersion=$null,[string]$ExpectedEpoch)
    $before = $Change.before
    $name = [string]$Change.name
    if ($null -eq $before) {
        $current = Get-FrpV24RemoteRecord -Name $name
        if ($null -ne $current -or ($RequireServer -and $ExpectedVersion.id)) {
            $deleteArgs=@{Name=$name;NoConfirm=$true;SkipRuntime=$true;Quiet=$true}
            if ($RequireServer) {
                $deleteArgs['RequireServer']=$true
                $deleteArgs['ExpectedVersion']=$ExpectedVersion
                $deleteArgs['ExpectedEpoch']=$ExpectedEpoch
                $deleteArgs['Recovery']=$true
            }
            Invoke-FrpV24UnsetRemoteService @deleteArgs | Out-Null
        }
        if ($RequireServer) {
            $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
            if ((Get-FrpV24MixedPortVersion -Name $name -Catalog $catalog).id) { throw 'ERROR: restored port absence not verified' }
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
    if ($RequireServer) {
        $args['RequireServer']=$true
        $args['ExpectedVersion']=$ExpectedVersion
        $args['ExpectedEpoch']=$ExpectedEpoch
        $args['ExpectedSelector']=$Change.priorPortSelector
        $args['Recovery']=$true
        if ($before.remote_port) {$args['ExactEndpointPort']=[int]$before.remote_port}
    } elseif ($before.remote_port) { $args['PreferredEndpointPort'] = [int]$before.remote_port }
    Invoke-FrpV24SetRemoteService @args | Out-Null
    if (-not $RequireServer -and $before.remote_port) {
        $restored = Get-FrpV24RemoteRecord -Name $name
        if ([int]$restored.remote_port -ne [int]$before.remote_port) {
            throw ('ERROR: Remote Service {0} is back, but not at its port {1}' -f $name, $before.remote_port)
        }
    }
    if ($RequireServer) {
        $local=Get-FrpV24RemoteRecord -Name $name
        $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
        $version=Get-FrpV24MixedPortVersion -Name $name -Catalog $catalog
        if (-not $local -or -not (Get-FrpV24MatchingPublication -Item $local -Catalog $catalog) -or
            $local.publication_id -cne $version.id -or
            [long]$local.publication_generation -ne $version.generation -or
            $local.destination -cne $before.destination -or $local.service_object -ine $before.service_object -or
            [bool]$local.enabled -ne [bool]$before.enabled -or [string]$local.public_hostname -cne [string]$before.public_hostname -or
            [int]$local.remote_port -ne [int]$before.remote_port -or
            [string]$local.local_ip -cne [string]$before.local_ip -or [int]$local.local_port -ne [int]$before.local_port) {
            throw 'ERROR: restored port definition not verified'
        }
    }
}

function Get-FrpV24MixedPortVersion {
    param([string]$Name,$Catalog)
    if ($Catalog.publicationVersionCAS -ne 1 -or -not (Test-FrpV24PositiveInteger $Catalog.portPublicationEpochCAS) -or
        $Catalog.portPublicationEpochCAS -ne 1 -or -not (Test-FrpV24PositiveInteger $Catalog.portPublicationSelectorCAS) -or
        $Catalog.portPublicationSelectorCAS -ne 1 -or -not (Test-FrpV24PendingWebCatalogMarker -Catalog $Catalog)) {
        throw 'ERROR: mixed Bundle requires current Server port and FQDN version authority'
    }
    $matches=@($Catalog.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $Name })
    if ($matches.Count -eq 0) { return @{id=$null;generation=$null} }
    if ($matches.Count -ne 1 -or -not $matches[0].publication_id -or
        -not (Test-FrpV24PositiveInteger $matches[0].generation)) { throw 'ERROR: invalid signed port publication authority' }
    return @{id=[string]$matches[0].publication_id;generation=[long]$matches[0].generation}
}

function Confirm-FrpV24MixedPortEffect {
    param($Change,[string]$Epoch)
    $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
    if ($catalog.pendingWebPublicationEpoch -cne $Epoch) { throw 'ERROR: Server epoch changed during mixed Bundle' }
    Assert-FrpV24NoPendingWebPortMutation -Name $Change.name -Catalog $catalog
    $version=Get-FrpV24MixedPortVersion -Name $Change.name -Catalog $catalog
    $local=Get-FrpV24RemoteRecord -Name $Change.name
    if ($Change.op -ne 'DELETE' -and $Change.portSelector -cne (Get-FrpV24PendingWebSelectorReview -Body $Change.item -Catalog $catalog)) {
        throw 'ERROR: PUBLICATION_CONFLICT: port selector changed after acknowledgment'
    }
    if ($Change.op -eq 'DELETE') {
        if ($version.id -or $local) { throw 'ERROR: port deletion not verified' }
    } elseif (-not $local -or -not (Get-FrpV24MatchingPublication -Item $local -Catalog $catalog) -or -not $version.id -or
        $local.publication_id -cne $version.id -or [long]$local.publication_generation -ne $version.generation) {
        throw 'ERROR: port acknowledgment not verified against signed catalog'
    }
    return $version
}

function Assert-FrpV24PendingWebBundleReview {
    param($Changes,[switch]$Final)
    $web=@($Changes | Where-Object { $_.kind -eq 'pending-web' })
    if (-not $web.Count) { return }
    $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
    if (-not (Test-FrpV24PendingWebCatalogMarker -Catalog $catalog)) { throw 'ERROR: pending FQDN protocol changed after review' }
    foreach ($c in $web) {
        $current=Get-FrpV24PendingWebRecord -Name $c.name -Catalog $catalog
        $version=if ($Final -and $c.review.appliedVersion) {$c.review.appliedVersion} else {$c.review.version}
        if ($catalog.pendingWebPublicationEpoch -cne $c.review.epoch -or
            -not (Test-FrpV24PendingWebVersionEqual -Left $version -Right (Get-FrpV24PendingWebVersion -Record $current)) -or
            @($catalog.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $c.name }).Count) {
            throw 'ERROR: PUBLICATION_CONFLICT: pending FQDN changed after Bundle review'
        }
        if (-not $Final -and (Test-FrpObjectHasProperty -Object $c.review -Name 'priorSelector')) {
            if (-not $current -or -not (Test-FrpV24PositiveInteger $catalog.pendingWebPriorSelectorCAS) -or
                $catalog.pendingWebPriorSelectorCAS -ne 1 -or
                $c.review.priorSelector -cne (Get-FrpV24PendingWebSelectorReview -Body $current -Catalog $catalog)) {
                throw 'ERROR: PUBLICATION_CONFLICT: prior FQDN selector changed after Bundle review'
            }
        }
        if ($c.item.state -cne 'absent' -and $c.review.selector) {
            $body=New-FrpV24PendingWebBody -Name $c.name -Fields $c.fields -Catalog $catalog -Current $current -Version $version -Epoch $c.review.epoch
            if ($Final -and -not (Test-FrpV24OriginFieldsEqual -Record $current -Body $body)) {
                throw 'ERROR: PUBLICATION_CONFLICT: FQDN origin changed before Bundle commit'
            }
            if ($c.review.selector -cne (Get-FrpV24PendingWebSelectorReview -Body $body -Catalog $catalog)) {
                throw 'ERROR: PUBLICATION_CONFLICT: FQDN selector changed after Bundle review'
            }
        }
    }
    if ($Final) { Save-FrpV24CatalogCache -Catalog $catalog }
}

function Restore-FrpV24PendingWebEffect {
    param($Effect)
    if (-not $Effect.acknowledged) {
        throw 'ERROR: RECOVERY_REQUIRED: pending FQDN write outcome unknown; no automatic compensation of an unowned version'
    }
    $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
    if (-not (Test-FrpV24PendingWebCatalogMarker -Catalog $catalog)) { throw 'ERROR: pending FQDN protocol unavailable for compensation' }
    $current=Get-FrpV24PendingWebRecord -Name $Effect.name -Catalog $catalog
    if ($catalog.pendingWebPublicationEpoch -cne $Effect.epoch -or
        -not (Test-FrpV24PendingWebVersionEqual -Left $Effect.after -Right (Get-FrpV24PendingWebVersion -Record $current)) -or
        @($catalog.ownedRemoteServices | Where-Object { $_ -and $_.name -ieq $Effect.name }).Count) {
        throw 'ERROR: PUBLICATION_CONFLICT: acknowledged pending FQDN version changed; do not overwrite another operator'
    }
    if ($Effect.unchanged) { Save-FrpV24CatalogCache -Catalog $catalog; return }
    $review=[pscustomobject]@{epoch=$Effect.epoch;version=$Effect.after}
    if ($Effect.before) {
        $fields=ConvertTo-FrpV24PendingWebRestoreFields -Record $Effect.before -Catalog $catalog
        $originNow=Get-FrpV24OriginFields -Record $current
        foreach ($key in $originNow.Keys) {
            if (-not $fields.ContainsKey($key)) {$fields[$key]=$null}
        }
        $selector=Get-FrpV24PendingWebSelectorReview -Body $Effect.before -Catalog $catalog
        if (-not $Effect.priorSelector -or $selector -cne $Effect.priorSelector) {
            throw 'ERROR: PUBLICATION_CONFLICT: prior FQDN selector changed; cannot restore previous binding'
        }
        $review | Add-Member -NotePropertyName selector -NotePropertyValue $selector
        Invoke-FrpV24PendingWebChange -Name $Effect.name -Fields $fields -Reviewed $review -Quiet | Out-Null
        $restored=Get-FrpV24PendingWebRecord -Name $Effect.name -Catalog (Read-FrpV24ReviewCatalog)
        $restoreBody=New-FrpV24PendingWebBody -Name $Effect.name -Fields $fields -Catalog $catalog -Current $restored -Version (Get-FrpV24PendingWebVersion $restored) -Epoch $Effect.epoch
        if (-not (Test-FrpV24PendingWebDesired -Record $restored -Body $restoreBody)) { throw 'ERROR: pending FQDN desired-state compensation not verified' }
    } elseif ($current) {
        Invoke-FrpV24PendingWebChange -Name $Effect.name -Cancel -NoConfirm -Reviewed $review -Quiet | Out-Null
    }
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
        return 1
    }
    $applied = New-Object System.Collections.ArrayList
    $webEffects = New-Object System.Collections.ArrayList
    $portTouched=$false
    $webChanges=@($changes | Where-Object { $_.kind -eq 'pending-web' })
    $mixed=($webChanges.Count -gt 0 -and @($mutating | Where-Object { $_.kind -ne 'pending-web' }).Count -gt 0)
    $epoch=if ($mixed) {[string]$webChanges[0].review.epoch} else {''}
    try {
        Assert-FrpV24PendingWebBundleReview -Changes $changes
        foreach ($c in @($mutating | Where-Object { $_.op -eq 'DELETE' }) + @($mutating | Where-Object { $_.op -ne 'DELETE' })) {
            if ($c.kind -eq 'pending-web') {
                $countBefore=$webEffects.Count
                try {
                    Invoke-FrpV24PendingWebChange -Name $c.name -Fields $c.fields -Cancel:($c.op -eq 'DELETE') -NoConfirm -Reviewed $c.review -Effects $webEffects -Quiet | Out-Null
                } finally {
                    # Journal only actual attempted remote writes, not preflight failures.
                    if ($webEffects.Count -gt $countBefore) {
                        [void]$applied.Add([pscustomobject]@{kind='pending-web-effect';effect=$webEffects[$countBefore]})
                    }
                }
                continue
            }
            # Legacy-only bundles retain the existing rollback path. Mixed
            # bundles cannot queue offline writes or guess a lost port receipt.
            $entry=$c
            if ($mixed) {
                $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
                if ($catalog.pendingWebPublicationEpoch -cne $epoch) { throw 'ERROR: Server epoch changed during mixed Bundle' }
                $version=Get-FrpV24MixedPortVersion -Name $c.name -Catalog $catalog
                $expected=Get-FrpV24ExpectedPublicationVersion -Name $c.name -Existing $c.before -Catalog $catalog
                if (-not (Test-FrpV24PendingWebVersionEqual -Left $version -Right $expected) -or
                    -not (Test-FrpV24PendingWebVersionEqual -Left $version -Right $c.portReview)) {
                    throw 'ERROR: PUBLICATION_CONFLICT: port publication changed after review'
                }
                $entry=[pscustomobject]@{kind='mixed-port-effect';change=$c;attempted=$false;verified=$false;after=$null}
            }
            [void]$applied.Add($entry)
            $portTouched=$true
            if ($c.op -eq 'DELETE') {
                $deleteArgs=@{Name=[string]$c.name;NoConfirm=$true;SkipRuntime=$true;Quiet=$true}
                if ($mixed) {
                    $deleteArgs['RequireServer']=$true
                    $deleteArgs['ExpectedVersion']=$c.portReview
                    $deleteArgs['ExpectedEpoch']=$epoch
                    $deleteArgs['Effect']=$entry
                }
                Invoke-FrpV24UnsetRemoteService @deleteArgs | Out-Null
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
                if ($mixed) {
                    $args['RequireServer']=$true
                    $args['ExpectedVersion']=$c.portReview
                    $args['ExpectedEpoch']=$epoch
                    $args['ExpectedSelector']=$c.portSelector
                    $args['Effect']=$entry
                    if ($c.before.remote_port) {$args['ExactEndpointPort']=[int]$c.before.remote_port}
                }
                Invoke-FrpV24SetRemoteService @args | Out-Null
            }
            if ($mixed) {
                if (-not $entry.verified -or -not (Test-FrpV24PendingWebVersionEqual -Left $entry.after -Right (Confirm-FrpV24MixedPortEffect -Change $c -Epoch $epoch))) {
                    throw 'ERROR: mixed port receipt differs from final signed catalog'
                }
            }
        }
        Assert-FrpV24PendingWebBundleReview -Changes $changes -Final
        if ($mixed) {
            foreach ($effect in @($applied | Where-Object {$_.kind -eq 'mixed-port-effect'})) {
                if (-not (Test-FrpV24PendingWebVersionEqual -Left $effect.after -Right (Confirm-FrpV24MixedPortEffect -Change $effect.change -Epoch $epoch))) {
                    throw 'ERROR: PUBLICATION_CONFLICT: mixed Bundle port changed before final activation'
                }
            }
        }
        if ($portTouched) { Update-FrpV24Runtime }
    } catch {
        $original = $_.Exception.Message
        $rollbackOk = $true
        $rollbackErrors=@()
        for ($i = $applied.Count - 1; $i -ge 0; $i--) {
            try {
                if ($applied[$i].kind -eq 'pending-web-effect') {
                    Restore-FrpV24PendingWebEffect -Effect $applied[$i].effect
                } elseif ($applied[$i].kind -eq 'mixed-port-effect') {
                    $effect=$applied[$i]
                    if (-not $effect.attempted) { continue }
                    if (-not $effect.verified) { throw 'ERROR: mixed Bundle port write outcome unverified; review before compensating' }
                    $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
                    if ($catalog.pendingWebPublicationEpoch -cne $epoch -or
                        -not (Test-FrpV24PendingWebVersionEqual -Left $effect.after -Right (Get-FrpV24MixedPortVersion -Name $effect.change.name -Catalog $catalog))) {
                        throw 'ERROR: PUBLICATION_CONFLICT: mixed Bundle port changed after acknowledgment'
                    }
                    Restore-FrpV24BundleChange -Change $effect.change -RequireServer -ExpectedVersion $effect.after -ExpectedEpoch $epoch
                } else { Restore-FrpV24BundleChange -Change $applied[$i] }
            } catch { $rollbackOk = $false; $rollbackErrors += $_.Exception.Message }
        }
        # Never activate an uncertain mixed desired state. Keep the existing
        # runtime and require reconciliation if any remote effect is unowned.
        if ($portTouched -and (-not $mixed -or ($rollbackOk -and @($applied | Where-Object {$_.kind -eq 'mixed-port-effect' -and $_.attempted}).Count))) {
            try { Update-FrpV24Runtime } catch { $rollbackOk = $false; $rollbackErrors += $_.Exception.Message }
        }
        if ($rollbackOk) {
            Write-Host 'ERROR: ConfigurationBundle apply failed.'
            Write-Host 'Previous configuration was restored.'
            Write-Host $original
        } else {
            Write-Host 'ERROR: ConfigurationBundle apply failed and automatic rollback was incomplete.'
            Write-Host 'RECOVERY_REQUIRED'
            Write-Host $original
            foreach ($detail in $rollbackErrors) { Write-Host $detail }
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
    Write-Host ('  Autostart  : {0}' -f $(if ($status.AutostartEnabled) { 'enabled' } else { 'disabled' }))
    return 0
}
function Test-FrpV24OfflineEligibleError {
    param([string]$Message)
    $m = ([string]$Message).ToLowerInvariant()
    # Transport unavailability is not authorization, TLS or integrity failure.
    if ($m -match 'certificate|trust relationship|secure channel|integrity|hmac|authentication|unauthorized|forbidden|publication_conflict|access is denied|\b40[13]\b') { return $false }
    return (
        $m -match 'request to the link server failed' -or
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
