# FrpWeb.ps1 — this Agent's private web connection to its Server.
#
# Names published by hostname do not use the ordinary connection. They have an
# frpc of their own that reaches the Server's shared HTTPS port with a
# certificate only this Agent holds. The private key is made here and never
# leaves this host. The process runs as LOCAL SERVICE, not as SYSTEM.
# The same contract as lib/drlink_web_agent.py on Linux and macOS.

if ((Test-Path variable:script:FrpWebLoaded) -and $script:FrpWebLoaded) { return }
$script:FrpWebLoaded = $true
$script:FrpWebRenewBeforeDays = 20

function Get-FrpWebDir { Join-Path (Get-FrpWindowsRoot) 'web' }
function Get-FrpWebPath { param([Parameter(Mandatory = $true)][string]$Name) Join-Path (Get-FrpWebDir) $Name }

function Get-FrpWebTaskName {
    if ($env:FRP_WEB_TASK_NAME -and $env:FRP_WEB_TASK_NAME.Trim()) { return $env:FRP_WEB_TASK_NAME.Trim() }
    return 'DataRelayLinkWeb'
}

# -- the process -------------------------------------------------------------
function Grant-FrpWebAccount {
    <# LOCAL SERVICE reads its own directory and runs frpc.exe, and nothing else of the product. #>
    param([Parameter(Mandatory = $true)][string]$Path,
          [System.Security.AccessControl.FileSystemRights]$Rights = 'ReadAndExecute')
    if (-not (Test-FrpIsWindowsHost)) { return }
    $account = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-19')
    $inherit = if (Test-Path -LiteralPath $Path -PathType Container) { 'ContainerInherit,ObjectInherit' } else { 'None' }
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($account, $Rights, $inherit, 'None', 'Allow')))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Initialize-FrpWebDirectory {
    $dir = New-FrpProtectedDirectory -Path (Get-FrpWebDir)
    Grant-FrpWebAccount -Path $dir
    $log = Get-FrpWebPath 'log'
    if (-not (Test-Path -LiteralPath $log)) { $null = New-Item -ItemType Directory -Path $log }
    Grant-FrpWebAccount -Path $log -Rights Modify
}

function Get-FrpWebProcess {
    if (-not (Test-FrpIsWindowsHost)) { return @() }
    $config = Get-FrpWebPath 'frpc.toml'
    return @(Get-CimInstance -ClassName Win32_Process -Filter "Name='frpc.exe'" -ErrorAction Stop |
        Where-Object { $_.CommandLine -and $_.CommandLine.IndexOf($config, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
}

function Test-FrpWebProcessRunning { return (@(Get-FrpWebProcess).Count -gt 0) }

function Stop-FrpWebProcess {
    if (-not (Test-FrpIsWindowsHost)) { return }
    $task = Get-FrpWebTaskName
    if (Test-FrpAutostartTaskExists -TaskName $task) {
        $null = Invoke-FrpSchtasks -ArgString ('/End /TN "{0}"' -f $task)
        $result = Invoke-FrpSchtasks -ArgString ('/Delete /F /TN "{0}"' -f $task)
        if ($result.ExitCode -ne 0) { throw 'ERROR: failed to remove the web connection task' }
    }
    for ($i = 0; $i -lt 20; $i++) {
        $left = @(Get-FrpWebProcess)
        if ($left.Count -eq 0) { return }
        if ($i -ge 4) { $left | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
        Start-Sleep -Milliseconds 250
    }
    throw 'ERROR: the web connection could not be stopped'
}

function Start-FrpWebProcess {
    if (-not (Test-FrpIsWindowsHost)) { throw 'ERROR: the web connection needs Windows' }
    Assert-FrpEngineRecoveryReady
    Stop-FrpWebProcess
    Grant-FrpWebAccount -Path (Get-FrpFrpcPath)
    $task = Get-FrpWebTaskName
    $xml = New-FrpAutostartTaskXml -Command (Get-FrpFrpcPath) -Arguments ('-c "{0}"' -f (Get-FrpWebPath 'frpc.toml')) `
        -DelaySeconds 5 -ExecutionTimeLimit 'PT0S' -UserId 'S-1-5-19' -RunLevel 'LeastPrivilege' -RestartCount 255 `
        -Description 'Data Relay Link connection for names published by hostname (product-owned).'
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('drlink-web-' + [guid]::NewGuid().ToString('N') + '.xml')
    try {
        Set-Content -LiteralPath $tmp -Value $xml -Encoding Unicode
        $result = Invoke-FrpSchtasks -ArgString ('/Create /F /TN "{0}" /XML "{1}"' -f $task, $tmp)
        if ($result.ExitCode -ne 0) { throw ('ERROR: failed to register the web connection task: {0}' -f $result.Detail) }
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
    $result = Invoke-FrpSchtasks -ArgString ('/Run /TN "{0}"' -f $task)
    if ($result.ExitCode -ne 0) { throw ('ERROR: failed to start the web connection task: {0}' -f $result.Detail) }
    for ($i = 0; $i -lt 40; $i++) {
        if (Test-FrpWebProcessRunning) { return }
        Start-Sleep -Milliseconds 250
    }
    throw ('ERROR: the web connection did not start; check {0}' -f (Get-FrpWebPath 'log'))
}

# -- files -------------------------------------------------------------------
function Write-FrpWebFile {
    <# One replacement: a reader sees the old content or the new. True when it changed. #>
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Text)
    $path = Get-FrpWebPath $Name
    $known = Test-Path -LiteralPath $path
    if ($known -and [System.IO.File]::ReadAllText($path) -ceq $Text) { return $false }
    $tmp = '{0}.{1}.tmp' -f $path, [guid]::NewGuid().ToString('N')
    try {
        [System.IO.File]::WriteAllText($tmp, $Text, (New-Object System.Text.UTF8Encoding($false)))
        if ($known) { [System.IO.File]::Replace($tmp, $path, [System.Management.Automation.Language.NullString]::Value) }
        else { [System.IO.File]::Move($tmp, $path) }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
    return $true
}

function Read-FrpWebState {
    $path = Get-FrpWebPath 'state.json'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    return (ConvertFrom-FrpJson -Json ([System.IO.File]::ReadAllText($path)))
}

function Write-FrpWebState {
    param([Parameter(Mandatory = $true)]$State)
    $null = Write-FrpWebFile -Name 'state.json' -Text (Get-FrpCanonicalJson -Object $State)
}

function Get-FrpWebCertificateDaysLeft {
    $path = Get-FrpWebPath 'client.pem'
    if (-not (Test-Path -LiteralPath $path)) { return -1 }
    if ([System.IO.File]::ReadAllText($path) -notmatch '-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----') { return -1 }
    $raw = [Convert]::FromBase64String(($Matches[1] -replace '\s', ''))
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(, $raw)
    try { return ($cert.NotAfter.ToUniversalTime() - [DateTime]::UtcNow).TotalDays } finally { $cert.Dispose() }
}

function New-FrpWebKey {
    $key = New-FrpEcdsaIdentity
    return @{ Key = $key.PrivatePem; Csr = [FrpCryptoNative]::AgentCsr($key.PrivatePem) }
}

function New-FrpWebToml {
    param([Parameter(Mandatory = $true)]$Connection, [Parameter(Mandatory = $true)]$State)
    $lines = @(
        '# Generated. This Agent''s private web connection.'
        ('serverAddr = "{0}"' -f (Escape-FrpTomlString $Connection.server_host))
        ('serverPort = {0}' -f [int]$Connection.server_port)
        'loginFailExit = false'
        ('log.to = "{0}"' -f (Escape-FrpTomlString (Join-Path (Get-FrpWebPath 'log') 'frpc.log')))
        'log.level = "warn"'
        ('log.maxDays = {0}' -f (Get-FrpLogMaxDays))
        'log.disablePrintColor = true'
        'transport.tls.enable = true'
        ('transport.tls.serverName = "{0}"' -f (Escape-FrpTomlString $Connection.tls_name))
        ('transport.tls.certFile = "{0}"' -f (Escape-FrpTomlString (Get-FrpWebPath 'client.pem')))
        ('transport.tls.keyFile = "{0}"' -f (Escape-FrpTomlString (Get-FrpWebPath 'client.pem')))
        ('transport.tls.trustedCaFile = "{0}"' -f (Escape-FrpTomlString (Get-FrpWebPath 'ca.pem')))
        Get-FrpCustomerProxyTomlLine
        'webServer.addr = "127.0.0.1"'
        ('webServer.port = {0}' -f [int]$State.admin_port)
        'webServer.user = "drlink"'
        ('webServer.password = "{0}"' -f $State.admin_password)
    )
    foreach ($service in @($Connection.services)) {
        $lines += @('', '[[proxies]]', ('name = "{0}"' -f (Escape-FrpTomlString $service.name)), 'type = "tcp"',
            ('localIP = "{0}"' -f (Escape-FrpTomlString $service.host)), ('localPort = {0}' -f [int]$service.port),
            ('remotePort = {0}' -f [int]$service.remote_port))
    }
    return (($lines -join "`n") + "`n")
}

# -- talking to the Server and to frpc ---------------------------------------
function Request-FrpWebConnection {
    param([string]$Csr)
    $body = @{}
    if ($Csr) { $body['csr'] = $Csr }
    return (Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/web-connection' -Body $body -TimeoutSec 60)
}

function Invoke-FrpWebAdmin {
    param([Parameter(Mandatory = $true)]$State, [Parameter(Mandatory = $true)][string]$Path)
    $request = [System.Net.HttpWebRequest]::Create(('http://127.0.0.1:{0}{1}' -f [int]$State.admin_port, $Path))
    $request.Proxy = $null
    $request.Timeout = 10000
    $request.KeepAlive = $false
    $request.Headers['Authorization'] = 'Basic ' + [Convert]::ToBase64String(
        [System.Text.Encoding]::ASCII.GetBytes('drlink:' + $State.admin_password))
    $reply = $request.GetResponse()
    try {
        $reader = New-Object System.IO.StreamReader($reply.GetResponseStream(), [System.Text.Encoding]::UTF8)
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $reply.Close() }
}

function Get-FrpWebRunningNames {
    <# Published runtime names whose tunnel is up now. #>
    $state = Read-FrpWebState
    if ($null -eq $state) { return @() }
    try { $status = ConvertFrom-FrpJson -Json (Invoke-FrpWebAdmin -State $state -Path '/api/status') } catch { return @() }
    if (-not (Test-FrpObjectHasProperty -Object $status -Name 'tcp')) { return @() }
    return @($status.tcp | Where-Object { $_ -and $_.status -ceq 'running' } | ForEach-Object { [string]$_.name })
}

function Test-FrpWebServiceRunning {
    param([Parameter(Mandatory = $true)][string]$Name, $Running)
    if (-not $PSBoundParameters.ContainsKey('Running')) { $Running = Get-FrpWebRunningNames }
    $suffix = Get-FrpWebProxySuffix -Name $Name
    return (@($Running | Where-Object { $_ -and $_.EndsWith($suffix, [StringComparison]::Ordinal) }).Count -gt 0)
}

function Get-FrpWebProxySuffix {
    <# The end of the runtime name the Server gives a service; the same as remote_service_proxy_id. #>
    param([Parameter(Mandatory = $true)][string]$Name)
    $raw = ($Name.Trim().ToLowerInvariant() -replace '[^a-z0-9._-]+', '-').Trim([char[]]'-._')
    if (-not $raw) { $raw = 'svc' }
    $id = 'rs-' + $raw
    return $id.Substring(0, [Math]::Min(32, $id.Length))
}

# -- following the Server ----------------------------------------------------
function Invoke-FrpWithWebLock {
    <#
      One change of the web connection at a time. It has a lock of its own, so that the background
      worker never makes a command of the user fail, and whoever comes second waits.
    #>
    param([Parameter(Mandatory = $true)][scriptblock]$Action, [int]$Seconds = 60)
    $path = (Get-FrpWebDir) + '.lock'
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    $stream = $null
    while ($null -eq $stream) {
        try {
            $stream = [System.IO.File]::Open($path, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        } catch [System.IO.IOException] {
            if ([DateTime]::UtcNow -ge $until) { throw 'ERROR: another change of the web connection has not ended' }
            Start-Sleep -Milliseconds 200
        }
    }
    try { return (& $Action) } finally { $stream.Dispose() }
}

function Remove-FrpWebConnection {
    if (-not (Test-Path -LiteralPath (Get-FrpWebDir))) { return $false }
    Stop-FrpWebProcess
    Remove-Item -LiteralPath (Get-FrpWebDir) -Recurse -Force -ErrorAction Stop
    return $true
}

function Update-FrpWebConnection {
    <#
    .SYNOPSIS
      Follow the Server. Digest is what it last reported; empty means no web names.
      The caller holds the web lock.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Digest)
    if (-not $Digest) {
        if (Remove-FrpWebConnection) { return 'REMOVED' }
        return 'NONE'
    }
    if ((Get-FrpClientRuntimeIntent) -ceq 'paused') { return 'PAUSED' }
    $state = Read-FrpWebState
    $renew = (Get-FrpWebCertificateDaysLeft) -lt $script:FrpWebRenewBeforeDays
    $running = Test-FrpWebProcessRunning
    # How frpc reaches the Server is read when it starts, so another proxy means another start.
    $proxy = Read-FrpCustomerProxy
    $route = $(if ($null -ne $proxy) { [string]$proxy.Url } else { '' })
    $known = $(if ($state -and (Test-FrpObjectHasProperty -Object $state -Name 'route')) { [string]$state.route } else { '' })
    if ($state -and $state.digest -ceq $Digest -and $known -ceq $route -and -not $renew -and $running) { return 'CURRENT' }
    Initialize-FrpWebDirectory
    $new = $null
    if ($renew) { $new = New-FrpWebKey }
    $answer = Request-FrpWebConnection -Csr $(if ($new) { $new.Csr } else { '' })
    $connection = $answer.connection
    if ($null -eq $connection) { $null = Remove-FrpWebConnection; return 'REMOVED' }
    $another = (-not $state) -or $state.identity -cne $connection.identity
    if ($another -and $null -eq $new) {
        $new = New-FrpWebKey
        $answer = Request-FrpWebConnection -Csr $new.Csr
        $connection = $answer.connection
        if ($null -eq $connection) { $null = Remove-FrpWebConnection; return 'REMOVED' }
    }
    if ($new) {
        if (-not (Test-FrpObjectHasProperty -Object $answer -Name 'certificate') -or -not $answer.certificate) {
            throw 'ERROR: the Server returned no certificate for the web connection'
        }
        # One file, one replacement: never a certificate beside another's key.
        $null = Write-FrpWebFile -Name 'client.pem' -Text (([string]$answer.certificate).TrimEnd() + "`n" + $new.Key)
        $new = $null
    }
    $null = Write-FrpWebFile -Name 'ca.pem' -Text ([string]$connection.ca_pem)
    $restart = $another -or -not $running -or $known -cne $route
    foreach ($key in @('server_host', 'server_port', 'tls_name')) {
        if ($state -and [string]$state.$key -cne [string]$connection.$key) { $restart = $true }
    }
    $next = @{
        admin_port = $(if ($state -and -not $restart) { [int]$state.admin_port } else { Get-FrpWebFreePort })
        admin_password = $(if ($state) { [string]$state.admin_password } else { (New-FrpNonce).Substring(0, 48) })
        identity = [string]$connection.identity; server_host = [string]$connection.server_host
        server_port = [int]$connection.server_port; tls_name = [string]$connection.tls_name; route = $route; digest = ''
    }
    # An empty digest marks an update that frpc may not have been told of.
    $unfinished = $state -and -not $state.digest
    # Before frpc hears of anything, also before a start: a stop in between leaves a record that
    # names the port in the file, and the next turn does the rest again.
    Write-FrpWebState -State $next
    $reload = (Write-FrpWebFile -Name 'frpc.toml' -Text (New-FrpWebToml -Connection $connection -State $next)) -or $unfinished
    if ($restart) { Start-FrpWebProcess }
    elseif ($reload) {
        try { $null = Invoke-FrpWebAdmin -State $next -Path '/api/reload' }
        catch {
            # It runs, but not with the port and password of the record: only a new start helps.
            $next.admin_port = Get-FrpWebFreePort
            Write-FrpWebState -State $next
            $null = Write-FrpWebFile -Name 'frpc.toml' -Text (New-FrpWebToml -Connection $connection -State $next)
            Start-FrpWebProcess
        }
    }
    $next.digest = [string]$connection.digest
    Write-FrpWebState -State $next
    return 'UPDATED'
}

function Get-FrpWebFreePort {
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $probe.Start()
    try { return ([System.Net.IPEndPoint]$probe.LocalEndpoint).Port } finally { $probe.Stop() }
}

function Set-FrpWebConnectionPaused {
    <# Stop with the Agent, or start again with what is stored; the Server need not answer for that. #>
    param([Parameter(Mandatory = $true)][bool]$Paused)
    if ($null -eq (Read-FrpWebState)) { return }
    $null = Invoke-FrpWithWebLock {
        if ($Paused) { Stop-FrpWebProcess }
        elseif (-not (Test-FrpWebProcessRunning)) { Start-FrpWebProcess }
    }
}

function Invoke-FrpWebHeartbeat {
    <# The trouble of the web connection is only its own; it never fails the Agent's round. #>
    param($Heartbeat)
    if ($Heartbeat -isnot [System.Collections.IDictionary] -or -not $Heartbeat.Contains('web_connection')) { return }
    try {
        $null = Invoke-FrpWithWebLock { Update-FrpWebConnection -Digest ([string]$Heartbeat['web_connection']) }
    } catch {
        Write-FrpSupervisionEvent ('web connection is not up to date: ' + (([string]$_.Exception.Message) -replace '[\r\n]+', ' '))
    }
}

function Invoke-FrpWebSupervisionStep {
    <# Start it again when it stopped by itself. #>
    try {
        if ($null -eq (Read-FrpWebState) -or (Get-FrpClientRuntimeIntent) -ceq 'paused' -or (Test-FrpWebProcessRunning)) { return $false }
        $done = Invoke-FrpWithWebLock {
            if ($null -eq (Read-FrpWebState) -or (Get-FrpClientRuntimeIntent) -ceq 'paused' -or (Test-FrpWebProcessRunning)) { return 'IDLE' }
            Start-FrpWebProcess
            return 'STARTED'
        }
        if ($done -ceq 'STARTED') { Write-FrpSupervisionEvent 'web connection stopped unexpectedly; restarted' }
        return ($done -ceq 'STARTED')
    } catch {
        Write-FrpSupervisionEvent ('web connection restart failed: ' + (([string]$_.Exception.Message) -replace '[\r\n]+', ' '))
        return $false
    }
}

function Publish-FrpWebNow {
    <#
    .SYNOPSIS
      After a change made on this Agent: follow the Server at once, and wait until the named
      service is up. There is nothing to wait for while the Server does not publish hostnames.
    #>
    param([string]$Name, [int]$Seconds = 20)
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    try {
        while ($true) {
            $answer = Request-FrpWebConnection
            $digest = if ($null -ne $answer.connection) { [string]$answer.connection.digest } else { '' }
            $null = Invoke-FrpWithWebLock { Update-FrpWebConnection -Digest $digest }
            if (-not $Name) { return }
            # A name that replaces another has a runtime name of its own beside the old one.
            $suffix = Get-FrpWebProxySuffix -Name $Name
            $wanted = @(if ($digest) { $answer.connection.services | Where-Object { $_ -and ([string]$_.name).EndsWith($suffix, [StringComparison]::Ordinal) } })
            $coming = @($answer.preparing | Where-Object { $_ -and ([string]$_).EndsWith($suffix, [StringComparison]::Ordinal) })
            $up = Get-FrpWebRunningNames
            if ($wanted.Count -and -not $coming.Count -and @($wanted | Where-Object { $up -cnotcontains $_.name }).Count -eq 0) { return }
            if (-not $answer.publishing -or [DateTime]::UtcNow -ge $until) { return }
            Start-Sleep -Seconds 1
        }
    } catch {
        Write-Host ('Attention: the change is stored; its connection follows within a minute: {0}' -f $_.Exception.Message)
    }
}
