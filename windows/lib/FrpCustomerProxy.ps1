# FrpCustomerProxy.ps1 — the customer HTTP CONNECT proxy between this Agent and its Server.
#
# The same setting, file format and rules as the Linux and macOS Agent
# (lib/drlink_agent_proxy.py). It belongs to this Agent only: no Windows, user or service
# proxy setting is read or changed, and a proxy that fails never becomes a direct connection.

function Get-FrpCustomerProxyPath { Join-Path (Get-FrpStateDir) 'agent-proxy.json' }

function ConvertTo-FrpCustomerProxy {
    <# Read one http://[USER:PASSWORD@]HOST:PORT value. No message repeats the value. #>
    param([AllowNull()][AllowEmptyString()][string]$Url)
    if ([string]::IsNullOrEmpty($Url) -or $Url -match '[\s\x00-\x1f]') {
        throw 'ERROR: Proxy URL must be a single http://HOST:PORT value.'
    }
    # [uri] would add a default port and rewrite the host, so the text itself is read.
    if ($Url -notmatch '^http://(?:(?<login>[^/?#]*)@)?(?<name>\[[^\]/?#@]*\]|[^\[\]/?#@:]*)(?::(?<port>[^/?#@:]*))?/?$') {
        throw 'ERROR: Only a plain http:// CONNECT proxy URL is supported.'
    }
    $login = [string]$Matches['login']
    $name = [string]$Matches['name']
    $portText = [string]$Matches['port']
    $port = 0
    if (-not $name -or $portText -notmatch '^[0-9]{1,5}$' -or -not [int]::TryParse($portText, [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
        throw 'ERROR: Proxy URL needs a host and a port from 1 to 65535.'
    }
    $address = $null
    $valid = if ($name.StartsWith('[')) {
        $name.Contains(':') -and [System.Net.IPAddress]::TryParse($name.Trim('[', ']'), [ref]$address)
    } else {
        $name.Length -le 253 -and $name -match '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
    }
    if (-not $valid) { throw 'ERROR: Proxy host is invalid.' }
    $user, $password = $login.Split([char[]]':', 2)
    return (New-FrpCustomerProxy -Name $name.ToLowerInvariant() -Port $port `
        -User ([uri]::UnescapeDataString([string]$user)) -Password ([uri]::UnescapeDataString([string]$password)))
}

function New-FrpCustomerProxy {
    param([string]$Name, [int]$Port, [string]$User, [string]$Password)
    $endpoint = 'http://{0}:{1}' -f $Name, $Port
    $authenticated = [bool]($User -or $Password)
    return [pscustomobject]@{
        Name = $Name; Port = $Port; User = $User; Password = $Password
        Endpoint = $endpoint; Authenticated = $authenticated
        Url = $(if ($authenticated) {
            'http://{0}:{1}@{2}:{3}' -f [uri]::EscapeDataString($User), [uri]::EscapeDataString($Password), $Name, $Port
        } else { $endpoint })
    }
}

function Read-FrpCustomerProxy {
    <#
    .SYNOPSIS
      The setting of this Agent, or the first hop that Zero-Touch hands over before the setting
      exists. $null means a direct connection; an unreadable setting never does.
    #>
    $path = Get-FrpCustomerProxyPath
    if (Test-Path -LiteralPath $path) {
        try {
            $stored = ConvertFrom-FrpJson -Json ([System.IO.File]::ReadAllText($path))
            if ([int]$stored.version -ne 1) { throw 'version' }
            return (ConvertTo-FrpCustomerProxy -Url ([string]$stored.url))
        } catch {
            throw 'ERROR: Customer proxy setting is unreadable. Run unset proxy, then set proxy again.'
        }
    }
    if ($env:DRLINK_CUSTOMER_PROXY) { return (ConvertTo-FrpCustomerProxy -Url $env:DRLINK_CUSTOMER_PROXY) }
    return $null
}

function Write-FrpCustomerProxy {
    <# One replacement; $null returns this Agent to direct connections. #>
    param([AllowNull()]$Proxy)
    $path = Get-FrpCustomerProxyPath
    if ($null -eq $Proxy) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
        return
    }
    Initialize-FrpDirectories
    $tmp = '{0}.{1}.tmp' -f $path, [guid]::NewGuid().ToString('N')
    try {
        # Restrict the empty file first: the password is never in a readable one.
        [System.IO.File]::WriteAllText($tmp, '')
        Restrict-FrpFileAcl -Path $tmp
        $text = Get-FrpCanonicalJson -Object ([ordered]@{ url = [string]$Proxy.Url; version = 1 })
        [System.IO.File]::WriteAllText($tmp, $text, (New-Object System.Text.UTF8Encoding($false)))
        Move-FrpFileIntoPlace -Source $tmp -Destination $path
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
}

function Set-FrpRequestCustomerProxy {
    <# Every HTTPS request of this Agent to its Server passes here. #>
    param([Parameter(Mandatory = $true)][System.Net.HttpWebRequest]$Request)
    $proxy = Read-FrpCustomerProxy
    if ($null -eq $proxy) {
        # .NET would otherwise use the proxy of whoever runs this, which the worker does not have.
        $Request.Proxy = New-Object System.Net.WebProxy
        return
    }
    # No bypass list and no "local address" exception: either would be a direct connection.
    $web = New-Object System.Net.WebProxy($proxy.Endpoint, $false)
    if ($proxy.Authenticated) { $web.Credentials = New-Object System.Net.NetworkCredential($proxy.User, $proxy.Password) }
    $Request.Proxy = $web
}

function Get-FrpCustomerProxyTomlLine {
    <# Always explicit when set: frpc would otherwise take http_proxy from whoever starts it. #>
    $proxy = Read-FrpCustomerProxy
    if ($null -eq $proxy) { return @() }
    return @('transport.proxyURL = "{0}"' -f (Escape-FrpTomlString $proxy.Url))
}

function Get-FrpProxyConnectStatus {
    <# Open and close one CONNECT tunnel; the status code the proxy answered. #>
    param([Parameter(Mandatory = $true)]$Proxy, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][int]$Port, [int]$TimeoutSec = 10)
    $target = '{0}:{1}' -f $(if ($Name.Contains(':') -and -not $Name.StartsWith('[')) { '[' + $Name + ']' } else { $Name }), $Port
    $lines = @(('CONNECT {0} HTTP/1.1' -f $target), ('Host: {0}' -f $target))
    if ($Proxy.Authenticated) {
        $login = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(('{0}:{1}' -f $Proxy.User, $Proxy.Password)))
        $lines += 'Proxy-Authorization: Basic ' + $login
    }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connecting = $client.BeginConnect($Proxy.Name.Trim('[', ']'), $Proxy.Port, $null, $null)
        if (-not $connecting.AsyncWaitHandle.WaitOne($TimeoutSec * 1000)) { throw 'timeout' }
        $client.EndConnect($connecting)
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutSec * 1000
        $bytes = [System.Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n") + "`r`n`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $answer = (New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::ASCII)).ReadLine()
    } finally {
        $client.Close()
    }
    if ([string]$answer -notmatch '^HTTP/1\.[01] ([0-9]{3})') { throw 'not an HTTP proxy' }
    return [int]$Matches[1]
}

function Test-FrpCustomerProxyRoute {
    <# Prove that the proxy carries both connections of this Agent before anything is changed. #>
    param([Parameter(Mandatory = $true)]$Proxy)
    $state = Read-FrpClientState
    $management = [Uri][string]$state.allocator_url
    foreach ($route in @(
        @{ Label = 'management HTTPS'; Name = $management.DnsSafeHost; Port = $management.Port },
        @{ Label = 'Link Control connection'; Name = [string]$state.frp_server; Port = [int]$state.frp_server_port }
    )) {
        try { $status = Get-FrpProxyConnectStatus -Proxy $Proxy -Name $route.Name -Port $route.Port }
        catch { throw ('ERROR: {0} is not reachable through the proxy.' -f $route.Label) }
        if ($status -eq 407) { throw 'ERROR: Proxy authentication failed (407).' }
        if ($status -lt 200 -or $status -ge 300) { throw ('ERROR: Proxy refused the {0} (HTTP {1}).' -f $route.Label, $status) }
        Write-Host ('Route check OK: {0}' -f $route.Label)
    }
}

function Get-FrpVerifiedServiceIds {
    $hostId = [string](Read-FrpClientState).host_id
    $map = ConvertTo-FrpV24RemoteMap
    return @($map.Keys | Where-Object { $map[$_].enabled -ne $false -and (Test-FrpV24RuntimeService -Item $map[$_] -HostId $hostId) })
}

function Update-FrpCustomerProxyRuntime {
    <# Let both frpc processes and the management API use the stored setting, and see them work. #>
    param([AllowEmptyCollection()][string[]]$Expected = @(), [int]$Seconds = 30)
    $null = Invoke-FrpAgentLifecycle -State 'connected'
    Update-FrpV24Runtime
    if ((Get-FrpClientRuntimeIntent) -ceq 'paused') { return }
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    while (@($Expected | Where-Object { @(Get-FrpVerifiedServiceIds) -notcontains $_ }).Count) {
        if ([DateTime]::UtcNow -ge $until) { throw 'ERROR: Remote Services did not come back with the new proxy setting.' }
        Start-Sleep -Milliseconds 500
    }
    $web = Read-FrpWebState
    if ($null -ne $web) { $null = Invoke-FrpWithWebLock { Update-FrpWebConnection -Digest ([string]$web.digest) } }
}

function Set-FrpCustomerProxy {
    <# Check, store, apply; anything that fails puts the previous setting back. #>
    param([AllowNull()]$Proxy)
    $path = Get-FrpCustomerProxyPath
    if ($null -ne $Proxy) { Test-FrpCustomerProxyRoute -Proxy $Proxy }
    $expected = @(Get-FrpVerifiedServiceIds)
    # The bytes as they are: a file that cannot be read must not turn into "no proxy".
    $before = $(if (Test-Path -LiteralPath $path) { ,[IO.File]::ReadAllBytes($path) } else { $null })
    try {
        Write-FrpCustomerProxy -Proxy $Proxy
        Update-FrpCustomerProxyRuntime -Expected $expected
    } catch {
        $reason = [string]$_.Exception.Message
        Write-Host 'ERROR: Agent did not become healthy with the new proxy setting; restoring the previous setting.'
        try {
            if ($null -eq $before) { Write-FrpCustomerProxy -Proxy $null }
            else { [IO.File]::WriteAllBytes($path, $before) }
            Update-FrpCustomerProxyRuntime -Expected $expected
            Write-Host 'Previous proxy setting restored.'
        } catch {
            Write-Host 'RECOVERY_REQUIRED: previous proxy setting restored on disk but the Agent did not restart cleanly.'
            throw (New-Object InvalidOperationException($reason, (New-Object TimeoutException('RECOVERY_REQUIRED'))))
        }
        throw $reason
    }
}

function Show-FrpCustomerProxy {
    $proxy = $(if (Test-Path -LiteralPath (Get-FrpCustomerProxyPath)) { Read-FrpCustomerProxy } else { $null })
    if ($null -eq $proxy) { Write-Host 'Customer proxy: not set (Direct)' }
    else { Write-Host ('Customer proxy: {0} ({1})' -f $proxy.Endpoint, $(if ($proxy.Authenticated) { 'authenticated' } else { 'no authentication' })) }
    Write-Host 'Scope: this Agent only'
}

function Invoke-FrpCustomerProxyCommand {
    <# show proxy | set proxy <http://host:port> | unset proxy #>
    param([Parameter(Mandatory = $true)][ValidateSet('show', 'set', 'unset')][string]$Action, [string]$Url)
    try {
        if ($Action -eq 'show') { Show-FrpCustomerProxy; return 0 }
        $proxy = $null
        if ($Action -eq 'set') {
            $proxy = ConvertTo-FrpCustomerProxy -Url $Url
            if ($proxy.Authenticated) { throw 'ERROR: Do not put credentials in the proxy URL. Enter them when prompted.' }
        }
        if (-not (Test-FrpIsEnrolled)) { throw 'ERROR: not enrolled; run install-client.ps1 -ZeroTouch first' }
        if ($Action -eq 'set' -and -not [Console]::IsInputRedirected) {
            $user = [string](Read-Host 'Proxy username (blank = no authentication)')
            if ($user) {
                $secret = Read-Host 'Proxy password' -AsSecureString
                $proxy = New-FrpCustomerProxy -Name $proxy.Name -Port $proxy.Port -User $user `
                    -Password (New-Object System.Net.NetworkCredential('', $secret)).Password
            }
        }
        if (-not (Enter-FrpClientLock)) { return 1 }
        try {
            if ($Action -eq 'unset' -and -not (Test-Path -LiteralPath (Get-FrpCustomerProxyPath)) -and
                -not (Select-String -LiteralPath (Get-FrpTomlPath) -Pattern '^transport\.proxyURL' -Quiet)) {
                Write-Host 'Customer proxy is already not set (Direct). No changes were applied.'
                return 0
            }
            Set-FrpCustomerProxy -Proxy $proxy
        } finally {
            Exit-FrpClientLock
        }
        Write-Host 'Customer proxy updated for this Agent only.'
        Show-FrpCustomerProxy
        return 0
    } catch {
        Write-Host (([string]$_.Exception.Message) -replace '[\r\n]+', ' ')
        if ($null -ne $_.Exception.InnerException -and $_.Exception.InnerException.Message -eq 'RECOVERY_REQUIRED') {
            Write-Host 'The Agent needs attention. Run: drlink system diagnostics'
        } else { Write-Host 'No changes were applied.' }
        return 1
    }
}
