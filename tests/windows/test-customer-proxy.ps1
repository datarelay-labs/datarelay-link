# test-customer-proxy.ps1 — the customer proxy setting of the Windows Agent
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

function Get-TestFailure { param([scriptblock]$Action) try { $null = & $Action; return '' } catch { return [string]$_.Exception.Message } }

# A CONNECT proxy: 200 for the login below, 403 for port 9, 407 otherwise.
$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$seen = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
$worker = [powershell]::Create()
$null = $worker.AddScript({
    param($Listener, $Seen, $Login)
    while ($true) {
        try { $client = $Listener.AcceptTcpClient() } catch { return }
        $stream = $client.GetStream()
        $reader = New-Object System.IO.StreamReader($stream)
        $text = ''
        while ($line = $reader.ReadLine()) { $text += $line + "`n" }
        $null = $Seen.Add($text)
        $code = if ($text -match ' [^ ]+:9 HTTP') { '403 Forbidden' } elseif ($text.Contains('Basic ' + $Login)) { '200 OK' } else { '407 Proxy Authentication Required' }
        $bytes = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $code`r`n`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $client.Close()
    }
}).AddArgument($listener).AddArgument($seen).AddArgument([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes('kim:p@ss:/"%')))
$running = $worker.BeginInvoke()

try {
    # -- the value ------------------------------------------------------------
    $plain = ConvertTo-FrpCustomerProxy -Url 'http://Proxy.Example:8080/'
    Assert-FrpEqual 'http://proxy.example:8080' $plain.Url 'normalized address'
    Assert-FrpTrue (-not $plain.Authenticated) 'no login'
    Assert-FrpEqual 'http://[2001:db8::1]:3128' (ConvertTo-FrpCustomerProxy -Url 'http://[2001:db8::1]:3128').Url 'IPv6 address'
    foreach ($bad in @('', 'proxy:8080', 'https://proxy:8080', 'http://proxy', 'http://proxy:0', 'http://proxy:65536', 'http://proxy:80a',
            'http://proxy:80/path', 'http://proxy:80?x', 'http://pro xy:80', "http://proxy:80`n", 'http://-bad:80', 'http://[nonsense]:80', 'http://user:word@')) {
        $message = Get-TestFailure { ConvertTo-FrpCustomerProxy -Url $bad }
        Assert-FrpTrue ($message -match '^ERROR: ') "refused: $bad"
        Assert-FrpTrue ($message -notmatch 'word') 'a message never repeats the login'
    }
    $secret = New-FrpCustomerProxy -Name '127.0.0.1' -Port $port -User 'kim' -Password 'p@ss:/"%'
    $again = ConvertTo-FrpCustomerProxy -Url $secret.Url
    Assert-FrpEqual 'p@ss:/"%' $again.Password 'a password with special characters survives'
    Assert-FrpTrue (-not $secret.Endpoint.Contains('kim')) 'the shown address has no login'

    # -- the setting ------------------------------------------------------------
    Remove-Item Env:DRLINK_CUSTOMER_PROXY -ErrorAction SilentlyContinue
    Assert-FrpTrue ($null -eq (Read-FrpCustomerProxy)) 'direct when nothing is set'
    Assert-FrpEqual 0 @(Get-FrpCustomerProxyTomlLine).Count 'no proxy line when direct'
    $request = [System.Net.HttpWebRequest]::Create('https://server.example/')
    # Not the proxy of whoever runs the command: the worker, which is SYSTEM, would not have it.
    $request.Proxy = New-Object System.Net.WebProxy('http://personal.example:3128')
    Set-FrpRequestCustomerProxy -Request $request
    Assert-FrpTrue ($request.Proxy.IsBypassed([Uri]'https://server.example/')) 'direct when nothing is set'
    $env:DRLINK_CUSTOMER_PROXY = 'http://first.example:8080'
    Assert-FrpEqual 'http://first.example:8080' (Read-FrpCustomerProxy).Url 'the Zero-Touch first hop before the setting exists'
    Write-FrpCustomerProxy -Proxy $secret
    Assert-FrpEqual $secret.Url (Read-FrpCustomerProxy).Url 'the stored setting wins'
    Remove-Item Env:DRLINK_CUSTOMER_PROXY
    $stored = [System.IO.File]::ReadAllText((Get-FrpCustomerProxyPath)) | ConvertFrom-Json
    Assert-FrpEqual 1 ([int]$stored.version) 'the same file format as Linux and macOS'
    if (Test-FrpIsWindowsHost) {
        $who = @((Get-Acl -LiteralPath (Get-FrpCustomerProxyPath)).Access | ForEach-Object { [string]$_.IdentityReference })
        Assert-FrpTrue (@($who | Where-Object { $_ -notmatch 'SYSTEM|Administrators' }).Count -eq 0) 'only SYSTEM and administrators read it'
    }
    Assert-FrpEqual ('transport.proxyURL = "{0}"' -f $secret.Url) (@(Get-FrpCustomerProxyTomlLine)[0]) 'frpc is told explicitly'
    $toml = New-FrpClientToml -ServerAddr '203.0.113.10' -ServerPort 443 -Token 't' -HostId 'h' -Services @([pscustomobject]@{ id = 'rdp'; name = 'RDP'; preset = 'rdp'; local_ip = '127.0.0.1'; local_port = 3389; remote_port = 60001; enabled = $true })
    $text = [System.IO.File]::ReadAllText($toml)
    Assert-FrpTrue ($text.IndexOf('transport.proxyURL') -gt 0 -and $text.IndexOf('transport.proxyURL') -lt $text.IndexOf('[[proxies]]')) 'before the first service'
    $web = New-FrpWebToml -Connection ([pscustomobject]@{ server_host = 's'; server_port = 443; tls_name = 'n'; services = @() }) -State @{ admin_port = 1; admin_password = 'x' }
    Assert-FrpTrue ($web.Contains('transport.proxyURL = "' + $secret.Url)) 'the web connection uses it too'
    $request = [System.Net.HttpWebRequest]::Create('https://server.example/')
    Set-FrpRequestCustomerProxy -Request $request
    Assert-FrpEqual ('http://127.0.0.1:{0}/' -f $port) ([string]$request.Proxy.GetProxy([Uri]'https://server.example/')) 'HTTPS goes through it'
    Assert-FrpEqual ('http://127.0.0.1:{0}/' -f $port) ([string]$request.Proxy.GetProxy([Uri]'https://shortname/')) 'a short name is no exception'
    $login = $request.Proxy.Credentials.GetCredential([Uri]$secret.Endpoint, 'Basic')
    Assert-FrpEqual 'kim' $login.UserName 'with its login'
    [System.IO.File]::WriteAllText((Get-FrpCustomerProxyPath), '{"version":2}')
    foreach ($use in @({ Get-FrpCustomerProxyTomlLine }, { Set-FrpRequestCustomerProxy -Request $request })) {
        Assert-FrpTrue ((Get-TestFailure $use) -match 'unreadable') 'an unreadable setting is not a direct connection'
    }
    Write-FrpCustomerProxy -Proxy $null
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpCustomerProxyPath))) 'removed'

    # -- the route check ----------------------------------------------------------
    Assert-FrpEqual 200 (Get-FrpProxyConnectStatus -Proxy $secret -Name 'server.example' -Port 443) 'accepted'
    Assert-FrpTrue ($seen[0].StartsWith('CONNECT server.example:443 HTTP/1.1')) 'by CONNECT'
    $anonymous = ConvertTo-FrpCustomerProxy -Url $secret.Endpoint
    Assert-FrpEqual 407 (Get-FrpProxyConnectStatus -Proxy $anonymous -Name 'server.example' -Port 443) 'login needed'
    function Read-FrpClientState { [pscustomobject]@{ allocator_url = 'https://server.example:6099'; frp_server = 'server.example'; frp_server_port = $script:FrpPort } }
    $script:FrpPort = 443
    Test-FrpCustomerProxyRoute -Proxy $secret
    Assert-FrpTrue ((Get-TestFailure { Test-FrpCustomerProxyRoute -Proxy $anonymous }) -match '407') 'the reason is named'
    $script:FrpPort = 9
    Assert-FrpTrue ((Get-TestFailure { Test-FrpCustomerProxyRoute -Proxy $secret }) -match 'refused the Link Control connection \(HTTP 403\)') 'and which connection it is'

    # -- a change that does not work --------------------------------------------------
    $script:FrpPort = 443
    $script:Applied = @()
    function Get-FrpVerifiedServiceIds { @('rdp') }
    function Update-FrpCustomerProxyRuntime {
        param([string[]]$Expected)
        $now = Read-FrpCustomerProxy
        $script:Applied += $(if ($null -eq $now) { 'direct' } else { $now.Url })
        if ($null -ne $now -and $now.Authenticated) { throw 'ERROR: not healthy' }
    }
    Write-FrpCustomerProxy -Proxy $plain
    Assert-FrpTrue ((Get-TestFailure { Set-FrpCustomerProxy -Proxy $secret }) -match 'not healthy') 'the change fails'
    Assert-FrpEqual $plain.Url (Read-FrpCustomerProxy).Url 'the previous setting is back'
    Assert-FrpEqual ('{0} {1}' -f $secret.Url, $plain.Url) ($script:Applied -join ' ') 'and applied again'
    Set-FrpCustomerProxy -Proxy $null
    Assert-FrpTrue ($null -eq (Read-FrpCustomerProxy)) 'unset returns to direct'

    Write-FrpTestPass 'test-customer-proxy'
} finally {
    $listener.Stop()
    $worker.Dispose()
    Remove-FrpWindowsTestRoot
}
