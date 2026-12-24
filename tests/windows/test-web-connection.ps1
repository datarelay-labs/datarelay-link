# The Agent's private web connection: following the Server, one file per renewal, pause and removal.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

try {
    Initialize-FrpDirectories
    $script:Calls = New-Object System.Collections.ArrayList
    $script:Up = $false
    $script:Digest = 'd1'
    $script:Services = @(@{name = 'aaaa-rs-web'; host = '127.0.0.1'; port = 8080; remote_port = 65001})
    $script:Identity = 'one'

    # The parts that touch Windows, the Server and frpc.
    function Test-FrpWebProcessRunning { return $script:Up }
    function Start-FrpWebProcess { $null = $script:Calls.Add('start'); $script:Up = $true }
    function Stop-FrpWebProcess { $null = $script:Calls.Add('stop'); $script:Up = $false }
    function Invoke-FrpWebAdmin {
        param($State, $Path)
        $null = $script:Calls.Add($Path)
        return '{"tcp":[{"name":"n2-aaaa-rs-web","status":"running"},{"name":"aaaa-rs-off","status":"start error"}]}'
    }
    function New-TestCertificate {
        param([int]$Days)
        $key = [System.Security.Cryptography.RSA]::Create(2048)
        try {
            $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=x', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays($Days))
            try { return "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData) + "`n-----END CERTIFICATE-----`n" }
            finally { $cert.Dispose() }
        } finally { $key.Dispose() }
    }
    $script:Certificate = New-TestCertificate 60
    function Request-FrpWebConnection {
        param([string]$Csr)
        $null = $script:Calls.Add($(if ($Csr) { 'csr' } else { 'ask' }))
        if (-not $script:Digest) { return [pscustomobject]@{ connection = $null; publishing = $true } }
        $answer = [ordered]@{ publishing = $true; connection = [pscustomobject]@{
            identity = $script:Identity; server_host = 'link.example.test'; server_port = 443; tls_name = 'lane.agent.invalid'
            ca_pem = "CA`n"; digest = $script:Digest; services = @($script:Services | ForEach-Object { [pscustomobject]$_ }) } }
        if ($Csr) { $answer['certificate'] = $script:Certificate }
        return [pscustomobject]$answer
    }
    function Follow { param($Digest = $script:Digest) $script:Calls.Clear(); return (Update-FrpWebConnection -Digest $Digest) }
    function Read-Web { param($Name) [System.IO.File]::ReadAllText((Get-FrpWebPath $Name)) }

    Assert-FrpEqual 'NONE' (Follow '') 'no names, nothing to do'
    Assert-FrpEqual 'UPDATED' (Follow) 'first connection'
    Assert-FrpEqual 'csr,start' ($script:Calls -join ',') 'first connection asks for a certificate and starts'
    $toml = Read-Web 'frpc.toml'
    foreach ($want in @('serverAddr = "link.example.test"', 'transport.tls.serverName = "lane.agent.invalid"', 'name = "aaaa-rs-web"',
                        'remotePort = 65001', 'webServer.addr = "127.0.0.1"', 'loginFailExit = false')) {
        Assert-FrpTrue ($toml.Contains($want)) ("frpc.toml has {0}" -f $want)
    }
    Assert-FrpTrue ((Read-Web 'client.pem') -match ('(?s)BEGIN CERTIFICATE.*BEGIN PRIVATE' + ' KEY')) 'certificate and key are one file'
    Assert-FrpEqual 'CURRENT' (Follow) 'nothing changed'
    Assert-FrpEqual '' ($script:Calls -join ',') 'nothing is asked or touched then'

    $script:Services += @{name = 'aaaa-rs-second'; host = '10.0.0.9'; port = 443; remote_port = 65002}
    $script:Digest = 'd2'
    Assert-FrpEqual 'UPDATED' (Follow) 'another service'
    Assert-FrpEqual 'ask,/api/reload' ($script:Calls -join ',') 'another service is a reload, not a restart'
    Assert-FrpEqual 2 ([regex]::Matches((Read-Web 'frpc.toml'), '\[\[proxies\]\]').Count) 'both services are carried'

    # A renewal replaces one file. frpc reads it when it next connects.
    $script:Certificate = New-TestCertificate 10
    [System.IO.File]::WriteAllText((Get-FrpWebPath 'client.pem'), $script:Certificate)
    $script:Certificate = New-TestCertificate 60
    $before = Read-Web 'client.pem'
    Assert-FrpEqual 'UPDATED' (Follow) 'renewal'
    Assert-FrpEqual 'csr' ($script:Calls -join ',') 'a renewal neither reloads nor restarts'
    Assert-FrpTrue ((Read-Web 'client.pem') -cne $before) 'the certificate is new'

    # An update that was cut off is finished by the next round.
    $state = Read-FrpWebState
    $state.digest = ''
    Write-FrpWebState -State $state
    Assert-FrpEqual 'UPDATED' (Follow) 'an interrupted update is done again'
    Assert-FrpEqual 'ask,/api/reload' ($script:Calls -join ',') 'and frpc is told again'

    $script:Identity = 'two'; $script:Digest = 'd3'
    Assert-FrpEqual 'UPDATED' (Follow) 'another Server identity'
    Assert-FrpEqual 'ask,csr,start' ($script:Calls -join ',') 'another identity is a new certificate and a restart'

    Assert-FrpTrue (Test-FrpWebServiceRunning -Name 'WEB') 'the running service is found by its name'
    Assert-FrpTrue (-not (Test-FrpWebServiceRunning -Name 'off')) 'a failed proxy is not running'
    Assert-FrpEqual 'rs-my-service.a' (Get-FrpWebProxySuffix -Name ' My Service.A ') 'runtime name as on the Server'

    # It stops and starts with the Agent, without the Server.
    Set-FrpClientRuntimeIntent -Intent paused
    $script:Calls.Clear(); Set-FrpWebConnectionPaused $true
    Assert-FrpEqual 'stop' ($script:Calls -join ',') 'pause stops it'
    Assert-FrpEqual 'PAUSED' (Follow) 'a heartbeat that was under way does not start it'
    Assert-FrpTrue (-not (Invoke-FrpWebSupervisionStep)) 'supervision leaves a paused Agent alone'
    Set-FrpClientRuntimeIntent -Intent active
    Assert-FrpTrue (Invoke-FrpWebSupervisionStep) 'supervision starts it again'
    Assert-FrpTrue $script:Up 'and it runs'
    $script:Calls.Clear(); Set-FrpWebConnectionPaused $false
    Assert-FrpEqual '' ($script:Calls -join ',') 'resume leaves a running one alone'

    # A background round and a command of the user do not hinder each other.
    $held = [System.IO.File]::Open((Get-FrpWebDir) + '.lock', 'OpenOrCreate', 'ReadWrite', 'None')
    Assert-FrpTrue (Enter-FrpClientLock) 'the user''s command starts while the web connection is being changed'
    Exit-FrpClientLock
    $refused = ''
    try { Invoke-FrpWithWebLock -Seconds 1 { 'done' } } catch { $refused = $_.Exception.Message }
    $held.Dispose()
    Assert-FrpTrue ($refused -match 'has not ended') 'two changes of the web connection do not run at once'
    Assert-FrpEqual 'done' (Invoke-FrpWithWebLock -Seconds 1 { 'done' }) 'the next one follows'

    Invoke-FrpWebHeartbeat -Heartbeat @{ state = 'connected' }
    Assert-FrpTrue (Test-Path -LiteralPath (Get-FrpWebDir)) 'an older Server says nothing about it; nothing is removed'
    Invoke-FrpWebHeartbeat -Heartbeat @{ web_connection = $null }
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpWebDir))) 'nothing is left when the last name is gone'
    Assert-FrpEqual 'NONE' (Follow '') 'and that is the end state'

    $xml = [xml](New-FrpAutostartTaskXml -Command 'frpc.exe' -Arguments '-c x' -UserId 'S-1-5-19' -RunLevel 'LeastPrivilege' -ExecutionTimeLimit 'PT0S')
    Assert-FrpEqual 'S-1-5-19' $xml.Task.Principals.Principal.UserId 'it runs as LOCAL SERVICE'
    Assert-FrpEqual 'LeastPrivilege' $xml.Task.Principals.Principal.RunLevel 'without raised privileges'
    $xml = [xml](New-FrpAutostartTaskXml -Command 'x')
    Assert-FrpEqual 'S-1-5-18' $xml.Task.Principals.Principal.UserId 'the other tasks are as before'
    Write-FrpTestPass 'test-web-connection'
} catch {
    Write-Host $_.Exception.Message
    Write-Host $_.ScriptStackTrace
    exit 1
} finally {
    Remove-FrpWindowsTestRoot
}
