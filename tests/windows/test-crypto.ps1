# test-crypto.ps1 — roundtrip + basic vectors
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $id = New-FrpEcdsaIdentity
    Assert-FrpTrue ($id.PublicPem -match 'BEGIN PUBLIC KEY') 'public pem'
    Assert-FrpTrue ($id.PrivatePem -like '*-*PRIVATE KEY*-*') 'private pem'

    $msg = Get-FrpSignedMessage -MachineId 'machine-deadbeef' -Body '{}' -Timestamp 1700000000 -Nonce ('ab' * 32)
    $sig = Protect-FrpSignMessage -PrivatePem $id.PrivatePem -Message $msg
    Assert-FrpTrue (Test-FrpSignature -PublicPem $id.PublicPem -Message $msg -SignatureBase64 $sig) 'sign/verify'

    $ct = Protect-FrpTokenPbkdf2 -Token 'tok-deadbeef' -Secret 'secret-deadbeef0123456789'
    $pt = Unprotect-FrpTokenPbkdf2 -Ciphertext $ct -Secret 'secret-deadbeef0123456789'
    Assert-FrpEqual 'tok-deadbeef' $pt 'token roundtrip'

    $mac = Get-FrpDerivedMacKey -Secret 'enroll-secret-deadbeef' -MachineId 'machine-deadbeef'
    Assert-FrpEqual 64 $mac.Length 'mac hex length'

    $cj = Get-FrpCanonicalJson -Object (@{ b = 1; a = 2 })
    Assert-FrpEqual '{"a":2,"b":1}' $cj 'canonical sort'

    # A signed Server response contains ISO timestamps. ConvertFrom-Json can
    # convert these strings into local DateTime values before HMAC validation.
    $wire = '{"empty":{},"items":["2026-10-25T03:04:05.123456Z"],"syncedAt":"2026-10-25T03:04:05+00:00"}'
    $parsed = ConvertFrom-FrpJson -Json $wire
    Assert-FrpEqual $wire (Get-FrpCanonicalJson $parsed) 'signed JSON preserves timestamp strings, arrays and empty objects'
    # Vector produced by Python's hmac/json implementation, not by the parser
    # under test. Exercise the actual management-response verification path.
    $vectorMac = 'c9b16acbd215a58719c17b6fa1a8b8b6c26c36534563e5c2abd240d71130c184'
    Assert-FrpEqual $vectorMac (Get-FrpHmacHex -Secret ('aa' * 32) -Message (Get-FrpCanonicalJson $parsed)) 'Python response MAC interoperability'
    Save-FrpIdentityKey -PrivatePem $id.PrivatePem | Out-Null
    Save-FrpIdentityPublic -PublicPem $id.PublicPem | Out-Null
    Save-FrpIdentityMac -MacKeyHex ('aa' * 32) | Out-Null
    Set-Content -LiteralPath (Get-FrpStatePath) -Value '{"machine_id":"fixture-agent","allocator_url":"https://example.test/enroll"}'
    Set-Content -LiteralPath (Get-FrpTomlPath) -Value '# isolated test fixture'
    $script:WireResponse = $wire.Substring(0, $wire.Length - 1) + ',"response_hmac":"' + $vectorMac + '"}'
    function Invoke-FrpHttpsJson { return $script:WireResponse }
    $verified = Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
    Assert-FrpEqual '2026-10-25T03:04:05+00:00' $verified.syncedAt 'signed Server timestamp accepted without conversion'
    $script:WireResponse = $script:WireResponse.Replace('03:04:05+00:00', '03:04:06+00:00')
    $rejected = $false
    try { Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog' | Out-Null }
    catch { $rejected = $_.Exception.Message -match 'integrity verification' }
    Assert-FrpTrue $rejected 'tampered Server response still rejected'

    $script:WireResponse = $wire.Substring(0, $wire.Length - 1) + ',"response_hmac":"' + $vectorMac + '"}'
    $lifecycle = Invoke-FrpAgentLifecycle -State connected
    Assert-FrpEqual '2026-10-25T03:04:05+00:00' $lifecycle.syncedAt 'lifecycle signed timestamps stay strings'
    $script:WireResponse = $script:WireResponse.Replace('03:04:05+00:00', '03:04:06+00:00')
    $rejected = $false
    try { Invoke-FrpAgentLifecycle -State connected | Out-Null }
    catch { $rejected = $_.Exception.Message -match 'HMAC verification' }
    Assert-FrpTrue $rejected 'tampered lifecycle response rejected'

    # Exercise the actual bounded certificate-only import path on modern CLR.
    if ($PSVersionTable.PSEdition -eq 'Core' -and [Environment]::Version.Major -ge 6) {
        $fixtureKey = [System.Security.Cryptography.RSA]::Create(2048)
        try {
            $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=relay-test', $fixtureKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddMinutes(5))
            try {
                $der = [Convert]::ToBase64String($cert.RawData)
                $pem = "-----BEGIN CERTIFICATE-----`n$der`n-----END CERTIFICATE-----`n"
                $method = [FrpCryptoNative].GetMethod('RelayCertificate', [Reflection.BindingFlags]'NonPublic,Static')
                $loaded = $method.Invoke($null, [object[]]@($pem))
                try {
                    Assert-FrpEqual $der ([Convert]::ToBase64String($loaded.RawData)) 'Relay certificate import preserves DER'
                    Assert-FrpTrue (-not $loaded.HasPrivateKey) 'Relay certificate import has no private key'
                } finally { $loaded.Dispose() }
                $rejected = $false
                try { $method.Invoke($null, [object[]]@('invalid PEM')) | Out-Null } catch { $rejected = $true }
                Assert-FrpTrue $rejected 'Relay certificate import rejects malformed PEM'
            } finally { $cert.Dispose() }
        } finally { $fixtureKey.Dispose() }
    }

    # Relay CSR uses the same P-256 key implementation on both Windows CLR variants.
    $relayKey=New-FrpEcdsaIdentity
    $csr=[FrpCryptoNative]::RelayCsr($relayKey.PrivatePem,('a'*32),('b'*32))
    Assert-FrpTrue ($csr -match 'BEGIN CERTIFICATE REQUEST') 'native Relay CSR PEM'
    $rejected=$false
    try { [FrpCryptoNative]::RelayCsr($relayKey.PrivatePem,'bad-owner',('b'*32)) | Out-Null }
    catch { $rejected=$true }
    Assert-FrpTrue $rejected 'Relay CSR rejects wrong scoped subject'
    Assert-FrpEqual 'web-relay.reserve' (Get-FrpV24MgmtOperation -Method POST -Path '/v1/web-relay/session') 'Relay reserve signed operation'
    foreach($action in @('material','status','revoke')) {
        Assert-FrpEqual ("web-relay."+$action) (Get-FrpV24MgmtOperation -Method POST -Path ("/v1/web-relay/"+$action)) 'Relay signed operation'
    }
    $script:WireResponse = '{"state":"NOT_ACTIVE"}'
    $rejected=$false
    try { Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/web-relay/session' -Body @{protocol_version=1} | Out-Null }
    catch { $rejected=$true }
    Assert-FrpTrue $rejected 'unsigned private Relay response rejected'

    # Job operations share the enrolled management signature contract and
    # must fail closed on unsigned, missing, or altered responses.
    Assert-FrpEqual 'ai-job.claim' (Get-FrpV24MgmtOperation -Method POST -Path '/v1/ai-jobs/claim') 'claim operation'
    Assert-FrpEqual 'ai-job.complete' (Get-FrpV24MgmtOperation -Method POST -Path '/v1/ai-jobs/complete') 'complete operation'
    $script:WireResponse = '{"jobs":[]}'
    $rejected = $false
    try { Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/ai-jobs/claim' -Body @{limit=1;wait_ms=25000} -TimeoutSec 35 | Out-Null }
    catch { $rejected = $_.Exception.Message -match 'missing signed AI job response HMAC' }
    Assert-FrpTrue $rejected 'unsigned AI claim rejected'
    $jobWire = '{"jobs":[]}'
    $jobMac = Get-FrpHmacHex -Secret ('aa' * 32) -Message $jobWire
    $script:WireResponse = $jobWire.Substring(0,$jobWire.Length-1) + ',"response_hmac":"' + $jobMac + '"}'
    $verified = Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/ai-jobs/claim' -Body @{limit=1;wait_ms=25000} -TimeoutSec 35
    Assert-FrpEqual 0 @($verified.jobs).Count 'verified empty claim accepted'
    $script:WireResponse = ''
    $rejected = $false
    try { Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/ai-jobs/complete' -Body @{id='test'} | Out-Null }
    catch { $rejected = $_.Exception.Message -match 'missing signed AI job response' }
    Assert-FrpTrue $rejected 'empty completion rejected'

    Assert-FrpEqual 'remote-service.set' (Get-FrpV24MgmtOperation -Method POST -Path '/v1/web-publications') 'FQDN reservation uses existing signed operation class'
    Assert-FrpEqual 'remote-service.delete' (Get-FrpV24MgmtOperation -Method DELETE -Path '/v1/web-publications/portal') 'FQDN cancellation uses existing signed operation class'
    $script:webResponseMode='valid'
    function Invoke-FrpHttpsJson {
        param($Method,$Url,$Body,$Headers,$TimeoutSec)
        $payload=@{pendingWebPublicationCAS=1;pendingWebPublicationEpoch='epoch-1';ownedPendingWebPublications=@()}
        if ($Method -eq 'POST') { $payload=@{id='svc-1';name='portal';generation=1;state='PENDING_INGRESS'} }
        if ($script:webResponseMode -ne 'missing-nonce') {
            $payload['request_nonce']=if ($script:webResponseMode -eq 'replay') {'old-nonce'} else {$Headers['X-Mgmt-Nonce']}
        }
        if ($script:webResponseMode -ne 'unsigned') {
            $payload['response_hmac']=Get-FrpHmacHex -Secret ('aa' * 32) -Message (Get-FrpCanonicalJson $payload)
        }
        return (Get-FrpCanonicalJson $payload)
    }
    $webCatalog=Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog'
    Assert-FrpEqual 'epoch-1' $webCatalog.pendingWebPublicationEpoch 'signed nonce-bound FQDN catalog'
    $webBody=@{protocol_version=1;expected_publication_version=@{id=$null;generation=$null};expected_server_epoch='epoch-1';name='portal'}
    $ack=Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/web-publications' -Body $webBody
    Assert-FrpEqual 'svc-1' $ack.id 'signed nonce-bound FQDN acknowledgment'
    foreach ($mode in @('replay','missing-nonce','unsigned')) {
        $script:webResponseMode=$mode
        foreach ($method in @('GET','POST')) {
            $rejected=$false
            try {
                if ($method -eq 'GET') { Invoke-FrpV24MgmtRequest -Method GET -Path '/v1/catalog' | Out-Null }
                else { Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/web-publications' -Body $webBody | Out-Null }
            } catch { $rejected=$_.Exception.Message -match 'nonce|HMAC' }
            Assert-FrpTrue $rejected ("FQDN {0} rejects {1} response" -f $method,$mode)
        }
    }

    Write-FrpTestPass 'test-crypto'
} finally {
    Remove-FrpWindowsTestRoot
}
