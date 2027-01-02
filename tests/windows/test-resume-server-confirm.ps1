# test-resume-server-confirm.ps1 - an unfinished setup goes on only while the Server still has the Host.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
. (Join-Path $PSScriptRoot 'helpers/entry-request.ps1')

$script:Roots = @()
$enrollSecret = ('ab' * 32)

function New-FrpUnfinishedInstall {
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ('frp-win-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $env:FRP_WINDOWS_ROOT = $root
    $script:Roots += $root
    Initialize-FrpDirectories
    $ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve]::CreateFromFriendlyName('nistP256'))
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=resume-test-ca', $ecdsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $der = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30)).Export(
        [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    [System.IO.File]::WriteAllBytes((Get-FrpAllocatorCaPath), $der)
    $script:CaSha = Get-FrpSha256Hex -Bytes $der
    $script:Catalog = 'known'
    $script:CatalogCalls = 0
    $script:CatalogProxy = ''
    $script:RedeemCalls = 0
    $script:EnrollCalls = 0
    $script:EnrollAnswers = @()
}

function Save-FrpEnrolledIncomplete {
    param([hashtable]$Services)
    $id = New-FrpEcdsaIdentity
    Save-FrpIdentityKey -PrivatePem $id.PrivatePem | Out-Null
    Save-FrpIdentityPublic -PublicPem $id.PublicPem | Out-Null
    Save-FrpIdentityMac -MacKeyHex ('cd' * 32) | Out-Null
    Save-FrpClientState -AllocatorUrl 'https://example.test/enroll' -FrpServer 'old.example.test' -FrpServerPort 7000 `
        -Hostname 'win' -MachineId (Get-FrpOrCreateClientId) -HostId 'abcd' -Services $Services -Transport 'tcp' `
        -InstallStatus 'enrolled_incomplete' | Out-Null
    New-FrpClientToml -ServerAddr 'old.example.test' -ServerPort 7000 -Token 'tok' -HostId 'abcd' -Services $Services -Transport 'tcp' | Out-Null
}

function Invoke-FrpTestZeroTouch {
    param([string]$Url = 'https://example.test/enroll', [string]$CaSha256 = $script:CaSha, [switch]$NoCommand)
    $locator = $(if ($NoCommand) { '' } else { 'B4yL8nQ3' })
    $lines = @(& {
        try { Invoke-FrpZeroTouch -AllocatorUrl $(if ($NoCommand) { '' } else { $Url }) -CaSha256 $(if ($NoCommand) { '' } else { $CaSha256 }) `
                -BootstrapLocator $locator -SkipStart -SkipDownload } catch { "THROWN: $($_.Exception.Message)" }
    } 6>&1)
    return @{ Code = $lines[-1]; Text = ($lines -join "`n") }
}

function Assert-FrpHas { param([string]$Text, [string]$Part, [string]$Message) Assert-FrpTrue ($Text.Contains($Part)) "$Message`n$Text" }

try {
    # The token cipher has its own tests, and takes seconds here.
    function Unprotect-FrpTokenPbkdf2 { param([string]$Ciphertext, [string]$Secret) return $Ciphertext }
    # The Server's own answers (lib/drlink_mgmt_sync.py) and nothing else; there is no network.
    function Invoke-FrpHttpsJson {
        param([string]$Method, [string]$Url, [string]$Body, [hashtable]$Headers, [string]$CaPath, [int]$TimeoutSec = 30)
        if ($Url -like '*/v1/catalog') {
            $script:CatalogCalls++
            $proxy = Read-FrpCustomerProxy
            $script:CatalogProxy = $(if ($proxy) { $proxy | ConvertTo-Json -Compress } else { '' })
            Assert-FrpTrue (-not [string]::IsNullOrEmpty([string]$Headers['X-Mgmt-Signature'])) 'the question is signed with the management identity'
            switch ($script:Catalog) {
                'known' { return '{"remoteServices":[]}' }
                'removed' { return '{"error":"management identity not enrolled","error_class":"AUTH_FAILED"}' }
                'revoked' { return '{"error":"management identity revoked","error_class":"REVOKED"}' }
                'clock' { return '{"error":"management request timestamp is outside the allowed window; the clock differs","error_class":"AUTH_FAILED"}' }
                default { throw 'ERROR: simulated Server unreachable (test)' }
            }
        }
        if ($Url -like '*/bootstrap/entry/request') { return (Get-FrpTestEntryRequestResponse -Body $Body) }
        if ($Url -like '*/bootstrap/entry/redeem') {
            $script:RedeemCalls++
            return (Get-FrpCanonicalJson -Object ([ordered]@{ enrollment_code = "0123456789abcdef.$enrollSecret"; services = @(
                [ordered]@{ id = 'rdp'; name = 'RDP'; protocol = 'tcp'; local_ip = '127.0.0.1'; local_port = 3389; preset = 'custom' }) }))
        }
        if ($Url -like '*/enroll') {
            $script:EnrollCalls++
            if ($script:EnrollAnswers.Count -ge $script:EnrollCalls -and $script:EnrollAnswers[$script:EnrollCalls - 1]) {
                return $script:EnrollAnswers[$script:EnrollCalls - 1]
            }
            $answer = [ordered]@{ frp_server = 'new.example.test'; frp_server_port = 7000; frp_transport = 'tcp'; mgmt_status = 'new'
                token_ciphertext = 'new-token'
                services = @([ordered]@{ id = 'rdp'; remote_port = 60101 }) }
            $answer['response_hmac'] = Get-FrpHmacHex -Secret $enrollSecret -Message (Get-FrpCanonicalJson -Object $answer)
            return (Get-FrpCanonicalJson -Object $answer)
        }
        throw "unexpected URL in test mock: $Url"
    }

    $rdp = @{ rdp = @{ id = 'rdp'; name = 'RDP'; preset = 'rdp'; local_ip = '127.0.0.1'; local_port = 3389; remote_port = 60002; enabled = $true } }

    # 1. The Server still has the Host: the same setup goes on, and the new command is not used.
    New-FrpUnfinishedInstall
    Save-FrpEnrolledIncomplete -Services $rdp
    $run = Invoke-FrpTestZeroTouch
    Assert-FrpEqual 0 $run.Code "a known Host resumes: $($run.Text)"
    Assert-FrpEqual 1 $script:CatalogCalls 'the Server was asked before the setup went on'
    Assert-FrpEqual 0 $script:RedeemCalls 'the new command is not used up'
    Assert-FrpEqual 'old.example.test' ([string](Read-FrpClientState).frp_server) 'the same enrollment'
    Write-FrpTestPass 'KNOWN_HOST_RESUMES'

    # 2. The Server removed or revoked it: the new command makes a new enrollment, also for management only.
    foreach ($case in @('removed', 'revoked', 'management-only')) {
        New-FrpUnfinishedInstall
        Save-FrpEnrolledIncomplete -Services $(if ($case -eq 'management-only') { @{} } else { $rdp })
        $machineId = Get-FrpOrCreateClientId
        $script:Catalog = $(if ($case -eq 'revoked') { 'revoked' } else { 'removed' })
        $run = Invoke-FrpTestZeroTouch
        Assert-FrpEqual 0 $run.Code "$case continues with the new command: $($run.Text)"
        Assert-FrpEqual 1 $script:RedeemCalls "$case uses the new command"
        Assert-FrpEqual 1 $script:EnrollCalls "$case enrolls again"
        Assert-FrpEqual 'new.example.test' ([string](Read-FrpClientState).frp_server) "$case has the new enrollment"
        Assert-FrpEqual $machineId (Get-FrpOrCreateClientId) "$case keeps the machine id"
        # The end of an installation is the same as on Linux: state, addresses, where it is managed, stop and remove.
        foreach ($part in @('Data Relay Link Agent setup complete.', "`nAgent  : Installed`nServer : Registered`n", "`nRemote Services`n  ",
                'Remote access and AI execution of this host are managed on the Server.', "`nNext, on the Server: sudo drlink set managed-host",
                '  Who may connect to an address is decided by Remote Access on the Server.', "`nStop the Agent   : drlink system pause",
                "`nRemove the Agent : drlink system uninstall")) { Assert-FrpHas $run.Text $part "$case ends with the setup screen" }
        Assert-FrpHas $run.Text "Remote Services`n  RDP  mstsc /v:new.example.test:" "$case shows its addresses"
        Assert-FrpTrue (-not $run.Text.Contains('ENROLL ONCE')) "$case says nothing else"
        $kept = @(Get-ChildItem -LiteralPath (Get-FrpBackupDir) -Directory -Filter 'enrollment-*')
        Assert-FrpEqual 1 $kept.Count "$case keeps the earlier files"
        Assert-FrpTrue ([System.IO.File]::ReadAllText((Join-Path $kept[0].FullName (Split-Path -Leaf (Get-FrpStatePath)))).Contains('old.example.test')) "$case keeps the earlier state"
    }
    Write-FrpTestPass 'REMOVED_HOST_GIVES_WAY_TO_THE_NEW_COMMAND'

    # 3. Without a new command a removed Host is not shown as complete.
    New-FrpUnfinishedInstall
    Save-FrpEnrolledIncomplete -Services @{}
    $script:Catalog = 'removed'
    $run = Invoke-FrpTestZeroTouch -NoCommand
    Assert-FrpEqual 1 $run.Code 'a removed Host is an error'
    Assert-FrpHas $run.Text 'no longer has this Host' 'the reason is named'
    Assert-FrpTrue (-not $run.Text.Contains('setup complete')) 'not shown as complete'
    Assert-FrpEqual 'enrolled_incomplete' (Get-FrpInstallStatus) 'still unfinished'
    Write-FrpTestPass 'REMOVED_HOST_IS_NOT_COMPLETE'

    # 4. No answer, or a wrong clock: nothing changes, not even the proxy, and the command stays unused.
    foreach ($case in @('unreachable', 'clock')) {
        New-FrpUnfinishedInstall
        Save-FrpEnrolledIncomplete -Services $rdp
        Write-FrpCustomerProxy -Proxy (ConvertTo-FrpCustomerProxy -Url 'http://old-proxy.test:3128')
        $env:DRLINK_CUSTOMER_PROXY = 'http://new-proxy.test:3128'
        $before = [System.IO.File]::ReadAllText((Get-FrpStatePath))
        $script:Catalog = $case
        $run = Invoke-FrpTestZeroTouch
        Remove-Item Env:DRLINK_CUSTOMER_PROXY
        Assert-FrpEqual 1 $run.Code "$case is an error"
        Assert-FrpHas $run.Text 'Nothing was changed' "$case is named"
        Assert-FrpHas $script:CatalogProxy 'new-proxy.test' "$case asked through the proxy of the new command"
        Assert-FrpHas ((Read-FrpCustomerProxy) | ConvertTo-Json -Compress) 'old-proxy.test' "$case keeps the stored proxy"
        Assert-FrpEqual $before ([System.IO.File]::ReadAllText((Get-FrpStatePath))) "$case changes no state"
        Assert-FrpEqual 0 $script:RedeemCalls "$case leaves the command unused"
    }
    Write-FrpTestPass 'UNCONFIRMED_HOST_CHANGES_NOTHING'

    # 5. A command of another Server starts over there; the old Server is not asked.
    New-FrpUnfinishedInstall
    Save-FrpEnrolledIncomplete -Services $rdp
    function Get-FrpCaCertificate { param([string]$AllocatorUrl, [string]$ExpectedSha256) if ($AllocatorUrl -like '*other.example.test*') { $script:FetchedCa = $AllocatorUrl; [System.IO.File]::WriteAllText((Get-FrpAllocatorCaPath), 'new') } }
    function Repair-FrpUnclaimedWindowsCaResidue { param([string]$AllocatorUrl, [string]$CaSha256, [string]$BootstrapLocator) }
    $run = Invoke-FrpTestZeroTouch -Url 'https://other.example.test/enroll' -CaSha256 ('ef' * 32)
    Assert-FrpEqual 0 $run.Code "another Server's command works: $($run.Text)"
    Assert-FrpHas $run.Text 'another DRLink Server' 'the change of Server is named'
    Assert-FrpEqual 0 $script:CatalogCalls 'the old Server is not asked'
    Assert-FrpEqual 'https://other.example.test/enroll' $script:FetchedCa 'the certificate of the new Server'
    Assert-FrpEqual 'https://other.example.test/enroll' ([string](Read-FrpClientState).allocator_url) 'enrolled at the new Server'
    Write-FrpTestPass 'ANOTHER_SERVER_STARTS_OVER'

    # 6. Stopped right after the enrollment was accepted: the cached answer is not trusted either.
    foreach ($case in @('new-command', 'no-command')) {
        New-FrpUnfinishedInstall
        $env:FRP_WINDOWS_HOOK_CRASH_AFTER_ENROLL = '1'
        $run = Invoke-FrpTestZeroTouch
        Remove-Item Env:FRP_WINDOWS_HOOK_CRASH_AFTER_ENROLL
        Assert-FrpHas $run.Text 'simulated crash' 'the first run stops after the enrollment'
        $script:Catalog = 'removed'
        $script:EnrollAnswers = @('', '{"error":"enrollment code was already used","error_class":"ENROLLMENT_CODE_USED"}')
        if ($case -eq 'new-command') {
            $run = Invoke-FrpTestZeroTouch
            Assert-FrpEqual 0 $run.Code "the new command completes the setup: $($run.Text)"
            Assert-FrpEqual 2 $script:RedeemCalls 'the new command was used'
        } else {
            $run = Invoke-FrpTestZeroTouch -NoCommand
            Assert-FrpEqual 1 $run.Code 'a removed Host is an error'
            Assert-FrpHas $run.Text 'no longer has this Host' 'the reason is named'
            Assert-FrpEqual 'enrolled_incomplete' (Get-FrpInstallStatus) 'still unfinished'
        }
    }
    Write-FrpTestPass 'CACHED_ENROLLMENT_IS_CONFIRMED'

    # 7. The last screen waits for the background worker, which completes its first synchronisation only under the client lock.
    New-FrpUnfinishedInstall
    Save-FrpEnrolledIncomplete -Services $rdp
    function Get-FrpWorkerReceipt {
        $done = $false
        try {
            [System.IO.File]::Open((Get-FrpClientLockPath), [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None).Dispose()
            # It replaces the state file in that time.
            Remove-Item -LiteralPath (Get-FrpStatePath) -Force
            $done = $true
        } catch { }
        # A worker that is refused is refused for the whole wait; the test does not sit through it.
        if (-not $done) { throw 'the worker was refused the client lock' }
        return [pscustomobject]@{ Valid = $true; Lifecycle = 'SYNC_OK'; Ai = 'NOT_TESTED'; Text = '' }
    }
    Assert-FrpTrue (Enter-FrpClientLock) 'the installer holds the lock'
    try { $text = (@(& { Show-FrpSetupComplete } 6>&1) -join "`n") } finally { Exit-FrpClientLock }
    Assert-FrpHas $text "`nServer : Connected`n" 'a connected Host is shown as connected'
    Assert-FrpHas $text "Remote Services`n  RDP  mstsc /v:" 'with the addresses of this enrollment'
    Assert-FrpTrue (Enter-FrpClientLock) 'the lock is free again'
    Exit-FrpClientLock
    Write-FrpTestPass 'LAST_SCREEN_LETS_THE_WORKER_FINISH'

    Write-FrpTestPass 'test-resume-server-confirm'
} finally {
    Remove-Item Env:FRP_WINDOWS_HOOK_CRASH_AFTER_ENROLL, Env:DRLINK_CUSTOMER_PROXY -ErrorAction SilentlyContinue
    foreach ($root in $script:Roots) {
        Remove-Item -LiteralPath $root, "$root.machine-id-anchor" -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-FrpWindowsTestRoot
}
