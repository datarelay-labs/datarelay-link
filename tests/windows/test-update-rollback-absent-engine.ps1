# test-update-rollback-absent-engine.ps1 — a failed engine update must not leave behind an engine
# file that did not exist before it (F-14). Self-contained and limited to this invariant so that
# retro-detection can run it against the pre-fix client, which predates staged preflight.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $id = New-FrpEcdsaIdentity
    Save-FrpIdentityKey -PrivatePem $id.PrivatePem | Out-Null
    Save-FrpIdentityPublic -PublicPem $id.PublicPem | Out-Null
    $mid = Get-FrpOrCreateClientId
    $services = @{
        rdp = @{ id = 'rdp'; name = 'RDP'; preset = 'rdp'; local_ip = '127.0.0.1'
                 local_port = 3389; remote_port = 60003; enabled = $true }
    }
    Save-FrpClientState -AllocatorUrl 'https://example.test/enroll' -FrpServer 'example.test' `
        -FrpServerPort 7000 -Hostname 'win' -MachineId $mid -HostId 'abcd' `
        -Services $services -Transport 'tcp' -InstallStatus 'installed' | Out-Null
    New-FrpClientToml -ServerAddr 'example.test' -ServerPort 7000 -Token 'tok-original' `
        -HostId 'abcd' -Services $services -Transport 'tcp' | Out-Null
    New-Item -ItemType Directory -Path (Get-FrpBinDir) -Force | Out-Null
    Set-Content -LiteralPath (Get-FrpVersionPath) -Value "PROJECT_VERSION=1.0.0`n"

    $clientPath = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
    $clientText = Get-Content -LiteralPath $clientPath -Raw
    $m = [regex]::Match($clientText, '(?ms)^function Invoke-FrpClientUpdate \{.*?\n\}')
    Assert-FrpTrue $m.Success 'found Invoke-FrpClientUpdate'
    Invoke-Expression $m.Value

    $script:running = $true
    function Get-FrpClientStatus { return @{Running=$script:running;Pid=42;RuntimeIntent='active'} }
    function Stop-FrpClient { $script:running=$false; return $true }
    function Start-FrpClient { $script:running=$true; return 43 }
    function Assert-FrpEngineExecutable { param($Path) }
    # The current client stages the download; the pre-fix client installed it in place.
    function Install-FrpWindowsBinary {
        param($DownloadUrl, $ExpectedSha256, $StageDirectory)
        $path = if ($StageDirectory) { Join-Path $StageDirectory 'frpc.exe' } else { Get-FrpFrpcPath }
        Set-Content -LiteralPath $path -Value 'NEW_BINARY'
        return $path
    }
    $DownloadUrl = 'https://example.test/frp.zip'
    $ExpectedSha256 = 'a' * 64

    $env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE = '1'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) 'precondition: frpc.exe absent before the update'
    $rc = Invoke-FrpClientUpdate
    Assert-FrpEqual 1 $rc 'update on a host without an engine returns failure'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) 'rollback removes the engine file that did not exist before'

    Write-FrpTestPass 'test-update-rollback-absent-engine'
} finally {
    Remove-Item Env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE -ErrorAction SilentlyContinue
    Remove-FrpWindowsTestRoot
}
