# F-14: actual update rollback must remove a newly created engine.
# The test-owned downloader supports the historical direct and current staged APIs.
. (Join-Path $PSScriptRoot '../windows/common.ps1')
. (Join-Path $PSScriptRoot '../windows/_import.ps1')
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

    $origToml = (Get-Content -LiteralPath (Get-FrpTomlPath) -Raw).Trim()
    $origState = (Get-Content -LiteralPath (Get-FrpStatePath) -Raw).Trim()
    $origVer = (Get-Content -LiteralPath (Get-FrpVersionPath) -Raw).Trim()

    $clientPath = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
    $clientText = Get-Content -LiteralPath $clientPath -Raw
    $m = [regex]::Match($clientText, '(?ms)^function Invoke-FrpClientUpdate \{.*?\n\}')
    Assert-FrpTrue $m.Success 'found Invoke-FrpClientUpdate'
    Invoke-Expression $m.Value

    function Get-FrpClientStatus { return @{Running=$false;Pid=0;RuntimeIntent='paused'} }
    function Stop-FrpClient { throw 'fixture must not stop a paused engine' }
    function Start-FrpClient { throw 'fixture must not start a paused engine' }
    function Assert-FrpEngineExecutable { param($Path) }
    function Install-FrpWindowsBinary {
        param($DownloadUrl, $ExpectedSha256, $StageDirectory)
        $path = if ($StageDirectory) { Join-Path $StageDirectory 'frpc.exe' } else { Get-FrpFrpcPath }
        Set-Content -LiteralPath $path -Value 'NEW_BINARY'
        return $path
    }
    $DownloadUrl = 'https://example.test/frp.zip'
    $ExpectedSha256 = 'a' * 64
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) 'engine absent before update'
    $env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE = '1'
    $result = @(Invoke-FrpClientUpdate 6>&1)
    Assert-FrpEqual 1 $result[-1] 'update returns failure'
    Assert-FrpTrue (($result | Out-String) -match 'simulated failure after binary replace') 'fixture reaches actual replacement'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) 'rollback removes the engine file that did not exist before'
    Assert-FrpEqual $origToml ((Get-Content -LiteralPath (Get-FrpTomlPath) -Raw).Trim()) 'toml restored'
    Assert-FrpEqual $origState ((Get-Content -LiteralPath (Get-FrpStatePath) -Raw).Trim()) 'state restored'
    Assert-FrpEqual $origVer ((Get-Content -LiteralPath (Get-FrpVersionPath) -Raw).Trim()) 'version restored'
    Write-FrpTestPass 'f14-absent-engine'
} finally {
    Remove-Item Env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE -ErrorAction SilentlyContinue
    Remove-FrpWindowsTestRoot
}
