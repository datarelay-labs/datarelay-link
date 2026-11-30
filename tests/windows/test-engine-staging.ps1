# Verify the actual archive extraction path without touching a real relay.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    Set-Content -LiteralPath (Get-FrpFrpcPath) -Value 'ORIGINAL'
    Set-Content -LiteralPath (Get-FrpVersionPath) -Value 'original version'
    $engineHash = Get-FrpSha256HexOfFile -Path (Get-FrpFrpcPath)
    $versionHash = Get-FrpSha256HexOfFile -Path (Get-FrpVersionPath)
    $root = New-FrpBackupRoot -Prefix 'stage-test'
    $archiveRoot = New-FrpProtectedDirectory -Path (Join-Path $root 'archive')
    $payload = Join-Path $archiveRoot 'frpc.exe'
    Set-Content -LiteralPath $payload -Value 'CANDIDATE'
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $script:archive = Join-Path $root 'package.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($archiveRoot,$script:archive)
    $sha = Get-FrpSha256HexOfFile -Path $script:archive
    function Invoke-FrpHttpsDownload { param($Url,$DestinationPath,$TimeoutSec) Copy-Item -LiteralPath $script:archive -Destination $DestinationPath }
    $stage = Join-Path $root 'candidate'
    $path = Install-FrpWindowsBinary -DownloadUrl 'https://example.test/artifacts/frp.zip' -ExpectedSha256 $sha -StageDirectory $stage
    Assert-FrpEqual (Join-Path $stage 'frpc.exe') $path 'separate qualified staging path'
    Assert-FrpEqual (Get-FrpSha256HexOfFile -Path $payload) (Get-FrpSha256HexOfFile -Path $path) 'extracted bytes match archive'
    Assert-FrpEqual $engineHash (Get-FrpSha256HexOfFile -Path (Get-FrpFrpcPath)) 'installed engine unchanged'
    Assert-FrpEqual $versionHash (Get-FrpSha256HexOfFile -Path (Get-FrpVersionPath)) 'installed provenance unchanged'
    $badStage = Join-Path $root 'bad-candidate'
    $failed=$false
    try { Install-FrpWindowsBinary -DownloadUrl 'https://example.test/artifacts/frp.zip' -ExpectedSha256 ('0'*64) -StageDirectory $badStage | Out-Null } catch { $failed=$_.Exception.Message -match 'SHA256 mismatch' }
    Assert-FrpTrue $failed 'bad archive digest refused'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Join-Path $badStage 'frpc.exe'))) 'bad archive not extracted'
    Assert-FrpEqual $engineHash (Get-FrpSha256HexOfFile -Path (Get-FrpFrpcPath)) 'failed staging leaves installed engine unchanged'
    Write-FrpTestPass 'test-engine-staging'
} finally { Remove-FrpWindowsTestRoot }
