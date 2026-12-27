# test-installed-cli-persistence.ps1 — product CLI works after temp bundle is gone
. (Join-Path $PSScriptRoot 'common.ps1')

$tmpBundle = $null
$installRoot = $null
try {
    $updateSource = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1') -Raw
    Assert-FrpTrue ($updateSource -match 'Install-FrpProjectLauncherDeferred -Source \$srcDrlink -Destination \$destDrlink') 'product update defers active launcher replacement'
    $installRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("frp-win-install-" + [guid]::NewGuid().ToString('N'))
    $tmpBundle = Join-Path ([System.IO.Path]::GetTempPath()) ("frp-win-bundle-" + [guid]::NewGuid().ToString('N'))
    $env:FRP_WINDOWS_ROOT = $installRoot

    New-Item -ItemType Directory -Path (Join-Path $tmpBundle 'windows/lib') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $tmpBundle 'windows/tools') -Force | Out-Null
    Copy-Item -Path (Join-Path $script:RepoRoot 'windows/lib/*.ps1') -Destination (Join-Path $tmpBundle 'windows/lib') -Force
    Copy-Item -Path (Join-Path $script:RepoRoot 'windows/tools/*') -Destination (Join-Path $tmpBundle 'windows/tools') -Force

    . (Join-Path $PSScriptRoot '_import.ps1')
    $env:FRP_WINDOWS_ROOT = $installRoot
    Initialize-FrpDirectories
    $script:FrpWindowsSrcRoot = Join-Path $tmpBundle 'windows'
    $machineId = Get-FrpOrCreateClientId
    Save-FrpClientState -AllocatorUrl 'https://example.test/enroll' -FrpServer 'example.test' `
        -FrpServerPort 7000 -Hostname 'install-fixture' -MachineId $machineId -HostId 'installfixture' `
        -Transport 'tcp' -Services @{} | Out-Null
    $env:FRP_WINDOWS_SKIP_PATH_SHIM = '1'
    function Protect-FrpExecutionTree { }
    function Install-FrpLifecycleTask { return $true }
    function Test-FrpLifecycleTaskHealthy { return $true }
    $installRc = Complete-FrpZeroTouchPostEnroll -SkipStart -SkipDownload -Services @{}
    Assert-FrpEqual 0 $installRc 'actual zero-touch post-enrollment product installation succeeds'

    $destLib = Get-FrpLibDir
    Assert-FrpTrue (Test-Path -LiteralPath (Join-Path $destLib 'FrpPaths.ps1')) 'lib FrpPaths installed'
    Assert-FrpTrue (Test-Path -LiteralPath (Join-Path $destLib 'FrpV24.ps1')) 'canonical v2.4 Windows module installed'
    Assert-FrpTrue (Test-Path -LiteralPath (Join-Path (Get-FrpToolsDir) 'FrpClient.ps1')) 'FrpClient.ps1 installed'
    Assert-FrpTrue (Test-Path -LiteralPath (Join-Path (Get-FrpToolsDir) 'FrpLifecycleWorker.ps1')) 'FrpLifecycleWorker.ps1 installed'

    Remove-Item -LiteralPath $tmpBundle -Recurse -Force
    Assert-FrpTrue (-not (Test-Path -LiteralPath $tmpBundle)) 'temp bundle removed'
    $tmpBundle = $null

    $installedClient = Join-Path $installRoot 'tools/FrpClient.ps1'
    $hostExe = 'pwsh'
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $hostExe = 'powershell.exe' }
    try {
        $hp = (Get-Process -Id $PID).Path
        if ($hp) { $hostExe = $hp }
    } catch { }

    $out = & $hostExe -NoProfile -ExecutionPolicy Bypass -File $installedClient system diagnostics 2>&1 | Out-String
    # Diagnostics may report missing enroll artifacts (exit 1); modules must still load.
    Assert-FrpTrue ($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 1) ("installed FrpClient diagnostics runnable; out=$out")
    Assert-FrpTrue ($out -notmatch 'cannot locate windows/lib') 'modules resolved from install root'
    Assert-FrpTrue ($out -match 'diagnostics|Doctor|Enrolled') 'diagnostics ran from installed modules'

    Write-FrpTestPass 'test-installed-cli-persistence'
} finally {
    if ($tmpBundle -and (Test-Path -LiteralPath $tmpBundle)) {
        Remove-Item -LiteralPath $tmpBundle -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($installRoot -and (Test-Path -LiteralPath $installRoot)) {
        Remove-Item -LiteralPath $installRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-Item Env:FRP_WINDOWS_ROOT -ErrorAction SilentlyContinue
    Remove-Item Env:FRP_WINDOWS_SKIP_PATH_SHIM -ErrorAction SilentlyContinue
}
