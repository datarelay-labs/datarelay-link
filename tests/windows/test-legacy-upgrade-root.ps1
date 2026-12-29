. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $script:WindowsLib 'FrpPaths.ps1')
$temp = Join-Path ([IO.Path]::GetTempPath()) ('drlink-legacy-root-' + [guid]::NewGuid().ToString('N'))
$oldProgramData = $env:ProgramData
$oldRoot = $env:FRP_WINDOWS_ROOT
$onWindows = Test-FrpIsWindowsHost
function Test-FrpIsWindowsHost { return $true }
$admin = 'S-1-5-21-1111111111-2222222222-3333333333-500'
$user = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$script:Owners = @{}
if (-not $onWindows) {
    # The owner of a folder does not exist here; Windows reads the real one until a case below sets it.
    function Get-FrpDirectoryOwnerSid { param([string]$Path) if ($script:Owners[$Path]) { return $script:Owners[$Path] } return 'S-1-5-32-544' }
}
function Seed-EnrolledRoot([string]$Root, [string]$KeyName = 'client-identity.key.dpapi') {
    foreach ($rel in @('state/client-state.json','config/frpc.toml','state/client-identity.pub',('state/' + $KeyName))) {
        $path = Join-Path $Root $rel
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
        Set-Content -LiteralPath $path -Value 'fixture'
    }
}
try {
    $env:ProgramData = $temp
    Remove-Item Env:FRP_WINDOWS_ROOT -ErrorAction SilentlyContinue
    $canonical = Join-Path $temp 'drlink'
    $legacy = Join-Path $temp 'frp-auto-deploy'
    Assert-FrpEqual $canonical (Get-FrpWindowsRoot) 'fresh install uses canonical root'
    Seed-EnrolledRoot $legacy
    Assert-FrpEqual $legacy (Get-FrpWindowsRoot) 'verified candidate finds prior enrolled product without root override'
    New-Item -ItemType Directory -Force -Path $canonical | Out-Null
    Assert-FrpEqual $legacy (Get-FrpWindowsRoot) 'empty canonical directory does not hide enrolled legacy identity'
    Seed-EnrolledRoot $canonical 'client-identity.key'
    $failed = $false
    try { Get-FrpWindowsRoot | Out-Null } catch { $failed = $_.Exception.Message -match 'multiple enrolled' }
    Assert-FrpTrue $failed 'ambiguous two enrolled roots fail closed'

    function Get-FrpDirectoryOwnerSid { param([string]$Path) if ($script:Owners[$Path]) { return $script:Owners[$Path] } return 'S-1-5-32-544' }
    function Get-FrpAdministratorSids { return $admin }
    $script:Owners[$legacy] = $user
    Assert-FrpEqual $canonical (Get-FrpWindowsRoot 3>$null) 'a legacy folder that a user planted does not stop the Agent'
    $script:Owners[$canonical] = $admin
    Assert-FrpEqual $canonical (Get-FrpWindowsRoot 3>$null) 'the root that one administrator owns is still the enrolled one'
    $script:Owners[$canonical] = $user
    $failed = $false
    try { Get-FrpWindowsRoot 3>$null | Out-Null } catch { $failed = $_.Exception.Message -match 'not owned by a trusted account' }
    Assert-FrpTrue $failed 'an enrolled root of a user is refused'
    Remove-Item -LiteralPath $canonical -Recurse -Force
    $script:Owners = @{ $legacy = $admin }
    Assert-FrpEqual $legacy (Get-FrpWindowsRoot) 'an earlier installation that one administrator owns is found'
    $script:Owners = @{ $legacy = $user }
    Assert-FrpEqual $canonical (Get-FrpWindowsRoot 3>$null) 'a planted legacy folder is not taken for an installation'
    Write-FrpTestPass 'test-legacy-upgrade-root'
} finally {
    $env:ProgramData = $oldProgramData
    if ($null -eq $oldRoot) { Remove-Item Env:FRP_WINDOWS_ROOT -ErrorAction SilentlyContinue }
    else { $env:FRP_WINDOWS_ROOT = $oldRoot }
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
