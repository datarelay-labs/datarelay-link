# test-backup-acl.ps1 — F08: backups contain frpc.toml, which carries the
# plaintext FRP token. Every backup directory and every copied file must get
# the product-enforced restrictive ACL, so an unauthorized principal can never
# read the token out of backups\.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

function Assert-FrpPathRestricted {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [ValidateSet('File', 'Directory')][string]$Kind = 'File',
        [string]$Label
    )
    if (-not $Label) { $Label = $Path }
    Assert-FrpTrue (Test-Path -LiteralPath $Path) ("$Label exists")
    if (Test-FrpIsWindowsHost) {
        $acl = Get-Acl -LiteralPath $Path
        Assert-FrpTrue ($acl.AreAccessRulesProtected) "$Label does not inherit parent ACLs"
        $allowed = @('NT AUTHORITY\SYSTEM', 'BUILTIN\ADMINISTRATORS')
        foreach ($rule in @($acl.Access)) {
            $who = ([string]$rule.IdentityReference.Value).ToUpperInvariant()
            Assert-FrpTrue ($allowed -contains $who) ("$Label grants no access to unauthorized principal '$who'")
        }
        return
    }
    $mode = ''
    try { $mode = ([string]([System.IO.File]::GetUnixFileMode($Path))) } catch { $mode = '' }
    if (-not $mode) { $mode = (& stat -c '%A' -- $Path) }
    $expected = $(if ($Kind -eq 'Directory') { 'UserExecute, UserWrite, UserRead' } else { 'UserWrite, UserRead' })
    Assert-FrpEqual $expected $mode "$Label is owner-only (no group/other access)"
}

$token = 'frp-token-backup-secret'
try {
    $id = New-FrpEcdsaIdentity
    Save-FrpIdentityKey -PrivatePem $id.PrivatePem | Out-Null
    Save-FrpIdentityPublic -PublicPem $id.PublicPem | Out-Null
    $mid = Get-FrpOrCreateClientId
    Save-FrpIdentityMac -MacKeyHex (New-FrpNonce) | Out-Null

    $services = @{
        rdp = @{ id = 'rdp'; name = 'RDP'; preset = 'rdp'; local_ip = '127.0.0.1'; local_port = 3389; remote_port = 60030; enabled = $true }
    }
    Save-FrpClientState -AllocatorUrl 'https://example.test/enroll' -FrpServer 'example.test' `
        -FrpServerPort 7000 -Hostname 'win-backup' -MachineId $mid -HostId 'abcd1234' `
        -Services $services -Transport 'tcp' -InstallStatus 'installed' | Out-Null
    New-FrpClientToml -ServerAddr 'example.test' -ServerPort 7000 -Token $token `
        -HostId 'abcd1234' -Services $services -Transport 'tcp' | Out-Null

    # The shared backups directory itself must be restricted, not just its children.
    Assert-FrpPathRestricted -Path (Get-FrpBackupDir) -Kind Directory -Label 'backups\'

    # An engine update copies the file with the token.
    $clientPath = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
    $clientText = Get-Content -LiteralPath $clientPath -Raw
    $m = [regex]::Match($clientText, '(?ms)^function Invoke-FrpClientUpdate \{.*?\n\}')
    Assert-FrpTrue $m.Success 'found Invoke-FrpClientUpdate'
    Invoke-Expression $m.Value
    function Install-FrpWindowsBinary {
        param($DownloadUrl, $ExpectedSha256, $StageDirectory)
        $path=Join-Path $StageDirectory 'frpc.exe'
        Set-Content -LiteralPath $path -Value 'NEW_BINARY'
        Restrict-FrpFileAcl -Path $path
        return $path
    }
    function Assert-FrpEngineExecutable { param($Path) }
    New-Item -ItemType Directory -Path (Get-FrpBinDir) -Force | Out-Null
    Set-Content -LiteralPath (Get-FrpFrpcPath) -Value 'ORIGINAL_BINARY'
    $DownloadUrl = 'https://example.test/frp.zip'
    $ExpectedSha256 = 'a' * 64
    $rcUpdate = Invoke-FrpClientUpdate
    Assert-FrpEqual 0 $rcUpdate 'engine update completed'

    $updateBackups = @(Get-ChildItem -LiteralPath (Get-FrpBackupDir) -Directory | Where-Object { $_.Name -like 'update-*' })
    Assert-FrpTrue ($updateBackups.Count -ge 1) 'update created a backup directory'
    foreach ($dir in $updateBackups) {
        Assert-FrpPathRestricted -Path $dir.FullName -Kind Directory -Label ("backup dir " + $dir.Name)
        foreach ($file in @(Get-ChildItem -LiteralPath $dir.FullName -File)) {
            Assert-FrpPathRestricted -Path $file.FullName -Kind File -Label ("backup file " + $file.Name)
        }
    }
    $updateToml = Join-Path $updateBackups[0].FullName 'frpc.toml'
    Assert-FrpTrue ((Get-Content -LiteralPath $updateToml -Raw) -match [regex]::Escape($token)) `
        'update backup holds the plaintext token'

    # Fail closed: a backup must never be created with an ACL the product could
    # not enforce.
    $env:FRP_WINDOWS_FAIL_ACL = '1'
    $threw = $false
    try { New-FrpBackupRoot -Prefix 'acl-probe' | Out-Null } catch { $threw = $true }
    Remove-Item Env:FRP_WINDOWS_FAIL_ACL -ErrorAction SilentlyContinue
    Assert-FrpTrue $threw 'backup creation fails closed when the ACL cannot be applied'

    Write-FrpTestPass 'test-backup-acl'
} finally {
    Remove-Item Env:FRP_WINDOWS_FAIL_ACL -ErrorAction SilentlyContinue
    Remove-FrpWindowsTestRoot
}
