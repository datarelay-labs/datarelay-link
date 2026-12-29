# test-directory-owner.ps1 - a product folder that another account of the PC made before the installation.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

$user = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
try {
    $root = Get-FrpWindowsRoot
    $anchor = Split-Path -Parent (Get-FrpDurableClientIdPath)

    if (Test-FrpIsWindowsHost) {
        # The real thing: BUILTIN\Users owns the folder and keeps its own access.
        function Set-FrpTestOwner { param([string]$Path)
            & icacls.exe $Path /setowner '*S-1-5-32-545' | Out-Null
            Assert-FrpEqual 0 $LASTEXITCODE 'the test can hand over a folder'
        }
    } else {
        # Without the Windows owner: the folder counts as the user's until it is made anew.
        $script:Foreign = @{}
        function Set-FrpTestOwner { param([string]$Path)
            [System.IO.Directory]::SetLastWriteTimeUtc($Path, [datetime]::new(2020, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc))
            $script:Foreign[$Path] = $true
        }
        function Get-FrpDirectoryOwnerSid { param([string]$Path)
            if ($script:Foreign[$Path] -and [System.IO.Directory]::GetLastWriteTimeUtc($Path).Year -eq 2020) { return $user }
            return 'S-1-5-32-544'
        }
    }

    function Test-FrpRefused { param([scriptblock]$Action)
        try { & $Action | Out-Null } catch { return [string]$_.Exception.Message }
        return ''
    }

    foreach ($dir in @((Get-FrpConfigDir), (Get-FrpStateDir), (Get-FrpCertsDir), (Get-FrpBackupDir), (Get-FrpLogsDir), $anchor)) {
        $action = $(if ($dir -eq $anchor) { { Assert-FrpDurableClientId -ClientId ('ab' * 16) } } else { { Initialize-FrpDirectories } })
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }

        New-Item -ItemType Directory -Path $dir | Out-Null
        $file = Join-Path $dir 'planted'
        [System.IO.File]::WriteAllText($file, 'planted')
        Set-FrpTestOwner -Path $dir
        $message = Test-FrpRefused $action
        Assert-FrpTrue ($message.Contains($dir)) "content of another account is refused: $dir ($message)"
        Assert-FrpEqual 'planted' ([System.IO.File]::ReadAllText($file)) 'and left as it is'

        Remove-Item -LiteralPath $file
        Set-FrpTestOwner -Path $dir
        Assert-FrpEqual '' (Test-FrpRefused $action) "an empty folder of another account is made anew: $dir"
        Assert-FrpTrue (Test-FrpDirectoryOwnerTrusted -Sid (Get-FrpDirectoryOwnerSid -Path $dir)) "administrators own it: $dir"
        # Nothing of an existing installation is refused.
        Assert-FrpEqual '' (Test-FrpRefused $action) "it is used again: $dir"
    }
    Write-FrpTestPass 'PRODUCT_FOLDERS_BELONG_TO_ADMINISTRATORS'

    # A link of another account is refused, and its target is left alone.
    $target = Join-Path $root 'link-target'
    New-Item -ItemType Directory -Path $target | Out-Null
    $config = Get-FrpConfigDir
    Remove-Item -LiteralPath $config -Recurse -Force
    New-Item -ItemType $(if (Test-FrpIsWindowsHost) { 'Junction' } else { 'SymbolicLink' }) -Path $config -Target $target | Out-Null
    function Get-FrpDirectoryOwnerSid { param([string]$Path) if ($Path -eq $config) { return $user } return 'S-1-5-32-544' }
    Assert-FrpTrue ((Test-FrpRefused { Initialize-FrpDirectories }).Contains($config)) 'a link of another account is refused'
    Assert-FrpTrue ((Test-Path -LiteralPath $config) -and (Test-Path -LiteralPath $target)) 'the link and its target remain'
    [System.IO.Directory]::Delete($config, $false)
    Write-FrpTestPass 'LINK_OF_ANOTHER_ACCOUNT_IS_REFUSED'

    Write-FrpTestPass 'test-directory-owner'
} finally {
    Remove-Item -LiteralPath $anchor -Recurse -Force -ErrorAction SilentlyContinue
    Remove-FrpWindowsTestRoot
}
