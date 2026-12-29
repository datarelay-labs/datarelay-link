# test-public-hostname.ps1 — Windows public_hostname lifecycle parity
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $id = New-FrpEcdsaIdentity
    Save-FrpIdentityKey -PrivatePem $id.PrivatePem | Out-Null
    Save-FrpIdentityPublic -PublicPem $id.PublicPem | Out-Null
    $mid = Get-FrpOrCreateClientId
    $macKey = New-FrpNonce
    Save-FrpIdentityMac -MacKeyHex $macKey | Out-Null

    $ssh = @{
        id = 'ssh'; name = 'SSH'; preset = 'ssh'; local_ip = '127.0.0.1'
        local_port = 22; remote_port = 6003; enabled = $true
    }
    Save-FrpClientState -AllocatorUrl 'https://example.test/enroll' -FrpServer '203.0.113.10' `
        -FrpServerPort 443 -Hostname 'win' -MachineId $mid -HostId 'h' `
        -Services @{ ssh = $ssh } -Transport 'tcp' -InstallStatus 'installed' `
        -PublicHostname 'access.example.com' | Out-Null
    New-FrpClientToml -ServerAddr '203.0.113.10' -ServerPort 443 -Token 'tok' `
        -HostId 'h' -Services @{ ssh = $ssh } -Transport 'tcp' | Out-Null

    $state = Read-FrpClientState
    Assert-FrpEqual 'access.example.com' ([string]$state.public_hostname) 'hostname persisted'
    Assert-FrpEqual '203.0.113.10' ([string]$state.frp_server) 'serverAddr unchanged after persist'
    $toml = [System.IO.File]::ReadAllText((Get-FrpTomlPath))
    Assert-FrpTrue ($toml -match 'serverAddr = "203.0.113.10"') 'toml control endpoint is infrastructure'
    Assert-FrpTrue ($toml -notmatch 'access.example.com') 'toml does not use alias'

    $clientPath = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
    $hostExe = 'pwsh'
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $hostExe = 'powershell.exe' }
    try {
        $hp = (Get-Process -Id $PID).Path
        if ($hp) { $hostExe = $hp }
    } catch { }
    $infoOut = & $hostExe -NoProfile -ExecutionPolicy Bypass -File $clientPath system info 2>&1 | Out-String
    Assert-FrpEqual 0 $LASTEXITCODE 'info exits 0'
    Assert-FrpTrue ($infoOut -match 'Public : access.example.com:6003') 'info preferred public'
    Assert-FrpTrue ($infoOut -match 'Fallback public : 203.0.113.10:6003') 'info fallback public'
    Assert-FrpTrue ($infoOut -match 'ssh -p 6003 <username>@access.example.com') 'info preferred ssh'
    Assert-FrpTrue ($infoOut -match 'ssh -p 6003 <username>@203.0.113.10') 'info fallback ssh'

    Write-FrpTestPass 'test-public-hostname'
} finally {
    Remove-FrpWindowsTestRoot
}
