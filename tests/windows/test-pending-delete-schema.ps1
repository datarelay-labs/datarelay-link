. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $path=Get-FrpV24PendingDeletePath
    foreach ($legacy in @('"ssh"','["ssh"]')) {
        [IO.File]::WriteAllText($path,$legacy)
        $entries=@(Get-FrpV24PendingDeletes)
        Assert-FrpEqual 1 $entries.Count 'legacy singleton'
        Assert-FrpEqual 'ssh' $entries[0].name 'legacy name preserved'
        Assert-FrpTrue ($null -eq $entries[0].expected_publication_version) 'no fabricated version'
    }
    Add-FrpV24PendingDelete -Name rdp -ExpectedVersion @{id='pub-rdp';generation=7}
    Add-FrpV24PendingDelete -Name https -ExpectedVersion @{id=$null;generation=$null}
    $entries=@(Get-FrpV24PendingDeletes)
    Assert-FrpEqual 3 $entries.Count 'mixed queue'
    Assert-FrpEqual 7 ($entries | Where-Object name -eq rdp).expected_publication_version.generation 'version retained'
    Assert-FrpTrue ($null -ne ($entries | Where-Object name -eq https).expected_publication_version) 'observed absence retained'
    Set-FrpV24PendingDeleteConflict -Name rdp
    Assert-FrpTrue (($entries=@(Get-FrpV24PendingDeletes) | Where-Object name -eq rdp).conflict) 'conflict retained'
    foreach ($bad in @('', 'null','{}','[null]','[["ssh"]]','["ssh","SSH"]','[{"name":"ssh","expected_publication_version":{"id":"x","generation":true}}]','[{"name":"ssh","expected_publication_version":{"id":null}}]','[{"name":"ssh","expected_publication_version":null,"schema_version":2}]')) {
        [IO.File]::WriteAllText($path,$bad)
        $failed=$false
        try { Get-FrpV24PendingDeletes | Out-Null } catch { $failed=$_.Exception.Message -match 'PENDING_DELETE_SCHEMA_UNSUPPORTED' }
        Assert-FrpTrue $failed ('invalid queue refused: '+$bad)
        $failed=$false
        try { Save-FrpV24PendingDeletes -Entries @() } catch { $failed=$_.Exception.Message -match 'PENDING_DELETE_SCHEMA_UNSUPPORTED' }
        Assert-FrpTrue $failed 'writer refuses malformed queue'
        Assert-FrpEqual $bad ([IO.File]::ReadAllText($path)) 'original bytes preserved'
    }
    Write-FrpTestPass 'test-pending-delete-schema'
} finally { Remove-FrpWindowsTestRoot }
