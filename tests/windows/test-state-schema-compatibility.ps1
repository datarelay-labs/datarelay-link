# Unknown/future persisted schemas must not be silently down-converted.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $args = @{
        AllocatorUrl='https://example.test/enroll'; FrpServer='example.test'
        FrpServerPort=443; Hostname='fixture'; MachineId='00112233445566778899aabbccddeeff'
        HostId='fixture'; Transport='wss'
        Services=@{rdp=@{id='rdp';preset='rdp';local_port=3389;remote_port=6004;enabled=$true}}
    }
    Save-FrpClientState @args -PublicHostname 'relay.example.test' | Out-Null
    $path=Get-FrpStatePath
    $state=Read-FrpClientState
    Assert-FrpEqual 1 $state.schema_version 'current schema'
    # Old unversioned state remains readable; normal save adopts current schema.
    $state.PSObject.Properties.Remove('schema_version')
    [IO.File]::WriteAllText($path, ($state | ConvertTo-Json -Depth 8))
    Assert-FrpEqual $args.MachineId (Read-FrpClientState).machine_id 'legacy identity readable'
    Save-FrpClientState @args | Out-Null
    $state=Read-FrpClientState
    Assert-FrpEqual 1 $state.schema_version 'legacy schema migrated'
    Assert-FrpEqual 6004 $state.services.rdp.remote_port 'port preserved'
    Assert-FrpEqual 'relay.example.test' $state.public_hostname 'public alias preserved'
    foreach ($version in @(2, -1, 'future', 1.5, $null)) {
        $state.schema_version=$version
        [IO.File]::WriteAllText($path, ($state | ConvertTo-Json -Depth 8))
        $hash=Get-FrpSha256HexOfFile -Path $path
        $failed=$false
        try { Read-FrpClientState | Out-Null } catch { $failed=$_.Exception.Message -match 'STATE_SCHEMA_UNSUPPORTED' }
        Assert-FrpTrue $failed 'unsupported schema read rejected'
        foreach ($alias in @($false,$true)) {
            $failed=$false
            try {
                if ($alias) { Save-FrpClientState @args -PublicHostname 'relay.example.test' | Out-Null }
                else { Save-FrpClientState @args | Out-Null }
            } catch { $failed=$_.Exception.Message -match 'STATE_SCHEMA_UNSUPPORTED' }
            Assert-FrpTrue $failed 'unsupported schema write rejected'
            Assert-FrpEqual $hash (Get-FrpSha256HexOfFile -Path $path) 'future schema bytes preserved'
        }
    }
    $clientText=Get-Content -LiteralPath (Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1') -Raw
    foreach ($fn in @('Assert-FrpProjectUpdateStateCompatible','Restore-FrpUnfinishedProjectUpdate','Invoke-FrpClientUpdate')) {
        $match=[regex]::Match($clientText,('(?ms)^function '+$fn+' \{.*?
\}'))
        Assert-FrpTrue $match.Success ('find '+$fn)
        Invoke-Expression $match.Value
    }
    $updateFunction = [regex]::Match($clientText,'(?ms)^function Invoke-FrpClientUpdate \{.*?^\}')
    Assert-FrpTrue ($updateFunction.Success -and $updateFunction.Value -match 'Assert-FrpProjectUpdateStateCompatible') 'product update invokes schema and recovery compatibility preflight'
    $script:FrpUpdateMode='project'
    function Resolve-FrpProjectSourceRoot { return 'fixture-source' }
    function Get-FrpClientStatus { throw 'unexpected installed runtime access' }
    $script:mutations=0
    function Install-FrpProjectManagementFiles { $script:mutations++; throw 'unexpected update' }
    $state.schema_version=2
    [IO.File]::WriteAllText($path,($state | ConvertTo-Json -Depth 8))
    $hash=Get-FrpSha256HexOfFile -Path $path
    $compatError = ''
    try { Assert-FrpProjectUpdateStateCompatible } catch { $compatError = $_.Exception.Message }
    Assert-FrpTrue ($compatError -match 'STATE_SCHEMA_UNSUPPORTED') 'future state failure class is reported'
    Assert-FrpEqual 1 (Invoke-FrpClientUpdate) 'future state rejects product update'
    Assert-FrpEqual $hash (Get-FrpSha256HexOfFile -Path $path) 'future state preserved'
    $state.schema_version=1
    [IO.File]::WriteAllText($path,($state | ConvertTo-Json -Depth 8))
    $queue=Get-FrpV24PendingDeletePath
    [IO.File]::WriteAllText($queue,'{"schema_version":2}')
    $compatError = ''
    try { Assert-FrpProjectUpdateStateCompatible } catch { $compatError = $_.Exception.Message }
    Assert-FrpTrue ($compatError -match 'PENDING_DELETE_SCHEMA_UNSUPPORTED') 'future queue failure class is reported'
    Assert-FrpEqual 1 (Invoke-FrpClientUpdate) 'unknown delete queue rejects product update'
    Assert-FrpEqual '{"schema_version":2}' ([IO.File]::ReadAllText($queue)) 'future queue preserved'
    Remove-Item -LiteralPath $queue -Force
    Set-Content -LiteralPath (Get-FrpEngineUpdateJournalPath) -Value '{"phase":"RECOVERY_REQUIRED"}'
    $compatError = ''
    try { Assert-FrpProjectUpdateStateCompatible } catch { $compatError = $_.Exception.Message }
    Assert-FrpTrue ($compatError -match 'RECOVERY_REQUIRED') 'transaction recovery class is reported'
    Assert-FrpEqual 1 (Invoke-FrpClientUpdate) 'pending engine transaction rejects product update'
    Assert-FrpEqual 0 $script:mutations 'no management file replacement'
    Remove-Item -LiteralPath (Get-FrpEngineUpdateJournalPath) -Force
    Add-FrpV24PendingDelete -Name ssh -ExpectedVersion @{id='fixture-publication';generation=3}
    $hash=Get-FrpSha256HexOfFile -Path $queue
    Assert-FrpProjectUpdateStateCompatible
    Assert-FrpEqual $hash (Get-FrpSha256HexOfFile -Path $queue) 'compatible versioned queue preserved during preflight'
    Assert-FrpEqual 0 $script:mutations 'compatible schema permits the management file update path'
    Write-FrpTestPass 'test-state-schema-compatibility'
} finally { Remove-FrpWindowsTestRoot }
