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
    Write-FrpTestPass 'test-state-schema-compatibility'
} finally { Remove-FrpWindowsTestRoot }
