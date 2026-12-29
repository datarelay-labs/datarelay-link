# test-update-rollback.ps1 — update failure restores snapshotted files
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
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
    Set-Content -LiteralPath (Get-FrpFrpcPath) -Value 'ORIGINAL_BINARY'
    Set-Content -LiteralPath (Get-FrpVersionPath) -Value "PROJECT_VERSION=1.0.0`n"

    $origToml = (Get-Content -LiteralPath (Get-FrpTomlPath) -Raw).Trim()
    $origState = (Get-Content -LiteralPath (Get-FrpStatePath) -Raw).Trim()
    $origVer = (Get-Content -LiteralPath (Get-FrpVersionPath) -Raw).Trim()

    $clientPath = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
    $clientText = Get-Content -LiteralPath $clientPath -Raw
    $m = [regex]::Match($clientText, '(?ms)^function Invoke-FrpClientUpdate \{.*?\n\}')
    Assert-FrpTrue $m.Success 'found Invoke-FrpClientUpdate'
    Invoke-Expression $m.Value

    $script:running = $true
    $script:stops = 0
    $script:starts = 0
    $script:allowPausedInstall = $false
    $script:denyCandidate = $true
    $script:denyRestore = $false
    function Get-FrpClientStatus { return @{Running=$script:running;Pid=42;RuntimeIntent='active'} }
    function Stop-FrpClient { $script:stops++; $script:running=$false; return $true }
    function Start-FrpClient {
        $script:starts++
        if ($script:denyRestore) { throw 'fixture OS denies restored binary' }
        $script:running=$true
        # Real Start-FrpClient writes active intent; legacy absence must survive.
        Set-FrpClientRuntimeIntent -Intent active
        return 43
    }
    function Install-FrpWindowsBinary {
        param($DownloadUrl, $ExpectedSha256, $StageDirectory)
        Assert-FrpTrue ($script:running -or $script:allowPausedInstall) 'download and extraction happen before stop'
        Assert-FrpTrue ([bool]$StageDirectory) 'candidate must be staged separately'
        $path=Join-Path $StageDirectory 'frpc.exe'
        Set-Content -LiteralPath $path -Value 'NEW_BINARY'
        return $path
    }
    function Assert-FrpEngineExecutable {
        param($Path)
        if ($Path -ne (Get-FrpFrpcPath) -and $script:denyCandidate) {
            throw 'ERROR: FRP_EXECUTION_BLOCKED: fixture denied candidate'
        }
        if ($Path -eq (Get-FrpFrpcPath) -and $script:denyRestore) {
            throw 'ERROR: FRP_EXECUTION_BLOCKED: fixture denied installed engine'
        }
    }
    $DownloadUrl = 'https://example.test/frp.zip'
    $ExpectedSha256 = 'a' * 64
    $rc = Invoke-FrpClientUpdate
    Assert-FrpEqual 1 $rc 'blocked staged candidate rejected'
    Assert-FrpEqual 0 $script:stops 'preflight denial preserves current process'
    Assert-FrpEqual 0 $script:starts 'no restart on preflight failure'
    Assert-FrpEqual 'ORIGINAL_BINARY' ((Get-Content -LiteralPath (Get-FrpFrpcPath) -Raw).Trim()) 'installed binary unchanged'
    $script:denyCandidate = $false
    $env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE = '1'
    $rc = Invoke-FrpClientUpdate
    Assert-FrpEqual 1 $rc 'update returns failure'
    Assert-FrpEqual 'ORIGINAL_BINARY' ((Get-Content -LiteralPath (Get-FrpFrpcPath) -Raw).Trim()) 'exe restored'
    Assert-FrpEqual $origToml ((Get-Content -LiteralPath (Get-FrpTomlPath) -Raw).Trim()) 'toml restored'
    Assert-FrpEqual $origState ((Get-Content -LiteralPath (Get-FrpStatePath) -Raw).Trim()) 'state restored'
    Assert-FrpEqual $origVer ((Get-Content -LiteralPath (Get-FrpVersionPath) -Raw).Trim()) 'version restored'

    Assert-FrpEqual 1 $script:stops 'one stop only after successful preflight'
    Assert-FrpTrue $script:running 'prior runtime verified after rollback'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Join-Path (Get-FrpStateDir) 'runtime-intent.json'))) 'legacy intent absence preserved'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath))) 'completed rollback clears active journal'
    $script:denyRestore = $true
    $rc = Invoke-FrpClientUpdate
    Assert-FrpEqual 1 $rc 'failed rollback returns failure'
    Assert-FrpTrue (-not $script:running) 'OS denial cannot imply restored runtime'
    $journal = Get-Content -LiteralPath (Get-FrpEngineUpdateJournalPath) -Raw | ConvertFrom-Json
    Assert-FrpEqual 'RECOVERY_REQUIRED' $journal.phase 'failed rollback journal retained'
    $stopCount = $script:stops
    $rc = Invoke-FrpClientUpdate
    Assert-FrpEqual 1 $rc 'unresolved transaction prevents another engine update'
    Assert-FrpEqual $stopCount $script:stops 'unresolved journal preserves evidence'
    # Explicit retry runs the recovery transaction, not another download.
    $script:denyRestore = $false
    $env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE = '0'
    $statePath = Get-FrpStatePath
    $originalBytes = [IO.File]::ReadAllBytes($statePath)
    Add-Content -LiteralPath $statePath -Value ' '
    Assert-FrpEqual 1 (Invoke-FrpClientUpdate) 'changed enrolled configuration refuses recovery'
    Assert-FrpTrue (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) 'changed state retains journal'
    [IO.File]::WriteAllBytes($statePath,$originalBytes)
    $identityPath = Get-FrpIdentityPubPath
    $identityBytes = [IO.File]::ReadAllBytes($identityPath)
    Add-Content -LiteralPath $identityPath -Value ' '
    Assert-FrpEqual 1 (Invoke-FrpClientUpdate) 'changed identity refuses recovery'
    [IO.File]::WriteAllBytes($identityPath,$identityBytes)
    $journalPath=Get-FrpEngineUpdateJournalPath
    $journalBytes=[IO.File]::ReadAllBytes($journalPath)
    $record=Get-Content -LiteralPath $journalPath -Raw | ConvertFrom-Json
    $backupEngine=Join-Path $record.backup 'frpc.exe'
    $backupBytes=[IO.File]::ReadAllBytes($backupEngine)
    Add-Content -LiteralPath $backupEngine -Value 'tampered'
    Assert-FrpEqual 1 (Invoke-FrpClientUpdate) 'tampered backup rejected'
    Assert-FrpEqual 'ORIGINAL_BINARY' ((Get-Content -LiteralPath (Get-FrpFrpcPath) -Raw).Trim()) 'tampered backup never installed'
    [IO.File]::WriteAllBytes($backupEngine,$backupBytes)
    $record.backup=(Get-FrpWindowsRoot)
    [IO.File]::WriteAllText($journalPath,($record | ConvertTo-Json -Depth 8))
    Assert-FrpEqual 1 (Invoke-FrpClientUpdate) 'backup outside fixed update root rejected'
    [IO.File]::WriteAllBytes($journalPath,$journalBytes)
    $failure=''
    try { Invoke-FrpV24LifecycleSync | Out-Null } catch { $failure=$_.Exception.Message }
    Assert-FrpTrue ($failure -match 'RECOVERY_REQUIRED') 'background lifecycle cannot mutate pending recovery'
    Assert-FrpTrue (Test-Path -LiteralPath $journalPath) 'journal retained across refusal'
    Set-FrpClientRuntimeIntent -Intent paused
    $startsBefore = $script:starts
    Assert-FrpEqual 0 (Invoke-FrpClientUpdate) 'verified interrupted transaction recovered'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath))) 'verified recovery clears journal'
    Assert-FrpEqual $startsBefore $script:starts 'recovery never reactivates relay before explicit synchronization'
    Assert-FrpTrue (-not $script:running) 'recovered files are not proof of live readiness'
    Assert-FrpEqual 'paused' ((Get-Content -LiteralPath (Join-Path (Get-FrpStateDir) 'runtime-intent.json') -Raw | ConvertFrom-Json).intent) 'newer pause intent preserved'
    Assert-FrpEqual 'ORIGINAL_BINARY' ((Get-Content -LiteralPath (Get-FrpFrpcPath) -Raw).Trim()) 'recovered prior engine'
    # F-14: a file that did not exist before the update (no frpc.exe yet) must be removed again by
    # the rollback; restoring only snapshotted files would leave the failed replacement behind.
    # The recovered engine above is removed to model a host whose engine file did not exist;
    # force the post-replacement failure again so the rollback path runs.
    $script:allowPausedInstall = $true
    $env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE = '1'
    Remove-Item -LiteralPath (Get-FrpFrpcPath) -Force
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) 'precondition: frpc.exe absent before the update'
    $result = @(Invoke-FrpClientUpdate 6>&1)
    Assert-FrpEqual 1 $result[-1] 'update on a host without an engine returns failure'
    Assert-FrpTrue (($result | Out-String) -match 'simulated failure after binary replace') 'absent engine fixture reaches actual replacement'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) 'rollback removes the engine file that did not exist before'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath))) 'rollback of an absent engine clears the journal'
    $env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE = '0'

    Write-FrpTestPass 'test-update-rollback'
} finally {
    Remove-Item Env:FRP_WINDOWS_FAIL_AFTER_BINARY_REPLACE -ErrorAction SilentlyContinue
    Remove-FrpWindowsTestRoot
}
