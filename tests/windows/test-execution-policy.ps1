# test-execution-policy.ps1 - AI execution on a Windows host is decided on the Server and enforced here
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

function Get-TestFailure { param([scriptblock]$Action) try { $null = & $Action; return '' } catch { return [string]$_.Exception.Message } }

try {
    # The folder of the test belongs to the account that runs it; the real check has tests of its own.
    function Test-FrpAiProfileAcl { param([string]$Path) return (Test-Path -LiteralPath $Path -PathType Leaf) }
    function Test-FrpExecutionTreeAcl { return $true }
    function Restrict-FrpFileAcl { param([string]$Path) }
    function Test-FrpIsEnrolled { return $true }
    if (-not (Test-FrpIsWindowsHost)) {
        # No drive letters here; the decisions are the same. The real paths are checked on Windows.
        function ConvertTo-FrpAiWindowsPath { param([string]$Path) return $Path.TrimEnd('/') }
        function Resolve-FrpAiFolder { param([string]$Path) if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw 'This folder does not exist.' }; return $Path }
    }
    $script:Key = (New-FrpEcdsaIdentity).PrivatePem
    function Read-FrpIdentityKey { return $script:Key }
    function Read-FrpClientState { return [pscustomobject]@{ machine_id = ('a' * 32) } }
    $null = New-Item -ItemType Directory -Path (Get-FrpStateDir) -Force
    $folder = (New-Item -ItemType Directory -Path (Join-Path (Get-FrpWindowsRoot) 'Data') -Force).FullName.Replace('\', '/')
    $profilePath = Get-FrpAiExecutorProfilePath

    # The same text as the Server hashes: PEM with 64 characters in a line, LF and one at the end.
    $pem = ([string](Get-FrpPublicKeyPem -PrivatePem $script:Key)).Replace("`r`n", "`n").Trim() + "`n"
    Assert-FrpTrue ($pem -cmatch '^-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/]{64}\n)+[A-Za-z0-9+/=]{1,64}\n-----END PUBLIC KEY-----\n$') 'the canonical form of the public key'
    $enrollment = Get-FrpExecutionEnrollment
    Assert-FrpTrue ($enrollment -cmatch '^[0-9a-f]{64}$') 'its digest'

    function New-Decision {
        param([long]$Serial, [string]$Id, $Roots = @($folder), $Commands = $true, $Administrative = $true, [switch]$Withdraw, [string]$Target = ('a' * 32), [string]$Enrolled = $enrollment)
        $policy = $null
        if (-not $Withdraw) { $policy = @{ default = 'SYSTEM'; accounts = @{ SYSTEM = @{ administrative = $Administrative; roots = @($Roots); commands = $Commands } } } }
        # What a signed answer looks like after it was read.
        return (ConvertTo-FrpPlainObject (ConvertFrom-FrpJson -Json (ConvertTo-Json -Depth 8 -Compress -InputObject @{
            version = 1; host = $Target; enrollment = $Enrolled; serial = $Serial; id = ($Id * 64); policy = $policy })))
    }

    Assert-FrpEqual 'none' (Get-FrpExecutionReport).state 'nothing is approved from the start'
    Assert-FrpTrue ($null -eq (Get-FrpExecutionReport).managed.policy) 'and no decision is known'
    Assert-FrpEqual 'applied' (Invoke-FrpExecutionPolicy -Policy (New-Decision 1 'b')).state 'a decision of the Server'
    $approved = Get-FrpAiExecutorProfile -ForStatus
    Assert-FrpEqual 'S-1-5-18' $approved.AccountSid 'the account'
    Assert-FrpTrue $approved.AllowCommandExec 'commands'
    Assert-FrpEqual ($folder + '/**') ($approved.Patterns -join ',') 'the folder'
    $report = Get-FrpExecutionReport
    Assert-FrpEqual ('b' * 64) $report.managed.generation 'the Server can compare what runs with its decision'
    Assert-FrpEqual 'applied' $report.managed.policy.state 'and learns the result'
    Assert-FrpEqual $folder ($report.managed.scope.roots -join ',') 'and the scope'
    $null = Get-FrpCanonicalJson -Object $report
    $bytes = [IO.File]::ReadAllText($profilePath)
    Assert-FrpEqual 'applied' (Invoke-FrpExecutionPolicy -Policy (New-Decision 1 'b')).state 'the same decision again'
    Assert-FrpEqual $bytes ([IO.File]::ReadAllText($profilePath)) 'changes nothing, so running jobs go on'

    # -- only its own present decision ---------------------------------------------------
    foreach ($case in @(
            @((New-Decision 2 'c' -Target ('d' * 32)), 'another host'),
            @((New-Decision 2 'c' -Enrolled ('0' * 64)), 'earlier enrollment'),
            @((New-Decision 1 'c'), 'later one has replaced'))) {
        Assert-FrpTrue ((Get-TestFailure { Invoke-FrpExecutionPolicy -Policy $case[0] }) -match $case[1]) $case[1]
    }
    $wrong = New-Decision 2 'c'; $wrong['extra'] = 1
    Assert-FrpTrue ((Get-TestFailure { Invoke-FrpExecutionPolicy -Policy $wrong }) -match 'unknown form') 'unknown form'
    Assert-FrpEqual $bytes ([IO.File]::ReadAllText($profilePath)) 'none of them changed the approval'
    Assert-FrpEqual 'withdrawn' (Invoke-FrpExecutionPolicy -Policy (New-Decision 2 'c' -Withdraw)).state 'a withdrawal'
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'ends it'
    Assert-FrpTrue ((Get-TestFailure { Invoke-FrpExecutionPolicy -Policy (New-Decision 1 'b') }) -match 'later one has replaced') 'the earlier approval does not come back'

    # -- what cannot be carried out ---------------------------------------------------------
    $null = Invoke-FrpExecutionPolicy -Policy (New-Decision 3 'd')
    $receipt = Invoke-FrpExecutionPolicy -Policy (New-Decision 4 'e' -Administrative $false)
    Assert-FrpEqual 'refused' $receipt.state 'SYSTEM needs an approval as an administrator'
    Assert-FrpTrue ($receipt.reason -match 'administrator') 'and the reason is reported'
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'the earlier approval was replaced all the same'
    Assert-FrpTrue ((Invoke-FrpExecutionPolicy -Policy (New-Decision 5 'f' -Roots @($folder + '/missing'))).reason -match 'does not exist') 'a missing folder'
    Assert-FrpEqual 'refused' (Invoke-FrpExecutionPolicy -Policy (New-Decision 6 'f' -Roots @() -Commands $false)).state 'nothing at all'

    # -- the stop of this host ---------------------------------------------------------------
    $null = Invoke-FrpExecutionPolicy -Policy (New-Decision 7 'a')
    Set-FrpExecutionBlock -Blocked $true
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'a block ends the approval'
    Assert-FrpTrue (Get-FrpExecutionReport).managed.blocked 'and is reported'
    Assert-FrpEqual 'blocked' (Invoke-FrpExecutionPolicy -Policy (New-Decision 8 'b')).state 'the Server cannot lift it'
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'nothing is approved'
    Set-FrpExecutionBlock -Blocked $false
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'lifting it approves nothing by itself'
    Assert-FrpEqual 'applied' (Invoke-FrpExecutionPolicy -Policy (New-Decision 8 'b')).state 'the present decision applies again'

    # configure lifts a stop and does nothing else; without one it only shows the state.
    $before = [IO.File]::ReadAllText($profilePath)
    function Test-FrpExecutionTreeAcl { $true }
    function Test-FrpIsEnrolled { $true }
    $shown = Set-FrpAiExecution 6>&1 | Out-String
    Assert-FrpTrue ($shown -match 'nothing to lift\. No changes were applied\.') 'configure without a stop'
    Assert-FrpEqual $before ([IO.File]::ReadAllText($profilePath)) 'and the approval stays'
    $shown = Show-FrpAiExecution -Overview 6>&1 | Out-String
    foreach ($command in @('drlink system execution withdraw', 'drlink system execution configure')) { Assert-FrpTrue ($shown.Contains($command)) "the short command names $command" }
    Assert-FrpTrue (-not (Show-FrpAiExecution 6>&1 | Out-String).Contains('system execution withdraw')) 'the status only reports'

    # A stop whose second half failed counts all the same, and asking again completes it.
    $bytes = [IO.File]::ReadAllText($profilePath)
    Set-FrpExecutionBlock -Blocked $true
    [IO.File]::WriteAllText($profilePath, $bytes)
    Assert-FrpTrue ($null -eq (Get-FrpAiExecutorProfile -ForStatus)) 'an approval that is left over is of no use'
    Assert-FrpTrue ($null -eq (Get-FrpExecutionReport).managed.generation) 'and is not reported'
    Assert-FrpEqual 0 (Clear-FrpAiExecution) 'the stop once more'
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'removes it'
    [IO.File]::WriteAllText($profilePath, $bytes)
    Set-FrpExecutionBlock -Blocked $false
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'and the end of the stop does not bring it back'

    # A damaged record refuses AI commands and does not stand in the way of a stop.
    $null = Invoke-FrpExecutionPolicy -Policy (New-Decision 8 'b')
    [IO.File]::WriteAllText((Get-FrpExecutionReceiptPath), '{')
    Assert-FrpTrue ($null -eq (Get-FrpAiExecutorProfile -ForStatus)) 'a damaged record refuses'
    Set-FrpExecutionBlock -Blocked $true
    Assert-FrpTrue (Read-FrpExecutionReceipt).blocked 'the stop replaces it'
    Assert-FrpTrue (-not (Test-Path -LiteralPath $profilePath)) 'and ends the approval'
    Set-FrpExecutionBlock -Blocked $false

    # A decision that is being carried out holds the lock: a stop waits for it and has the last word.
    $script:OtherChange = New-Object IO.FileStream((Join-Path (Get-FrpStateDir) 'ai-execution-policy.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $script:Naps = 0
    function Start-Sleep { param($Milliseconds, $Seconds) $script:Naps += 1; $script:OtherChange.Dispose() }
    Set-FrpExecutionBlock -Blocked $true
    Assert-FrpEqual 1 $script:Naps 'a stop waits for the decision that is being carried out'
    Assert-FrpTrue (Read-FrpExecutionReceipt).blocked 'and then counts'
    Set-FrpExecutionBlock -Blocked $false
    Remove-Item Function:\Start-Sleep

    # -- another enrollment, and an approval from before ------------------------------------------
    $script:Key = (New-FrpEcdsaIdentity).PrivatePem
    Assert-FrpEqual 0 (Read-FrpExecutionReceipt).serial 'another enrollment knows no decision'
    Remove-Item -LiteralPath (Get-FrpExecutionReceiptPath)
    [IO.File]::WriteAllText($profilePath, '{"enabled":true,"account_sid":"S-1-5-18","allowed_roots":["C:/Windows"],"allow_command_exec":true}')
    $report = Get-FrpExecutionReport
    Assert-FrpEqual 'approved' $report.state 'an approval that was made on the host goes on'
    Assert-FrpTrue ($null -eq $report.managed.policy -and $report.managed.generation -cmatch '^[0-9a-f]{64}$') 'and is reported as its own'

    # -- the heartbeat ------------------------------------------------------------------------------
    $script:Heartbeats = 0
    function Invoke-FrpAgentLifecycle {
        param([string]$State, $RemoteServiceResults)
        $script:Heartbeats += 1
        return (ConvertTo-FrpPlainObject (@{ reconcile_required = $false; execution_policy = (New-Decision 1 'c' -Enrolled (Get-FrpExecutionEnrollment)) }))
    }
    function Invoke-FrpWithClientLock { param([scriptblock]$Action) return 0 }
    function Invoke-FrpWebHeartbeat { param($Heartbeat) }
    $cycle = Invoke-FrpLifecycleWorkerCycle -LifecycleDue
    Assert-FrpEqual 'SYNC_OK' $cycle.Lifecycle 'the services go on'
    Assert-FrpEqual ('c' * 64) (Get-FrpExecutionGeneration) 'the decision of the heartbeat is carried out'
    Assert-FrpEqual 2 $script:Heartbeats 'and reported at once'
    $null = Invoke-FrpLifecycleWorkerCycle -LifecycleDue
    Assert-FrpEqual 3 $script:Heartbeats 'the same decision once more is no news'
    Write-FrpTestPass 'test-execution-policy'
} finally {
    Remove-FrpWindowsTestRoot
}
