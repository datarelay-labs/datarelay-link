# test-agent-robustness.ps1 - results, files and messages of the Windows Agent that must hold
# when the Server, the disk or an update does not behave
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

function Get-TestFailure { param([scriptblock]$Action) try { $null = & $Action; return '' } catch { return [string]$_.Exception.Message } }

try {
    # -- the result of an AI job ---------------------------------------------------
    $secret = 'C:\private\name.txt'
    foreach ($case in @(
            @(2, 'NOT_FOUND', 'File does not exist'), @(3, 'NOT_FOUND', 'File does not exist'),
            @(32, 'ERROR', '^IN_USE'), @(5, 'DENY', '^ACCESS_DENIED'), @(112, 'ERROR', '^NO_SPACE'), @(223, 'ERROR', '^TOO_LARGE'))) {
        $failure = New-Object IO.IOException($secret, [int](0x80070000L + $case[0] - 0x100000000L))
        $answer = Get-FrpNativeAiFailure (New-Object Exception('outer', $failure))
        Assert-FrpEqual $case[1] $answer.result ('result of Windows error {0}' -f $case[0])
        Assert-FrpTrue ($answer.error -match $case[2]) ('class of Windows error {0}' -f $case[0])
        Assert-FrpTrue (-not $answer.error.Contains($secret)) 'no local path in the answer'
    }
    Assert-FrpTrue ((Get-FrpNativeAiFailure (New-Object Exception('Native execution is not opted in'))).error -match '^NOT_APPROVED') 'not approved'
    Assert-FrpEqual 'Native Agent operation rejected or unavailable' (Get-FrpNativeAiFailure (New-Object Exception($secret))).error 'anything else stays closed'

    $script:Sent = New-Object System.Collections.ArrayList
    $script:Answers = New-Object System.Collections.Queue
    function Invoke-FrpV24MgmtRequest {
        param($Method, $Path, $Body, $TimeoutSec)
        $null = $script:Sent.Add([string]$Body.claim_token)
        $answer = $script:Answers.Dequeue()
        if ($answer -is [string]) { throw $answer }
        return $answer
    }
    $script:Answers.Enqueue('ERROR: server is busy'); $script:Answers.Enqueue('ERROR: the request to the Link Server failed: HTTP 502')
    $script:Answers.Enqueue([pscustomobject]@{ ok = $true })
    Send-FrpNativeAiResult @{ claim_token = 'same' }
    Assert-FrpEqual 'same,same,same' ($script:Sent -join ',') 'the same result is offered again'
    $script:Answers.Enqueue('ERROR: rejected 403')
    Assert-FrpTrue ((Get-TestFailure { Send-FrpNativeAiResult @{ claim_token = 'x' } }) -match 'rejected') 'a refusal is not repeated'
    $script:Answers.Enqueue('ERROR: server is busy')
    Assert-FrpTrue ((Get-TestFailure { Send-FrpNativeAiResult @{ claim_token = 'x' } -Seconds 0 }) -match 'busy') 'it ends'
    Assert-FrpTrue (Test-FrpWorkerReceiptClass 'SERVER_BUSY') 'a busy Server can be recorded'

    # -- files ------------------------------------------------------------------------
    $root = Get-FrpWindowsRoot
    $file = Join-Path $root 'name.txt'
    $korean = -join [char[]](0xD3EC, 0xD138)
    [IO.File]::WriteAllText("$file.tmp", $korean)
    Move-FrpFileIntoPlace -Source "$file.tmp" -Destination $file
    [IO.File]::WriteAllText("$file.tmp", $korean + '2')
    Move-FrpFileIntoPlace -Source "$file.tmp" -Destination $file
    Assert-FrpEqual ($korean + '2') (Read-FrpUtf8File $file) 'replaced, and read as UTF-8'
    Assert-FrpTrue (-not (Test-Path -LiteralPath "$file.tmp")) 'no file left beside it'
    $lib = Join-Path $PSScriptRoot '../../windows'
    $forced = @(Get-ChildItem -LiteralPath (Join-Path $lib 'lib') -Filter '*.ps1' | Select-String -Pattern '\bMove-Item -LiteralPath .*-Force')
    Assert-FrpEqual 0 $forced.Count 'no state file is deleted before its successor is there'

    [IO.File]::WriteAllText((Get-FrpTomlPath), 'auth.token = "' + (Escape-FrpTomlString 'a\b"c') + '"' + "`n")
    Assert-FrpEqual 'a\b"c' (Get-FrpTokenFromToml) 'the token as it was written'

    1..5 | ForEach-Object { $null = New-Item -ItemType Directory -Path (Join-Path (Get-FrpBackupDir) ('update-2026010{0}000000-0123abcd' -f $_)) -Force }
    $null = New-Item -ItemType Directory -Path (Join-Path (Get-FrpBackupDir) 'update-by-hand') -Force
    [IO.File]::WriteAllText((Get-FrpEngineUpdateJournalPath), '{}')
    Remove-FrpOldBackup -Prefix 'update'
    Assert-FrpEqual 6 @(Get-ChildItem -LiteralPath (Get-FrpBackupDir) -Directory).Count 'nothing goes while an update waits for recovery'
    Remove-Item -LiteralPath (Get-FrpEngineUpdateJournalPath)
    Remove-FrpOldBackup -Prefix 'update'
    $left = @(Get-ChildItem -LiteralPath (Get-FrpBackupDir) -Directory | Sort-Object Name | ForEach-Object Name)
    Assert-FrpEqual 'update-20260103000000-0123abcd,update-20260104000000-0123abcd,update-20260105000000-0123abcd,update-by-hand' ($left -join ',') 'the newest three stay'

    # -- the customer proxy file --------------------------------------------------------
    $path = Get-FrpCustomerProxyPath
    [IO.File]::WriteAllText($path, 'not readable')
    function Get-FrpVerifiedServiceIds { return @() }
    function Update-FrpCustomerProxyRuntime { param($Expected) if ([IO.File]::ReadAllText($path) -ne 'not readable') { throw 'did not start' } }
    function Test-FrpCustomerProxyRoute { param($Proxy) }
    Assert-FrpEqual 'did not start' (Get-TestFailure { Set-FrpCustomerProxy -Proxy (ConvertTo-FrpCustomerProxy -Url 'http://proxy.example:80') }) 'the reason'
    Assert-FrpEqual 'not readable' ([IO.File]::ReadAllText($path)) 'the file as it was, not "no proxy"'
    Remove-Item -LiteralPath $path

    # -- what a command says ------------------------------------------------------------
    Assert-FrpTrue (Test-FrpV24OfflineEligibleError 'ERROR: the request to the Link Server failed: x') 'no connection'
    Assert-FrpTrue (-not (Test-FrpV24OfflineEligibleError 'ERROR: the certificate of the Server was not accepted (TrustFailure): x')) 'a refused certificate is no missing connection'
    $record = [pscustomobject]@{ id = 'web'; destination = 'this-host'; service_object = 'http'; status = 'DEGRADED'; reason = 'target does not answer'; enabled = $true; remote_port = 6001 }
    $text = Format-FrpV24RemoteRecord -Item $record -Catalog $null
    Assert-FrpTrue ($text -match 'Reason +: target does not answer') 'the reason is shown'
    Assert-FrpTrue ($text -match 'Next ') 'and what to do'

    $bundle = Join-Path $root 'bundle.yaml'
    [IO.File]::WriteAllText($bundle, "configurationBundle:`n  context: agent`n  remoteServices: null`n")
    Assert-FrpEqual 0 @((Read-FrpV24AgentBundle -Path $bundle).remoteServices | Where-Object { $_ }).Count 'null declares nothing'
    [IO.File]::WriteAllText($bundle, 'configurationBundle:' + ('#' * 1048576))
    Assert-FrpTrue ((Get-TestFailure { Read-FrpV24AgentBundle -Path $bundle }) -match 'larger than 1 MiB') 'the limit of the input'

    . (Join-Path $lib 'lib/FrpInteractive.ps1')
    Assert-FrpTrue ('system execution configure' -in @(Get-FrpInteractivePaths)) 'the approval of AI execution can be completed'

    Write-FrpTestPass 'test-agent-robustness'
} finally {
    Remove-FrpWindowsTestRoot
}
