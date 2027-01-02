# Native Win32 paths/handles, signed worker dispatch, and bounded commands.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    Assert-FrpTrue (-not (Get-FrpAiExecutorProfile)) 'fresh install does not opt in'
    Assert-FrpEqual 'C:/Data/report.txt' (ConvertTo-FrpAiWindowsPath 'c:\Data\report.txt') 'native path canonical form'
    foreach ($bad in @('C:relative','\\server\share\file','\\?\C:\Data\file','C:/Data/../file','C:/Data/file:stream','C:/Data/NUL.txt','C:/Data/COM1.log','C:/Data/CONIN$','C:/Data/report.','C:/Data/report ','C:/Data/%2e%2e/file','C:/Data/SHORT~1','C:/Data//file','C:/Data/*.txt')) {
        Assert-FrpTrue (-not (Test-FrpAiWindowsPathScope $bad @('/**'))) ('reject unsafe path '+$bad)
    }
    Assert-FrpTrue (Test-FrpAiWindowsPathScope 'C:/Data/a.txt' @('C:/Data/**')) 'in scope'
    Assert-FrpTrue (-not (Test-FrpAiWindowsPathScope 'C:/Data-other/a.txt' @('C:/Data/**'))) 'component boundary'
    Assert-FrpTrue (-not (Test-FrpAiWindowsPathScope 'C:/data/a.txt' @('C:/Data/**'))) 'case-sensitive scope'
    Assert-FrpTrue (-not (Test-FrpAiWindowsPathScope 'C:/Data/a.txt' @('/Data/**'))) 'no POSIX scope reinterpretation'
    # Compile Win32 helper declarations on every PS engine; only execute on Windows.
    $source=Get-Content -LiteralPath (Join-Path $script:WindowsLib 'FrpAiExecutor.ps1') -Raw
    Assert-FrpTrue ($source -match '(?s)\$claimStarted = \[System\.Diagnostics\.Stopwatch\]::StartNew\(\).*?/v1/ai-jobs/claim.*?\$claimElapsedMs = \$claimStarted\.ElapsedMilliseconds') 'AI claim deadline uses monotonic request elapsed time'
    Assert-FrpTrue ($source -match '\$job\.deadline_at = \[DateTimeOffset\]::UtcNow\.AddMilliseconds\(\$remainingMs\)') 'AI job deadline is bounded from claim request start'
    $continuePreference = '$' + 'ErrorActionPreference=' + "'Continue'"
    Assert-FrpTrue ($source.Contains($continuePreference)) 'user command resets wrapper error preference before invocation'
    foreach($match in [regex]::Matches($source,"(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@ -ErrorAction Stop")) {
        Add-Type -TypeDefinition $match.Groups[1].Value -ErrorAction Stop
    }
    Assert-FrpTrue ([bool]('Drlink.NativeAiFiles' -as [type])) 'file helper compiled'
    Assert-FrpTrue ([bool]('Drlink.NativeAiCommand' -as [type])) 'command helper compiled'
    # What the wrapper reports as the exit status, on every PS engine.
    $wrapped=[regex]::Match($source,"(?s)\`$wrapper = @'\r?\n(.*?)\r?\n'@").Groups[1].Value
    Assert-FrpTrue ($wrapped.Length -gt 0) 'the command wrapper is found'
    $engine=(Get-Process -Id $PID).Path
    function Wrapped([string]$Command) {
        $info=New-Object Diagnostics.ProcessStartInfo $engine,('-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapped)))
        $info.UseShellExecute=$false;$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
        $child=[Diagnostics.Process]::Start($info)
        $said=$child.StandardError.ReadToEndAsync()
        # As the product sends it: one line that ends with LF on Windows as well.
        $sent=[Text.Encoding]::ASCII.GetBytes([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Command))+"`n")
        $child.StandardInput.BaseStream.Write($sent,0,$sent.Length);$child.StandardInput.Close()
        $shown=$child.StandardOutput.ReadToEnd();$child.WaitForExit()
        return @{exit=$child.ExitCode;out=$shown;err=$said.Result}
    }
    $native="& '"+$engine+"' -NoProfile -Command 'exit {0}'"
    foreach ($case in @(
            @(1,"Get-Item -LiteralPath '/no/such/item'",'a cmdlet that failed at the end'),
            @(1,"Get-Item -LiteralPath '/no/such/item' # the end",'the same before a comment'),
            @(1,"Write-Output shown; Write-Error refused",'an error at the end'),
            @(1,"throw 'refused'",'an exception'),
            @(0,"Get-Item -LiteralPath '/no/such/item'; Write-Output after",'an error that the command went on after'),
            @(0,"Write-Output shown",'success'),
            @(0,"param([int]`$n=1) Write-Output `$n",'a param block'),
            @(0,"end { Write-Output shown }",'a named block'),
            @(7,"exit 7",'exit'),
            @(3,($native -f 3),'a program'),
            @(0,($native -f 0),'a program that succeeded'),
            @(1,(($native -f 0)+"; Get-Item -LiteralPath '/no/such/item'"),'a cmdlet that failed after a program'),
            @(0,("& '"+$engine+"' -NoProfile -Command '[Console]::Error.WriteLine(1); exit 0' 2>&1"),'a program that succeeded and wrote to stderr'),
            @(1,"Write-Output shown ``",'a command that ends in the middle'),
            @(1,'$x =','an incomplete assignment'))) {
        $ran=Wrapped $case[1]
        Assert-FrpEqual $case[0] $ran.exit ('exit status of '+$case[2]+': '+$ran.out+$ran.err)
    }
    $ran=Wrapped 'Write-Output shown`'
    Assert-FrpTrue ($ran.exit -eq 0 -and $ran.out -notmatch 'True') ('nothing is added to a word that ends in a backtick: '+$ran.out)
    Assert-FrpTrue ((Wrapped "Get-Item -LiteralPath '/no/such/item'").err -match 'no.such.item') 'the error is shown'
    if (Test-FrpIsWindowsHost) {
        $root = ConvertTo-FrpAiWindowsPath (Get-FrpWindowsRoot)
        $dir = Join-Path (Get-FrpWindowsRoot) 'ai-fixture'
        New-Item -ItemType Directory -Path $dir | Out-Null
        $local = ConvertTo-FrpAiWindowsPath $dir
        $profile=[pscustomobject]@{Patterns=@($local+'/**');AllowCommandExec=$false}
        $path=$local+'/sample.txt'
        function Job($cap,$jobArgs,$patterns=@('/**')) {
            return @{capability=$cap;arguments=$jobArgs;patterns=$patterns;timeout=10;deadline_at=[DateTimeOffset]::UtcNow.AddSeconds(30).ToString('o')}
        }
        $result=Invoke-FrpNativeAiJob (Job 'write_file' @{path=$path;content='first'}) $profile
        Assert-FrpEqual 5 $result.bytes 'native file creation'
        $read=Invoke-FrpNativeAiJob (Job 'read_file' @{path=$path}) $profile
        Assert-FrpEqual 'first' ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($read.content_b64))) 'native read'
        $aclBefore=(Get-Acl -LiteralPath (Join-Path $dir 'sample.txt')).Sddl
        $result=Invoke-FrpNativeAiJob (Job 'write_file' @{path=$path;content='second'}) $profile
        Assert-FrpEqual 6 $result.bytes 'native overwrite'
        Assert-FrpEqual $aclBefore (Get-Acl -LiteralPath (Join-Path $dir 'sample.txt')).Sddl 'overwrite preserves ACL'
        Assert-FrpEqual 'DENY' (Invoke-FrpNativeAiJob (Job 'read_file' @{path=$path} @('C:/NoSuchScope/**')) $profile).result 'server scope denied'
        Assert-FrpEqual 'DENY' (Invoke-FrpNativeAiJob (Job 'write_file' @{path=($root+'/outside.txt');content='no'}) $profile).result 'local scope denied'
        Assert-FrpTrue (-not (Test-Path -LiteralPath (Join-Path (Get-FrpWindowsRoot) 'outside.txt'))) 'denied write has no effect'
        # A native hard link and directory junction must not escape the policy.
        $outside=Join-Path (Get-FrpWindowsRoot) 'outside-real.txt'
        Set-Content -LiteralPath $outside -Value 'outside'
        $hard=Join-Path $dir 'hardlink.txt'
        New-Item -ItemType HardLink -Path $hard -Target $outside -ErrorAction Stop | Out-Null
        Assert-FrpEqual 'DENY' (Invoke-FrpNativeAiJob (Job 'read_file' @{path=($local+'/hardlink.txt')}) $profile).result 'hardlink read denied'
        Assert-FrpEqual 'DENY' (Invoke-FrpNativeAiJob (Job 'write_file' @{path=($local+'/hardlink.txt');content='no'}) $profile).result 'hardlink write denied'
        $junction=Join-Path $dir 'junction'
        New-Item -ItemType Junction -Path $junction -Target (Get-FrpWindowsRoot) -ErrorAction Stop | Out-Null
        try {
            Assert-FrpEqual 'DENY' (Invoke-FrpNativeAiJob (Job 'read_file' @{path=($local+'/junction/outside-real.txt')}) $profile).result 'junction traversal denied'
        } finally {
            # Remove only the fixture link, not its target.
            [IO.Directory]::Delete($junction)
        }
        Assert-FrpTrue ((Invoke-FrpNativeAiJob (Job 'delete_file' @{path=$path}) $profile).deleted) 'native delete'
        Assert-FrpTrue (-not (Test-Path -LiteralPath (Join-Path $dir 'sample.txt'))) 'delete effect'
        Assert-FrpEqual 'DENY' (Invoke-FrpNativeAiJob (Job 'exec' @{command="Write-Output 'fixture'"}) $profile).result 'local command opt-in required'
        $profile.AllowCommandExec=$true
        $savedEncoding=[Console]::InputEncoding
        try {
            foreach ($encoding in @($savedEncoding,[Text.UTF8Encoding]::new($true),[Text.Encoding]::Unicode)) {
                [Console]::InputEncoding=$encoding
                $result=Invoke-FrpNativeAiJob (Job 'exec' @{command="Write-Output 'fixture'"}) $profile
                Assert-FrpEqual 0 $result.exit_status ("native bounded shell exit ("+$encoding.WebName+"): "+$result.stderr)
                Assert-FrpTrue ($result.stdout -match 'fixture') 'native shell output'
            }
            $stderrCommand = 'cmd.exe /d /c "echo first 1>&2 & echo second 1>&2" 2>&1; Write-Output after'
            $result=Invoke-FrpNativeAiJob (Job 'exec' @{command=$stderrCommand}) $profile
            Assert-FrpEqual 0 $result.exit_status ('redirected native stderr exit: '+$result.stderr)
            $shown=' (stdout: '+$result.stdout+' | stderr: '+$result.stderr+')'
            Assert-FrpTrue ($result.stdout -match 'after') ('redirected native stderr does not stop later commands'+$shown)
            # Windows PowerShell itself decides on which stream it shows the merged lines.
            foreach ($text in @('first','second')) { Assert-FrpTrue (($result.stdout+$result.stderr) -match $text) ('redirected native stderr is kept: '+$text+$shown) }
        } finally { [Console]::InputEncoding=$savedEncoding }
        $expired=Job 'write_file' @{path=$path;content='late'}
        $expired.deadline_at=[DateTimeOffset]::UtcNow.AddSeconds(-1).ToString('o')
        Assert-FrpTrue ((Invoke-FrpNativeAiJob $expired $profile).error -like 'EXPIRED:*') 'expired job rejected'
        Assert-FrpTrue (-not (Test-Path -LiteralPath (Join-Path $dir 'sample.txt'))) 'expired job has no effect'
        Write-FrpTestPass 'native AI Windows filesystem and execution'
    } else { Write-Host 'NATIVE_OS_TESTS=NOT_RUN (non-Windows compile/path checks only)' }
    # Long jobs have a supervisor of their own (test-native-ai-jobs.ps1). One that cannot
    # start must say so and never fall through to the synchronous 30-second shell path.
    $script:unsupportedNativeCommandCalls=0
    function Invoke-FrpNativeAiCommand {
        param($Command,$TimeoutMs,$Profile)
        $script:unsupportedNativeCommandCalls++
        throw 'Async job was incorrectly sent to synchronous executor'
    }
    $unsupportedProfile=[pscustomobject]@{Patterns=@();AllowCommandExec=$true}
    $unsupportedJob=@{capability='exec';arguments=@{op='job_start';job_command='must-not-run';command='must-not-run'};
        timeout=30;deadline_at=[DateTimeOffset]::UtcNow.AddSeconds(30).ToString('o')}
    $unsupportedResult=Invoke-FrpNativeAiJob $unsupportedJob $unsupportedProfile
    Assert-FrpEqual 'DENY' $unsupportedResult.result 'a long job that cannot start is refused'
    Assert-FrpTrue ($unsupportedResult.error -cmatch '^job_start rejected: [a-z_]+$') ('with a fixed reason: '+$unsupportedResult.error)
    Assert-FrpEqual 0 $script:unsupportedNativeCommandCalls 'async job never enters synchronous executor'
    # The worker never claims without opt-in. Once a signed job is claimed,
    # revoke local authority before execution and acknowledge the DENY once.
    $script:profileCalls=0; $script:claims=0; $script:completions=0
    function Get-FrpAiExecutorProfile { $script:profileCalls++; if ($script:profileCalls -eq 2) { return [pscustomobject]@{Patterns=@();AllowCommandExec=$false} }; return $null }
    function Test-FrpIsEnrolled { return $true }
    function Invoke-FrpV24MgmtRequest {
        param($Method,$Path,$Body,$TimeoutSec)
        if ($Path -eq '/v1/ai-jobs/claim') {
            $script:claims++
            Assert-FrpEqual 'windows' $Body.platform 'signed native dialect claim'
            Assert-FrpEqual 1 $Body.limit 'bounded claim'
            return @{jobs=@(@{id='job_0123456789abcdef';claim_token='atk_fixture';attempt_id='att_0123456789abcdef';capability='get_system_info';deadline_at=[DateTimeOffset]::UtcNow.AddSeconds(30).ToString('o')})}
        }
        if ($Path -eq '/v1/ai-jobs/complete') {
            $script:completions++
            Assert-FrpEqual 'atk_fixture' $Body.claim_token 'claim token preserved'
            Assert-FrpEqual 'att_0123456789abcdef' $Body.attempt_id 'attempt preserved'
            Assert-FrpEqual 'DENY' $Body.result.result 'revoked local opt-in denies claimed work'
            return @{ok=$true}
        }
        throw 'Unexpected fixture request'
    }
    Assert-FrpTrue (-not (Invoke-FrpNativeAiWorkerStep)) 'disabled worker does not claim'
    Assert-FrpEqual 0 $script:claims 'no disabled transport claim'
    Assert-FrpTrue (Invoke-FrpNativeAiWorkerStep) 'signed job completion path'
    Assert-FrpEqual 1 $script:claims 'one claim'
    Assert-FrpEqual 1 $script:completions 'one completion without re-execution'
    # What the Server has left for a job counts, not a new time of its own.
    $given=@{}
    $replaced=@{}
    foreach ($name in @('Invoke-FrpNativeAiJob','Get-FrpAiExecutorProfile','Invoke-FrpV24MgmtRequest','Send-FrpNativeAiResult')) { $replaced[$name]=(Get-Item "function:$name").ScriptBlock }
    function Get-FrpAiExecutorProfile { return [pscustomobject]@{Patterns=@();AllowCommandExec=$false} }
    function Invoke-FrpNativeAiJob { param($Job,$Profile) $given.left=([DateTimeOffset]::Parse($Job.deadline_at)-[DateTimeOffset]::UtcNow).TotalSeconds; return @{result='DENY'} }
    function Send-FrpNativeAiResult { param($Body) }
    foreach ($case in @(@(4000,4),@(90000,30),@($null,30),@(-5,0))) {
        function Invoke-FrpV24MgmtRequest {
            $job=[pscustomobject]@{id='job_0123456789abcdef';claim_token='atk_fixture';attempt_id='att_0123456789abcdef';capability='get_system_info';timeout=30;deadline_at='2020-01-01T00:00:00Z'}
            if ($null -ne $case[0]) { $job | Add-Member remaining_ms $case[0] }
            return @{jobs=@($job)}
        }
        $null=Invoke-FrpNativeAiWorkerStep
        Assert-FrpTrue ($given.left -le $case[1] -and $given.left -gt $case[1]-3) ('time left with remaining_ms='+$case[0]+': '+$given.left)
    }
    # A held claim of an idle host takes nothing from the job; an answer that comes later than the hold does.
    foreach ($case in @(@(0,2),@(3000,0))) {
        function Invoke-FrpV24MgmtRequest {
            param($Method,$Path,$Body,$TimeoutSec)
            $given.hold=$Body.wait_ms
            Start-Sleep -Milliseconds ($Body.wait_ms-2000+$case[0]+$(if ($case[0]) { 2000 } else { 0 }))
            return @{jobs=@([pscustomobject]@{id='job_0123456789abcdef';claim_token='atk_fixture';attempt_id='att_0123456789abcdef';capability='get_system_info';timeout=3;deadline_at='2020-01-01T00:00:00Z';remaining_ms=3000})}
        }
        $null=Invoke-FrpNativeAiWorkerStep
        Assert-FrpTrue ($given.left -le $case[1]+1 -and $given.left -gt $case[1]-1) ('time left after a claim of '+$given.hold+' ms that took '+$case[0]+' ms more: '+$given.left)
    }
    foreach ($name in $replaced.Keys) { Set-Item "function:$name" $replaced[$name] }
    # A healthy signed AI claim must not depend on Remote Service convergence.
    $script:cycleClaims=0
    $script:cycleSync=0
    $script:cycleProfile=$true
    $script:cycleEnrolled=$true
    $script:cycleFailure=$false
    function Test-FrpIsEnrolled { return $script:cycleEnrolled }
    function Get-FrpAiExecutorProfile { if ($script:cycleProfile) { return [pscustomobject]@{Patterns=@();AllowCommandExec=$false} }; return $null }
    function Invoke-FrpAgentLifecycle { param($State) return @{ok=$true} }
    function Invoke-FrpWithClientLock { param($Action) return (& $Action) }
    function Invoke-FrpV24LifecycleSync { $script:cycleSync++; return 1 }
    function Invoke-FrpNativeAiWorkerStep {
        $script:cycleClaims++
        if ($script:cycleFailure) { throw 'ERROR: Server management response failed integrity verification: SECRET_FIXTURE' }
        return $true
    }
    $cycle=Invoke-FrpLifecycleWorkerCycle -LifecycleDue -AiDue
    Assert-FrpEqual 'SYNC_FAILED' $cycle.Lifecycle 'sync failure is visible'
    Assert-FrpEqual 'CLAIM_OK' $cycle.Ai 'AI claim independent of sync failure'
    Assert-FrpEqual 1 $script:cycleClaims 'one claim after failed synchronization'
    $script:cycleFailure=$true
    $cycle=Invoke-FrpLifecycleWorkerCycle -AiDue
    Assert-FrpEqual 'INTEGRITY_FAILED' $cycle.Ai 'bounded error class'
    Assert-FrpTrue (($cycle | ConvertTo-Json -Compress) -notmatch 'SECRET_FIXTURE') 'no raw exception or credentials in worker status'
    $working=${function:Invoke-FrpNativeAiWorkerStep}
    function Invoke-FrpNativeAiWorkerStep { throw 'ERROR: Server management request failed: server is busy; retry later' }
    Assert-FrpEqual 'SERVER_BUSY' (Invoke-FrpLifecycleWorkerCycle -AiDue).Ai 'a refusal under load is not a failure'
    ${function:Invoke-FrpNativeAiWorkerStep}=$working
    foreach ($refused in 1..12) {
        $longest=[Math]::Min(5000, 250*[Math]::Pow(2,[Math]::Min(10,$refused-1)))
        $wait=Get-FrpBusyRetryMilliseconds -Refused $refused
        Assert-FrpTrue ($wait -ge [int]($longest/2) -and $wait -le $longest) "busy retry $refused waits $wait ms"
    }
    Assert-FrpTrue (Test-FrpClaimAgainSoon -Result 'SERVER_BUSY' -Refused 50) 'a busy Server is always asked again soon'
    foreach ($lost in 0..3) { Assert-FrpTrue (Test-FrpClaimAgainSoon -Result 'TRANSPORT_FAILED' -Refused $lost) "lost connection $lost in a row" }
    foreach ($result in @('TRANSPORT_FAILED','INTEGRITY_FAILED','AUTH_OR_REQUEST_REJECTED','WORKER_FAILED','CLAIM_OK')) {
        Assert-FrpTrue (-not (Test-FrpClaimAgainSoon -Result $result -Refused 4)) "$result keeps its own pause"
    }
    $script:cycleProfile=$false
    $cycle=Invoke-FrpLifecycleWorkerCycle -AiDue
    Assert-FrpEqual 'LOCAL_PROFILE_UNAVAILABLE' $cycle.Ai 'missing local grant fails closed'
    Assert-FrpEqual 2 $script:cycleClaims 'no claim without local profile'
    $script:cycleEnrolled=$false
    $cycle=Invoke-FrpLifecycleWorkerCycle -LifecycleDue -AiDue
    Assert-FrpEqual 'NOT_ENROLLED' $cycle.Ai 'no claim when unenrolled'
    Assert-FrpEqual 1 $script:cycleSync 'no lifecycle sync when unenrolled'
    Assert-FrpEqual 2 $script:cycleClaims 'no additional claim when unenrolled'
    $script:cycleEnrolled=$true
    $script:cycleProfile=$true
    $script:cycleFailure=$false
    function Invoke-FrpAgentLifecycle { param($State) throw 'ERROR: lifecycle response HMAC verification failed' }
    $cycle=Invoke-FrpLifecycleWorkerCycle -LifecycleDue -AiDue
    Assert-FrpEqual 'INTEGRITY_FAILED' $cycle.Lifecycle 'lifecycle authentication error remains visible'
    Assert-FrpEqual 'CLAIM_OK' $cycle.Ai 'separately signed claim remains independently authenticated'
    # Receipt contains only fixed classifications; never arbitrary exception text.
    function Test-FrpAiProfileAcl { param($Path) return $true }
    Assert-FrpTrue ((Get-FrpWorkerReceipt).Text -match 'NOT TESTED') 'missing receipt not readiness'
    Write-FrpWorkerStatus -Lifecycle 'SYNC_FAILED' -Ai 'CLAIM_OK'
    Assert-FrpTrue ((Get-FrpWorkerReceipt).Text -match 'Lifecycle=SYNC_FAILED; AI=CLAIM_OK') 'fresh receipt reports distinct channels'
    Write-FrpWorkerStatus -Lifecycle 'SYNC_OK' -Ai 'INTEGRITY_FAILED'
    Assert-FrpTrue ((Get-FrpWorkerReceipt).Text -match 'Lifecycle=SYNC_OK; AI=INTEGRITY_FAILED') 'receipt replaces previous status'
    Write-FrpWorkerStatus -Lifecycle 'SYNC_OK' -Ai 'SECRET_FIXTURE'
    Assert-FrpTrue ((Get-FrpWorkerReceipt).Text -notmatch 'SECRET_FIXTURE') 'reject arbitrary receipt values'
    @{timestamp=[DateTimeOffset]::UtcNow.AddMinutes(-3).ToString('o');lifecycle='SYNC_OK';ai='CLAIM_OK'} | ConvertTo-Json | Set-Content -LiteralPath (Get-FrpWorkerStatusPath)
    Assert-FrpTrue ((Get-FrpWorkerReceipt).Text -match 'stale') 'old successful receipt cannot imply live readiness'
    Write-FrpTestPass 'test-native-ai-executor'
} finally { Remove-FrpWindowsTestRoot }
