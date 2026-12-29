# Long AI jobs on Windows: real processes in real Job Objects, with the answers of the Linux Agent.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
$other = $null
try {
    if (-not (Test-FrpIsWindowsHost)) {
        $source = Get-Content -LiteralPath (Join-Path $script:WindowsLib 'FrpAiExecutor.ps1') -Raw
        foreach ($match in [regex]::Matches($source, "(?s)Add-Type -TypeDefinition @'\r?\n(.*?)\r?\n'@ -ErrorAction Stop")) {
            Add-Type -TypeDefinition $match.Groups[1].Value -ErrorAction Stop
        }
        Assert-FrpTrue ([bool]('Drlink.NativeAiJobs' -as [type])) 'job supervisor compiled'
        Write-Host 'NATIVE_OS_TESTS=NOT_RUN (non-Windows compile check only)'
        Write-FrpTestPass 'test-native-ai-jobs'
        return
    }
    $approval = Get-FrpAiExecutorProfilePath
    function Set-Approval { param($Text = 'approved') [IO.File]::WriteAllText($approval, $Text) }
    $null = New-Item -ItemType Directory -Force -Path (Get-FrpStateDir)
    Set-Approval
    $profile = [pscustomobject]@{ Patterns = @(); AllowCommandExec = $true }
    function Op {
        param([string]$Op, [hashtable]$More = @{}, [string]$Owner = 'prn_one')
        $arguments = @{ op = $Op; owner = $Owner; host_id = 'host_one' }
        foreach ($name in $More.Keys) { $arguments[$name] = $More[$name] }
        return Invoke-FrpNativeAiJob -Job @{ capability = 'exec'; arguments = [pscustomobject]$arguments; timeout = 30
            deadline_at = [DateTimeOffset]::UtcNow.AddSeconds(30).ToString('o') } -Profile $profile
    }
    function Start-Job1 { param($Key, $Command, $Seconds = 60, $Owner = 'prn_one')
        return (Op 'job_start' @{ job_key = $Key; job_command = $Command; execution_timeout = $Seconds } $Owner) }
    function Text { param($Page) return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([string]$Page.data_b64)) }
    # Reads with the cursors as a caller does, until the job has ended or $Until is in the output.
    function Read-Job {
        param($Key, [string]$Until, [int]$Seconds = 90)
        $out = ''; $err = ''; $a = 0; $b = 0
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
            $answer = Op 'job_poll' @{ job_key = $Key; stdout_cursor = $a; stderr_cursor = $b; wait_ms = 2000 }
            if ($answer.error) { throw $answer.error }
            $out += Text $answer.stdout; $err += Text $answer.stderr
            $a = $answer.stdout.next_cursor; $b = $answer.stderr.next_cursor
            if ($Until -and $out.Contains($Until)) { break }
            if ($answer.state -notin @('STARTING', 'RUNNING') -and $a -ge $answer.stdout.size -and $b -ge $answer.stderr.size) { break }
        }
        return [pscustomobject]@{ State = $answer.state; Reason = $answer.reason; Exit = $answer.exit_status; Out = $out; Err = $err; Answer = $answer }
    }
    function Test-Alive { param([int]$Id) return [bool](Get-Process -Id $Id -ErrorAction SilentlyContinue) }
    function Assert-Gone { param([int]$Id, $Message)
        for ($i = 0; $i -lt 50 -and (Test-Alive $Id); $i++) { Start-Sleep -Milliseconds 100 }
        Assert-FrpTrue (-not (Test-Alive $Id)) $Message }
    $spawn = '$c=Start-Process -PassThru -WindowStyle Hidden powershell.exe -ArgumentList "-NoProfile","-Command","Start-Sleep 300"; "child=$($c.Id)="; '

    # Negotiation: the same names as on Linux, and the limit of this host.
    $can = Op 'job_capabilities'
    Assert-FrpEqual 1 $can.job_api 'job API'
    Assert-FrpEqual 'start,poll,input,stop' ($can.operations -join ',') 'operations'
    Assert-FrpEqual 86400 $can.max_execution_seconds 'default limit'
    Assert-FrpTrue ($can.pty -is [bool] -and -not $can.pty) 'no terminal is promised'
    $env:DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS = '50'
    try {
        Assert-FrpEqual 50 (Op 'job_capabilities').max_execution_seconds 'limit of this host'
        Assert-FrpEqual 'job_start rejected: invalid' (Start-Job1 'over' 'exit 0' 51).error 'over the limit of this host'
        $env:DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS = 'many'
        Assert-FrpEqual 'job_capabilities rejected: configuration' (Op 'job_capabilities').error 'a bad limit starts nothing'
    } finally { Remove-Item Env:DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS }
    $refused = Invoke-FrpNativeAiJob -Job @{ capability = 'exec'; arguments = @{ op = 'job_start'; job_key = 'no'; owner = 'prn_one'; host_id = 'h'; job_command = 'exit 0'; execution_timeout = 5 }
        timeout = 30; deadline_at = [DateTimeOffset]::UtcNow.AddSeconds(30).ToString('o') } -Profile ([pscustomobject]@{ Patterns = @(); AllowCommandExec = $false })
    Assert-FrpTrue ($refused.error -match 'NOT_APPROVED') 'no job without the local approval of commands'

    # Longer than the 30 seconds of a plain command; output while it runs; its own exit status.
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $first = Start-Job1 'long' '"begin"; [Console]::Error.WriteLine("warn"); Start-Sleep 33; "end"; exit 7'
    Assert-FrpEqual 'RUNNING' $first.state ('started ' + $first.error)
    Assert-FrpTrue ($clock.Elapsed.TotalSeconds -lt 15) 'the start does not wait for the command'
    Assert-FrpEqual 'RUNNING' (Read-Job 'long' -Until 'begin').State 'output arrives while it runs'
    $again = Start-Job1 'long' '"begin"; [Console]::Error.WriteLine("warn"); Start-Sleep 33; "end"; exit 7'
    Assert-FrpEqual $first.pid $again.pid 'the same request finds the same job'
    Assert-FrpEqual 'job_start rejected: conflict' (Start-Job1 'long' 'exit 0').error 'a key is for one command'
    foreach ($op in @('job_poll', 'job_input', 'job_stop')) {
        Assert-FrpEqual "$op rejected: not_found" (Op $op @{ job_key = 'long' } 'prn_two').error "another identity: $op"
    }
    Assert-FrpEqual 'job_poll rejected: not_found' (Op 'job_poll' @{ job_key = 'LONG' }).error 'a key has one spelling'
    $end = Read-Job 'long'
    Assert-FrpTrue ($clock.Elapsed.TotalSeconds -gt 33) 'it ran longer than 30 seconds'
    Assert-FrpEqual 'DONE' $end.State ('end of the long job: ' + $end.Reason)
    Assert-FrpEqual 7 $end.Exit 'exit status'
    Assert-FrpEqual "begin`r`nend`r`n" $end.Out 'whole output, in order'
    Assert-FrpTrue ($end.Err -match 'warn') 'stderr on its own stream'
    Assert-FrpEqual "nd`r`n" (Text (Op 'job_poll' @{ job_key = 'long'; stdout_cursor = 8 }).stdout) 'any cursor can be read again'
    Assert-FrpEqual '' (Text (Op 'job_poll' @{ job_key = 'long'; stdout_cursor = 1048576; stderr_cursor = 1048576 }).stdout) 'state without output'
    Assert-FrpEqual 'DONE' (Op 'job_stop' @{ job_key = 'long' }).state 'a stop after the end changes nothing'
    foreach ($bad in @(@{ stdout_cursor = -1 }, @{ stdout_cursor = 'x' })) {
        Assert-FrpEqual 'job_poll rejected: invalid' (Op 'job_poll' (@{ job_key = 'long' } + $bad)).error 'bad cursor'
    }
    foreach ($bad in @('', '../x', 'a.b', 'a b', ('a' * 129))) { Assert-FrpEqual 'job_start rejected: invalid' (Start-Job1 $bad 'exit 0').error "bad key '$bad'" }

    # Input: to the command and to a program it starts, exact bytes, then the end of the input.
    $echo = 'while ($null -ne ($l = [Console]::In.ReadLine())) { "got:$l" }; "closed"'
    Assert-FrpEqual 'RUNNING' (Start-Job1 'talk' $echo).state 'job that reads'
    $word = 'gr' + [char]0xFC + 'n ' + [char]0xD55C
    $sent = [Text.Encoding]::UTF8.GetBytes("one`n$word`n")
    $answer = Op 'job_input' @{ job_key = 'talk'; data_b64 = [Convert]::ToBase64String($sent) }
    Assert-FrpEqual $sent.Length $answer.stdin_accepted_bytes ('accepted bytes ' + $answer.error)
    $talk = Read-Job 'talk' -Until ("got:$word")
    Assert-FrpTrue ($talk.Out.Contains("got:one`r`n") -and $talk.Out.Contains("got:$word")) ('input arrives while it runs: ' + $talk.Out)
    Assert-FrpEqual $false (Op 'job_input' @{ job_key = 'talk'; data_b64 = [Convert]::ToBase64String([byte[]](50, 10)); eof = $true }).stdin_open 'input closed'
    $talk = Read-Job 'talk'
    Assert-FrpEqual 'DONE' $talk.State 'the end of the input ends the command'
    Assert-FrpTrue ($talk.Out.Contains("got:2`r`nclosed")) 'last input'
    Assert-FrpEqual 'job_input rejected: closed' (Op 'job_input' @{ job_key = 'talk'; data_b64 = 'YQ==' }).error 'no input after the end'
    $null = Start-Job1 'sort' '& "$env:SystemRoot\System32\sort.exe"'
    $big = (1..9000 | ForEach-Object { 'line{0:d5}' -f (9001 - $_) }) -join "`n"
    $bytes = [Text.Encoding]::ASCII.GetBytes($big + "`n")
    for ($at = 0; $at -lt $bytes.Length; $at += 65536) {
        $part = [Convert]::ToBase64String($bytes, $at, [Math]::Min(65536, $bytes.Length - $at))
        $answer = Op 'job_input' @{ job_key = 'sort'; data_b64 = $part; eof = ($at + 65536 -ge $bytes.Length) }
        Assert-FrpTrue (-not $answer.error) ('large input: ' + $answer.error)
    }
    $sorted = Read-Job 'sort'
    Assert-FrpEqual 9000 (@($sorted.Out -split "`r`n" | Where-Object { $_ }).Count) 'a started program gets all of the input'
    Assert-FrpTrue ($sorted.Out.StartsWith("line00001`r`n")) 'and works on it'
    # A command that never reads: the input is refused in time and the stream ends.
    $null = Start-Job1 'deaf' 'Start-Sleep 120'
    $full = [Convert]::ToBase64String((New-Object byte[] 65536))
    Assert-FrpEqual 'job_input rejected: timeout' (Op 'job_input' @{ job_key = 'deaf'; data_b64 = $full }).error 'nobody reads'
    Assert-FrpEqual 'job_input rejected: closed' (Op 'job_input' @{ job_key = 'deaf'; data_b64 = 'YQ==' }).error 'partly taken input is not repeated'
    Assert-FrpEqual 'STOPPED' (Op 'job_stop' @{ job_key = 'deaf' }).state 'stop with input under way'

    # Every end takes all processes of the job with it.
    $null = Start-Job1 'stop' ($spawn + 'Start-Sleep 300')
    $run = Read-Job 'stop' -Until '='
    $child = [int]([regex]::Match((Read-Job 'stop' -Until 'child=').Out, 'child=(\d+)=').Groups[1].Value)
    Assert-FrpTrue (Test-Alive $child) 'child runs'
    $answer = Op 'job_stop' @{ job_key = 'stop' }
    Assert-FrpEqual 'STOPPED/stop_requested' ($answer.state + '/' + $answer.reason) 'stop'
    Assert-Gone $child 'stop ends the child'
    Assert-Gone $run.Answer.pid 'stop ends the shell'
    $null = Start-Job1 'left' ($spawn + 'exit 0')
    $run = Read-Job 'left'
    Assert-FrpEqual 'DONE' $run.State ('normal end with a child left: ' + $run.Reason)
    Assert-Gone ([int]([regex]::Match($run.Out, 'child=(\d+)=').Groups[1].Value)) 'nothing stays behind after a normal end'
    $null = Start-Job1 'time' ($spawn + 'Start-Sleep 300') 8
    $run = Read-Job 'time'
    Assert-FrpEqual 'TIMEOUT/execution_deadline' ($run.State + '/' + $run.Reason) 'time limit'
    Assert-Gone ([int]([regex]::Match($run.Out, 'child=(\d+)=').Groups[1].Value)) 'the time limit ends the child'
    $null = Start-Job1 'flood' '$x = "x" * 8000; while ($true) { [Console]::Out.WriteLine($x) }'
    $run = Read-Job 'flood'
    Assert-FrpEqual 'OUTPUT_LIMIT/output_limit' ($run.State + '/' + $run.Reason) 'output limit'
    Assert-FrpEqual 1048576 $run.Out.Length 'the output up to the limit is kept'

    # The approval of this host and the connection to the Server.
    $null = Start-Job1 'revoked' 'Start-Sleep 300'
    Remove-Item -LiteralPath $approval
    $run = Read-Job 'revoked' -Seconds 15
    Assert-FrpEqual 'STOPPED/authority_revoked' ($run.State + '/' + $run.Reason) 'withdrawn approval ends the job'
    Assert-FrpEqual 'job_start rejected: forbidden' (Start-Job1 'none' 'exit 0').error 'no start without an approval'
    Set-Approval
    $null = Start-Job1 'changed' 'Start-Sleep 300'
    Set-Approval 'approved for somebody else'
    Assert-FrpEqual 'authority_revoked' (Read-Job 'changed' -Seconds 15).Reason 'a changed approval ends the job'
    Assert-FrpEqual 120000 ([Drlink.NativeAiJobs]::AuthorityMs) 'time without an answer of the Server'
    [Drlink.NativeAiJobs]::AuthorityMs = 6000
    [Drlink.NativeAiJobs]::Contact()
    $null = Start-Job1 'offline' 'Start-Sleep 300'
    Start-Sleep -Seconds 4
    [Drlink.NativeAiJobs]::Contact()
    Start-Sleep -Seconds 4
    Assert-FrpEqual 'RUNNING' (Op 'job_poll' @{ job_key = 'offline' }).state 'a short loss of the connection is survived'
    Assert-FrpEqual 'STOPPED/authority_unconfirmed' ((Read-Job 'offline' -Seconds 15 | ForEach-Object { $_.State + '/' + $_.Reason })) 'a long one ends the job'
    [Drlink.NativeAiJobs]::AuthorityMs = 120000
    [Drlink.NativeAiJobs]::Contact()

    # No more than eight at a time.
    foreach ($number in 1..8) { Assert-FrpEqual 'RUNNING' (Start-Job1 "many$number" 'Start-Sleep 300').state "job $number" }
    Assert-FrpEqual 'job_start rejected: quota' (Start-Job1 'many9' 'exit 0').error 'ninth job'
    foreach ($number in 1..8) { Assert-FrpEqual 'STOPPED' (Op 'job_stop' @{ job_key = "many$number" }).state "stop $number" }

    # The records of a process that was killed: its jobs ended with it and are never run again.
    [Drlink.NativeAiJobs]::Close()
    $marker = Join-Path (Get-FrpWindowsRoot) 'runs.txt'
    $command = 'Add-Content -LiteralPath "' + $marker + '" -Value run; "kept"; ' + $spawn + 'Start-Sleep 300'
    $script2 = Join-Path (Get-FrpWindowsRoot) 'owner.ps1'
    $loads = @('FrpPaths.ps1', 'FrpLock.ps1', 'FrpCrypto.ps1', 'FrpTls.ps1', 'FrpState.ps1', 'FrpAiExecutor.ps1' | ForEach-Object { Join-Path $script:WindowsLib $_ })
    $lines = @('$ErrorActionPreference = "Stop"') + @($loads | ForEach-Object { ". '" + $_ + "'" }) + @(
        'Open-FrpNativeAiJobs', '$s = Get-FrpNativeAiShell',
        ("`$null = [Drlink.NativeAiJobs]::Start('crash', '" + $command.Replace("'", "''") + "', 'prn_one', 'host_one', 600, 86400, `$s.Path, ('-NoProfile -NonInteractive -InputFormat None -EncodedCommand ' + `$s.Encoded))"),
        'Start-Sleep 300')
    Set-Content -LiteralPath $script2 -Value $lines
    $engine = (Get-Process -Id $PID).Path
    $other = Start-Process -PassThru -WindowStyle Hidden -FilePath $engine -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $script2 + '"'))
    $kept = Join-Path (Get-FrpNativeAiJobsDir) 'j-crash\stdout'
    $child = 0
    for ($i = 0; $i -lt 300 -and -not $child; $i++) {
        Start-Sleep -Milliseconds 200
        if (Test-Path -LiteralPath $kept) {
            $file = New-Object IO.FileStream($kept, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            try { $child = [int]('0' + [regex]::Match((New-Object IO.StreamReader($file)).ReadToEnd(), 'child=(\d+)=').Groups[1].Value) } finally { $file.Dispose() }
        }
    }
    Assert-FrpTrue ($child -and (Test-Alive $child)) 'job of the other process runs'
    Assert-FrpEqual 'job_poll rejected: recovery_required' (Op 'job_poll' @{ job_key = 'crash' }).error 'records in use are left alone'
    $other.Kill(); $null = $other.WaitForExit(10000)
    Assert-Gone $child 'a job ends with its supervisor'
    $run = Read-Job 'crash'
    Assert-FrpEqual 'UNKNOWN/agent_restarted' ($run.State + '/' + $run.Reason) 'an end nobody saw is not guessed'
    Assert-FrpTrue ($run.Out.StartsWith("kept`r`n")) 'its output is kept'
    Assert-FrpEqual 'UNKNOWN' (Start-Job1 'crash' $command).state 'the same request does not run it again'
    Assert-FrpEqual 1 (@(Get-Content -LiteralPath $marker).Count) 'it ran once'
    Assert-FrpEqual 'DONE' (Op 'job_poll' @{ job_key = 'long' }).state 'finished jobs are kept over a restart'
    Assert-FrpEqual 7 (Op 'job_poll' @{ job_key = 'long' }).exit_status 'with their exit status'
    foreach ($meta in @(Get-ChildItem -LiteralPath (Get-FrpNativeAiJobsDir) -Recurse -Filter 'meta')) {
        Assert-FrpTrue ((Get-Content -LiteralPath $meta.FullName -Raw) -notmatch 'Start-Sleep|Add-Content') 'the command is not stored'
    }
    # A damaged record blocks its key and nothing else.
    [Drlink.NativeAiJobs]::Close()
    Set-Content -LiteralPath (Join-Path (Get-FrpNativeAiJobsDir) 'j-talk\meta') -Value 'state=DONE'
    Assert-FrpEqual 'job_poll rejected: not_found' (Op 'job_poll' @{ job_key = 'talk' }).error 'damaged record'
    Assert-FrpEqual 'job_start rejected: conflict' (Start-Job1 'talk' $echo).error 'never run again'
    # Kept for an hour, then gone.
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $null = [Drlink.NativeAiJobs]::Reap($now + 1800)
    Assert-FrpEqual 'DONE' (Op 'job_poll' @{ job_key = 'long' }).state 'kept for an hour'
    Assert-FrpTrue ([Drlink.NativeAiJobs]::Reap($now + 3700) -gt 5) 'then removed'
    Assert-FrpEqual 'job_poll rejected: not_found' (Op 'job_poll' @{ job_key = 'long' }).error 'gone'
    Assert-FrpEqual 0 (@(Get-ChildItem -LiteralPath (Get-FrpNativeAiJobsDir) -Directory).Count) 'no files are left'
    # The signed answer of the Agent is made from this.
    $null = Start-Job1 'json' '"ok"'
    $null = Read-Job 'json'
    $wire = Get-FrpCanonicalJson -Object @{ result = (Op 'job_poll' @{ job_key = 'json' }) } | ConvertFrom-Json
    Assert-FrpEqual 'DONE' $wire.result.state 'answer as JSON'
    Assert-FrpEqual "ok`r`n" (Text $wire.result.stdout) 'output as JSON'
    Assert-FrpTrue ($null -eq $wire.result.signal -and $wire.result.exit_status -eq 0) 'numbers and nothing as JSON'
    Write-FrpTestPass 'test-native-ai-jobs'
} finally {
    if ($null -ne $other -and -not $other.HasExited) { $other.Kill() }
    if ('Drlink.NativeAiJobs' -as [type]) { [Drlink.NativeAiJobs]::Close() }
    Remove-FrpWindowsTestRoot
}
