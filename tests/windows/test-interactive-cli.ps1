# Exercise the actual no-argument CLI, menu, error recovery and literal parser.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $script:WindowsLib 'FrpInteractive.ps1')
$entry = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
$exe = (Get-Process -Id $PID).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('frp-interactive-' + [guid]::NewGuid().ToString('N'))
$env:FRP_WINDOWS_ROOT = $root
try {
    $interactiveSource = Get-Content -LiteralPath (Join-Path $script:WindowsLib 'FrpInteractive.ps1') -Raw
    $clientSource = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1') -Raw
    Assert-FrpTrue ($interactiveSource -match 'Read-FrpUtf8File -Path \$cache') 'completion reads catalog as UTF-8'
    Assert-FrpTrue ($clientSource -match 'Read-FrpUtf8File -Path \$statePath') 'support bundle reads client state as UTF-8'
    $words = @(Split-FrpInteractiveLine 'system export configuration "C:\a b\bundle.yaml"')
    Assert-FrpEqual 4 $words.Count 'quoted path token count'
    Assert-FrpEqual 'C:\a b\bundle.yaml' $words[3] 'quoted path is literal'
    $literal = @(Split-FrpInteractiveLine 'show remote-service "$(Get-Date)"')
    Assert-FrpEqual '$(Get-Date)' $literal[2] 'no expression evaluation'
    $bad = $false
    try { $null = @(Split-FrpInteractiveLine 'show "unterminated') } catch { $bad = $true }
    Assert-FrpTrue $bad 'unmatched quote rejected'
    Assert-FrpTrue (@(Get-FrpInteractiveCompletions 'sh') -contains 'show') 'root completion'
    Assert-FrpTrue (@(Get-FrpInteractiveCompletions 'show remote-') -contains 'remote-services') 'resource completion'
    Assert-FrpTrue (@(Get-FrpInteractiveCompletions 'system update ') -contains 'product') 'nested completion'
    Assert-FrpTrue (@(Get-FrpInteractiveCompletions 'system update ') -notcontains 'check-engine') 'server-only command hidden'
    # Test redirected input on actual entrypoint (not native keyboard qualification).
    $lines = @('show remote-services','invalid-command','help','menu','2','1','0','0','exit')
    $out = $lines | & $exe -NoProfile -ExecutionPolicy Bypass -File $entry 2>&1 | Out-String
    Assert-FrpEqual 0 $LASTEXITCODE 'exit from interactive shell'
    Assert-FrpTrue ($out -match 'drlink>') 'no-argument launch enters prompt'
    Assert-FrpTrue ($out -match 'No Remote Services configured') 'real show command executed'
    Assert-FrpTrue ($out -match 'Command failed with exit code 2') 'error preserved without ending session'
    Assert-FrpTrue ($out -match 'Data Relay Link - Windows Agent Host Commands') 'ASCII help heading'
    Assert-FrpTrue ($out -match 'Select:') 'guided menu reads selection'
    Assert-FrpTrue ($out -match 'Enrollment : Not enrolled') 'menu invokes real Agent command'
    Assert-FrpTrue ([regex]::Matches($out,'drlink>').Count -ge 5) 'returns to prompt after command and menu'
    # Every entry of the real menu: where it leads, and that it is a command of this platform.
    $script:Typed = [System.Collections.Queue]::new()
    $script:Ran = [System.Collections.ArrayList]::new()
    function Read-FrpInteractiveLine { param([string]$Prompt, [switch]$NoCompletion) if ($script:Typed.Count) { $script:Typed.Dequeue() } else { $null } }
    function Invoke-FrpInteractiveCommand { param([string]$Entry, [string[]]$Tokens) $null = $script:Ran.Add($Tokens -join ' ') }
    function Invoke-FrpInteractiveRemoteWizard { param([string]$Entry, [string]$Name) $null = $script:Ran.Add('WIZARD') }
    function Invoke-FrpMenuWith {
        param([string[]]$Answers)
        $script:Typed.Clear(); $script:Ran.Clear()
        foreach ($answer in $Answers) { $script:Typed.Enqueue($answer) }
        $shown = Invoke-FrpInteractiveMenu -Entry 'x' 6>&1 | Out-String
        Assert-FrpEqual 0 $script:Typed.Count ('answers left over for ' + ($Answers -join ','))
        $shown
    }
    $expected = [ordered]@{
        '1,1' = 'show remote-services'; '1,2' = 'WIZARD'; '1,3,web' = 'show remote-service web'; '1,4,web' = 'unset remote-service web'
        '2,1' = 'show agent'; '2,2' = 'system pause'; '2,3' = 'system resume'; '2,4' = 'system restart'
        '2,5,1' = 'system autostart'; '2,5,2' = 'system autostart enable'; '2,5,3' = 'system autostart disable'; '2,6' = 'system synchronize'
        '3,1,a b.yaml' = 'test configuration a b.yaml'; '3,2,x' = 'system diff configuration x'; '3,3,x' = 'system apply configuration x'; '3,4,x' = 'system export configuration x'
        '4,1' = 'show status'; '4,2' = 'system info'; '4,3' = 'system diagnostics'; '4,4' = 'show proxy'; '4,5,http://p.example:3128' = 'set proxy http://p.example:3128'
        '4,6' = 'unset proxy'; '4,7,1' = 'system execution status'; '4,7,2' = 'system execution withdraw'; '4,7,3' = 'system execution configure'
        '4,8' = 'system support-bundle'; '4,9' = 'system version'; '4,10,1' = 'system update product'; '4,10,2' = 'system update engine'; '4,11' = 'system uninstall'
        '5' = 'help'
    }
    foreach ($way in $expected.Keys) {
        $null = Invoke-FrpMenuWith ($way.Split(','))
        Assert-FrpEqual $expected[$way] ($script:Ran -join ';') "menu $way"
    }
    $paths = @(Get-FrpInteractivePaths)
    foreach ($command in $expected.Values) {
        if ($command -eq 'WIZARD') { continue }
        $plain = $command -replace ' web$', ' <NAME>' -replace ' (a b.yaml|x)$', ' <FILE>' -replace ' http://.*$', ' <URL>'
        Assert-FrpTrue ($paths -contains $plain) "$plain is a command of this platform"
    }
    # A wrong number, nothing, or 0: nothing runs, and the menu says where one is.
    foreach ($wrong in @('99', '', 'pause', '-1', '2.0')) {
        $shown = Invoke-FrpMenuWith @('2', $wrong, '0', '0')
        Assert-FrpEqual 0 $script:Ran.Count "nothing runs for '$wrong'"
        Assert-FrpTrue ($shown -match 'Enter a number from 1 to 6, 0 to go back, or \? for help\.') "guidance for '$wrong'"
        Assert-FrpEqual 2 ([regex]::Matches($shown, '(?m)^Agent\r?$').Count) "the same menu again for '$wrong'"
    }
    foreach ($stop in @('0', '')) {
        foreach ($way in @(@('1', '4'), @('3', '3'), @('4', '5'))) {
            $shown = Invoke-FrpMenuWith ($way + @($stop, '0', '0'))
            Assert-FrpEqual 0 $script:Ran.Count "nothing runs when $way is cancelled with '$stop'"
            Assert-FrpTrue ($shown -match 'Cancelled\. No changes were applied\.') "$way says that it was cancelled"
        }
    }
    Assert-FrpTrue ((Invoke-FrpMenuWith @('2', '?', '0', '0')) -match 'Pause +Stops the Agent') 'the help of a menu explains its entries'
    Assert-FrpTrue ((Invoke-FrpMenuWith @('4', '0', '0')) -notmatch 'sudo') 'no sudo on Windows'
    $null = Invoke-FrpMenuWith @('2', '5')
    Assert-FrpEqual 0 $script:Ran.Count 'the end of input leaves every menu'
    Assert-FrpTrue ($interactiveSource -match "'Public hostname of the web service \(auto") 'the field is a public DNS name, not the name of the machine'
    $direct = & $exe -NoProfile -ExecutionPolicy Bypass -File $entry help 2>&1 | Out-String
    Assert-FrpEqual 0 $LASTEXITCODE 'one-shot help exit code'
    Assert-FrpTrue ($direct -notmatch 'drlink>') 'explicit help does not open REPL'
    $cancel = @('set remote-service test-redirected','exit') | & $exe -NoProfile -ExecutionPolicy Bypass -File $entry 2>&1 | Out-String
    Assert-FrpTrue ($cancel -match 'guided changes require an interactive terminal') 'redirected wizard fails closed'
    Write-FrpTestPass 'test-interactive-cli'
} finally {
    Remove-FrpWindowsTestRoot
    Remove-Item Env:FRP_WINDOWS_ROOT -ErrorAction SilentlyContinue
}
