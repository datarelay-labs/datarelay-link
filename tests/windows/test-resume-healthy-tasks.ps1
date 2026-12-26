# test-resume-healthy-tasks.ps1 - `system resume` must not re-register a healthy autostart or
# lifecycle task. Install-FrpAutostartTask ends the task before replacing it, and resume normally
# runs as that boot task, so an unconditional re-register terminates resume before frpc starts
# (real E2E: Task Scheduler result 267014, autostart.log "START" with no "EXIT").
. (Join-Path $PSScriptRoot 'common.ps1')

$clientPath = Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'
$src = Get-Content -LiteralPath $clientPath -Raw
$m = [regex]::Match($src, "(?s)'resume'\s*\{\s*if \(-not \(Enter-FrpClientLock\).*?Write-Host 'Agent Host resumed\.'")
Assert-FrpTrue $m.Success 'resume block located'
$block = $m.Value
$autostart = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'windows/lib/FrpAutostart.ps1') -Raw
$repair = [regex]::Match($autostart, '(?ms)^function Repair-FrpLifecycleTask \{.*?^\}').Value

Assert-FrpTrue ($block -match 'Test-FrpAutostartHealthy') 'resume checks autostart task health before registering'
Assert-FrpTrue ($repair -match '^function Repair-FrpLifecycleTask \{(?s).*?if \(-not \(Test-FrpLifecycleTaskHealthy\)\) \{ Install-FrpLifecycleTask') 'resume checks lifecycle task health before registering'
Assert-FrpTrue ($block -match 'if \(-not \$autoHealthy\)\s*\{\s*Install-FrpAutostartTask') 'autostart task re-registered only when not healthy'
Assert-FrpTrue ($block -match '(?m)^\s*Repair-FrpLifecycleTask\s*$' -and $block -notmatch 'Install-FrpLifecycleTask') 'lifecycle task re-registered only when not healthy'
Assert-FrpTrue ($block -match '(?s)if \(\$st\.Running -and \$autoOn -and \$lifecycleOn\) \{.*?if \(-not \$autoHealthy\) \{ Install-FrpAutostartTask.*?already active') 'an active Agent repairs its boot task too'
Assert-FrpTrue ($block -notmatch '(?m)^\s*Install-Frp(Autostart|Lifecycle)Task \| Out-Null\s*$') 'no unconditional task registration in resume'
Write-Host 'PASS test-resume-healthy-tasks'
