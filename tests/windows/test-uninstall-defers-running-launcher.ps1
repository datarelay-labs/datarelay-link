# Regression: `drlink system uninstall` runs inside a cmd.exe batch launcher
# (drlink.cmd). cmd.exe re-opens a running batch file to read its next line, so
# deleting the launcher synchronously made a successful uninstall end with
# "The system cannot find the path specified." and exit code 1. Uninstall must
# remove everything except the launcher(s) and hand the launcher cleanup to a
# deferred process that runs after the batch has exited.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

try {
    $root = Get-FrpWindowsRoot
    $tools = Join-Path $root 'tools'
    New-Item -ItemType Directory -Path $tools -Force | Out-Null
    foreach ($n in @('drlink.cmd', 'frp-client.cmd', 'FrpClient.ps1')) {
        [IO.File]::WriteAllText((Join-Path $tools $n), 'x')
    }
    New-Item -ItemType Directory -Path (Join-Path $root 'state') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $root 'state/client-state.json'), '{}')

    $launchers = @(Get-FrpLauncherFiles -Root $root)
    Assert-FrpEqual 2 $launchers.Count 'only .cmd launchers are deferred'

    # Test mode (no deferral): the whole root is removed immediately.
    $none = Remove-FrpProductRoot -Root $root
    Assert-FrpTrue ($null -eq $none) 'no deferred command when deferral is not requested'
    Assert-FrpTrue (-not (Test-Path -LiteralPath $root)) 'whole root removed without deferral'

    # Real-host mode: launchers survive, everything else goes, cleanup is deferred.
    New-Item -ItemType Directory -Path $tools -Force | Out-Null
    foreach ($n in @('drlink.cmd', 'frp-client.cmd', 'FrpClient.ps1')) {
        [IO.File]::WriteAllText((Join-Path $tools $n), 'x')
    }
    New-Item -ItemType Directory -Path (Join-Path $root 'state') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $root 'state/client-state.json'), '{}')
    $cmdline = Remove-FrpProductRoot -Root $root -DeferLaunchers -NoSpawn
    Assert-FrpTrue (Test-Path -LiteralPath (Join-Path $tools 'drlink.cmd')) 'running launcher is not deleted synchronously'
    Assert-FrpTrue (Test-Path -LiteralPath (Join-Path $tools 'frp-client.cmd')) 'alias launcher is not deleted synchronously'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Join-Path $tools 'FrpClient.ps1'))) 'non-launcher tool removed'
    Assert-FrpTrue (-not (Test-Path -LiteralPath (Join-Path $root 'state'))) 'state removed'
    Assert-FrpTrue ($cmdline -match 'ping -n') 'cleanup is delayed until the batch has exited'
    Assert-FrpTrue ($cmdline -match 'del /f /q') 'cleanup deletes the launchers'
    Assert-FrpTrue ($cmdline -match 'rmdir') 'cleanup removes now-empty directories only'
    Assert-FrpTrue ($cmdline -notmatch 'rmdir /s') 'cleanup never recurses'

    # The cleanup must not end with the SSH or WinRM session of the command.
    if (Test-FrpIsWindowsHost) {
        $null = Remove-FrpProductRoot -Root $root -DeferLaunchers
        for ($i = 0; $i -lt 60 -and (Test-Path -LiteralPath $root); $i++) { Start-Sleep -Milliseconds 500 }
        Assert-FrpTrue (-not (Test-Path -LiteralPath $root)) 'deferred cleanup removes the launchers and the empty root'
    }
    $script:detached = @(); $script:ordinary = 0; $script:answer = 0
    function Start-FrpDetachedProcess { param($CommandLine, $WorkingDirectory) $script:detached += $CommandLine; return [pscustomobject]@{ ReturnValue = $script:answer } }
    function Start-Process { $script:ordinary++ }
    Start-FrpDeferredCommand -CommandLine 'del /f /q "C:\a b\drlink.cmd"'
    Assert-FrpTrue ($script:detached[0].EndsWith('/d /s /c "del /f /q "C:\a b\drlink.cmd""')) 'the detached start gets the whole command line'
    Assert-FrpEqual 0 $script:ordinary 'no start inside the session when the detached one works'
    $script:answer = 2
    Start-FrpDeferredCommand -CommandLine 'x'
    Assert-FrpEqual 1 $script:ordinary 'the ordinary start is used when the host refuses the detached one'
    Write-FrpTestPass 'test-uninstall-defers-running-launcher'
} finally {
    Remove-FrpWindowsTestRoot
}
