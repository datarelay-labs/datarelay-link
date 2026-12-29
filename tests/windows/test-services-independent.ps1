# A change of one Remote Service leaves the processes, and so the connections, of the others alone. Also the launcher
# that a product update cannot replace while it runs. Real child processes stand in for frpc.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
$script:Pids = New-Object System.Collections.Generic.List[int]
try {
    $child = if (Test-FrpIsWindowsHost) { Join-Path $env:SystemRoot 'System32\ping.exe' } else { (Get-Command sleep).Source }
    [System.IO.File]::WriteAllText((Get-FrpFrpcPath), 'placeholder')
    $script:Fail = @()
    function Assert-FrpEngineExecutable {}
    if (-not (Test-FrpIsWindowsHost)) { function Restrict-FrpFileAcl { param([string]$Path) Set-FrpPosixMode -Path $Path -Mode '600' } }
    function Start-FrpRunningProcess {
        if ($script:Fail -contains $script:FrpUnit) { throw 'ERROR: fixture start failure' }
        $arguments = $(if (Test-FrpIsWindowsHost) { @('-n', '300', '127.0.0.1') } else { @('300') })
        $new = Start-Process -FilePath $child -ArgumentList $arguments -PassThru
        $script:Pids.Add($new.Id)
        Write-FrpPidFile -ProcessId $new.Id -ExePath $new.Path
        return $new.Id
    }
    function Test-FrpProcessOwned { param([int]$ProcessId, [string]$ExpectedExe) return ($script:Pids -contains $ProcessId) }
    function New-Service { param($Id, $Port, $Local = 22, $Enabled = $true)
        return @{id=$Id;name=$Id;preset='tcp';local_ip='127.0.0.1';local_port=$Local;remote_port=$Port;enabled=$Enabled} }
    $script:Services = [ordered]@{}
    $script:Token = 'fixture'
    function Read-FrpClientState { return @{frp_server='relay.example.test';frp_server_port=7000;host_id='h';frp_transport='tcp';services=$script:Services} }
    function Get-FrpTokenFromToml { return $script:Token }
    function Repair-FrpLifecycleTask {}
    function Install-FrpAutostartTask {}
    function Uninstall-FrpAutostartTask {}
    function Set-FrpInstallStatus { param($Status) }
    function Update-FrpV24RuntimeStatus { return $true }
    function Read-FrpRunningEvidence { return @{Connected=$true;Ready=@{}} }  # the log is the subject of another test
    New-FrpClientToml -ServerAddr 'relay.example.test' -ServerPort 7000 -Token 'fixture' -HostId 'h' -Services @{} | Out-Null
    function Get-Pid { param($Id) return (Get-FrpUnitPid (Get-FrpUnitKey -Name ('h-' + $Id))) }

    $script:Services['a'] = New-Service 'a' 6001
    $script:Services['b'] = New-Service 'b' 6002
    Update-FrpV24Runtime
    $a = Get-Pid 'a'; $b = Get-Pid 'b'
    Assert-FrpTrue ($a -and $b -and $a -ne $b) 'one process for each service'
    $file = [System.IO.File]::ReadAllText((Use-FrpUnit (Get-FrpUnitKey -Name 'h-a') { Get-FrpRuntimeTomlPath }))
    Assert-FrpTrue ($file -match 'remotePort = 6001' -and $file -notmatch '6002' -and $file -match 'auth\.token = "fixture"') 'its configuration has its own service only'
    Assert-FrpTrue ($file -match ('frpc-{0}\.log' -f (Get-FrpUnitKey -Name 'h-a'))) 'and its own log'

    $script:Services['c'] = New-Service 'c' 6003
    Update-FrpV24Runtime
    Assert-FrpEqual $a (Get-Pid 'a') 'a stays when c is added'
    Assert-FrpEqual $b (Get-Pid 'b') 'b stays when c is added'
    $c = Get-Pid 'c'
    Assert-FrpTrue ([bool]$c) 'c runs'
    $script:Services['a'].local_port = 2222
    Update-FrpV24Runtime
    Assert-FrpTrue ((Get-Pid 'a') -ne $a -and (Get-Pid 'a')) 'a changed service starts again'
    Assert-FrpTrue ($null -eq (Get-Process -Id $a -ErrorAction SilentlyContinue)) 'its earlier process has ended'
    Assert-FrpEqual $b (Get-Pid 'b') 'b stays when a is changed'
    $script:Services['b'].enabled = $false
    $script:Services.Remove('c')
    $a = Get-Pid 'a'
    Update-FrpV24Runtime
    Assert-FrpEqual $a (Get-Pid 'a') 'a stays when the others are withdrawn'
    foreach ($id in $b, $c) { Assert-FrpTrue ($null -eq (Get-Process -Id $id -ErrorAction SilentlyContinue)) 'a withdrawn service has no process' }
    Assert-FrpEqual 1 @(Get-FrpKnownUnits).Count 'nothing with the token is left of a withdrawn service'
    Update-FrpV24Runtime
    Assert-FrpEqual $a (Get-Pid 'a') 'nothing happens without a change'

    # One that cannot start does not take the others with it, and is started again on its own.
    $script:Services['d'] = New-Service 'd' 6004
    $script:Fail = @(Get-FrpUnitKey -Name 'h-d')
    $failure = ''
    try { Update-FrpV24Runtime } catch { $failure = $_.Exception.Message }
    Assert-FrpTrue ($failure -match 'RECOVERY_REQUIRED.*fixture start failure') 'the failure is reported'
    Assert-FrpEqual $a (Get-Pid 'a') 'a goes on'
    $status = Get-FrpClientStatus
    Assert-FrpTrue ($status.Running -and $status.MissingUnits -eq 1) 'the status counts the one that does not run'
    Assert-FrpTrue ($status.RuntimeState -match '1 of 2 services do not run') 'and says so'
    $script:Fail = @()
    function Test-FrpIsEnrolled { return $true }
    Set-FrpAutostartIntent -Intent enabled
    Assert-FrpEqual 'SUPERVISION_RESTARTED' (Invoke-FrpAgentSupervisionStep) 'the worker starts the missing one'
    Assert-FrpEqual $a (Get-Pid 'a') 'and leaves a alone'
    Assert-FrpTrue ([bool](Get-Pid 'd')) 'd runs'
    Assert-FrpEqual 'SUPERVISION_RUNNING' (Invoke-FrpAgentSupervisionStep) 'then all run'

    # Common settings concern all.
    $script:Token = 'other'
    $d = Get-Pid 'd'
    Update-FrpV24Runtime
    Assert-FrpTrue ((Get-Pid 'a') -ne $a -and (Get-Pid 'd') -ne $d) 'a new token reaches every process'
    Stop-FrpClient | Out-Null
    Assert-FrpTrue (-not (Get-FrpClientStatus).Running) 'stop ends all'

    # One process for all services, as before this version: it goes on until something changes.
    $whole = Start-FrpRunningProcess
    [System.IO.File]::WriteAllText((Join-Path (Get-FrpStateDir) 'v24-runtime-boundary.json'),
        (@{config_sha256=(Get-FrpSha256HexOfFile -Path (Get-FrpTomlPath))} | ConvertTo-Json))
    Assert-FrpEqual $whole (Start-FrpClient) 'one process with the present configuration is kept'
    $script:Services['a'].local_port = 22
    Update-FrpV24Runtime
    Assert-FrpTrue ($null -eq (Get-Process -Id $whole -ErrorAction SilentlyContinue)) 'the change ends it'
    Assert-FrpTrue ((Get-Pid 'a') -and (Get-Pid 'd') -and -not (Get-FrpUnitPid '')) 'and each service has its own'
    Stop-FrpClient | Out-Null

    # -- the launcher
    $script:Deferred = @()
    function Start-FrpDeferredCommand { param([string]$CommandLine) $script:Deferred += $CommandLine }
    $launcher = Join-Path (Get-FrpToolsDir) 'drlink.cmd'
    $source = Join-Path $env:FRP_WINDOWS_ROOT 'new.cmd'
    [System.IO.File]::WriteAllText($launcher, 'old')
    [System.IO.File]::WriteAllText($source, 'new')
    Assert-FrpEqual '' (Complete-FrpLauncherUpdate) 'nothing is pending at first'
    Install-FrpProjectLauncherDeferred -Source $source -Destination $launcher
    Assert-FrpEqual 1 $script:Deferred.Count 'the replacement is scheduled'
    Assert-FrpTrue ($null -ne (Get-FrpLauncherUpdate)) 'and on record until it was seen'
    Assert-FrpEqual 'old' ([System.IO.File]::ReadAllText($launcher)) 'the running launcher is not touched'
    Assert-FrpEqual '' (Complete-FrpLauncherUpdate) 'the worker does it when the scheduled command did not'
    Assert-FrpEqual 'new' ([System.IO.File]::ReadAllText($launcher)) 'the launcher is the new one'
    Assert-FrpTrue ($null -eq (Get-FrpLauncherUpdate)) 'nothing is pending any more'
    Assert-FrpEqual 0 @(Get-ChildItem -LiteralPath (Get-FrpToolsDir) -Filter '*.pending-*').Count 'no copy is left'
    Install-FrpProjectLauncherDeferred -Source $source -Destination $launcher
    Assert-FrpEqual 1 $script:Deferred.Count 'the same launcher needs no replacement'
    [System.IO.File]::WriteAllText($source, 'newer')
    Install-FrpProjectLauncherDeferred -Source $source -Destination $launcher
    $record = Get-FrpLauncherUpdate
    [System.IO.File]::WriteAllText($record.staged, 'damaged')
    Assert-FrpTrue ((Complete-FrpLauncherUpdate) -match 'damaged') 'a damaged copy is never installed'
    Assert-FrpEqual 'new' ([System.IO.File]::ReadAllText($launcher)) 'the launcher stays usable'
    Clear-FrpLauncherUpdate
    Assert-FrpTrue (-not (Test-Path -LiteralPath $record.staged)) 'a rollback also ends what is scheduled'
    [System.IO.File]::WriteAllText((Get-FrpLauncherUpdatePath), (@{schema_version=1;staged=$source;destination=(Get-FrpTomlPath);sha256=('a' * 64)} | ConvertTo-Json))
    Assert-FrpTrue ((Complete-FrpLauncherUpdate) -match 'damaged') 'a record with another place is refused'
    Assert-FrpTrue (Test-Path -LiteralPath $source) 'and nothing there is touched'
    Write-FrpTestPass 'test-services-independent'
} finally {
    foreach ($id in $script:Pids) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    Remove-FrpWindowsTestRoot
}
