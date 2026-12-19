# FrpProcess.ps1 — start/stop/status for project-managed frpc.

if ((Test-Path variable:script:FrpProcessLoaded) -and $script:FrpProcessLoaded) { return }
$script:FrpProcessLoaded = $true

function Limit-FrpRuntimeLog {
    <#
    .SYNOPSIS
      Bound the live runtime log by size. frpc prunes by day (log.maxDays); a
      crash-looping client can still write a very large log inside one day, so
      keep only the tail once the ceiling is crossed.
    #>
    param([int64]$MaxBytes = 0)
    if ($MaxBytes -le 0) { $MaxBytes = Get-FrpLogMaxBytes }
    $path = Get-FrpLogPath
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    try {
        $item = Get-Item -LiteralPath $path -ErrorAction Stop
        if ($item.Length -le $MaxBytes) { return $false }
        $keep = [int]([Math]::Max(1, [Math]::Floor($MaxBytes / 2)))
        $all = @(Get-Content -LiteralPath $path -ErrorAction Stop)
        $tail = $all
        $bytes = 0
        $start = $all.Count
        for ($i = $all.Count - 1; $i -ge 0; $i--) {
            $bytes += ($all[$i].Length + 1)
            if ($bytes -gt $keep) { break }
            $start = $i
        }
        if ($start -gt 0) { $tail = $all[$start..($all.Count - 1)] }
        $header = ('# {0} drlink: earlier entries trimmed (log exceeded {1} bytes)' -f (Get-Date).ToUniversalTime().ToString('o'), $MaxBytes)
        [System.IO.File]::WriteAllText($path, (@($header) + @($tail) -join "`n") + "`n")
        Restrict-FrpFileAcl -Path $path
        return $true
    } catch {
        return $false
    }
}

function Initialize-FrpRuntimeLog {
    <#
    .SYNOPSIS
      Guarantee the advertised runtime log exists before frpc is started, so
      "check logs\frpc.log" is never a dead end, and keep it size-bounded.
    #>
    Initialize-FrpDirectories
    $path = Get-FrpLogPath
    if (-not (Test-Path -LiteralPath $path)) {
        $line = '# {0} drlink: runtime log created; frpc appends here (log.to in frpc.toml)' -f (Get-Date).ToUniversalTime().ToString('o')
        [System.IO.File]::WriteAllText($path, $line + "`n")
        Restrict-FrpFileAcl -Path $path
    }
    $null = Limit-FrpRuntimeLog
    return $path
}

function Get-FrpSanitizedLogTail {
    <#
    .SYNOPSIS
      Last lines of the runtime log with secret-shaped material removed. Used
      by the error paths and by the support bundle; never emits the FRP token.
    #>
    param([int]$Lines = 200)
    $path = Get-FrpLogPath
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $raw = @()
    try {
        $raw = @(Get-Content -LiteralPath $path -Tail $Lines -ErrorAction Stop)
    } catch {
        try { $raw = @(Get-Content -LiteralPath $path -ErrorAction Stop | Select-Object -Last $Lines) } catch { return @() }
    }
    $token = $null
    try { $token = Get-FrpTokenFromToml } catch { $token = $null }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($line in $raw) {
        $s = [string]$line
        if ($token -and $token.Length -ge 4) { $s = $s.Replace($token, '<redacted>') }
        $s = [regex]::Replace($s, '(?i)\b(token|secret|password|passwd|ticket|enrollment_code|authorization|auth)\b(\s*[:=]\s*|\s+)("?)[^\s"'']+("?)', '$1$2<redacted>')
        $s = [regex]::Replace($s, '(?i)\bbearer\s+[A-Za-z0-9._\-]+', 'Bearer <redacted>')
        $s = [regex]::Replace($s, '[A-Za-z0-9+/=_-]{32,}', '<redacted>')
        [void]$out.Add($s)
    }
    return $out.ToArray()
}

function Read-FrpPidMetadata {
    $path = Get-FrpPidPath
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $raw = ([System.IO.File]::ReadAllText($path)).Trim()
    if (-not $raw) { return $null }
    # Legacy bare PID
    $pidVal = 0
    if ([int]::TryParse($raw, [ref]$pidVal)) {
        if ($pidVal -le 0) { return $null }
        return [pscustomobject]@{
            pid        = $pidVal
            exe        = $null
            started_at = $null
        }
    }
    try {
        $obj = $raw | ConvertFrom-Json
    } catch {
        return $null
    }
    $pidVal = 0
    if (-not [int]::TryParse([string]$obj.pid, [ref]$pidVal) -or $pidVal -le 0) { return $null }
    return [pscustomobject]@{
        pid        = $pidVal
        exe        = $(if ($obj.exe) { [string]$obj.exe } else { $null })
        started_at = $(if ($obj.started_at) { [string]$obj.started_at } else { $null })
    }
}

function Read-FrpPidFile {
    $meta = Read-FrpPidMetadata
    if ($null -eq $meta) { return $null }
    return [int]$meta.pid
}

function Write-FrpPidFile {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [string]$ExePath
    )
    Initialize-FrpDirectories
    $path = Get-FrpPidPath
    $tmp = "$path.tmp"
    if (-not $ExePath) { $ExePath = Get-FrpFrpcPath }
    $meta = [ordered]@{
        pid        = [int]$ProcessId
        exe        = [string]$ExePath
        started_at = [DateTimeOffset]::UtcNow.ToString('o')
    }
    $json = ($meta | ConvertTo-Json -Compress)
    [System.IO.File]::WriteAllText($tmp, $json + "`n")
    Move-Item -LiteralPath $tmp -Destination $path -Force
}

function Clear-FrpPidFile {
    $path = Get-FrpPidPath
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

function Test-FrpProcessOwned {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [string]$ExpectedExe
    )
    try {
        $p = Get-Process -Id $ProcessId -ErrorAction Stop
    } catch {
        return $false
    }
    if (-not $ExpectedExe) { $ExpectedExe = Get-FrpFrpcPath }
    $expectedLeaf = [System.IO.Path]::GetFileName($ExpectedExe)
    $expectedBase = [System.IO.Path]::GetFileNameWithoutExtension($ExpectedExe)
    $path = $null
    try { $path = $p.Path } catch { $path = $null }
    if ($env:FRP_WINDOWS_SIMULATE_PATH_UNAVAILABLE -eq '1') { $path = $null }

    # Fake-process tests (Linux CI sleep surrogate) may expose a Path that is
    # not the recorded ExpectedExe; allow only under explicit test env.
    if ($env:FRP_WINDOWS_ALLOW_FAKE_PROCESS -eq '1') {
        if ($expectedBase -ieq 'sleep' -or $expectedLeaf -ieq 'sleep' -or $expectedLeaf -ieq 'sleep.exe') {
            if ($p.ProcessName -ieq 'sleep') { return $true }
        }
    }

    if ($path) {
        # Prefer canonical absolute-path match when the OS exposes Path.
        # Same basename at a different path is NOT owned (PID reuse / unrelated install).
        try {
            if ([System.IO.Path]::GetFullPath($path) -ieq [System.IO.Path]::GetFullPath($ExpectedExe)) {
                return $true
            }
        } catch { }
        return $false
    }
    # Path unavailable: cannot prove ownership. Do not treat basename "frpc"
    # as sufficient — an unrelated frpc.exe must not be killed.
    return $false
}

function Test-FrpProcessAlive {
    param(
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [switch]$ValidateOwnership,
        [string]$ExpectedExe
    )
    try {
        $null = Get-Process -Id $ProcessId -ErrorAction Stop
    } catch {
        return $false
    }
    if ($ValidateOwnership) {
        if (-not $ExpectedExe) {
            $meta = Read-FrpPidMetadata
            if ($meta -and [int]$meta.pid -eq [int]$ProcessId -and $meta.exe) {
                $ExpectedExe = [string]$meta.exe
            }
        }
        return (Test-FrpProcessOwned -ProcessId $ProcessId -ExpectedExe $ExpectedExe)
    }
    return $true
}

function Clear-FrpStalePid {
    $meta = Read-FrpPidMetadata
    if ($null -eq $meta) { return }
    $pidVal = [int]$meta.pid
    $exe = $meta.exe
    if (-not (Test-FrpProcessAlive -ProcessId $pidVal)) {
        Clear-FrpPidFile
        return
    }
    if (-not (Test-FrpProcessOwned -ProcessId $pidVal -ExpectedExe $exe)) {
        # Stale / mismatched ownership: clear metadata, do NOT kill
        Clear-FrpPidFile
    }
}

function Start-FrpDetachedProcess {
    param([string]$CommandLine, [string]$WorkingDirectory)
    # Keep WMI launch outside the SSH/WinRM job object. The WMI provider
    # accepts DETACHED_PROCESS (8); native CI rejected CREATE_NO_WINDOW
    # with Win32_Process.Create return 21. A detached console executable
    # has no parent console, and ShowWindow=0 requests hidden startup.
    $startup = New-CimInstance -Namespace root/cimv2 -ClassName Win32_ProcessStartup -ClientOnly -Property @{
        CreateFlags = [uint32]8
        ShowWindow  = [uint16]0
    }
    return (Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine               = $CommandLine
        CurrentDirectory          = $WorkingDirectory
        ProcessStartupInformation = $startup
    } -ErrorAction Stop)
}

# Verify the installed engine can actually execute under the current account.
# File presence and ACLs alone cannot detect application-control/AV denial.
# The short-lived version probe has no tunnel or configuration side effects.
# A private Relay uses its own in-memory process handle and job object,
# never the ordinary Agent PID file, detached process launcher or restart loop.
function Initialize-FrpPrivateRelayProcessType {
    if (-not (Test-FrpIsWindowsHost)) { throw 'ERROR: native Windows Relay requires Windows' }
    if ('FrpPrivateRelayProcess' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
public sealed class FrpPrivateRelayProcess {
    [StructLayout(LayoutKind.Sequential)]
    struct Basic {
        public long UserTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Counters { public ulong A,B,C,D,E,F; }
    [StructLayout(LayoutKind.Sequential)]
    struct Extended {
        public Basic Limits;
        public Counters Io;
        public UIntPtr A,B,C,D;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr CreateJobObject(IntPtr attributes,string name);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetInformationJobObject(IntPtr job,int kind,IntPtr value,uint length);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool TerminateJobObject(IntPtr job,uint code);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool CloseHandle(IntPtr value);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct StartupInfo {
        public uint Size;
        public string Reserved, Desktop, Title;
        public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;
        public ushort Show,ReservedSize;
        public IntPtr Reserved2,StdInput,StdOutput,StdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo { public IntPtr Process,Thread; public uint Pid,Tid; }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool CreateProcessW(string application,System.Text.StringBuilder command,
        IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string directory,
        ref StartupInfo startup,out ProcessInfo result);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern uint WaitForSingleObject(IntPtr handle,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool TerminateProcess(IntPtr process,uint code);
    [StructLayout(LayoutKind.Sequential)]
    struct Accounting {
        public long TotalUserTime,TotalKernelTime,PeriodUserTime,PeriodKernelTime;
        public uint TotalPageFaults,TotalProcesses,ActiveProcesses,TotalTerminatedProcesses;
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting value,uint length,out uint returned);
    IntPtr job,child;
    bool assigned,attempted;
    void ConfirmJobEmpty()
    {
        var timer=Stopwatch.StartNew();
        do {
            Accounting value; uint returned;
            if(!QueryInformationJobObject(job,1,out value,(uint)Marshal.SizeOf(typeof(Accounting)),out returned))
                throw new InvalidOperationException("Relay job inventory unavailable");
            if(value.ActiveProcesses==0) return;
            System.Threading.Thread.Sleep(25);
        } while(timer.ElapsedMilliseconds<5000);
        throw new InvalidOperationException("Relay job drain unconfirmed");
    }
    public FrpPrivateRelayProcess()
    {
        job=CreateJobObject(IntPtr.Zero,null);
        if(job==IntPtr.Zero) throw new InvalidOperationException("Relay job unavailable");
        var limits=new Extended(); limits.Limits.Flags=0x2000; // KILL_ON_JOB_CLOSE
        IntPtr buf=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Extended)));
        try {
            Marshal.StructureToPtr(limits,buf,false);
            if(!SetInformationJobObject(job,9,buf,(uint)Marshal.SizeOf(typeof(Extended))))
                throw new InvalidOperationException("Relay job unavailable");
        } catch { CloseHandle(job); job=IntPtr.Zero; throw; }
        finally { Marshal.FreeHGlobal(buf); }
    }
    public void Start(string executable,string config)
    {
        if(attempted || job==IntPtr.Zero) throw new InvalidOperationException("Relay child cannot be replayed");
        attempted=true;
        if(executable.IndexOfAny(new[]{'"','\r','\n'})>=0 || config.IndexOfAny(new[]{'"','\r','\n'})>=0)
            throw new InvalidOperationException("Invalid Relay path");
        var startup=new StartupInfo(); startup.Size=(uint)Marshal.SizeOf(typeof(StartupInfo));
        ProcessInfo result;
        var command=new System.Text.StringBuilder("\""+executable+"\" -c \""+config+"\"");
        // No shell, inherited handles, or interval in which an uncontained
        // frpc could execute. The process handle stays with this owner.
        if(!CreateProcessW(executable,command,IntPtr.Zero,IntPtr.Zero,false,0x08000004,
            IntPtr.Zero,Path.GetDirectoryName(config),ref startup,out result))
            throw new InvalidOperationException("Relay child creation failed");
        child=result.Process;
        try {
            if(!AssignProcessToJobObject(job,child))
                throw new InvalidOperationException("Relay child containment unavailable");
            assigned=true;
            if(ResumeThread(result.Thread)!=1 || !Alive)
                throw new InvalidOperationException("Relay child resume failed");
        } finally { CloseHandle(result.Thread); }
    }
    public bool Alive { get { return job!=IntPtr.Zero && child!=IntPtr.Zero && WaitForSingleObject(child,0)==258; } }
    public void Stop()
    {
        if(job==IntPtr.Zero) return;
        if(child!=IntPtr.Zero) {
            // Job termination also reaps descendants. For failed assignment
            // the suspended child is still owned by its exact handle.
            if(assigned) {
                if(!TerminateJobObject(job,1))
                    throw new InvalidOperationException("Relay job retirement unconfirmed");
            } else if(WaitForSingleObject(child,0)!=0 && !TerminateProcess(child,1)) {
                throw new InvalidOperationException("Relay child retirement unconfirmed");
            }
            if(WaitForSingleObject(child,5000)!=0)
                throw new InvalidOperationException("Relay child retirement unconfirmed");
            if(!CloseHandle(child)) throw new InvalidOperationException("Relay child closure unconfirmed");
            child=IntPtr.Zero;
        }
        ConfirmJobEmpty();
        if(!CloseHandle(job)) throw new InvalidOperationException("Relay job closure unconfirmed");
        job=IntPtr.Zero;
    }
}
'@ -ErrorAction Stop
}

function Assert-FrpPrivateRelayDirectory {
    param([string]$Path)
    $item=Get-Item -LiteralPath $Path -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'ERROR: private Relay directory must be an ordinary native directory'
    }
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $allowed=@('S-1-5-18','S-1-5-32-544')
    if (-not $acl.AreAccessRulesProtected -or $allowed -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) {
        throw 'ERROR: private Relay directory ACL not protected'
    }
    $rules=@($acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))
    foreach($rule in $rules) {
        if ($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or $allowed -notcontains $rule.IdentityReference.Value) {
            throw 'ERROR: private Relay directory ACL has unexpected access'
        }
    }
    foreach($sid in $allowed) {
        if (-not @($rules | Where-Object { $_.IdentityReference.Value -eq $sid -and
                    ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -eq
                    [System.Security.AccessControl.FileSystemRights]::FullControl -and
                    ($_.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -and
                    ($_.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ContainerInherit) }).Count) {
            throw 'ERROR: private Relay directory ACL lacks required owner access'
        }
    }
}
function Write-FrpPrivateRelayFile {
    param([string]$Path,[string]$Text)
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        $data=[Text.Encoding]::UTF8.GetBytes($Text)
        $stream.Write($data,0,$data.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    Restrict-FrpFileAcl -Path $Path
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
}
function Get-FrpPrivateRelayWorkspace {
    param([string]$Workspace)
    if (-not (Test-FrpIsWindowsHost) -or -not $env:FRP_WINDOWS_ROOT) {
        throw 'ERROR: isolated native Windows Relay workspace required'
    }
    $root=[IO.Path]::GetFullPath((Get-FrpWindowsRoot)).TrimEnd('\')
    $workspacePath=[IO.Path]::GetFullPath($Workspace).TrimEnd('\')
    $installed=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'drlink')).TrimEnd('\')
    if ($root -ieq $installed -or -not $workspacePath.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase) -or
        $workspacePath -match '["\r\n]' -or $workspacePath -match '(?i)\\(?:backup[s]?|logs|config|state|certs)(?:\\|$)') {
        throw 'ERROR: isolated native Windows Relay workspace required'
    }
    # Do not traverse a reparse point or alter any preexisting ACL.
    for($parent=$workspacePath;$parent;$parent=[IO.Path]::GetDirectoryName($parent)) {
        $item=Get-Item -LiteralPath $parent -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ERROR: Relay path contains reparse point' }
        if ($parent -ieq $root) { break }
    }
    Assert-FrpPrivateRelayDirectory $workspacePath
    return $workspacePath
}
function Invoke-FrpPrivateRelayWorker {
    param([string]$Workspace,[string]$ServerEpoch,[string]$PlanDigest,[switch]$RetireOnly,[switch]$ReviewOnly)
    if ($ReviewOnly -and $RetireOnly) { throw 'ERROR: conflicting Relay modes' }
    $base=Get-FrpPrivateRelayWorkspace $Workspace
    # Explicit isolated owner holds the existing Agent mutation lock for
    # its entire child lifetime. No installed lifecycle task selects this
    # exclusive qualification mode. Never race Apply, sync or engine update.
    if (-not (Enter-FrpClientLock)) { throw 'ERROR: Agent management operation is running' }
    try {
        return Invoke-FrpPrivateRelayWorkerLocked -Base $base -ServerEpoch $ServerEpoch `
            -PlanDigest $PlanDigest -RetireOnly:$RetireOnly -ReviewOnly:$ReviewOnly
    } finally { Exit-FrpClientLock }
}
function Invoke-FrpPrivateRelayWorkerLocked {
    param([string]$Base,[string]$ServerEpoch,[string]$PlanDigest,[switch]$RetireOnly,[switch]$ReviewOnly)
    if ($script:FrpClientLockDepth -le 0 -or [string]$script:FrpClientLockOwner -ne [string]$PID) {
        throw 'ERROR: private Relay requires Agent management lock'
    }
    $base=Get-FrpPrivateRelayWorkspace $Base
    $lockPath=Join-Path $base 'relay-owner.lock'
    if (Test-Path -LiteralPath $lockPath) {
        $item=Get-Item -LiteralPath $lockPath -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'ERROR: private Relay owner lock path invalid'
        }
    }
    $lock=[IO.File]::Open($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $lease=$null; $session=$null
    try {
        $review=Request-FrpPrivateRelayReview
        if ($ReviewOnly) { return $review }
        if ($RetireOnly) {
            if ($null -eq $review.retained_lease) { return @{state='NO_RETAINED_LEASE';activation='NOT_ACTIVE'} }
            return Request-FrpPrivateRelayAction $review.retained_lease revoke
        }
        Assert-FrpPrivateRelayStartReady
        if ($review.state -cne 'REVIEWED_INTENT' -or $review.server_epoch -cne $ServerEpoch -or
            $review.plan_digest -cne $PlanDigest -or -not $ServerEpoch -or $PlanDigest -cnotmatch '^[0-9a-f]{64}$') {
            throw 'ERROR: explicit private Relay plan is not current'
        }
        # Exclusive creation consumes this workspace before sending a reserve.
        # Keep receipt on ambiguous delivery; never restart from it.
        $null=Write-FrpPrivateRelayFile (Join-Path $base 'relay-attempt.json') (Get-FrpCanonicalJson $review)
        $lease=Request-FrpPrivateRelayLease $ServerEpoch $PlanDigest
        $null=Write-FrpPrivateRelayFile (Join-Path $base 'relay-receipt.json') (Get-FrpCanonicalJson $lease)
        Assert-FrpPrivateRelayStartReady
        $session=Start-FrpPrivateRelay $lease $base
        do {
            if ((Get-FrpClientRuntimeIntent) -cne 'active') { break }
            $result=Invoke-FrpPrivateRelayReconcile $session
            if ($result.state -cne 'CHILD_STARTED') { break }
            Start-Sleep -Seconds 1
        } while ($true)
        return @{state='RETIRE_REQUIRED';activation='NOT_ACTIVE';lease_id=$lease.lease_id}
    } finally {
        try {
            try {
                if ($null -ne $session) { Stop-FrpPrivateRelay $session | Out-Null }
            } finally {
                if ($null -ne $lease) { Request-FrpPrivateRelayAction $lease revoke | Out-Null }
            }
        } finally { $lock.Dispose() }
    }
}
function Assert-FrpPrivateRelayStartReady {
    # Recovery operations are still allowed when new starts are forbidden.
    if ((Get-FrpClientRuntimeIntent) -cne 'active' -or
        (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath)) -or
        (Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) -or
        (Test-FrpPendingEnrollExists)) {
        throw 'ERROR: private Relay start requires active, reconciled Agent intent'
    }
}
function Start-FrpPrivateRelay {
    param($Lease,[string]$Workspace)
    # Explicit native fixture only. No installed worker invokes this yet.
    if ($script:FrpClientLockDepth -le 0 -or [string]$script:FrpClientLockOwner -ne [string]$PID) {
        throw 'ERROR: private Relay requires Agent management lock'
    }
    Assert-FrpPrivateRelayStartReady
    if ((Test-Path variable:script:FrpPrivateRelayRecovery) -and $null -ne $script:FrpPrivateRelayRecovery) {
        throw 'ERROR: private Relay owner requires retirement recovery'
    }
    $workspacePath=Get-FrpPrivateRelayWorkspace $Workspace
    $owner=[string](Read-FrpClientState).machine_id
    Assert-FrpRelayLease $Lease $owner $Lease.server_epoch
    $binary=[IO.Path]::GetFullPath((Get-FrpFrpcPath))
    $engine=Get-Item -LiteralPath $binary -ErrorAction Stop
    if ($engine.PSIsContainer -or ($engine.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'ERROR: Relay engine identity unavailable'
    }
    $engineHash=(Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    Initialize-FrpPrivateRelayProcessType
    $directory=Join-Path $workspacePath ('relay-'+$Lease.lease_id)
    if (Test-Path -LiteralPath $directory) { throw 'ERROR: Relay lease already attempted; reconcile, do not replay' }
    $null=New-Item -ItemType Directory -Path $directory -ErrorAction Stop
    Restrict-FrpDirectoryAcl -Path $directory
    Assert-FrpPrivateRelayDirectory $directory
    $session=@{Lease=$Lease;Directory=$directory;Process=$null;Files=@{};Retired=$false;
        Clock=[Diagnostics.Stopwatch]::StartNew();Seconds=([long]$Lease.expires_at-[DateTimeOffset]::UtcNow.ToUnixTimeSeconds())}
    try {
        # Keep a non-secret attempt receipt even on a crash or uncertain reply.
        $null=Write-FrpPrivateRelayFile (Join-Path $directory 'attempt.json') (Get-FrpCanonicalJson $Lease)
        $material=Request-FrpPrivateRelayMaterial $Lease
        $paths=@{}
        foreach($pair in @(@('token','token'),@('certificate','session.crt'),@('private_key','session.key'),@('peer_ca','peer-ca.crt'))) {
            $name=$pair[0]; $path=Join-Path $directory $pair[1]
            $session.Files[$path]=Write-FrpPrivateRelayFile $path $material[$name]
            $paths[$name]=$path
        }
        $connection=$material.connection
        $lines=@(
            ('serverAddr = "{0}"' -f (Escape-FrpTomlString $connection.control_host)),
            ('serverPort = {0}' -f $connection.control_port),
            ('clientID = "{0}"' -f $owner),'loginFailExit = true',
            'transport.tls.enable = true','transport.tls.disableCustomTLSFirstByte = true',
            ('transport.tls.serverName = "{0}"' -f (Escape-FrpTomlString $connection.control_tls_name)),
            'transport.heartbeatInterval = 30','transport.heartbeatTimeout = 90',
            'auth.method = "token"','auth.tokenSource.type = "file"',
            ('auth.tokenSource.file.path = "{0}"' -f (Escape-FrpTomlString $paths.token)),
            'auth.additionalScopes = ["HeartBeats", "NewWorkConns"]',
            ('transport.tls.certFile = "{0}"' -f (Escape-FrpTomlString $paths.certificate)),
            ('transport.tls.keyFile = "{0}"' -f (Escape-FrpTomlString $paths.private_key)),
            ('transport.tls.trustedCaFile = "{0}"' -f (Escape-FrpTomlString $paths.peer_ca)))
        foreach($route in $connection.routes) {
            $lines+=@('[[proxies]]',('name = "{0}"' -f $route.proxy_name),'type = "tcp"',
                ('localIP = "{0}"' -f (Escape-FrpTomlString $route.target_host)),
                ('localPort = {0}' -f $route.target_port),('remotePort = {0}' -f $route.relay_port))
        }
        $material=$null
        $path=Join-Path $directory 'frpc.toml'
        $session.Files[$path]=Write-FrpPrivateRelayFile $path (($lines -join "`n")+"`n")
        if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -cne $engineHash -or
            $session.Clock.Elapsed.TotalSeconds -ge $session.Seconds -or
            [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -ge $Lease.expires_at) {
            throw 'ERROR: private Relay engine or lease changed before launch'
        }
        $session.Process=[FrpPrivateRelayProcess]::new()
        $session.Process.Start($binary,$path)
        return $session
    } catch {
        try { Stop-FrpPrivateRelay $session | Out-Null }
        catch {
            # Do not lose the exact job handle or attempt receipt if
            # teardown cannot be confirmed in this process.
            $script:FrpPrivateRelayRecovery=$session
            throw 'ERROR: private Relay startup retirement unconfirmed'
        }
        throw 'ERROR: private Relay startup failed; retire or reconcile lease'
    }
}
function Stop-FrpPrivateRelay {
    param($Session)
    $Session.Retired=$true
    if ($null -ne $Session.Process) { $Session.Process.Stop(); $Session.Process=$null }
    Assert-FrpPrivateRelayDirectory $Session.Directory
    foreach($file in @($Session.Files.Keys)) {
        if (-not (Test-Path -LiteralPath $file)) { continue }
        $item=Get-Item -LiteralPath $file -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            [IO.Path]::GetDirectoryName($item.FullName) -ine $Session.Directory -or
            (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -cne $Session.Files[$file]) {
            throw 'ERROR: private Relay material ownership unconfirmed'
        }
        Remove-Item -LiteralPath $file -Force -ErrorAction Stop
        $Session.Files.Remove($file)
    }
    return @{lease_id=$Session.Lease.lease_id;state='RETIRE_REQUIRED';activation='NOT_ACTIVE'}
}
function Invoke-FrpPrivateRelayReconcile {
    param($Session)
    try {
        if (-not $Session.Retired -and $Session.Process.Alive -and
            $Session.Clock.Elapsed.TotalSeconds -lt $Session.Seconds -and
            [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt $Session.Lease.expires_at) {
            $receipt=Request-FrpPrivateRelayAction $Session.Lease status
            if ($receipt.authority_current -and $receipt.runtime_claimed) {
                return @{lease_id=$Session.Lease.lease_id;state='CHILD_STARTED';activation='NOT_ACTIVE'}
            }
        }
    } catch { }
    return Stop-FrpPrivateRelay $Session
}
function Revoke-FrpPrivateRelay {
    param($Session)
    Stop-FrpPrivateRelay $Session | Out-Null
    return Request-FrpPrivateRelayAction $Session.Lease revoke
}

function Invoke-FrpEngineVersionProbe {
    param([Parameter(Mandatory=$true)][string]$Path)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Path
    $info.Arguments = '--version'
    $info.WorkingDirectory = [System.IO.Path]::GetDirectoryName($Path)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $info
    try {
        if (-not $proc.Start()) { throw 'engine version probe did not start' }
        if (-not $proc.WaitForExit(10000)) {
            try { $proc.Kill(); $null = $proc.WaitForExit(1000) } catch { }
            throw 'engine version probe timed out'
        }
        return $proc.ExitCode
    } finally {
        $proc.Dispose()
    }
}

function Assert-FrpEngineExecutable {
    param([string]$Path = (Get-FrpFrpcPath))
    if (-not (Test-FrpIsWindowsHost)) { return }
    try {
        $rc = Invoke-FrpEngineVersionProbe -Path $path
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [System.ComponentModel.Win32Exception]) {
            $code = $cause.NativeErrorCode
            if ($code -in @(5,225,226,577,1260)) {
                throw ("ERROR: FRP_EXECUTION_BLOCKED: frpc.exe launch denied by Windows (error {0}). Check Windows security/application-control events and verify the qualified binary. Do not disable protection." -f $code)
            }
            throw ("ERROR: FRP_EXECUTION_PREFLIGHT_FAILED: frpc.exe launch failed (Windows error {0})." -f $code)
        }
        throw 'ERROR: FRP_EXECUTION_PREFLIGHT_FAILED: frpc.exe version probe could not complete.'
    }
    if ($rc -ne 0) {
        throw ("ERROR: FRP_EXECUTION_PREFLIGHT_FAILED: frpc.exe version probe exited {0}." -f $rc)
    }
}

# Advisory, read-only Defender evidence for this exact engine file. Do not
# enumerate unrelated detections in diagnostics or change protection policy.
function Get-FrpEngineDefenderDetection {
    if (-not (Test-FrpIsWindowsHost)) { return @() }
    if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) -or
        -not (Get-Command Get-MpThreat -ErrorAction SilentlyContinue)) { return @() }
    try {
        $expected = 'file:_' + (Get-FrpFrpcPath)
        $ids = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object {
            @($_.Resources) -icontains $expected
        } | ForEach-Object { $_.ThreatID })
        if ($ids.Count -eq 0) { return @() }
        return @(Get-MpThreat -ErrorAction Stop | Where-Object {
            $_.IsActive -eq $true -and $ids -contains $_.ThreatID -and
            [string]$_.ThreatName -match '^[A-Za-z0-9:/.!_-]{1,120}$'
        } | ForEach-Object { [string]$_.ThreatName } | Sort-Object -Unique)
    } catch { return @() }
}

function Assert-FrpEngineRecoveryReady {
    if (Test-Path -LiteralPath (Get-FrpRuntimeReconcileJournalPath)) {
        throw 'ERROR: RECOVERY_REQUIRED: unfinished relay configuration reconciliation; run system synchronize before starting the relay.'
    }
    # The only exception is the engine updater's own locked apply/rollback
    # path in this process. No worker, reboot or operator start may race it.
    if ((Test-Path -LiteralPath (Get-FrpEngineUpdateJournalPath)) -and
        -not ($script:FrpEngineUpdateActive -and $script:FrpClientLockDepth -gt 0 -and
              [string]$script:FrpClientLockOwner -eq [string]$PID)) {
        throw 'ERROR: RECOVERY_REQUIRED: unfinished engine update; preserve journal and backup before restarting.'
    }
}

function Start-FrpClient {
    <#
    .SYNOPSIS
      Start frpc in the background from existing config. No re-enroll.
    #>
    param(
        [switch]$Force
    )
    Assert-FrpEngineRecoveryReady
    Initialize-FrpDirectories
    Initialize-FrpRuntimeLog | Out-Null
    Clear-FrpStalePid

    if (-not (Test-Path -LiteralPath (Get-FrpTomlPath))) {
        throw 'ERROR: frpc.toml is missing; enroll this client first (install-client.ps1 -ZeroTouch ...)'
    }
    if (-not (Test-Path -LiteralPath (Get-FrpFrpcPath))) {
        throw 'ERROR: frpc.exe is missing; run update or reinstall'
    }
    $existingMeta = Read-FrpPidMetadata
    $running = $false
    if ($null -ne $existingMeta) {
        $existing = [int]$existingMeta.pid
        $running = Test-FrpProcessAlive -ProcessId $existing -ValidateOwnership -ExpectedExe $existingMeta.exe
        if ($running -and -not $Force) {
            Set-FrpClientRuntimeIntent -Intent active
            Write-Host ("frpc already running (pid {0})" -f $existing)
            return $existing
        }
        if (-not $running) { Clear-FrpPidFile }
    }
    # A known launch denial must never turn a working runtime into downtime.
    Assert-FrpEngineExecutable
    Set-FrpClientRuntimeIntent -Intent active
    if ($running) { Stop-FrpClient | Out-Null }

    if (-not (Test-FrpIsWindowsHost)) {
        # Linux CI: spawn a disposable sleep process so stop won't kill the test host.
        if ($env:FRP_WINDOWS_ALLOW_FAKE_PROCESS -eq '1') {
            $sleepBin = $null
            foreach ($c in @('sleep', '/bin/sleep')) {
                if (Get-Command $c -ErrorAction SilentlyContinue) { $sleepBin = $c; break }
                if (Test-Path -LiteralPath $c) { $sleepBin = $c; break }
            }
            if (-not $sleepBin) { throw 'ERROR: sleep not available for fake process test' }
            $fake = Start-Process -FilePath $sleepBin -ArgumentList @('120') -PassThru -NoNewWindow
            Write-FrpPidFile -ProcessId $fake.Id -ExePath $sleepBin
            Write-Host ("frpc fake-started under test pid {0}" -f $fake.Id)
            return $fake.Id
        }
        throw 'ERROR: starting frpc.exe requires Windows (or set FRP_WINDOWS_ALLOW_FAKE_PROCESS=1 for tests)'
    }

    $frpc = Get-FrpFrpcPath
    $toml = Get-FrpTomlPath
    $runtimeLogOffset = (Get-Item -LiteralPath (Get-FrpLogPath)).Length
    # Win32_Process.Create starts outside the OpenSSH/WinRM job object, so
    # frpc keeps running after the install/start session disconnects.
    # Start-Process from an SSH session is killed with that session.
    $cmd = '"{0}" -c "{1}"' -f $frpc, $toml
    $created = Start-FrpDetachedProcess -CommandLine $cmd -WorkingDirectory ([System.IO.Path]::GetDirectoryName($frpc))
    if ($null -eq $created -or [int]$created.ReturnValue -ne 0 -or [int]$created.ProcessId -le 0) {
        throw ('ERROR: failed to start drlink-client (Win32_Process.Create rc={0})' -f $(if ($created) { $created.ReturnValue } else { 'null' }))
    }
    $procId = [int]$created.ProcessId
    Write-FrpPidFile -ProcessId $procId -ExePath $frpc
    Save-FrpV24RuntimeBoundary -ProcessId $procId -LogOffset $runtimeLogOffset
    Start-Sleep -Milliseconds 400
    if (-not (Test-FrpProcessAlive -ProcessId $procId -ValidateOwnership -ExpectedExe $frpc)) {
        Clear-FrpPidFile
        $logPath = Get-FrpLogPath
        foreach ($line in (Get-FrpSanitizedLogTail -Lines 20)) {
            Write-Host ("  {0}" -f $line)
        }
        throw ("ERROR: frpc exited immediately; check {0}" -f $logPath)
    }
    Write-Host ("frpc started (pid {0})" -f $procId)
    return $procId
}

function Stop-FrpClient {
    $meta = Read-FrpPidMetadata
    if ($null -eq $meta) {
        Write-Host 'frpc is not running'
        return $false
    }
    $pidVal = [int]$meta.pid
    $exe = $meta.exe
    if (-not (Test-FrpProcessAlive -ProcessId $pidVal)) {
        Clear-FrpPidFile
        Write-Host 'frpc is not running (cleared stale pid)'
        return $false
    }
    if (-not (Test-FrpProcessOwned -ProcessId $pidVal -ExpectedExe $exe)) {
        Clear-FrpPidFile
        Write-Host 'frpc pid metadata mismatched; cleared without killing unrelated process'
        return $false
    }
    # Kill only the project-managed frpc matching recorded exe path/name.
    try {
        Stop-Process -Id $pidVal -Force -ErrorAction Stop
    } catch {
        throw ("ERROR: failed to stop drlink-client pid {0}" -f $pidVal)
    }
    Clear-FrpPidFile
    Write-Host ("frpc stopped (pid {0})" -f $pidVal)
    return $true
}

function Set-FrpClientRuntimeIntent {
    param([Parameter(Mandatory=$true)][ValidateSet('active','paused')][string]$Intent)
    Initialize-FrpDirectories
    $path = Join-Path (Get-FrpStateDir) 'runtime-intent.json'
    $tmp = "$path.$PID.tmp"
    try {
        [System.IO.File]::WriteAllText($tmp, ((@{intent=$Intent} | ConvertTo-Json -Compress) + "`n"))
        Restrict-FrpFileAcl -Path $tmp
        Move-Item -LiteralPath $tmp -Destination $path -Force
        Restrict-FrpFileAcl -Path $path
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
    }
}

function Get-FrpClientRuntimeIntent {
    # Absence on older installations is unknown. Read only; do not clear
    # PID files, inspect unrelated processes, or mutate operator intent.
    try {
        $intentPath = Join-Path (Get-FrpStateDir) 'runtime-intent.json'
        if (Test-Path -LiteralPath $intentPath) {
            $item=Get-Item -LiteralPath $intentPath -ErrorAction Stop
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                return 'unknown'
            }
            $saved = Get-Content -LiteralPath $intentPath -Raw | ConvertFrom-Json
            if ($saved.intent -is [string] -and $saved.intent -cin @('active','paused')) { return $saved.intent }
        }
    } catch { }
    return 'unknown'
}

function Get-FrpClientStatus {
    Clear-FrpStalePid
    $meta = Read-FrpPidMetadata
    $pidVal = $(if ($meta) { [int]$meta.pid } else { $null })
    $running = $false
    if ($null -ne $pidVal -and (Test-FrpProcessAlive -ProcessId $pidVal -ValidateOwnership -ExpectedExe $(if ($meta) { $meta.exe } else { $null }))) {
        $running = $true
    }
    $enrolled = Test-FrpIsEnrolled
    $state = $null
    if (Test-Path -LiteralPath (Get-FrpStatePath)) {
        try { $state = Read-FrpClientState } catch { }
    }
    $intent = Get-FrpClientRuntimeIntent
    $noRelay = $false
    if ($enrolled -and $state -and (Test-FrpObjectHasProperty -Object $state -Name 'services') -and $null -ne $state.services) {
        try { $noRelay = (Get-FrpEnabledServiceCount -Services $state.services) -eq 0 } catch { }
    }
    $runtimeState = if ($running) { 'Active' }
        elseif (-not $enrolled) { 'Not enrolled' }
        elseif ($intent -eq 'paused') { 'Paused (intentional)' }
        elseif ($noRelay) { 'Inactive (no enabled relay services)' }
        elseif ($intent -eq 'active') { 'Stopped (unexpected)' }
        else { 'Stopped (intent unknown)' }
    $runtimeLevel = if ($running) { 'Healthy' }
        elseif (-not $enrolled) { 'Unknown' }
        elseif ($intent -eq 'paused') { 'Paused' }
        elseif ($noRelay) { 'Healthy' }
        elseif ($intent -eq 'active') { 'Critical' }
        else { 'Warning' }
    $autostart = Test-FrpAutostartTaskExists
    $lifecycle = Test-FrpAutostartTaskExists -TaskName (Get-FrpLifecycleTaskName)
    return [pscustomobject]@{
        Running   = $running
        RuntimeIntent = $intent
        RuntimeState = $runtimeState
        RuntimeLevel = $runtimeLevel
        RelayRequired = (-not $noRelay)
        Hostname = $(if ($state) { $state.hostname } else { $null })
        MachineId = $(if ($state) { $state.machine_id } else { $null })
        AutostartEnabled = $autostart
        LifecycleEnabled = $lifecycle
        Pid       = $pidVal
        Enrolled  = $enrolled
        StatePath = (Get-FrpStatePath)
        TomlPath  = (Get-FrpTomlPath)
        FrpcPath  = (Get-FrpFrpcPath)
        Server    = $(if ($state) { $state.frp_server } else { $null })
        Transport = $(if ($state) { $state.frp_transport } else { $null })
    }
}

function Write-FrpSupervisionEvent {
    <#
    .SYNOPSIS
      Append one line to the Agent supervision log (bounded; never throws).
    #>
    param([Parameter(Mandatory = $true)][string]$Event)
    try {
        $path = Join-Path (Get-FrpLogsDir) 'agent-supervision.log'
        if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path).Length -gt 262144)) {
            $tail = @(Get-Content -LiteralPath $path -Tail 200)
            Set-Content -LiteralPath $path -Value $tail
        }
        Add-Content -LiteralPath $path -Value ('{0} {1}' -f [DateTimeOffset]::UtcNow.ToString('o'), $Event)
    } catch { }
}

function Invoke-FrpAgentSupervisionStep {
    <#
    .SYNOPSIS
      Restart frpc when it stopped unexpectedly. Returns a status class:
      SUPERVISION_RUNNING | SUPERVISION_IDLE | SUPERVISION_NOT_ENROLLED |
      SUPERVISION_LOCK_BUSY | SUPERVISION_RESTARTED | SUPERVISION_RESTART_FAILED.
    .DESCRIPTION
      Only an explicit active runtime intent with a required relay is restarted. An intentional
      pause, an unknown intent (never invented), no enabled relay service, or a host that is not
      enrolled is left alone. The decision is re-checked under the client lock so an update or
      stop that holds the lock is never raced.
    #>
    try {
        $meta = Read-FrpPidMetadata
        if ($null -ne $meta -and (Test-FrpProcessAlive -ProcessId ([int]$meta.pid) -ValidateOwnership -ExpectedExe $meta.exe)) {
            return 'SUPERVISION_RUNNING'
        }
        $st = Get-FrpClientStatus
        if (-not $st.Enrolled) { return 'SUPERVISION_NOT_ENROLLED' }
        if ($st.Running) { return 'SUPERVISION_RUNNING' }
        if ($st.RuntimeIntent -ne 'active' -or -not $st.RelayRequired) { return 'SUPERVISION_IDLE' }
        $result = Invoke-FrpWithClientLock {
            $again = Get-FrpClientStatus
            if ($again.Running) { return 'SUPERVISION_RUNNING' }
            if ($again.RuntimeIntent -ne 'active' -or -not $again.RelayRequired) { return 'SUPERVISION_IDLE' }
            Start-FrpClient | Out-Null
            return 'SUPERVISION_RESTARTED'
        }
        if ($result -is [string]) {
            if ($result -eq 'SUPERVISION_RESTARTED') { Write-FrpSupervisionEvent 'agent stopped unexpectedly; frpc restarted' }
            return $result
        }
        return 'SUPERVISION_LOCK_BUSY'
    } catch {
        $msg = [string]$_.Exception.Message
        if ($msg.Length -gt 160) { $msg = $msg.Substring(0, 160) }
        Write-FrpSupervisionEvent ('restart failed: ' + ($msg -replace '[\r\n]+', ' '))
        return 'SUPERVISION_RESTART_FAILED'
    }
}
