# Native AI job policy helpers. No profile is created during install/upgrade.
# The current enrolled management identity and existing protected local state
# are the only transport/opt-in authority.
if ((Test-Path variable:script:FrpAiExecutorLoaded) -and $script:FrpAiExecutorLoaded) { return }
$script:FrpAiExecutorLoaded = $true

function ConvertTo-FrpAiWindowsPath {
    param([string]$Path)
    $raw = $Path.Replace([char]92,[char]47)
    if ($raw -cnotmatch '^[A-Za-z]:/.*$' -or $raw.Length -gt 240) { return $null }
    $suffix = $raw.Substring(3)
    if (-not $suffix) { return ($raw.Substring(0,1).ToUpperInvariant() + ':/') }
    foreach ($part in $suffix.Split('/')) {
        if (-not $part -or $part -ceq '.' -or $part -ceq '..' -or
            $part -match '[. ]$' -or $part -match '[\x00-\x1f<>:"|?*%~]' -or
            $part.Split('.')[0].TrimEnd(' ') -match '^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|COM[0-9\u00b9\u00b2\u00b3]|LPT[0-9\u00b9\u00b2\u00b3])$') { return $null }
    }
    return ($raw.Substring(0,1).ToUpperInvariant() + ':/' + $suffix)
}

function Test-FrpAiWindowsPathScope {
    param([string]$Path, $Patterns)
    $canonical = ConvertTo-FrpAiWindowsPath $Path
    if (-not $canonical) { return $false }
    foreach ($raw in @($Patterns)) {
        if ($raw -ceq '/**') { return $true }
        $pattern = ([string]$raw).Replace([char]92,[char]47)
        $tree = $pattern.EndsWith('/**',[StringComparison]::Ordinal)
        if ($tree) { $pattern = $pattern.Substring(0,$pattern.Length-3) }
        if ($pattern -cmatch '^[A-Za-z]:$') { $pattern += '/' }
        $base = ConvertTo-FrpAiWindowsPath $pattern
        if ($base -and ($canonical -ceq $base -or ($tree -and $canonical.StartsWith($base.TrimEnd('/')+'/',[StringComparison]::Ordinal)))) { return $true }
    }
    return $false
}

function Get-FrpAiExecutorProfilePath { Join-Path (Get-FrpStateDir) 'ai-executor.json' }

# The installer and updater own these flat executable directories. Do not
# traverse arbitrary state, logs, backups, or OS ancestors to repair ACLs.
function Get-FrpExecutionTreePaths {
    $root = Get-FrpWindowsRoot
    $dirs = @($root, (Get-FrpBinDir), (Get-FrpToolsDir), (Get-FrpLibDir))
    foreach ($path in $dirs) {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "ERROR: unsafe product execution directory: $path"
        }
        [pscustomobject]@{Path=$item.FullName;Directory=$true}
    }
    foreach ($dir in $dirs[1..3]) {
        foreach ($item in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) {
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "ERROR: unsafe product execution entry: $($item.FullName)"
            }
            [pscustomobject]@{Path=$item.FullName;Directory=$false}
        }
    }
    foreach ($name in @('version','version.tmp','release-manifest.json','source-provenance.json','source-provenance.json.tmp')) {
        $path = Join-Path $root $name
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "ERROR: unsafe product metadata path: $path"
        }
        [pscustomobject]@{Path=$item.FullName;Directory=$false}
    }
}

function Test-FrpExecutionTreeAcl {
    if (-not (Test-FrpIsWindowsHost)) { return $false }
    try {
        $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        $writeMask = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership -bor 0x50000000
        foreach ($entry in @(Get-FrpExecutionTreePaths)) {
            $acl = Get-Acl -LiteralPath $entry.Path -ErrorAction Stop
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
            foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and
                    -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                    ($rule.FileSystemRights -band $writeMask)) { return $false }
            }
        }
        return $true
    } catch { return $false }
}

function Protect-FrpExecutionTree {
    if (-not (Test-FrpIsWindowsHost)) { return }
    if ($env:FRP_WINDOWS_FAIL_ACL -eq '1') { throw 'ERROR: simulated ACL failure' }
    Initialize-FrpNativeAiFiles
    # Preflight the entire targeted tree before changing anything. Native
    # handles reject reparse points, hardlinks and unexpected final paths.
    $entries = @(Get-FrpExecutionTreePaths)
    foreach ($entry in $entries) { [Drlink.NativeAiFiles]::CheckCodePath($entry.Path,$entry.Directory) }
    foreach ($entry in $entries) { [Drlink.NativeAiFiles]::ProtectCodePath($entry.Path,$entry.Directory) }
    if (-not (Test-FrpExecutionTreeAcl)) { throw 'ERROR: installed execution ACL verification failed' }
}

function Test-FrpAiProfileAcl {
    <#
    .SYNOPSIS
      Whether only SYSTEM and Administrators can change the state folder, its ancestors, and
      the given file in it. Without a file, the folder alone.
    #>
    param([string]$Path)
    if (-not (Test-FrpIsWindowsHost)) { return $false }
    if ($Path -and -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $trusted = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
        $writeMask = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
        if (-not (Test-FrpExecutionTreeAcl)) { return $false }
        $protectedPaths = @(@((Get-FrpStateDir),$Path) | Where-Object { $_ })
        foreach ($name in $protectedPaths) {
            $item = Get-Item -LiteralPath $name -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $name -ErrorAction Stop
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
            $sensitive = $name -in @((Get-FrpStateDir),$Path)
            if ($sensitive -and -not $acl.AreAccessRulesProtected) { return $false }
            foreach ($entry in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                if ($entry.AccessControlType -eq 'Allow' -and -not ($entry.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and $entry.IdentityReference.Value -notin $trusted) {
                    if ($sensitive -or ($entry.FileSystemRights -band $writeMask)) { return $false }
                }
            }
        }
        # Never opt in through a reparse ancestor or a directory that an
        # untrusted local principal can delete/replace from its parent.
        $parent = (Get-Item -LiteralPath (Get-FrpWindowsRoot)).Parent
        while ($parent) {
            if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $parent.FullName -ErrorAction Stop
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
            foreach ($entry in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
                if ($entry.AccessControlType -eq 'Allow' -and -not ($entry.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and $entry.IdentityReference.Value -notin $trusted -and
                    ($entry.FileSystemRights -band ([Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership))) { return $false }
            }
            $parent = $parent.Parent
        }
        return $true
    } catch { return $false }
}

function Get-FrpAiExecutorProfile {
    param([switch]$ForStatus)
    $path = Get-FrpAiExecutorProfilePath
    if (-not (Test-FrpAiProfileAcl $path)) { return $null }
    try {
        if ((Get-Item -LiteralPath $path).Length -gt 16384) { return $null }
        $profile = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
        if ($profile.enabled -isnot [bool] -or -not $profile.enabled -or
            [string]$profile.account_sid -notmatch '^S-1-[0-9-]+$' -or
            $profile.allow_command_exec -isnot [bool]) { return $null }
        if (-not $ForStatus -and [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $profile.account_sid) { return $null }
        $roots = @()
        foreach ($raw in @($profile.allowed_roots)) {
            $root = ConvertTo-FrpAiWindowsPath ([string]$raw)
            if (-not $root) { return $null }
            $roots += ($root.TrimEnd('/')+'/**')
        }
        return [pscustomobject]@{ AccountSid=[string]$profile.account_sid; Patterns=$roots; AllowCommandExec=[bool]$profile.allow_command_exec }
    } catch { return $null }
}

function Get-FrpAiExecutorStatusText {
    if (Get-FrpAiExecutorProfile -ForStatus) { return 'Locally opted in; verify live readiness on Server' }
    if ((Test-FrpIsWindowsHost) -and -not (Test-FrpExecutionTreeAcl)) {
        return 'Disabled (unsafe installed execution ACL; verified product repair required)'
    }
    if (Test-Path -LiteralPath (Get-FrpAiExecutorProfilePath)) {
        return 'Disabled (local profile or ancestor ACL validation failed)'
    }
    return 'Disabled (explicit protected local opt-in required)'
}

# "system execution": the approval of this host. The lifecycle worker runs as SYSTEM
# and has no other account to offer, so the operator reads that before saying yes.
function Show-FrpAiExecution {
    $approved = Get-FrpAiExecutorProfile -ForStatus
    Write-Host 'AI execution on this Agent Host'
    Write-Host '==============================='
    Write-Host ''
    Write-Host ('Status   : {0}' -f (Get-FrpAiExecutorStatusText))
    if ($approved) {
        Write-Host ('Account  : {0}' -f $(if ($approved.AccountSid -eq 'S-1-5-18') { 'SYSTEM (S-1-5-18)' } else { $approved.AccountSid }))
        Write-Host ('Commands : {0}' -f $(if ($approved.AllowCommandExec) { 'approved' } else { 'not approved' }))
        Write-Host ('Folders  : {0}' -f $(if ($approved.Patterns.Count) { (@($approved.Patterns | ForEach-Object { $_.Substring(0, $_.Length - 3) }) -join ', ') } else { 'none' }))
    }
    Write-Host ''
    Write-Host 'This is the stored approval, not a live test. The Server also needs an AI Access Rule.'
}

function Resolve-FrpAiFolder {
    <#
    .SYNOPSIS
      The folder as Windows writes it. Scopes are compared letter by letter, and a file is
      opened only on a fixed disk and through no link, so only such a folder can be approved.
    #>
    param([string]$Path)
    if (-not $Path) { throw 'This is not a full path of a folder.' }
    $drive = $Path.Substring(0, 3).Replace('/', '\')
    if ((New-Object IO.DriveInfo($drive)).DriveType -ne [IO.DriveType]::Fixed) { throw 'Only folders on a local fixed disk can be used.' }
    $current = New-Object IO.DirectoryInfo($drive)
    foreach ($name in @($Path.Substring(3).Split('/') | Where-Object { $_ })) {
        $next = @($current.GetDirectories() | Where-Object { $_.Name -ieq $name })
        if ($next.Count -ne 1) { throw 'This folder does not exist.' }
        $current = $next[0]
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The way to it goes through a link; name the real folder.' }
    }
    return $current.FullName.Replace('\', '/')
}

function Set-FrpAiExecution {
    if ([Console]::IsInputRedirected) {
        Write-Host 'ERROR: the approval of AI execution needs an interactive terminal. No changes were applied.'
        return 1
    }
    if (-not (Test-FrpExecutionTreeAcl)) { Write-Host ('ERROR: {0}. No changes were applied.' -f (Get-FrpAiExecutorStatusText)); return 1 }
    Write-Host 'AI operations on this host run as SYSTEM, the account of the Agent. It can read and change everything here.'
    Write-Host ''
    $roots = @()
    foreach ($entry in ([string](Read-Host 'Folders for file operations, separated by ; (empty: none)')).Split(';')) {
        if (-not $entry.Trim()) { continue }
        $path = ConvertTo-FrpAiWindowsPath $entry.Trim().TrimEnd([char]92, [char]47)
        if ($entry.Trim() -match '^[A-Za-z]:[\\/]?$') { $path = $entry.Trim().Substring(0, 1).ToUpperInvariant() + ':/' }
        try { $path = Resolve-FrpAiFolder $path } catch {
            Write-Host ('ERROR: {0}: {1} No changes were applied.' -f $entry.Trim(), $_.Exception.Message)
            return 1
        }
        $roots += $path
    }
    $commands = ([string](Read-Host 'Also run commands as SYSTEM? [y/N]')).Trim() -ieq 'y'
    if (-not $roots -and -not $commands) { Write-Host 'Nothing was selected. No changes were applied.'; return 1 }
    Write-Host ''
    Write-Host ('Commands : {0}' -f $(if ($commands) { 'any command, as SYSTEM' } else { 'no' }))
    Write-Host ('Folders  : {0}' -f $(if ($roots) { $roots -join ', ' } else { 'none' }))
    if (-not (Confirm-FrpV24Destructive 'Approve this for AI identities that an AI Access Rule of the Server permits?')) {
        Write-Host 'Cancelled. No changes were applied.'
        return 1
    }
    $path = Get-FrpAiExecutorProfilePath
    $new = $path + '.' + [guid]::NewGuid().ToString('N')
    try {
        New-Item -ItemType File -Path $new -Force | Out-Null
        Restrict-FrpFileAcl -Path $new
        [IO.File]::WriteAllText($new, (ConvertTo-Json -Compress -InputObject ([ordered]@{
            enabled = $true; account_sid = 'S-1-5-18'; allowed_roots = @($roots); allow_command_exec = $commands })))
        Move-FrpFileIntoPlace -Source $new -Destination $path
    } finally { Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue }
    if (-not (Get-FrpAiExecutorProfile -ForStatus)) {
        Remove-Item -LiteralPath $path -Force
        Write-Host 'ERROR: other accounts can change the Agent folders, so an approval cannot be kept safe. Nothing is approved.'
        return 1
    }
    Write-Host 'Approved. Next, on the DRLink Server: sudo drlink set ai-access'
    return 0
}

function Clear-FrpAiExecution {
    if (-not (Test-Path -LiteralPath (Get-FrpAiExecutorProfilePath))) { Write-Host 'Nothing is approved on this host.'; return 0 }
    if (-not (Confirm-FrpV24Destructive 'Withdraw the approval? AI commands and file operations are then refused on this host.')) {
        Write-Host 'Cancelled. No changes were applied.'
        return 1
    }
    Remove-Item -LiteralPath (Get-FrpAiExecutorProfilePath) -Force
    Write-Host 'Withdrawn.'
    return 0
}

function Initialize-FrpNativeAiFiles {
    if (-not (Test-FrpIsWindowsHost)) { throw 'Native Windows filesystem required' }
    if ('Drlink.NativeAiFiles' -as [type]) { return }
    # Hold every parent without write/delete sharing; open the leaf itself,
    # never follow a reparse point. Mutations use a verified native handle.
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Drlink {
    public static class NativeAiFiles {
        const uint Attr = 0x80, Read = 0x80000000, Write = 0x40000000, Delete = 0x10000;
        const uint Reparse = 0x400, Directory = 0x10;
        const uint OpenExisting = 3, CreateNew = 1;
        const uint OpenReparse = 0x00200000, BackupSemantics = 0x02000000;
        const int MaxBytes = 1024 * 1024;
        [StructLayout(LayoutKind.Sequential)]
        struct Info {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Modified;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct RenameHeader {
            public uint Replace;
            public IntPtr Root;
            public uint NameLength;
            public char First;
        }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool GetFileInformationByHandle(SafeFileHandle handle, out Info info);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, IntPtr value, uint length);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,StringBuilder buffer,uint size,uint flags);
        static IOException Failure() { return new IOException("Native file operation denied or unavailable"); }
        // Windows said why: the number stays with the exception, a path does not.
        static IOException Failure(int code) {
            return new IOException("Native file operation denied or unavailable",unchecked((int)(0x80070000u|(uint)(code&0xFFFF))));
        }
        static IOException TooLarge() { return Failure(223); }
        static void VerifyName(SafeFileHandle handle,string path) {
            var buffer=new StringBuilder(1024);
            uint size=GetFinalPathNameByHandleW(handle,buffer,(uint)buffer.Capacity,0);
            if(size==0 || size>=buffer.Capacity ||
                !String.Equals(buffer.ToString(),@"\\?\"+path,StringComparison.OrdinalIgnoreCase)) throw Failure();
        }
        static SafeFileHandle Open(string path, uint access, uint share, uint how, bool directory) {
            var h=CreateFileW(path, access, share, IntPtr.Zero, how, OpenReparse | (directory ? BackupSemantics : Attr), IntPtr.Zero);
            if (h.IsInvalid) { int code=Marshal.GetLastWin32Error(); h.Dispose(); throw Failure(code); }
            try {
                Info i;
                if (!GetFileInformationByHandle(h,out i) || (i.Attributes & Reparse)!=0 ||
                    ((i.Attributes & Directory)!=0)!=directory || (!directory && i.Links!=1)) throw Failure();
                VerifyName(h,path);
                return h;
            } catch { h.Dispose(); throw; }
        }
        static List<SafeFileHandle> Parents(string path) {
            var handles=new List<SafeFileHandle>();
            try {
                string root=Path.GetPathRoot(path);
                if (String.IsNullOrEmpty(root) || root.Length!=3 || new DriveInfo(root).DriveType!=DriveType.Fixed ||
                    !String.Equals(path,Path.GetFullPath(path),StringComparison.Ordinal)) throw Failure();
                string parent=Path.GetDirectoryName(path);
                if (String.IsNullOrEmpty(parent)) throw Failure();
                string current=root;
                handles.Add(Open(current,Attr,1,OpenExisting,true));
                string tail=parent.Substring(root.Length < parent.Length ? root.Length : parent.Length);
                if (tail.Length>0) foreach (var segment in tail.Split(Path.DirectorySeparatorChar)) {
                    current=Path.Combine(current,segment);
                    handles.Add(Open(current,Attr,1,OpenExisting,true));
                }
                return handles;
            } catch { Close(handles); throw; }
        }
        static void Close(List<SafeFileHandle> handles) {
            for (int i=handles.Count-1;i>=0;i--) handles[i].Dispose();
        }
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,uint rev,out IntPtr sd,out uint size);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool GetSecurityDescriptorOwner(IntPtr sd,out IntPtr owner,out bool defaulted);
        [DllImport("advapi32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool GetSecurityDescriptorDacl(IntPtr sd,out bool present,out IntPtr dacl,out bool defaulted);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern uint SetSecurityInfo(SafeFileHandle h,int type,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr p);
        public static void CheckCodePath(string path,bool directory) {
            var parents=Parents(path);
            try { using(var h=Open(path,Attr,1,OpenExisting,directory)) {} }
            finally { Close(parents); }
        }
        public static void ProtectCodePath(string path,bool directory) {
            // ACL writes are bound to a verified handle rather than a
            // potentially substituted pathname. Never apply ACLs to a link.
            var parents=Parents(path);
            IntPtr sd=IntPtr.Zero;
            try {
                using(var h=Open(path,Attr|0x20000|0x40000|0x80000,1,OpenExisting,directory)) {
                    string inherit=directory ? "OICI" : "";
                    string sddl="O:BAD:P(A;"+inherit+";FA;;;SY)(A;"+inherit+";FA;;;BA)(A;"+inherit+";0x1200a9;;;BU)";
                    uint size;
                    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,out sd,out size)) throw Failure();
                    IntPtr owner,dacl; bool present,defaulted;
                    if(!GetSecurityDescriptorOwner(sd,out owner,out defaulted) ||
                       !GetSecurityDescriptorDacl(sd,out present,out dacl,out defaulted) ||
                       owner==IntPtr.Zero || !present || dacl==IntPtr.Zero) throw Failure();
                    uint code=SetSecurityInfo(h,1,0x80000005,owner,IntPtr.Zero,dacl,IntPtr.Zero);
                    if(code!=0) throw new IOException("Product execution ACL protection failed: "+code);
                }
            } finally {
                if(sd!=IntPtr.Zero) LocalFree(sd);
                Close(parents);
            }
        }
        static void MarkDelete(SafeFileHandle handle) {
            IntPtr buf=Marshal.AllocHGlobal(1);
            try {
                Marshal.WriteByte(buf,1);
                if (!SetFileInformationByHandle(handle,4,buf,1)) throw Failure();
            } finally { Marshal.FreeHGlobal(buf); }
        }
        static void Rename(SafeFileHandle handle,string destination) {
            byte[] name=System.Text.Encoding.Unicode.GetBytes(destination);
            int off=(int)Marshal.OffsetOf(typeof(RenameHeader),"First");
            int bytes=off+name.Length+2;
            IntPtr buf=Marshal.AllocHGlobal(bytes);
            try {
                for (int i=0;i<bytes;i++) Marshal.WriteByte(buf,i,0);
                Marshal.WriteInt32(buf,0,0);
                Marshal.WriteInt32(buf,(int)Marshal.OffsetOf(typeof(RenameHeader),"NameLength"),name.Length);
                Marshal.Copy(name,0,IntPtr.Add(buf,off),name.Length);
                if (!SetFileInformationByHandle(handle,3,buf,(uint)bytes)) throw Failure();
            } finally { Marshal.FreeHGlobal(buf); }
        }
        public static byte[] ReadAll(string path) {
            var parents=Parents(path);
            try {
                using(var h=Open(path,Read|Attr,1,OpenExisting,false))
                using(var stream=new FileStream(h,FileAccess.Read)) {
                    if (stream.Length>MaxBytes) throw TooLarge();
                    using(var result=new MemoryStream()) {
                        byte[] b=new byte[8192]; int n;
                        while((n=stream.Read(b,0,b.Length))>0) {
                            if (result.Length+n>MaxBytes) throw TooLarge();
                            result.Write(b,0,n);
                        }
                        return result.ToArray();
                    }
                }
            } finally { Close(parents); }
        }
        public static void WriteAll(string path,byte[] data) {
            if (data==null) throw Failure();
            if (data.Length>MaxBytes) throw TooLarge();
            var parents=Parents(path);
            try {
                // Inspect a present destination without following it. Missing
                // leaf is accepted; any other error fails closed.
                var check=CreateFileW(path,Attr,1,IntPtr.Zero,OpenExisting,OpenReparse,IntPtr.Zero);
                int err=Marshal.GetLastWin32Error();
                bool exists=!check.IsInvalid;
                using(check) {
                    if (exists) {
                        Info i;
                        if(!GetFileInformationByHandle(check,out i) || (i.Attributes&(Reparse|Directory))!=0 || i.Links!=1) throw Failure();
                        VerifyName(check,path);
                    } else if (err!=2) throw Failure(err);
                }
                if (exists) {
                    // Preserve the existing file owner and ACL. An exclusive
                    // verified handle prevents leaf/link substitution during
                    // write. Restore bounded old bytes on an ordinary error.
                    using(var h=Open(path,Read|Write|Attr,0,OpenExisting,false))
                    using(var stream=new FileStream(h,FileAccess.ReadWrite)) {
                        if(stream.Length>MaxBytes) throw TooLarge();
                        byte[] old=new byte[(int)stream.Length]; int offset=0;
                        while(offset<old.Length) {
                            int n=stream.Read(old,offset,old.Length-offset);
                            if(n<=0) throw Failure();
                            offset+=n;
                        }
                        try {
                            stream.Position=0; stream.Write(data,0,data.Length); stream.SetLength(data.Length); stream.Flush(true);
                        } catch {
                            try { stream.Position=0; stream.Write(old,0,old.Length); stream.SetLength(old.Length); stream.Flush(true); } catch {}
                            throw;
                        }
                    }
                    return;
                }
                string temp=Path.Combine(Path.GetDirectoryName(path),".drlink-ai-"+Guid.NewGuid().ToString("N")+".tmp");
                using(var h=Open(temp,Write|Delete|Attr,0,CreateNew,false))
                using(var stream=new FileStream(h,FileAccess.Write)) {
                    try {
                        stream.Write(data,0,data.Length);
                        stream.Flush(true);
                        // Rename by the open source handle, not a mutable temp
                        // pathname. The locked parent fixes the namespace.
                        Rename(h,path);
                    } catch {
                        try { MarkDelete(h); } catch {}
                        throw;
                    }
                }
            } finally { Close(parents); }
        }
        public static void Remove(string path) {
            var parents=Parents(path);
            try { using(var h=Open(path,Delete|Attr,0,OpenExisting,false)) MarkDelete(h); }
            finally { Close(parents); }
        }
    }
}
'@ -ErrorAction Stop
}

function Invoke-FrpNativeAiFile {
    param([string]$Capability, $Arguments, $Patterns, $Profile)
    $path = ConvertTo-FrpAiWindowsPath ([string]$Arguments.path)
    if (-not $path -or $path.EndsWith('/') -or
        -not (Test-FrpAiWindowsPathScope $path $Patterns) -or
        -not (Test-FrpAiWindowsPathScope $path $Profile.Patterns)) { throw 'Path is outside allowed scope' }
    Initialize-FrpNativeAiFiles
    $native = $path.Replace([char]47,[char]92)
    switch ($Capability) {
        {$_ -in @('read_file','download_file')} {
            $bytes = [Drlink.NativeAiFiles]::ReadAll($native)
            return @{path=$path;bytes=$bytes.Length;truncated=$false;content_b64=[Convert]::ToBase64String($bytes)}
        }
        {$_ -in @('write_file','upload_file')} {
            $text = [string]$Arguments.content
            if ($text.Length -gt 1400000) { throw 'Payload too large' }
            $bytes = if ($Arguments.encoding -ceq 'base64') { [Convert]::FromBase64String($text) } else { [Text.Encoding]::UTF8.GetBytes($text) }
            if ($null -eq $bytes) { $bytes = [byte[]]@() }
            if ($bytes.Length -gt 1048576) { throw 'Payload too large' }
            [Drlink.NativeAiFiles]::WriteAll($native,[byte[]]$bytes)
            return @{path=$path;bytes=$bytes.Length}
        }
        'delete_file' {
            [Drlink.NativeAiFiles]::Remove($native)
            return @{path=$path;deleted=$true}
        }
        default { throw 'Unsupported file capability' }
    }
}

function Initialize-FrpNativeAiCommand {
    if (-not (Test-FrpIsWindowsHost)) { throw 'Native Windows execution required' }
    if ('Drlink.NativeAiCommand' -as [type]) { return }
    # A fixed child waits for stdin. Assign it to a kill-on-close Job Object
    # before delivering any operator-authorized command. No breakaway.
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Runtime.InteropServices;

namespace Drlink {
    public static class NativeAiCommand {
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
        struct Counters {
            public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Extended {
            public Basic Limits;
            public Counters Io;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern IntPtr CreateJobObject(IntPtr attributes,string name);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool SetInformationJobObject(IntPtr job,int kind,IntPtr info,uint length);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool TerminateJobObject(IntPtr job,uint exitCode);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool CloseHandle(IntPtr handle);
        public class Capture {
            public byte[] Bytes;
            public bool Truncated;
        }
        public class Outcome {
            public bool TimedOut;
            public int ExitStatus;
            public long DurationMs;
            public Capture Output, Error;
        }
        static Capture Drain(Stream stream,int limit) {
            using(var memory=new MemoryStream()) {
                var b=new byte[8192]; int n; bool truncated=false;
                while((n=stream.Read(b,0,b.Length))>0) {
                    int take=Math.Min(n,limit-(int)memory.Length);
                    if(take>0) memory.Write(b,0,take);
                    if(take<n) truncated=true;
                }
                return new Capture { Bytes=memory.ToArray(),Truncated=truncated };
            }
        }
        public static Outcome Run(string executable,string fixedArguments,string payload,int timeoutMs) {
            if (String.IsNullOrEmpty(payload) || payload.Length>32768 || timeoutMs<1 || timeoutMs>30000)
                throw new InvalidOperationException("Invalid bounded command");
            IntPtr job=CreateJobObject(IntPtr.Zero,null);
            if(job==IntPtr.Zero) throw new InvalidOperationException("Job containment unavailable");
            var limits=new Extended(); limits.Limits.Flags=0x2000; // KILL_ON_JOB_CLOSE
            IntPtr buf=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Extended)));
            Process process=null;
            bool assigned=false;
            var timer=Stopwatch.StartNew();
            try {
                Marshal.StructureToPtr(limits,buf,false);
                if(!SetInformationJobObject(job,9,buf,(uint)Marshal.SizeOf(typeof(Extended))))
                    throw new InvalidOperationException("Job containment unavailable");
                var start=new ProcessStartInfo(executable,fixedArguments);
                start.UseShellExecute=false; start.CreateNoWindow=true;
                start.RedirectStandardInput=true; start.RedirectStandardOutput=true; start.RedirectStandardError=true;
                process=Process.Start(start);
                if(process==null || !AssignProcessToJobObject(job,process.Handle))
                    throw new InvalidOperationException("Job containment unavailable");
                assigned=true;
                var stdout=Task.Factory.StartNew(()=>Drain(process.StandardOutput.BaseStream,65536));
                var stderr=Task.Factory.StartNew(()=>Drain(process.StandardError.BaseStream,16384));
                int remaining=Math.Max(0,timeoutMs-(int)timer.ElapsedMilliseconds);
                bool delivered=false;
                if(remaining>0) {
                    var send=Task.Factory.StartNew(()=>{
                        // Use ASCII transport bytes, independent of the parent
                        // console code page/StreamWriter encoding on WinPS.
                        var bytes=Encoding.ASCII.GetBytes(payload+"\n");
                        var pipe=process.StandardInput.BaseStream;
                        pipe.Write(bytes,0,bytes.Length);
                        pipe.Flush();
                        process.StandardInput.Close();
                    });
                    delivered=send.Wait(remaining);
                }
                remaining=Math.Max(0,timeoutMs-(int)timer.ElapsedMilliseconds);
                bool done=delivered && process.WaitForExit(remaining);
                int code=done ? process.ExitCode : -9;
                // Also terminate any descendants after a normal shell exit.
                if(!TerminateJobObject(job,1)) throw new InvalidOperationException("Job cleanup failed");
                if(!process.WaitForExit(5000) || !Task.WaitAll(new Task[]{stdout,stderr},5000))
                    throw new InvalidOperationException("Job cleanup incomplete");
                return new Outcome {TimedOut=!done,ExitStatus=code,DurationMs=timer.ElapsedMilliseconds,
                    Output=stdout.Result,Error=stderr.Result};
            } finally {
                if(process!=null) {
                    if(!assigned) { try { if(!process.HasExited) process.Kill(); } catch {} }
                    process.Dispose();
                }
                CloseHandle(job);
                Marshal.FreeHGlobal(buf);
            }
        }
    }
}
'@ -ErrorAction Stop
}

function Invoke-FrpNativeAiCommand {
    param([string]$Command,[int]$TimeoutMs,$Profile)
    if (-not $Profile.AllowCommandExec) { throw 'Local command execution is not opted in' }
    if (-not $Command -or [Text.Encoding]::UTF8.GetByteCount($Command) -gt 16384) { throw 'Invalid command size' }
    Initialize-FrpNativeAiCommand
    $exe = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell/v1.0/powershell.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Windows shell unavailable' }
    # Only the fixed waiting wrapper is in argv; the command arrives on stdin
    # after successful native containment. Inherit the selected OS account.
    $wrapper = @'
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try {
    # The framework may write an encoding preamble when opening the
    # redirected StreamWriter. The protocol itself is bounded ASCII.
    $inputStream=[Console]::OpenStandardInput()
    $buffer=New-Object IO.MemoryStream
    try {
        while (($byte=$inputStream.ReadByte()) -ge 0 -and $byte -ne 10) {
            if ($buffer.Length -ge 32772) { throw 'Native input envelope too large' }
            $buffer.WriteByte([byte]$byte)
        }
        $bytes=$buffer.ToArray()
    } finally { $buffer.Dispose() }
    $offset=0
    if ($bytes.Length -ge 4 -and (($bytes[0] -eq 255 -and $bytes[1] -eq 254 -and $bytes[2] -eq 0 -and $bytes[3] -eq 0) -or ($bytes[0] -eq 0 -and $bytes[1] -eq 0 -and $bytes[2] -eq 254 -and $bytes[3] -eq 255))) { $offset=4 }
    elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) { $offset=3 }
    elseif ($bytes.Length -ge 2 -and (($bytes[0] -eq 255 -and $bytes[1] -eq 254) -or ($bytes[0] -eq 254 -and $bytes[1] -eq 255))) { $offset=2 }
    $line=[Text.Encoding]::ASCII.GetString($bytes,$offset,$bytes.Length-$offset)
    if ($line -cnotmatch '^[A-Za-z0-9+/]+={0,2}$') { throw 'Invalid native input envelope' }
    $command=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line))
    # The wrapper uses Stop for its own protocol errors. Do not inherit that
    # policy in user commands: Windows PowerShell 5.1 turns redirected native
    # stderr lines into ErrorRecords, which would otherwise abort the command.
    $ErrorActionPreference='Continue'
    $LASTEXITCODE=$null
    & ([scriptblock]::Create($command))
    if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }
    if (-not $?) { exit 1 }
    exit 0
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
'@
    $fixed = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapper))
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Command))
    $result = [Drlink.NativeAiCommand]::Run($exe,$fixed,$payload,$TimeoutMs)
    return @{result=$(if ($result.TimedOut) {'TIMEOUT'} else {'ALLOW'});exit_status=$result.ExitStatus;
        duration_ms=$result.DurationMs;stdout=[Text.Encoding]::UTF8.GetString($result.Output.Bytes);
        stderr=[Text.Encoding]::UTF8.GetString($result.Error.Bytes);stdout_truncated=$result.Output.Truncated;stderr_truncated=$result.Error.Truncated}
}

function Invoke-FrpNativeAiJob {
    param($Job,$Profile)
    try {
        $deadline = [DateTimeOffset]::Parse([string]$Job.deadline_at,[Globalization.CultureInfo]::InvariantCulture)
        $remaining = [Math]::Floor(($deadline-[DateTimeOffset]::UtcNow).TotalMilliseconds)
        if ($remaining -le 0) { throw 'Job deadline expired' }
        if (-not $Profile) { throw 'Local executor is not opted in' }
        $cap = [string]$Job.capability
        switch -CaseSensitive ($cap) {
            'get_system_info' {
                return @{sysname='Windows';nodename=[Environment]::MachineName;release=[Environment]::OSVersion.Version.ToString();machine=$(if ([Environment]::Is64BitOperatingSystem) {'amd64'} else {'x86'})}
            }
            'list_processes' {
                $lines=@('PID NAME')
                $all=@(Get-Process -ErrorAction Stop | Sort-Object Id)
                foreach ($process in @($all | Select-Object -First 199)) {
                    $lines += ('{0} {1}' -f $process.Id,$process.ProcessName)
                }
                $list=@{lines=$lines;count=$lines.Count;total=$all.Count;truncated=($all.Count -gt 199)}
                if ($list.truncated) {
                    $list.note='Not all processes are listed. A process that is not here may still run; look for it by name with a command.'
                }
                return $list
            }
            {$_ -cin @('read_file','download_file','write_file','upload_file','delete_file')} {
                return (Invoke-FrpNativeAiFile -Capability $cap -Arguments $Job.arguments -Patterns $Job.patterns -Profile $Profile)
            }
            'exec' {
                $jobOp = [string]$Job.arguments.op
                if (@('job_capabilities','job_start','job_poll','job_input','job_stop') -ccontains $jobOp) {
                    return @{result='UNSUPPORTED';error='Asynchronous Managed Host jobs are not supported by this Windows Agent'}
                }
                $timeout = [Math]::Min(30,[Math]::Max(1,[int]$Job.timeout))*1000
                return (Invoke-FrpNativeAiCommand -Command ([string]$Job.arguments.command) -TimeoutMs ([int][Math]::Min($timeout,$remaining)) -Profile $Profile)
            }
            default { throw 'Unsupported native AI capability' }
        }
    } catch {
        return (Get-FrpNativeAiFailure $_.Exception)
    }
}

function Get-FrpNativeAiFailure {
    <#
    .SYNOPSIS
      A fixed class and sentence for a failed AI operation. Local exception text can hold
      paths, command bodies or credentials, so it is never returned.
    #>
    param([Parameter(Mandatory = $true)][Exception]$Failure)
    $inner = $Failure
    while ($null -ne $inner.InnerException) { $inner = $inner.InnerException }
    $message = [string]$inner.Message
    if ($message -match 'outside allowed scope') { return @{result='DENY';error='path is outside allowed scope'} }
    if ($message -match 'not opted in') { return @{result='DENY';error='NOT_APPROVED: AI execution is not approved on this host. The owner runs: drlink system execution configure'} }
    if ($message -match 'deadline expired') { return @{result='ERROR';error='EXPIRED: the time limit had passed before the operation could start'} }
    if ($message -match 'Payload too large') { return @{result='ERROR';error='TOO_LARGE: the content is over 1 MiB'} }
    if ($message -match 'cleanup incomplete') { return @{result='ERROR';error='CLEANUP: the command ran, but the end of its processes could not be confirmed'} }
    if ($inner -is [IO.IOException]) {
        switch ($inner.HResult -band 0xFFFF) {
            { $_ -in @(2, 3) } { return @{result='NOT_FOUND';error='File does not exist'} }
            { $_ -in @(32, 33) } { return @{result='ERROR';error='IN_USE: another program has the file open'} }
            5 { return @{result='DENY';error='ACCESS_DENIED: Windows does not permit this for the account of the Agent'} }
            { $_ -in @(39, 112) } { return @{result='ERROR';error='NO_SPACE: no space is left on the disk'} }
            223 { return @{result='ERROR';error='TOO_LARGE: the file is over 1 MiB'} }
        }
    }
    return @{result='DENY';error='Native Agent operation rejected or unavailable'}
}

function Send-FrpNativeAiResult {
    <#
    .SYNOPSIS
      Reports the result of one job. The job has run and is never run again; only the same
      result is offered again, for a minute, to a Server that is busy or does not answer.
    #>
    param([Parameter(Mandatory = $true)][hashtable]$Body, [double]$Seconds = 60)
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    for ($attempt = 0; ; $attempt++) {
        try {
            $ack = Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/ai-jobs/complete' -Body $Body -TimeoutSec 15
            if ($ack.ok -isnot [bool] -or -not $ack.ok) { throw 'AI completion not acknowledged' }
            return
        } catch {
            if ((Get-FrpWorkerFailureClass $_) -cnotin @('SERVER_BUSY', 'TRANSPORT_FAILED') -or [DateTime]::UtcNow -ge $until) { throw }
        }
        Start-Sleep -Milliseconds ([int][Math]::Min(5000, 200 * [Math]::Pow(2, [Math]::Min($attempt, 10))))
    }
}

function Invoke-FrpNativeAiWorkerStep {
    $profile = Get-FrpAiExecutorProfile
    if (-not $profile -or -not (Test-FrpIsEnrolled)) { return $false }
    # Existing signed management request verifies the response HMAC before use.
    $claimStarted = [System.Diagnostics.Stopwatch]::StartNew()
    $reply = Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/ai-jobs/claim' -Body @{platform='windows';limit=1;wait_ms=5000} -TimeoutSec 15
    $claimElapsedMs = $claimStarted.ElapsedMilliseconds
    foreach ($job in @($reply.jobs)) {
        if ($null -eq $job) { continue }
        if ([string]$job.id -notmatch '^job_[0-9a-f]+$' -or
            [string]$job.claim_token -notmatch '^atk_[A-Za-z0-9_-]+$' -or
            [string]$job.attempt_id -notmatch '^att_[0-9a-f]+$') { throw 'Malformed signed AI job' }
        $timeoutSeconds = 30
        if ($null -ne $job.timeout) { $timeoutSeconds = [Math]::Min(30, [Math]::Max(1, [int]$job.timeout)) }
        $remainingMs = [Math]::Max(0, ($timeoutSeconds * 1000) - $claimElapsedMs)
        $job.deadline_at = [DateTimeOffset]::UtcNow.AddMilliseconds($remainingMs).ToString('o')
        $current = Get-FrpAiExecutorProfile
        if ($null -ne $script:FrpAiTurn) {
            $shared = $script:FrpAiTurn
            $script:FrpAiTurn = $null
            $shared.Holder = -1
            $null = $shared.Turn.Release()
        }
        $result = Invoke-FrpNativeAiJob -Job $job -Profile $current
        # Never run the job again on completion failure. The Server owns its
        # attempt/claim token and terminal recovery state.
        Send-FrpNativeAiResult @{id=[string]$job.id;claim_token=[string]$job.claim_token;attempt_id=[string]$job.attempt_id;result=$result}
    }
    return $true
}

# Keep signed AI claims independent of Remote Service convergence. The Server
# still authenticates/adjudicates each claim and the local profile is checked
# again before executing a claimed job. Report only bounded classifications.
function Get-FrpWorkerFailureClass {
    param($Failure)
    $message = [string]$Failure.Exception.Message
    if ($message -match 'server is busy') { return 'SERVER_BUSY' }
    if ($message -match 'HMAC|integrity verification|Malformed signed AI job|missing signed AI job') { return 'INTEGRITY_FAILED' }
    if ($message -match 'rejected|401|403|not enrolled|identity is incomplete') { return 'AUTH_OR_REQUEST_REJECTED' }
    if ($message -match 'allocator request failed|trusted allocator CA|management URL|certificate|timed out') { return 'TRANSPORT_FAILED' }
    return 'WORKER_FAILED'
}

# A Server with too many claims at one moment refuses the next one before it does anything
# for it. The worker asks again soon, later each time and not at the same moment as other
# Agents: the pause after a failure would keep a queued command waiting for seconds.
function Get-FrpBusyRetryMilliseconds {
    param([int]$Refused)
    $longest = [int][Math]::Min(5000, 250 * [Math]::Pow(2, [Math]::Min(10, [Math]::Max(0, $Refused - 1))))
    return (Get-Random -Minimum ([int]($longest / 2)) -Maximum ($longest + 1))
}

# Whether the next claim comes soon. A Server with too many connections at one moment closes
# the next one without an answer, so the first lost connections in a row count as "busy" too.
function Test-FrpClaimAgainSoon {
    param([string]$Result, [int]$Refused)
    return ($Result -eq 'SERVER_BUSY' -or ($Result -eq 'TRANSPORT_FAILED' -and $Refused -lt 4))
}

# AI commands run beside the worker, two at a time: one that takes long must not hold up the
# supervision of the connection, the heartbeat, or a short request that comes after it. Only one
# lane has the turn to ask the Server; it passes the turn on when it starts a command.
$script:FrpAiLanes = 2
$script:FrpAiTurn = $null

function Invoke-FrpAiLane {
    <#
    .SYNOPSIS
      Claims and runs AI commands until $Shared.Stop. The last result of any lane is in $Shared.Ai.
    #>
    param([Parameter(Mandatory = $true)][hashtable]$Shared, [int]$Number)
    $retry = 5
    $backoff = $retry
    $refused = 0
    while (-not $Shared.Stop) {
        if ($null -eq $script:FrpAiTurn) {
            if (-not $Shared.Turn.Wait(500)) { continue }
            $script:FrpAiTurn = $Shared
            $Shared.Holder = $Number
        }
        $last = (Invoke-FrpLifecycleWorkerCycle -AiDue).Ai
        $Shared.Ai = $last
        $soon = Test-FrpClaimAgainSoon -Result $last -Refused $refused
        if ($soon) { $refused++ } elseif ($last -ne 'TRANSPORT_FAILED') { $refused = 0 }
        if ($soon) {
            $wait = Get-FrpBusyRetryMilliseconds -Refused $refused
        } elseif ($last -eq 'CLAIM_OK') {
            $backoff = $retry
            $wait = 250
        } elseif ($last -in @('LOCAL_PROFILE_UNAVAILABLE','NOT_ENROLLED')) {
            $backoff = $retry
            $wait = 30000
        } else {
            $wait = $backoff * 1000
            $backoff = [Math]::Min(60, $backoff * 2)
        }
        $until = [DateTimeOffset]::UtcNow.AddMilliseconds($wait)
        while (-not $Shared.Stop -and [DateTimeOffset]::UtcNow -lt $until) { Start-Sleep -Milliseconds 50 }
    }
}

function New-FrpAiLanes {
    param([Parameter(Mandatory = $true)][string[]]$Modules)
    # The type is shared by the whole process, so it is made once, before any lane needs it.
    if (Test-FrpIsWindowsHost) {
        try { Initialize-FrpNativeAiCommand } catch { Write-Verbose $_.Exception.Message }
    }
    $turn = New-Object System.Threading.SemaphoreSlim(1, 1)
    return @{ Modules = $Modules; Lanes = @{}
        Shared = [hashtable]::Synchronized(@{ Stop = $false; Ai = 'NOT_TESTED'; Turn = $turn; Holder = -1 }) }
}

function Update-FrpAiLanes {
    <#
    .SYNOPSIS
      Starts the lanes that do not run and returns the last result.
    #>
    param([Parameter(Mandatory = $true)][hashtable]$Set)
    for ($number = 0; $number -lt $script:FrpAiLanes; $number++) {
        $lane = $Set.Lanes[$number]
        if ($null -ne $lane) {
            if (-not $lane.Handle.IsCompleted) { continue }
            $Set.Shared.Ai = 'WORKER_FAILED'
            if ($Set.Shared.Holder -eq $number) { $Set.Shared.Holder = -1; $null = $Set.Shared.Turn.Release() }
            $lane.Shell.Dispose()
        }
        $shell = [PowerShell]::Create()
        $null = $shell.AddScript({
            param($Modules, $Shared, $Number)
            $ErrorActionPreference = 'Stop'
            foreach ($module in $Modules) { . $module }
            Invoke-FrpAiLane -Shared $Shared -Number $Number
        }).AddArgument($Set.Modules).AddArgument($Set.Shared).AddArgument($number)
        $Set.Lanes[$number] = @{ Shell = $shell; Handle = $shell.BeginInvoke() }
    }
    return $Set.Shared.Ai
}

function Stop-FrpAiLanes {
    param([Parameter(Mandatory = $true)][hashtable]$Set)
    $Set.Shared.Stop = $true
    foreach ($lane in @($Set.Lanes.Values)) {
        if (-not $lane.Handle.AsyncWaitHandle.WaitOne(40000)) { $lane.Shell.Stop() }
        $lane.Shell.Dispose()
    }
}

function Invoke-FrpLifecycleWorkerCycle {
    param([switch]$LifecycleDue, [switch]$AiDue)
    $result = [ordered]@{Lifecycle='NOT_DUE'; Ai='NOT_DUE'}
    try {
        $enrolled = Test-FrpIsEnrolled
    } catch {
        $enrolled = $false
    }
    if (-not $enrolled) {
        if ($LifecycleDue) { $result.Lifecycle='NOT_ENROLLED' }
        if ($AiDue) { $result.Ai='NOT_ENROLLED' }
        return [pscustomobject]$result
    }
    if ($LifecycleDue) {
        try {
            $heartbeat = Invoke-FrpAgentLifecycle -State 'connected'
            # Server-managed Remote Service requests arrive in the signed heartbeat
            # response and are applied under the same client lock as local edits.
            $managedRequests = @()
            $forceReconcile = ($heartbeat -is [System.Collections.IDictionary] -and $heartbeat['reconcile_required'] -is [bool] -and $heartbeat['reconcile_required'])
            if ($heartbeat -is [System.Collections.IDictionary] -and $heartbeat.Contains('remote_service_requests')) {
                $managedRequests = @($heartbeat['remote_service_requests'])
            }
            $rc = Invoke-FrpWithClientLock {
                if ($heartbeat -is [System.Collections.IDictionary] -and
                    @($heartbeat['remote_service_capabilities']) -contains 'ack_v1') {
                    $retried = Retry-FrpV24ManagedRequestReceipts
                    if ($null -ne $retried) {
                        $managedRequests = @($retried['remote_service_requests'])
                        $forceReconcile = ($forceReconcile -or $retried['reconcile_required'] -eq $true)
                    }
                }
                if ($managedRequests.Count -gt 0) { Invoke-FrpV24ManagedRemoteServiceRequests -Requests $managedRequests }
                else { Invoke-FrpV24LifecycleSync -ForceReconcile:$forceReconcile }
            }
            Invoke-FrpWebHeartbeat -Heartbeat $heartbeat
            $result.Lifecycle = if ($rc -eq 0) { 'SYNC_OK' } else { 'SYNC_FAILED' }
        } catch {
            $result.Lifecycle = Get-FrpWorkerFailureClass $_
        }
    }
    if ($AiDue) {
        try {
            if (-not (Get-FrpAiExecutorProfile)) {
                $result.Ai='LOCAL_PROFILE_UNAVAILABLE'
            } elseif (Invoke-FrpNativeAiWorkerStep) {
                $result.Ai='CLAIM_OK'
            } else {
                $result.Ai='LOCAL_PROFILE_UNAVAILABLE'
            }
        } catch {
            $result.Ai=Get-FrpWorkerFailureClass $_
        }
    }
    return [pscustomobject]$result
}

function Get-FrpWorkerStatusPath { Join-Path (Get-FrpStateDir) 'lifecycle-worker-status.json' }
function Test-FrpWorkerReceiptClass {
    param([string]$Value)
    return ($Value -cin @('NOT_TESTED','NOT_ENROLLED','SYNC_OK','SYNC_FAILED','CLAIM_OK','LOCAL_PROFILE_UNAVAILABLE','INTEGRITY_FAILED','AUTH_OR_REQUEST_REJECTED','TRANSPORT_FAILED','SERVER_BUSY','WORKER_FAILED'))
}

function Write-FrpWorkerStatus {
    param([string]$Lifecycle, [string]$Ai)
    # The status is advisory only. Do not write through an unsafe execution
    # tree or profile ancestor and never persist arbitrary error messages.
    $tmp = $null
    try {
        if (-not (Test-FrpWorkerReceiptClass $Lifecycle) -or -not (Test-FrpWorkerReceiptClass $Ai)) { return }
        # A host without approved AI execution has no profile, but its connection has a state as well.
        if (-not (Test-FrpAiProfileAcl)) { return }
        $path = Get-FrpWorkerStatusPath
        $tmp = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
        $body = @{ timestamp=[DateTimeOffset]::UtcNow.ToString('o'); lifecycle=$Lifecycle; ai=$Ai }
        [IO.File]::WriteAllText($tmp, ($body | ConvertTo-Json -Compress))
        Restrict-FrpFileAcl -Path $tmp
        if (Test-Path -LiteralPath $path) {
            if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
            [IO.File]::Replace($tmp, $path, [System.Management.Automation.Language.NullString]::Value)
        } else {
            [IO.File]::Move($tmp,$path)
        }
    } catch {
        # A diagnostic write must never change execution or retry behavior.
    } finally {
        if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
}

function Get-FrpWorkerReceipt {
    $receipt = [pscustomobject]@{Valid=$false;Lifecycle='NOT_TESTED';Ai='NOT_TESTED';Text='NOT TESTED (no worker receipt)'}
    try {
        if (-not (Test-FrpAiProfileAcl)) {
            $receipt.Text='NOT TESTED (the state folder is not protected)'; return $receipt
        }
        $item = Get-Item -LiteralPath (Get-FrpWorkerStatusPath) -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint -or $item.Length -gt 4096) {
            $receipt.Text='NOT TESTED (invalid receipt)'; return $receipt
        }
        $body = Get-Content -LiteralPath $item.FullName -Raw | ConvertFrom-Json
        $age = ([DateTimeOffset]::UtcNow - [DateTimeOffset]::Parse([string]$body.timestamp)).TotalSeconds
        if ($age -lt 0 -or $age -gt 120) {
            $receipt.Text='NOT TESTED (worker receipt stale)'; return $receipt
        }
        if (-not (Test-FrpWorkerReceiptClass $body.lifecycle) -or -not (Test-FrpWorkerReceiptClass $body.ai)) {
            $receipt.Text='NOT TESTED (invalid receipt)'; return $receipt
        }
        $receipt.Valid=$true
        $receipt.Lifecycle=[string]$body.lifecycle
        $receipt.Ai=[string]$body.ai
        $receipt.Text=('Lifecycle={0}; AI={1} (local receipt, verify Server readiness)' -f $body.lifecycle,$body.ai)
        return $receipt
    } catch { return $receipt }
}
