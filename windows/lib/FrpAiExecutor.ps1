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
    if (Test-FrpExecutionBlocked) { return $null }     # the stop of this host counts before the approval is gone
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
    if (Get-FrpAiExecutorProfile -ForStatus) { return 'Approved; verify live readiness on the Server' }
    if ((Test-FrpIsWindowsHost) -and -not (Test-FrpExecutionTreeAcl)) {
        return 'Disabled (unsafe installed execution ACL; verified product repair required)'
    }
    if (Test-Path -LiteralPath (Get-FrpAiExecutorProfilePath)) {
        return 'Disabled (local profile or ancestor ACL validation failed)'
    }
    return 'Not approved on the DRLink Server'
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

# Which accounts AI operations may use on this host is decided on the DRLink Server. The lifecycle worker
# takes a decision only from the signed answer to its own heartbeat, checks that it was made for this host,
# this enrollment and after every decision it knows, and then writes the protected profile above, which is
# what every job is checked against. An administrator of this host can always stop AI operations here;
# only one of this host lifts that. The worker runs as SYSTEM and has no other account to offer.
function Get-FrpExecutionReceiptPath { Join-Path (Get-FrpStateDir) 'ai-execution-policy.json' }

function Get-FrpExecutionEnrollment {
    $pem = ([string](Get-FrpPublicKeyPem -PrivatePem (Read-FrpIdentityKey))).Replace("`r`n", "`n").Trim() + "`n"
    return (Get-FrpSha256Hex -Bytes ([Text.Encoding]::UTF8.GetBytes($pem)))
}

function Invoke-FrpWithExecutionLock {
    <# One at a time changes what is approved here: a decision that is being carried out never undoes a stop of this host. #>
    param([Parameter(Mandatory = $true)][scriptblock]$Action)
    $until = [DateTime]::UtcNow.AddSeconds(30)
    $held = $null
    while (-not $held) {
        try {
            $held = New-Object IO.FileStream((Join-Path (Get-FrpStateDir) 'ai-execution-policy.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        } catch [IO.IOException] {
            if ([DateTime]::UtcNow -gt $until) { throw 'ERROR: another change of AI execution on this host does not end. Nothing was changed. Try again.' }
            Start-Sleep -Milliseconds 200
        }
    }
    try { return (& $Action) } finally { $held.Dispose() }
}

function Test-FrpExecutionBlocked {
    <# Whether an administrator of this host stopped AI operations. A record that cannot be read stops them too. #>
    $path = Get-FrpExecutionReceiptPath
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    if (-not (Test-FrpAiProfileAcl $path)) { return $true }
    try {
        $stored = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
        return ($stored.blocked -isnot [bool] -or $stored.blocked)
    } catch { return $true }
}

function Get-FrpLocalExecutionReceipt {
    <# The record for an administrator of this host: a damaged one must not stand in the way of a stop. #>
    try { return (Read-FrpExecutionReceipt) } catch {
        return [pscustomobject]@{ enrollment=''; serial=[long]0; id=''; state='unreadable'; reason=''; blocked=(Test-FrpExecutionBlocked) }
    }
}

function Read-FrpExecutionReceipt {
    <#
    .SYNOPSIS
      The last decision of the Server that this host knows, and whether AI operations are blocked here.
      A record of an earlier enrollment says nothing about this one, except that a block goes on.
    #>
    $none = [pscustomobject]@{ enrollment=''; serial=[long]0; id=''; state='none'; reason=''; blocked=$false }
    $path = Get-FrpExecutionReceiptPath
    if (-not (Test-Path -LiteralPath $path)) { return $none }
    if (-not (Test-FrpAiProfileAcl $path)) { throw 'ERROR: other accounts can change the record of the AI execution decisions' }
    $stored = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
    if ($stored.blocked -isnot [bool] -or [string]$stored.serial -notmatch '^[0-9]{1,18}$') { throw 'ERROR: the record of the AI execution decisions cannot be read' }
    if ([string]$stored.enrollment -cne (Get-FrpExecutionEnrollment)) { $none.blocked = $stored.blocked; return $none }
    return [pscustomobject]@{ enrollment=[string]$stored.enrollment; serial=[long]$stored.serial; id=[string]$stored.id
        state=[string]$stored.state; reason=[string]$stored.reason; blocked=$stored.blocked }
}

function Save-FrpProtectedJson {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$Object)
    $new = $Path + '.' + [guid]::NewGuid().ToString('N')
    try {
        New-Item -ItemType File -Path $new -Force | Out-Null
        Restrict-FrpFileAcl -Path $new
        [IO.File]::WriteAllText($new, (ConvertTo-Json -Compress -Depth 6 -InputObject $Object))
        Move-FrpFileIntoPlace -Source $new -Destination $Path
    } finally { Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue }
}

function Save-FrpExecutionReceipt {
    param([Parameter(Mandatory = $true)]$Receipt)
    Save-FrpProtectedJson -Path (Get-FrpExecutionReceiptPath) -Object ([ordered]@{
        enrollment = [string]$Receipt.enrollment; serial = [long]$Receipt.serial; id = [string]$Receipt.id
        state = [string]$Receipt.state; reason = [string]$Receipt.reason; blocked = [bool]$Receipt.blocked })
}

function Get-FrpExecutionGeneration {
    <# Which approval this host runs with: the decision it came from, or a digest of one that was made here. #>
    $path = Get-FrpAiExecutorProfilePath
    if (-not (Get-FrpAiExecutorProfile -ForStatus)) { return $null }
    $stored = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json
    if ([string]$stored.policy_id -cmatch '^[0-9a-f]{64}$') { return [string]$stored.policy_id }
    return ([string](Get-FrpSha256HexOfFile -Path $path)).ToLowerInvariant()
}

function Get-FrpExecutionReport {
    <# What the Server tells its operator about AI execution here; nothing when it cannot be read. #>
    try {
        $receipt = Read-FrpExecutionReceipt
        $generation = Get-FrpExecutionGeneration
        $approved = Get-FrpAiExecutorProfile -ForStatus
        $managed = [ordered]@{ version = 1; accounts = @(); blocked = $receipt.blocked; generation = $generation; policy = $null }
        if ($receipt.serial -gt 0) {
            $managed.policy = [ordered]@{ serial = $receipt.serial; id = $receipt.id; state = $receipt.state; reason = $receipt.reason }
        }
        if ($approved) {
            $managed.scope = [ordered]@{ commands = $approved.AllowCommandExec
                roots = @($approved.Patterns | ForEach-Object { $_.Substring(0, $_.Length - 3) }) }
        }
        return [ordered]@{ state = $(if ($approved) { 'approved' } else { 'none' }); refused = @{}; managed = $managed }
    } catch { return $null }
}

function Remove-FrpAiExecutorProfile { Remove-Item -LiteralPath (Get-FrpAiExecutorProfilePath) -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath (Get-FrpAiExecutorProfilePath)) { throw 'ERROR: the approval of this host could not be removed' } }

function Invoke-FrpExecutionPolicy {
    <#
    .SYNOPSIS
      Carries out one decision of the Server and returns the receipt. One that is not for this host, or
      that a later one has replaced, throws and changes nothing.
    #>
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary]$Policy)
    return (Invoke-FrpWithExecutionLock { Invoke-FrpLockedExecutionPolicy -Policy $Policy })
}

function Invoke-FrpLockedExecutionPolicy {
    param([Parameter(Mandatory = $true)][System.Collections.IDictionary]$Policy)
    $fields = @($Policy.Keys | Sort-Object)
    if (($fields -join ',') -cne 'enrollment,host,id,policy,serial,version' -or [string]$Policy['version'] -cne '1' -or
        [string]$Policy['serial'] -cnotmatch '^[1-9][0-9]{0,17}$' -or [string]$Policy['id'] -cnotmatch '^[0-9a-f]{64}$' -or
        [string]$Policy['enrollment'] -cnotmatch '^[0-9a-f]{64}$') {
        throw 'The Server sent a decision about AI execution in an unknown form'
    }
    $serial = [long]$Policy['serial']
    if ([string]$Policy['host'] -cne [string](Read-FrpClientState).machine_id) { throw 'The Server sent a decision that was made for another host' }
    $enrollment = Get-FrpExecutionEnrollment
    if ([string]$Policy['enrollment'] -cne $enrollment) { throw 'The Server sent a decision that was made for an earlier enrollment of this host' }
    $receipt = Read-FrpExecutionReceipt
    if ($serial -lt $receipt.serial -or ($serial -eq $receipt.serial -and [string]$Policy['id'] -cne $receipt.id)) {
        throw 'The Server sent a decision that a later one has replaced'
    }
    $receipt.enrollment = $enrollment
    $receipt.serial = $serial
    $receipt.id = [string]$Policy['id']
    $receipt.reason = ''
    $wanted = $Policy['policy']
    if ($receipt.blocked) {
        Remove-FrpAiExecutorProfile
        $receipt.state = 'blocked'
        $receipt.reason = 'blocked by an administrator of this host'
    } elseif ($null -eq $wanted) {
        Remove-FrpAiExecutorProfile
        $receipt.state = 'withdrawn'
    } else {
        try {
            $spec = $(if ($wanted -is [System.Collections.IDictionary] -and $wanted['accounts'] -is [System.Collections.IDictionary] -and
                @($wanted['accounts'].Keys).Count -eq 1) { $wanted['accounts']['SYSTEM'] })
            if ($spec -isnot [System.Collections.IDictionary] -or [string]$wanted['default'] -cne 'SYSTEM' -or $spec['commands'] -isnot [bool]) {
                throw 'The Server sent a decision about AI execution in an unknown form'
            }
            if ($spec['administrative'] -isnot [bool] -or -not $spec['administrative']) { throw 'SYSTEM is an administrator and was not approved as one' }
            $roots = @()
            foreach ($entry in @($spec['roots'])) {
                try { $roots += (Resolve-FrpAiFolder (ConvertTo-FrpAiWindowsPath ([string]$entry))) } catch { throw ('{0}: {1}' -f $entry, $_.Exception.Message) }
            }
            if (-not $roots -and -not $spec['commands']) { throw 'The decision approves nothing' }
            if ((Get-FrpExecutionGeneration) -cne $receipt.id) {
                Save-FrpProtectedJson -Path (Get-FrpAiExecutorProfilePath) -Object ([ordered]@{
                    enabled = $true; account_sid = 'S-1-5-18'; allowed_roots = @($roots); allow_command_exec = [bool]$spec['commands']; policy_id = $receipt.id })
            }
            if (-not (Get-FrpAiExecutorProfile -ForStatus)) { throw 'Other accounts can change the folders of the Agent, so an approval cannot be kept safe' }
            $receipt.state = 'applied'
        } catch {
            # A later decision replaces the earlier one also when it cannot be carried out.
            Remove-FrpAiExecutorProfile
            $receipt.state = 'refused'
            $text = [string]$_.Exception.Message
            $receipt.reason = $text.Substring(0, [Math]::Min(300, $text.Length))
        }
    }
    Save-FrpExecutionReceipt $receipt
    return $receipt
}

function Show-FrpAiExecution {
    param([switch]$Overview)
    $approved = Get-FrpAiExecutorProfile -ForStatus
    $receipt = Get-FrpLocalExecutionReceipt
    Write-Host 'AI execution on this Agent Host'
    Write-Host '==============================='
    Write-Host ''
    Write-Host ('Status   : {0}' -f $(if ($receipt.state -eq 'unreadable') { 'Refused: the record of the decisions of the Server cannot be read' } elseif ($receipt.blocked) { 'Blocked on this host by its administrator' } else { Get-FrpAiExecutorStatusText }))
    if ($approved) {
        Write-Host ('Account  : {0}' -f $(if ($approved.AccountSid -eq 'S-1-5-18') { 'SYSTEM (S-1-5-18)' } else { $approved.AccountSid }))
        Write-Host ('Commands : {0}' -f $(if ($approved.AllowCommandExec) { 'approved' } else { 'not approved' }))
        Write-Host ('Folders  : {0}' -f $(if ($approved.Patterns.Count) { (@($approved.Patterns | ForEach-Object { $_.Substring(0, $_.Length - 3) }) -join ', ') } else { 'none' }))
        if ($receipt.serial -eq 0) { Write-Host 'This approval was made on this host before the Server managed it. It goes on until the Server decides.' }
    }
    if ($receipt.state -eq 'refused') { Write-Host ('The last approval of the Server could not be carried out: {0}' -f $receipt.reason) }
    Write-Host ''
    Write-Host 'It is approved on the DRLink Server: sudo drlink set managed-host'
    Write-Host 'This is the stored approval, not a live test. The Server also needs an AI Access Rule.'
    if ($Overview) {
        Write-Host ''
        Write-Host 'Stop AI commands on this host now : drlink system execution withdraw'
        Write-Host 'Lift that stop                    : drlink system execution configure'
    }
}

function Set-FrpExecutionBlock {
    param([Parameter(Mandatory = $true)][bool]$Blocked)
    Invoke-FrpWithExecutionLock {
        $receipt = Get-FrpLocalExecutionReceipt
        if (-not $receipt.enrollment) { try { $receipt.enrollment = Get-FrpExecutionEnrollment } catch { $receipt.enrollment = '' } }
        $receipt.blocked = $Blocked
        $receipt.state = $(if ($Blocked) { 'blocked' } else { 'none' })
        $receipt.reason = ''
        if (-not $Blocked) { Remove-FrpAiExecutorProfile }     # what was approved before the stop does not come back with its end
        Save-FrpExecutionReceipt $receipt     # from here on no command starts
        if ($Blocked) { Remove-FrpAiExecutorProfile }
    }
}

function Set-FrpAiExecution {
    <# "system execution configure": only the block of this host is decided here. #>
    if (-not (Test-FrpExecutionTreeAcl)) { Write-Host ('ERROR: {0}. No changes were applied.' -f (Get-FrpAiExecutorStatusText)); return 1 }
    if (-not (Test-FrpIsEnrolled)) { Write-Host 'ERROR: this host is not enrolled. No changes were applied.'; return 1 }
    if (-not (Get-FrpLocalExecutionReceipt).blocked) {
        Show-FrpAiExecution
        Write-Host ''
        Write-Host 'AI commands are not blocked on this host, so there is nothing to lift. No changes were applied.'
        return 0
    }
    if ([Console]::IsInputRedirected) {
        Write-Host 'ERROR: lifting the block needs an interactive terminal. No changes were applied.'
        return 1
    }
    if (-not (Confirm-FrpV24Destructive 'Lift the block? What the Server approved, now or later, applies here again.')) {
        Write-Host 'Cancelled. No changes were applied.'
        return 1
    }
    Set-FrpExecutionBlock -Blocked $false
    Write-Host 'The block is lifted. The present decision of the Server applies within a minute.'
    return 0
}

function Clear-FrpAiExecution {
    $held = Test-Path -LiteralPath (Get-FrpAiExecutorProfilePath)
    if (-not $held -and -not (Test-FrpIsEnrolled)) { Write-Host 'ERROR: this host is not enrolled. No changes were applied.'; return 1 }
    $receipt = Get-FrpLocalExecutionReceipt
    if ($receipt.blocked) {
        if ($held -or $receipt.state -eq 'unreadable') { Set-FrpExecutionBlock -Blocked $true }     # complete a stop that was interrupted
        Write-Host 'AI commands are blocked on this host already. Lift it: drlink system execution configure'
        return 0
    }
    if (-not (Confirm-FrpV24Destructive 'Stop AI commands on this host now? The Server cannot approve them again until you lift it.')) {
        Write-Host 'Cancelled. No changes were applied.'
        return 1
    }
    Set-FrpExecutionBlock -Blocked $true
    Write-Host 'AI commands and file operations are refused on this host now. Lift it: drlink system execution configure'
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
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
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
        internal static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool TerminateJobObject(IntPtr job,uint exitCode);
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr handle);
        [StructLayout(LayoutKind.Sequential)]
        struct Accounting {
            public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
            public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
        }
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting info,uint length,IntPtr returned);
        internal static uint ActiveProcesses(IntPtr job) {
            Accounting info;
            if(!QueryInformationJobObject(job,1,out info,(uint)Marshal.SizeOf(typeof(Accounting)),IntPtr.Zero))
                throw new InvalidOperationException("Job state unavailable");
            return info.ActiveProcesses;
        }
        internal static IntPtr NewJob() {
            IntPtr job=CreateJobObject(IntPtr.Zero,null);
            if(job==IntPtr.Zero) throw new InvalidOperationException("Job containment unavailable");
            var limits=new Extended(); limits.Limits.Flags=0x2000; // KILL_ON_JOB_CLOSE
            IntPtr buf=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Extended)));
            try {
                Marshal.StructureToPtr(limits,buf,false);
                if(SetInformationJobObject(job,9,buf,(uint)Marshal.SizeOf(typeof(Extended)))) return job;
            } finally { Marshal.FreeHGlobal(buf); }
            CloseHandle(job);
            throw new InvalidOperationException("Job containment unavailable");
        }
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
            IntPtr job=NewJob();
            Process process=null;
            bool assigned=false;
            var timer=Stopwatch.StartNew();
            try {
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
            }
        }
    }
    public sealed class NativeAiJobException : Exception {
        public NativeAiJobException(string code) : base("drlink-job:"+code) {}
    }
    // Long jobs: the contract of lib/drlink_agent_jobs.py on Windows. Every job runs in a
    // kill-on-close Job Object that this process owns, so none outlives its supervision. A
    // record is written before the command is handed over; the command itself is never stored.
    public static class NativeAiJobs {
        public const int MaxCommand=65536, MaxInputChunk=65536, MaxInputTotal=1048576;
        public const int OutputLimit=1048576, PageLimit=65536, MaxConcurrent=8, Retention=3600, MaxExecution=86400;
        const int InputMs=5000, StartMs=20000;
        // Without a signed answer of the Server for this long it could not have withdrawn a job.
        public static int AuthorityMs=120000;
        sealed class Job {
            public string Key, Owner="", HostId="", Fingerprint="", State, Reason, Dir;
            public long Started, Deadline, Finished, InputTotal;
            public int Pid;
            public long PidStarted;
            public int? ExitStatus;
            public bool StdinOpen, InputBusy;
            public Process Process;
            public IntPtr Handle;
            public Stream Stdin;
            public Stopwatch Clock;
            public long LimitMs;
            public byte[] Approval;
            public int ApprovalErrors;
            public volatile bool StopRequested, Overflow, OutputFault;
            public readonly int[] Size=new int[2];
            public Thread[] Drains;
            public bool Active { get { return State=="STARTING" || State=="RUNNING"; } }
        }
        static readonly object Gate=new object();
        static readonly Dictionary<string,Job> Jobs=new Dictionary<string,Job>(StringComparer.OrdinalIgnoreCase);
        static string Root, ApprovalPath;
        static FileStream Held;
        static Stopwatch Contacted=Stopwatch.StartNew();
        static DateTime Reaped=DateTime.MinValue;

        static long Now() { return (long)(DateTime.UtcNow-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds; }
        static NativeAiJobException Refuse(string code) { return new NativeAiJobException(code); }

        // One process owns the records. While it lives nobody else reads or repairs them.
        public static void Open(string root,string approvalPath) {
            lock(Gate) {
                if(Root!=null) {
                    if(!String.Equals(Root,root,StringComparison.OrdinalIgnoreCase)) throw Refuse("configuration");
                    return;
                }
                FileStream held;
                try { held=new FileStream(Path.Combine(root,".owner"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None); }
                catch(IOException) { throw Refuse("recovery_required"); }
                try {
                    foreach(string dir in Directory.GetDirectories(root,"j-*")) {
                        Job job=Load(dir);
                        Jobs[job.Key]=job;
                    }
                } catch { Jobs.Clear(); held.Dispose(); throw; }
                Held=held; Root=root; ApprovalPath=approvalPath;
                Contacted=Stopwatch.StartNew();
            }
        }

        // A job without an end belonged to a process that is gone, and Windows ended it with that
        // process. How far it came is not known, so it is never called done and never run again.
        static Job Load(string dir) {
            var job=new Job { Dir=dir,Key=Path.GetFileName(dir).Substring(2),State="UNKNOWN",Reason="record_unreadable",Finished=Now() };
            var v=new Dictionary<string,string>(StringComparer.Ordinal);
            try {
                foreach(string line in File.ReadAllLines(Path.Combine(dir,"meta"),Encoding.UTF8)) {
                    int at=line.IndexOf('=');
                    if(at>0) v[line.Substring(0,at)]=line.Substring(at+1);
                }
                string state=v["state"], reason=v["reason"], exit=v["exit_status"];
                string owner=Encoding.UTF8.GetString(Convert.FromBase64String(v["owner"]));
                string host=Encoding.UTF8.GetString(Convert.FromBase64String(v["host_id"]));
                long started=Number(v,"started_at"), deadline=Number(v,"deadline_at"), finished=Number(v,"finished_at");
                long input=Number(v,"input_total"), pidStarted=Number(v,"pid_started");
                int pid=(int)Number(v,"pid");
                if(v["end"]!="1" || Array.IndexOf(new string[] {"STARTING","RUNNING","DONE","TIMEOUT","STOPPED","OUTPUT_LIMIT","UNKNOWN"},state)<0) return job;
                int? code=null;
                if(exit!="") code=Int32.Parse(exit,NumberStyles.AllowLeadingSign,CultureInfo.InvariantCulture);
                job.Owner=owner; job.HostId=host; job.Fingerprint=v["fingerprint"]; job.State=state;
                job.Reason=reason==""?null:reason; job.ExitStatus=code; job.Started=started; job.Deadline=deadline;
                job.Finished=finished; job.InputTotal=input; job.Pid=pid; job.PidStarted=pidStarted;
            } catch(Exception e) {
                if(e is IOException || e is UnauthorizedAccessException || e is KeyNotFoundException || e is FormatException || e is OverflowException) return job;
                throw;
            }
            if(job.Active) {
                string reason="agent_restarted";
                if(!EndLeftover(job)) reason="process_end_unconfirmed";
                job.State="UNKNOWN"; job.Reason=reason; job.Finished=Now();
                Save(job);
            }
            return job;
        }
        static long Number(Dictionary<string,string> v,string name) { return Int64.Parse(v[name],NumberStyles.None,CultureInfo.InvariantCulture); }
        static bool EndLeftover(Job job) {
            if(job.Pid==0) return true;
            try {
                using(var process=Process.GetProcessById(job.Pid)) {
                    if(process.StartTime.ToUniversalTime().Ticks!=job.PidStarted) return true;
                    process.Kill();
                    return process.WaitForExit(5000);
                }
            } catch(ArgumentException) { return true; }
            catch(InvalidOperationException) { return true; }
            catch(System.ComponentModel.Win32Exception) { return false; }
        }

        static string Plain(string text) { return Convert.ToBase64String(Encoding.UTF8.GetBytes(text)); }
        static void Save(Job job) {
            var inv=CultureInfo.InvariantCulture;
            string text=String.Join("\n",new string[] {
                "state="+job.State,"reason="+(job.Reason??""),"owner="+Plain(job.Owner),"host_id="+Plain(job.HostId),
                "fingerprint="+job.Fingerprint,"pid="+job.Pid.ToString(inv),"pid_started="+job.PidStarted.ToString(inv),
                "started_at="+job.Started.ToString(inv),"deadline_at="+job.Deadline.ToString(inv),
                "finished_at="+job.Finished.ToString(inv),"input_total="+job.InputTotal.ToString(inv),
                "exit_status="+(job.ExitStatus.HasValue?job.ExitStatus.Value.ToString(inv):""),"end=1",""});
            string path=Path.Combine(job.Dir,"meta"), next=path+".new";
            for(int attempt=0;;attempt++) {
                try {
                    using(var file=new FileStream(next,FileMode.Create,FileAccess.Write,FileShare.None)) {
                        byte[] data=Encoding.UTF8.GetBytes(text);
                        file.Write(data,0,data.Length);
                        file.Flush(true);
                    }
                    if(File.Exists(path)) File.Replace(next,path,null); else File.Move(next,path);
                    return;
                } catch(IOException) { if(attempt>=4) throw; }
                catch(UnauthorizedAccessException) { if(attempt>=4) throw; }
                Thread.Sleep(50);  // a scanner can hold a new file for a moment
            }
        }

        static string CheckKey(string key) {
            if(key==null || !Regex.IsMatch(key,"\\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\\z")) throw Refuse("invalid");
            return key;
        }
        static Job Owned(string key,string owner) {
            Job job;
            if(Root==null) throw Refuse("configuration");
            if(!Jobs.TryGetValue(CheckKey(key),out job) || String.IsNullOrEmpty(owner) || job.Owner!=owner || job.Key!=key) throw Refuse("not_found");
            return job;
        }
        static Hashtable Public(Job job) {
            var r=new Hashtable();
            r["job_key"]=job.Key; r["state"]=job.State; r["reason"]=job.Reason; r["pgid"]=null; r["signal"]=null;
            r["pid"]=job.Pid==0?null:(object)job.Pid;
            r["exit_status"]=job.ExitStatus.HasValue?(object)job.ExitStatus.Value:null;
            r["started_at"]=job.Started; r["deadline_at"]=job.Deadline;
            r["finished_at"]=job.Finished==0?null:(object)job.Finished;
            r["stdin_open"]=job.Active && job.StdinOpen; r["stdin_accepted_bytes"]=job.InputTotal;
            return r;
        }

        public static Hashtable Start(string key,string command,string owner,string hostId,int timeout,int cap,string executable,string arguments) {
            CheckKey(key);
            if(String.IsNullOrEmpty(owner) || String.IsNullOrEmpty(hostId)) throw Refuse("invalid");
            if(String.IsNullOrWhiteSpace(command) || Encoding.UTF8.GetByteCount(command)>MaxCommand) throw Refuse("invalid");
            if(cap<1 || cap>MaxExecution) throw Refuse("configuration");
            if(timeout<1 || timeout>cap) throw Refuse("invalid");
            string fingerprint;
            using(var sha=SHA256.Create())
                fingerprint=BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(owner+"\0"+command))).Replace("-","").ToLowerInvariant();
            lock(Gate) {
                if(Root==null) throw Refuse("configuration");
                Job job;
                if(Jobs.TryGetValue(key,out job)) {
                    if(job.Key!=key || job.Owner!=owner || job.Fingerprint!=fingerprint) throw Refuse("conflict");
                    return Public(job);
                }
                int active=0;
                foreach(Job other in Jobs.Values) if(other.Active) active++;
                if(active>=MaxConcurrent) throw Refuse("quota");
                byte[] approval;
                try { approval=File.ReadAllBytes(ApprovalPath); }
                catch(Exception) { throw Refuse("forbidden"); }
                job=new Job { Key=key,Owner=owner,HostId=hostId,Fingerprint=fingerprint,State="STARTING",
                    Dir=Path.Combine(Root,"j-"+key),Approval=approval,LimitMs=timeout*1000L };
                if(Directory.Exists(job.Dir)) throw Refuse("recovery_required");
                FileStream output=null, error=null;
                bool assigned=false;
                Directory.CreateDirectory(job.Dir);
                try {
                    job.Started=Now(); job.Deadline=job.Started+timeout;
                    Save(job);
                    output=new FileStream(Path.Combine(job.Dir,"stdout"),FileMode.CreateNew,FileAccess.Write,FileShare.ReadWrite|FileShare.Delete);
                    error=new FileStream(Path.Combine(job.Dir,"stderr"),FileMode.CreateNew,FileAccess.Write,FileShare.ReadWrite|FileShare.Delete);
                    job.Handle=NativeAiCommand.NewJob();
                    var start=new ProcessStartInfo(executable,arguments);
                    start.UseShellExecute=false; start.CreateNoWindow=true;
                    start.RedirectStandardInput=true; start.RedirectStandardOutput=true; start.RedirectStandardError=true;
                    job.Process=Process.Start(start);
                    // The child waits for its command, so nothing of the caller runs before this.
                    if(job.Process==null || !NativeAiCommand.AssignProcessToJobObject(job.Handle,job.Process.Handle))
                        throw new InvalidOperationException("Job containment unavailable");
                    assigned=true;
                    job.Pid=job.Process.Id; job.PidStarted=job.Process.StartTime.ToUniversalTime().Ticks;
                    job.Stdin=job.Process.StandardInput.BaseStream;
                    job.StdinOpen=true; job.State="RUNNING"; job.Clock=Stopwatch.StartNew();
                    Save(job);
                } catch(Exception) {
                    if(job.Process!=null && !assigned) { try { job.Process.Kill(); } catch {} }
                    if(job.Handle!=IntPtr.Zero) { NativeAiCommand.TerminateJobObject(job.Handle,1); NativeAiCommand.CloseHandle(job.Handle); }
                    if(output!=null) output.Dispose();
                    if(error!=null) error.Dispose();
                    try { if(job.Process!=null) { job.Process.WaitForExit(5000); job.Process.Dispose(); } } catch {}
                    try { Directory.Delete(job.Dir,true); } catch {}
                    throw Refuse("unavailable");
                }
                Jobs[key]=job;
                job.InputBusy=true;
                Run(()=>Deliver(job,command));
                job.Drains=new Thread[] {
                    Run(()=>Drain(job,0,job.Process.StandardOutput.BaseStream,output)),
                    Run(()=>Drain(job,1,job.Process.StandardError.BaseStream,error)) };
                Run(()=>Supervise(job));
                return Public(job);
            }
        }
        static Thread Run(ThreadStart body) {
            var thread=new Thread(body); thread.IsBackground=true; thread.Start(); return thread;
        }
        static void Deliver(Job job,string command) {
            bool done=false;
            var stream=job.Process.StandardInput.BaseStream;
            try {
                byte[] line=Encoding.ASCII.GetBytes(Convert.ToBase64String(Encoding.UTF8.GetBytes(command))+"\n");
                stream.Write(line,0,line.Length); stream.Flush();
                done=true;
            } catch(Exception) {}  // the shell ended before it read the command; its exit status says so
            lock(Gate) {
                job.InputBusy=false;
                if(!done) CloseInput(job);
                else if(job.Stdin==null) { try { stream.Dispose(); } catch(Exception) {} }
                Monitor.PulseAll(Gate);
            }
        }
        static void CloseInput(Job job) {
            job.StdinOpen=false;
            var stream=job.Stdin;
            job.Stdin=null;
            if(stream!=null && !job.InputBusy) { try { stream.Dispose(); } catch(Exception) {} }
        }
        static void Drain(Job job,int index,Stream source,FileStream file) {
            var data=new byte[16384];
            try {
                using(file) {
                    for(;;) {
                        int read=source.Read(data,0,data.Length);
                        if(read<=0) return;
                        // What is over the limit is read and dropped until the job has ended.
                        int take=Math.Min(read,OutputLimit-job.Size[index]);
                        if(take>0 && !job.OutputFault) {
                            try { file.Write(data,0,take); file.Flush(); }
                            catch(IOException) { job.OutputFault=true; take=0; }
                        }
                        lock(Gate) { if(!job.OutputFault) job.Size[index]+=take; Monitor.PulseAll(Gate); }
                        if(take<read && !job.OutputFault) job.Overflow=true;
                    }
                }
            } catch(Exception) { job.OutputFault=true; }
        }

        // The approval of this host is a file. A job ends when the file is gone or says anything else.
        static bool Approved(Job job) {
            try {
                byte[] now=File.ReadAllBytes(ApprovalPath);
                job.ApprovalErrors=0;
                if(now.Length!=job.Approval.Length) return false;
                for(int i=0;i<now.Length;i++) if(now[i]!=job.Approval[i]) return false;
                return true;
            } catch(FileNotFoundException) { return false; }
            catch(DirectoryNotFoundException) { return false; }
            catch(Exception) { return ++job.ApprovalErrors<3; }
        }
        static void Supervise(Job job) {
            string state="DONE", reason=null;
            int? code=null;
            long checkedAt=0;
            try {
                for(;;) {
                    if(job.OutputFault) { state="UNKNOWN"; reason="output_unconfirmed"; break; }
                    if(job.Overflow) { state="OUTPUT_LIMIT"; reason="output_limit"; break; }
                    if(job.StopRequested) { state="STOPPED"; reason="stop_requested"; break; }
                    long at=job.Clock.ElapsedMilliseconds;
                    if(at>=job.LimitMs) { state="TIMEOUT"; reason="execution_deadline"; break; }
                    if(at-checkedAt>=1000) {
                        checkedAt=at;
                        if(!Approved(job)) { state="STOPPED"; reason="authority_revoked"; break; }
                        long quiet; lock(Gate) quiet=Contacted.ElapsedMilliseconds;
                        if(quiet>AuthorityMs) { state="STOPPED"; reason="authority_unconfirmed"; break; }
                    }
                    if(job.Process.WaitForExit(100)) { code=job.Process.ExitCode; break; }
                }
            } catch(Exception) { state="UNKNOWN"; reason="supervision_failed"; }
            bool ended=false, drained=true;
            try {
                // Also after a normal end of the shell: nothing it started stays behind.
                NativeAiCommand.TerminateJobObject(job.Handle,1);
                ended=job.Process.WaitForExit(5000);
                for(int i=0;i<250 && NativeAiCommand.ActiveProcesses(job.Handle)!=0;i++) Thread.Sleep(20);
                ended=ended && NativeAiCommand.ActiveProcesses(job.Handle)==0;
                foreach(Thread drain in job.Drains) drained=drain.Join(5000) && drained;
            } catch(Exception) { ended=false; }
            NativeAiCommand.CloseHandle(job.Handle);
            if(!ended) { state="UNKNOWN"; reason="process_end_unconfirmed"; code=null; }
            else if(state=="DONE") {
                if(job.OutputFault || !drained) { state="UNKNOWN"; reason="output_unconfirmed"; }
                else if(job.Overflow) { state="OUTPUT_LIMIT"; reason="output_limit"; code=null; }
            }
            lock(Gate) {
                CloseInput(job);
                job.State=state; job.Reason=reason; job.ExitStatus=code; job.Finished=Now();
                // If this cannot be written the job reads as UNKNOWN after a restart, never as done.
                try { Save(job); } catch(Exception) {}
                Monitor.PulseAll(Gate);
            }
            try { job.Process.Dispose(); } catch(Exception) {}
        }

        static Hashtable Page(Job job,int index,long cursor) {
            int size=job.Size[index];
            var data=new byte[0];
            string path=Path.Combine(job.Dir,index==0?"stdout":"stderr");
            if(job.Clock==null) {  // a record from before a restart
                try { size=(int)Math.Min(OutputLimit,new FileInfo(path).Length); } catch(IOException) { size=0; }
            }
            if(cursor<size) {
                try {
                    using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
                        file.Seek(cursor,SeekOrigin.Begin);
                        data=new byte[Math.Min(PageLimit,size-(int)cursor)];
                        int have=0, read;
                        while(have<data.Length && (read=file.Read(data,have,data.Length-have))>0) have+=read;
                        if(have!=data.Length) throw Refuse("recovery_required");
                    }
                } catch(IOException) { throw Refuse("recovery_required"); }
            }
            var r=new Hashtable();
            r["data_b64"]=Convert.ToBase64String(data); r["next_cursor"]=cursor+data.Length;
            r["size"]=size; r["truncated_before"]=0;
            return r;
        }
        public static Hashtable Poll(string key,string owner,long stdoutCursor,long stderrCursor,int waitMs) {
            if(stdoutCursor<0 || stderrCursor<0) throw Refuse("invalid");
            var clock=Stopwatch.StartNew();
            waitMs=Math.Max(0,Math.Min(waitMs,5000));
            lock(Gate) {
                Job job=Owned(key,owner);
                while(job.Active && job.Size[0]<=stdoutCursor && job.Size[1]<=stderrCursor) {
                    int left=waitMs-(int)clock.ElapsedMilliseconds;
                    if(left<=0) break;
                    Monitor.Wait(Gate,left);
                }
                var r=Public(job);
                r["stdout"]=Page(job,0,stdoutCursor); r["stderr"]=Page(job,1,stderrCursor);
                return r;
            }
        }

        sealed class Writing { public int Written; public bool Done, Failed, Abandoned; }
        public static Hashtable Input(string key,string owner,byte[] data,bool eof) {
            if(data==null) data=new byte[0];
            var clock=Stopwatch.StartNew();
            lock(Gate) {
                Job job=Owned(key,owner);
                if(!job.Active || !job.StdinOpen) throw Refuse("closed");
                // The shell itself needs a moment before it reads anything.
                long limit=Math.Max(InputMs,StartMs-job.Clock.ElapsedMilliseconds);
                while(job.InputBusy) {
                    int left=(int)(limit-clock.ElapsedMilliseconds);
                    if(left<=0) throw Refuse("busy");
                    Monitor.Wait(Gate,left);
                }
                if(!job.Active || !job.StdinOpen) throw Refuse("closed");
                if(data.Length>MaxInputChunk || job.InputTotal+data.Length>MaxInputTotal) throw Refuse("too_large");
                var writing=new Writing();
                if(data.Length>0) {
                    var stream=job.Stdin;
                    job.InputBusy=true;
                    Run(()=>Write(job,stream,data,writing));
                    while(!writing.Done) {
                        int left=(int)(limit-clock.ElapsedMilliseconds);
                        if(left<=0) break;
                        Monitor.Wait(Gate,left);
                    }
                    job.InputTotal+=writing.Written;
                    if(!writing.Done || writing.Failed) {
                        // Input that was taken in part must not be sent again: the stream ends here.
                        writing.Abandoned=true;
                        CloseInput(job);
                        if(job.Active) Save(job);
                        throw Refuse(writing.Failed?"closed":"timeout");
                    }
                }
                if(eof) CloseInput(job);
                if(job.Active) Save(job);
                return Public(job);
            }
        }
        static void Write(Job job,Stream stream,byte[] data,Writing writing) {
            bool failed=false;
            try {
                for(int at=0;at<data.Length;) {
                    int take=Math.Min(4096,data.Length-at);
                    lock(Gate) if(writing.Abandoned) break;
                    stream.Write(data,at,take); stream.Flush();
                    at+=take;
                    lock(Gate) if(!writing.Abandoned) writing.Written=at;
                }
            } catch(Exception) { failed=true; }
            lock(Gate) {
                writing.Failed=failed; writing.Done=true; job.InputBusy=false;
                if(job.Stdin==null) { try { stream.Dispose(); } catch(Exception) {} }
                Monitor.PulseAll(Gate);
            }
        }

        public static Hashtable Stop(string key,string owner) {
            var clock=Stopwatch.StartNew();
            lock(Gate) {
                Job job=Owned(key,owner);
                job.StopRequested=true;
                while(job.Active) {
                    int left=20000-(int)clock.ElapsedMilliseconds;
                    if(left<=0) throw Refuse("recovery_required");
                    Monitor.Wait(Gate,left);
                }
                return Public(job);
            }
        }

        // A signed answer of the Server arrived, so it could have stopped any job until now.
        public static void Contact() { lock(Gate) Contacted=Stopwatch.StartNew(); }

        public static int Reap(long now) {
            var gone=new List<Job>();
            lock(Gate) {
                if(Root==null) return 0;
                foreach(Job job in Jobs.Values) if(!job.Active && job.Finished+Retention<=now) gone.Add(job);
                foreach(Job job in gone) {
                    try { Directory.Delete(job.Dir,true); Jobs.Remove(job.Key); }
                    catch(IOException) {} catch(UnauthorizedAccessException) {}
                }
                Reaped=DateTime.UtcNow;
            }
            return gone.Count;
        }
        public static void ReapWhenDue() {
            bool due; lock(Gate) due=Root!=null && (DateTime.UtcNow-Reaped).TotalSeconds>=60;
            if(due) Reap(Now());
        }
        // Ends every job and gives the records back, as the end of this process does.
        public static void Close() {
            lock(Gate) {
                foreach(Job job in Jobs.Values) job.StopRequested=true;
                var clock=Stopwatch.StartNew();
                foreach(Job job in new List<Job>(Jobs.Values))
                    while(job.Active && clock.ElapsedMilliseconds<20000) Monitor.Wait(Gate,200);
                Jobs.Clear(); Root=null;
                if(Held!=null) { Held.Dispose(); Held=null; }
            }
        }
    }
}
'@ -ErrorAction Stop
}

function Get-FrpNativeAiShell {
    <#
    .SYNOPSIS
      The fixed Windows PowerShell that waits on its input for one command and then runs it.
      What follows the command on that input is left for the command itself.
    #>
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
            if ($buffer.Length -ge 87388) { throw 'Native input envelope too large' }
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
    try { [Console]::InputEncoding=[Text.UTF8Encoding]::new($false) } catch { }
    # The wrapper uses Stop for its own protocol errors. Do not inherit that
    # policy in user commands: Windows PowerShell 5.1 turns redirected native
    # stderr lines into ErrorRecords, which would otherwise abort the command.
    $ErrorActionPreference='Continue'
    $LASTEXITCODE=$null
    # Whether the last statement succeeded is known only inside the block of the command.
    # A command that cannot take one more line (named blocks, a last backtick) runs as it is.
    $block=[scriptblock]::Create($command)
    $global:drlinkSucceeded=$true
    if (-not $command.EndsWith('`')) { try { $block=[scriptblock]::Create($command+"`n`$global:drlinkSucceeded=`$?") } catch { } }
    & $block
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    # Windows PowerShell calls a program failed that wrote to a redirected stderr; its own status counts.
    if (-not $global:drlinkSucceeded -and -not ($null -ne $LASTEXITCODE -and $Error.Count -and
            [string]$Error[0].FullyQualifiedErrorId -like 'NativeCommandError*')) { exit 1 }
    exit 0
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
'@
    return @{Path=$exe; Encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrapper))}
}

function Invoke-FrpNativeAiCommand {
    param([string]$Command,[int]$TimeoutMs,$Profile)
    if (-not $Profile.AllowCommandExec) { throw 'Local command execution is not opted in' }
    if (-not $Command -or [Text.Encoding]::UTF8.GetByteCount($Command) -gt 16384) { throw 'Invalid command size' }
    Initialize-FrpNativeAiCommand
    $shell = Get-FrpNativeAiShell
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Command))
    $result = [Drlink.NativeAiCommand]::Run($shell.Path,('-NoProfile -NonInteractive -EncodedCommand ' + $shell.Encoded),$payload,$TimeoutMs)
    return @{result=$(if ($result.TimedOut) {'TIMEOUT'} else {'ALLOW'});exit_status=$result.ExitStatus;
        duration_ms=$result.DurationMs;stdout=[Text.Encoding]::UTF8.GetString($result.Output.Bytes);
        stderr=[Text.Encoding]::UTF8.GetString($result.Error.Bytes);stdout_truncated=$result.Output.Truncated;stderr_truncated=$result.Error.Truncated}
}

function Get-FrpNativeAiJobsDir { Join-Path (Get-FrpStateDir) 'ai-jobs' }

function Open-FrpNativeAiJobs {
    <#
    .SYNOPSIS
      Takes the job records of this host for this process. A job that an earlier process left
      without an end becomes UNKNOWN; nothing is run again.
    #>
    Initialize-FrpNativeAiCommand
    $null = New-FrpProtectedDirectory -Path (Get-FrpNativeAiJobsDir)
    [Drlink.NativeAiJobs]::Open((Get-FrpNativeAiJobsDir), (Get-FrpAiExecutorProfilePath))
}

function Get-FrpNativeAiJobLimit {
    $text = [Environment]::GetEnvironmentVariable('DRLINK_AGENT_JOB_MAX_EXECUTION_SECONDS')
    if (-not $text) { return [Drlink.NativeAiJobs]::MaxExecution }
    if ($text -cnotmatch '^[1-9][0-9]{0,4}$' -or [int]$text -gt [Drlink.NativeAiJobs]::MaxExecution) { throw 'drlink-job:configuration' }
    return [int]$text
}

function ConvertTo-FrpNativeAiJobNumber {
    param($Value, [long]$Default = 0)
    if ($null -eq $Value) { return $Default }
    if ($Value -isnot [int] -and $Value -isnot [long]) { throw 'drlink-job:invalid' }
    return [long]$Value
}

function Invoke-FrpNativeAiJobOperation {
    <#
    .SYNOPSIS
      job_capabilities, job_start, job_poll, job_input and job_stop, as an Agent on Linux answers them.
      The owner and the host come from the signed request of the Server, not from the AI.
    #>
    param([string]$Operation, $Arguments, $Profile)
    if (-not $Profile.AllowCommandExec) { throw 'Local command execution is not opted in' }
    try {
        Open-FrpNativeAiJobs
        $key = [string]$Arguments.job_key
        $owner = [string]$Arguments.owner
        switch -CaseSensitive ($Operation) {
            'job_capabilities' {
                return @{job_api=1;operations=@('start','poll','input','stop');pty=$false;stdin=$true
                    output_limit_bytes=[Drlink.NativeAiJobs]::OutputLimit;page_limit_bytes=[Drlink.NativeAiJobs]::PageLimit
                    max_execution_seconds=(Get-FrpNativeAiJobLimit);max_concurrent=[Drlink.NativeAiJobs]::MaxConcurrent;restart_recovery=$true}
            }
            'job_start' {
                $shell = Get-FrpNativeAiShell
                $seconds = ConvertTo-FrpNativeAiJobNumber $Arguments.execution_timeout
                if ($seconds -lt 1 -or $seconds -gt [Drlink.NativeAiJobs]::MaxExecution) { throw 'drlink-job:invalid' }
                # Without -InputFormat None the shell itself would read what is meant for the command.
                return [Drlink.NativeAiJobs]::Start($key, [string]$Arguments.job_command, $owner, [string]$Arguments.host_id,
                    [int]$seconds, (Get-FrpNativeAiJobLimit), $shell.Path,
                    ('-NoProfile -NonInteractive -InputFormat None -EncodedCommand ' + $shell.Encoded))
            }
            'job_poll' {
                $wait = [Math]::Max(0, [Math]::Min(5000, (ConvertTo-FrpNativeAiJobNumber $Arguments.wait_ms)))
                return [Drlink.NativeAiJobs]::Poll($key, $owner, (ConvertTo-FrpNativeAiJobNumber $Arguments.stdout_cursor),
                    (ConvertTo-FrpNativeAiJobNumber $Arguments.stderr_cursor), [int]$wait)
            }
            'job_input' {
                try { [byte[]]$bytes = [Convert]::FromBase64String([string]$Arguments.data_b64) } catch { throw 'drlink-job:invalid' }
                return [Drlink.NativeAiJobs]::Input($key, $owner, $bytes, ($Arguments.eof -is [bool] -and $Arguments.eof))
            }
            'job_stop' { return [Drlink.NativeAiJobs]::Stop($key, $owner) }
        }
    } catch {
        $inner = $_.Exception
        while ($null -ne $inner.InnerException) { $inner = $inner.InnerException }
        $code = $(if ([string]$inner.Message -cmatch '^drlink-job:([a-z_]+)$') { $Matches[1] } else { 'unavailable' })
        return @{result='DENY';error=('{0} rejected: {1}' -f $Operation, $code)}
    }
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
                    return (Invoke-FrpNativeAiJobOperation -Operation $jobOp -Arguments $Job.arguments -Profile $Profile)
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
    if ($message -match 'not opted in') { return @{result='DENY';error='NOT_APPROVED: AI execution is not approved on this host. It is approved on the DRLink Server: sudo drlink set managed-host. Shown on the host: drlink system execution'} }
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
    $holdMs = 5000
    $reply = Invoke-FrpV24MgmtRequest -Method POST -Path '/v1/ai-jobs/claim' -Body @{platform='windows';limit=1;wait_ms=$holdMs} -TimeoutSec 15
    $claimElapsedMs = $claimStarted.ElapsedMilliseconds
    # Jobs run on while the Server answers; without an answer they end after two minutes.
    if ('Drlink.NativeAiJobs' -as [type]) { [Drlink.NativeAiJobs]::Contact() }
    foreach ($job in @($reply.jobs)) {
        if ($null -eq $job) { continue }
        if ([string]$job.id -notmatch '^job_[0-9a-f]+$' -or
            [string]$job.claim_token -notmatch '^atk_[A-Za-z0-9_-]+$' -or
            [string]$job.attempt_id -notmatch '^att_[0-9a-f]+$') { throw 'Malformed signed AI job' }
        $timeoutSeconds = 30
        if ($null -ne $job.timeout) { $timeoutSeconds = [Math]::Min(30, [Math]::Max(1, [int]$job.timeout)) }
        $remainingMs = [Math]::Max(0, ($timeoutSeconds * 1000) - $claimElapsedMs)
        # The Server says what was left when it answered: only what the answer took beyond the hold is used up.
        # Without that the whole wait for the answer counts.
        if ($null -ne $job.remaining_ms) {
            $remainingMs = [Math]::Max(0, [Math]::Min($timeoutSeconds * 1000, [long]$job.remaining_ms) - [Math]::Max(0, $claimElapsedMs - $holdMs))
        }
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
    if ($message -match 'request to the Link Server failed|trusted Link Server CA|management URL|certificate|timed out') { return 'TRANSPORT_FAILED' }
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
        try {
            Initialize-FrpNativeAiCommand
            if (Test-Path -LiteralPath (Get-FrpNativeAiJobsDir)) { Open-FrpNativeAiJobs }
        } catch { Write-Verbose $_.Exception.Message }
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
    if ('Drlink.NativeAiJobs' -as [type]) { [Drlink.NativeAiJobs]::ReapWhenDue() }
    return $Set.Shared.Ai
}

function Stop-FrpAiLanes {
    param([Parameter(Mandatory = $true)][hashtable]$Set)
    $Set.Shared.Stop = $true
    foreach ($lane in @($Set.Lanes.Values)) {
        if (-not $lane.Handle.AsyncWaitHandle.WaitOne(40000)) { $lane.Shell.Stop() }
        $lane.Shell.Dispose()
    }
    if ('Drlink.NativeAiJobs' -as [type]) { [Drlink.NativeAiJobs]::Close() }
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
            # A fault in it never stops the services; it comes again with the next heartbeat.
            if ($heartbeat -is [System.Collections.IDictionary] -and $heartbeat['execution_policy'] -is [System.Collections.IDictionary]) {
                try {
                    $before = ConvertTo-Json -Compress -InputObject (Get-FrpLocalExecutionReceipt)
                    $after = ConvertTo-Json -Compress -InputObject (Invoke-FrpExecutionPolicy -Policy $heartbeat['execution_policy'])
                    # The Server repeats an open decision with each answer; only a new result is reported at once.
                    if ($after -cne $before) { $null = Invoke-FrpAgentLifecycle -State 'connected' }
                } catch { $result.ExecutionPolicy = Get-FrpWorkerFailureClass $_ }
            }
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
