# Native Agent interactive shell. No Invoke-Expression, shell evaluation or
# independent mutation path: every action invokes the canonical CLI entry.
function Get-FrpInteractivePaths {
    @(
        'show status', 'show agent', 'show remote-services', 'show remote-service <NAME>',
        'set remote-service <NAME> destination <DEST> service <SERVICE> enabled',
        'set remote-service <NAME> destination <DEST> service <SERVICE> disabled',
        'set remote-service <NAME> service <SERVICE> publication fqdn enabled',
        'set remote-service <NAME> service <SERVICE> publication fqdn disabled',
        'set remote-service <NAME> service <SERVICE>',
        'set remote-service <NAME> destination <DEST>',
        'set remote-service <NAME> enabled', 'set remote-service <NAME> disabled',
        'unset remote-service <NAME>', 'show proxy', 'set proxy <URL>', 'unset proxy', 'test configuration <FILE>',
        'system info', 'system version', 'system pause', 'system resume', 'system restart',
        'system synchronize', 'system autostart', 'system autostart enable', 'system autostart disable',
        'system update product', 'system update engine', 'system diagnostics', 'system support-bundle',
        'system execution', 'system execution status', 'system execution configure', 'system execution withdraw',
        'system export configuration <FILE>', 'system diff configuration <FILE>',
        'system apply configuration <FILE>', 'system uninstall',
        'help', 'help commands', 'help workflows', 'help system', 'help remote-service',
        'menu', 'exit', '?'
    )
}

function Split-FrpInteractiveLine {
    param([string]$Line)
    # Quoted text is literal; no expansion, substitutions or shell execution.
    $matches = [regex]::Matches($Line, '\s+|"(?:[^"]*)"|''(?:[^'']*)''|[^\s"'']+')
    $end = 0
    foreach ($m in $matches) {
        if ($m.Index -ne $end) { throw 'ERROR: unmatched quotation mark.' }
        $end = $m.Index + $m.Length
        if ($m.Value -match '^\s+$') { continue }
        $value = $m.Value
        if ($value.StartsWith('"') -or $value.StartsWith("'")) {
            $value = $value.Substring(1, $value.Length - 2)
        }
        # Do not silently split adjacent quoted/unquoted fragments.
        if ($end -lt $Line.Length -and -not [char]::IsWhiteSpace($Line[$end])) {
            throw 'ERROR: separate arguments with spaces.'
        }
        $value
    }
    if ($end -ne $Line.Length) { throw 'ERROR: unmatched quotation mark.' }
}

function Get-FrpInteractiveCompletions {
    param([string]$Line)
    try { $words = @(Split-FrpInteractiveLine $Line) } catch { return }
    $prefix = ''
    $index = $words.Count
    if ($words.Count -and $Line -notmatch '\s$') {
        $index--
        $prefix = [string]$words[$index]
    }
    $results = @()
    foreach ($path in Get-FrpInteractivePaths) {
        $parts = $path.Split(' ')
        if ($index -ge $parts.Count) { continue }
        $valid = $true
        for ($i=0; $i -lt $index; $i++) {
            if ($parts[$i] -notmatch '^<.*>$' -and $parts[$i] -ine $words[$i]) { $valid = $false; break }
        }
        if (-not $valid) { continue }
        $next = $parts[$index]
        if ($next -eq '<NAME>') {
            try {
                $results += @((ConvertTo-FrpV24RemoteMap).Keys)
                $results += @(Get-FrpV24PendingWebRecords -Catalog (Read-FrpV24DisplayCatalog) -AllowRetained | ForEach-Object { $_.name })
            } catch { }
        } elseif ($next -eq '<DEST>') {
            $results += 'this-host'
        } elseif ($next -eq '<SERVICE>') {
            # Completion is read-only and never makes a network request.
            try {
                $cache = Get-FrpV24CatalogCachePath
                if (Test-Path -LiteralPath $cache) {
                    $results += @((Read-FrpUtf8File -Path $cache | ConvertFrom-Json).serviceObjects | ForEach-Object { $_.name })
                }
            } catch { }
        } elseif ($next -notmatch '^<.*>$') {
            $results += $next
        }
    }
    $results | Where-Object { $_ -and ([string]$_).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) } | Sort-Object -Unique
}

function Read-FrpInteractiveLine {
    param([string]$Prompt = 'drlink> ', [switch]$NoCompletion)
    # Redirected streams are supported for non-mutating CLI tests and EOF.
    # Mutating commands retain the existing dispatcher confirmation checks.
    if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) {
        [Console]::Write($Prompt)
        $global:FrpStandardInputInUse = $true
        return [Console]::In.ReadLine()
    }
    $line = ''
    [Console]::Write($Prompt)
    $oldCtrlC = [Console]::TreatControlCAsInput
    try {
        [Console]::TreatControlCAsInput = $true
        while ($true) {
            $key = [Console]::ReadKey($true)
            if ($key.Key -eq [ConsoleKey]::Enter) { [Console]::WriteLine(); return $line }
            if (($key.Modifiers -band [ConsoleModifiers]::Control) -and $key.Key -eq [ConsoleKey]::C) {
                [Console]::WriteLine('^C'); if ($NoCompletion) { return $null }; return ''
            }
            if (($key.Modifiers -band [ConsoleModifiers]::Control) -and $key.Key -in @([ConsoleKey]::D,[ConsoleKey]::Z) -and -not $line) {
                [Console]::WriteLine(); return $null
            }
            if ($key.Key -eq [ConsoleKey]::Backspace -and $line.Length) {
                $line = $line.Substring(0,$line.Length-1)
                [Console]::Write("`b `b")
                continue
            }
            if ($key.Key -eq [ConsoleKey]::Tab -and -not $NoCompletion) {
                $candidates = @(Get-FrpInteractiveCompletions $line)
                if ($candidates.Count -eq 1) {
                    $word = [string]$candidates[0]
                    $fragment = [regex]::Match($line,'[^\s]*$').Value
                    if ($fragment -and -not $word.StartsWith($fragment,[StringComparison]::OrdinalIgnoreCase)) { continue }
                    $suffix = $word.Substring($fragment.Length) + ' '
                    $line += $suffix
                    [Console]::Write($suffix)
                } elseif ($candidates.Count -gt 1) {
                    [Console]::WriteLine()
                    [Console]::WriteLine(($candidates -join '  '))
                    [Console]::Write($Prompt + $line)
                }
                continue
            }
            if (-not [char]::IsControl($key.KeyChar)) {
                $line += $key.KeyChar
                [Console]::Write($key.KeyChar)
            }
        }
    } finally { [Console]::TreatControlCAsInput = $oldCtrlC }
}

function Invoke-FrpInteractiveCommand {
    param([string]$Entry, [string[]]$Tokens)
    if (-not $Tokens.Count) { return }
    # Named positional binding preserves literal paths containing spaces and
    # prevents PowerShell parameter syntax from becoming an execution channel.
    $names = @('Command','SubCommand','Id','Property','Value','Extra1','Extra2','Extra3','Extra4')
    if ($Tokens.Count -gt $names.Count -and ($Tokens.Count -gt 18 -or $Tokens[0] -ine 'set' -or $Tokens[1] -ine 'remote-service')) {
        Write-Host 'ERROR: unexpected extra arguments.'; return
    }
    $bound = @{}
    for ($i=0; $i -lt [Math]::Min($Tokens.Count,$names.Count); $i++) { $bound[$names[$i]] = $Tokens[$i] }
    if ($Tokens.Count -gt $names.Count) { $bound['Remaining'] = [string[]]$Tokens[$names.Count..($Tokens.Count-1)] }
    try {
        & $Entry @bound
        if ($LASTEXITCODE -ne 0) { Write-Host ("Command failed with exit code {0}." -f $LASTEXITCODE) }
    } catch {
        Write-Host ("ERROR: {0}" -f $_.Exception.Message)
    }
}

function Invoke-FrpInteractivePendingWebWizard {
    # Use the same reviewed body, CAS mutation and client lock as the direct
    # CLI. Re-dispatching text alone would drop the reviewed publication version.
    param([string]$Name,$Catalog,$Current,$Initial)
    $draft=ConvertTo-FrpPlainObject $Initial
    while ($true) {
        try {
            $plan=New-FrpV24PendingWebBundleChange -Item ([pscustomobject]$draft) -Catalog $Catalog -Current $Current
        } catch {
            Write-Host $_.Exception.Message
            Write-Host 'No changes were applied.'
            return
        }
        Write-Host ''
        Write-Host ('Review publication by hostname: {0}' -f $Name)
        Write-Host ('  Destination: {0}; Service: {1}; Desired: {2}' -f $plan.item.destination,$plan.item.service,$plan.item.enabled)
        Write-Host ('  Application: {0}; Public scheme: {1}; TLS: {2}' -f $plan.item.application,$plan.item.publicScheme,$plan.item.tlsMode)
        foreach ($field in @('originHost','originTlsName','originTrustRef')) {
            if ($plan.item.$field) {Write-Host ('  {0}: {1}' -f $field,$plan.item.$field)}
        }
        $asked=if ($plan.item.hostnameIntent -ceq 'auto') {'auto'} else {$plan.item.publicHostname}
        $shown=if ($plan.item.publicHostname) {$plan.item.publicHostname} else {'named by the Server on Apply'}
        $preview=$null
        if (-not $Current -or $asked -cne $(if ($Current.hostname_intent -ceq 'auto') {'auto'} else {$Current.public_hostname})) {
            try { $preview=Get-FrpV24WebNamePreview -Name $Name -Hostname $asked -Catalog $Catalog }
            catch { Write-Host $_.Exception.Message }
        }
        if ($preview) { $shown=$preview.hostname }
        Write-Host ('  Hostname: {0}{1}' -f $shown,$(if ($plan.item.hostnameIntent -ceq 'auto') {' (automatic; Edit changes it)'} else {''}))
        if ($preview -and $preview.dns.detail -and $preview.dns.state -cne 'NOT_CHECKED') { Write-Host ('  DNS: {0}' -f $preview.dns.detail) }
        if ($preview -and $preview.dns.advice) { Write-Host ('  To do: {0}' -f $preview.dns.advice) }
        if ($Current -and $preview -and $preview.hostname -cne $Current.public_hostname) {
            Write-Host ('  {0} keeps working until the new hostname is verified from outside.' -f $Current.public_hostname)
        }
        Write-Host '  1. Apply  2. Edit  0. Cancel'
        $choice=Read-FrpInteractiveLine -Prompt 'Select: ' -NoCompletion
        if ($null -eq $choice -or $choice -eq '0') { Write-Host 'No changes were applied.'; return }
        if ($choice -eq '1') {
            if ($plan.op -eq 'NO_CHANGE') {
                try { Assert-FrpV24PendingWebBundleReview -Changes @($plan); Write-Host 'NO CHANGE' }
                catch { Write-Host $_.Exception.Message }
                return
            }
            try {
                $rc=Invoke-FrpWithClientLock {
                    Invoke-FrpV24PendingWebChange -Name $Name -Fields $plan.fields -Reviewed $plan.review -Connect
                }
                if ($rc -ne 0) { Write-Host ('Command failed with exit code {0}.' -f $rc) }
            } catch { Write-Host $_.Exception.Message }
            return
        }
        if ($choice -ne '2') { continue }
        Write-Host '  1. Destination  2. Service  3. Desired state'
        Write-Host '  4. Application  5. Public hostname  6. Public scheme / TLS'
        Write-Host '  7. Origin Host  8. Origin TLS name  9. Origin trust  0. Back'
        $edit=Read-FrpInteractiveLine -Prompt 'Edit field: ' -NoCompletion
        if ($null -eq $edit) { Write-Host 'No changes were applied.'; return }
        $candidate=@{} + $draft
        switch ($edit) {
            '1' {
                $value=Read-FrpInteractiveLine -Prompt ('Destination [{0}]: ' -f $plan.item.destination) -NoCompletion
                if ($value) {$candidate['destination']=$value}
            }
            '2' {
                $value=Read-FrpInteractiveLine -Prompt ('Service Object [{0}]: ' -f $plan.item.service) -NoCompletion
                if ($value) {$candidate['service']=$value}
            }
            '3' {
                $value=Read-FrpInteractiveLine -Prompt 'State (enabled/disabled): ' -NoCompletion
                if ($value -in @('enabled','disabled')) {$candidate['enabled']=($value -ieq 'enabled')}
                elseif ($value) {Write-Host 'Invalid state.';continue}
            }
            '4' {
                $value=Read-FrpInteractiveLine -Prompt ('Application (http/https) [{0}]: ' -f $plan.item.application) -NoCompletion
                if ($value) {$candidate['application']=$value.ToLowerInvariant()}
            }
            '5' {
                $value=Read-FrpInteractiveLine -Prompt 'Public hostname of the web service (auto, a name such as portal, or a full DNS name; blank preserves): ' -NoCompletion
                if ($value -ieq 'auto') {
                    $candidate['hostnameIntent']='auto'
                    $candidate.Remove('publicHostname')
                } elseif ($value) {
                    $candidate['hostnameIntent']='explicit'
                    $candidate['publicHostname']=$value
                }
            }
            '6' {
                $value=Read-FrpInteractiveLine -Prompt ('Public scheme (http/https) [{0}]: ' -f $plan.item.publicScheme) -NoCompletion
                if (-not $value) { $value=$plan.item.publicScheme }
                if ($value -notin @('http','https')) {Write-Host 'Invalid public scheme.';continue}
                $candidate['publicScheme']=$value.ToLowerInvariant()
                if ($value -ieq 'http') {$candidate['tlsMode']=$null}
                else {
                    $default=if ($plan.item.tlsMode) {$plan.item.tlsMode} else {'server'}
                    $tls=Read-FrpInteractiveLine -Prompt ('TLS (server/passthrough) [{0}]: ' -f $default) -NoCompletion
                    if ($null -eq $tls) {Write-Host 'No changes were applied.';return}
                    $candidate['tlsMode']=if ($tls) {$tls.ToLowerInvariant()} else {$default}
                }
            }
            { $_ -in @('7','8','9') } {
                $field=@{'7'='originHost';'8'='originTlsName';'9'='originTrustRef'}[$edit]
                $value=Read-FrpInteractiveLine -Prompt ('{0} (none clears; blank preserves): ' -f $field) -NoCompletion
                if ($value -ceq 'none') {$candidate[$field]=$null}
                elseif ($value) {$candidate[$field]=$value}
            }
            default {continue}
        }
        try {
            New-FrpV24PendingWebBundleChange -Item ([pscustomobject]$candidate) -Catalog $Catalog -Current $Current | Out-Null
            $draft=$candidate
        } catch { Write-Host $_.Exception.Message }
    }
}

function Invoke-FrpInteractiveRemoteWizard {
    param([string]$Entry,[string]$Name)
    if ([Console]::IsInputRedirected) { Write-Host 'ERROR: guided changes require an interactive terminal.'; return }
    if (-not $Name) { $Name = Read-FrpInteractiveLine -Prompt 'Remote Service name (empty cancels): ' -NoCompletion }
    if (-not $Name) { return }
    $existing = $null
    try { $existing = Get-FrpV24RemoteRecord -Name $Name } catch { }
    try { $pending = Get-FrpV24PendingWebRecord -Name $Name -Catalog (Read-FrpV24ReviewCatalog) -AllowRetained }
    catch {
        Write-Host ('ERROR: the stored list of the Server cannot be read ({0}). Run: system synchronize' -f $_.Exception.Message)
        return
    }
    $catalog=$null
    if ($pending -or -not $existing) {
        try {
            $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive:([bool]$pending)
            $live=Get-FrpV24PendingWebRecord -Name $Name -Catalog $catalog
            if ($pending -and -not $live) { throw 'ERROR: observed pending FQDN no longer available; synchronize and review' }
            if ($live) {
                # A live read is required even when the legacy catalog path
                # was eligible for offline fallback.
                $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
                $live=Get-FrpV24PendingWebRecord -Name $Name -Catalog $catalog
                if (-not $live) { throw 'ERROR: pending FQDN changed during review' }
                Invoke-FrpInteractivePendingWebWizard -Name $Name -Catalog $catalog -Current $live -Initial @{name=$Name;publication='fqdn'}
                return
            }
        } catch {
            if ($pending -or -not (Test-FrpV24OfflineEligibleError -Message $_.Exception.Message)) {
                Write-Host $_.Exception.Message; return
            }
        }
    }
    $destDefault = 'this-host'
    if ($existing -and $existing.destination) { $destDefault = [string]$existing.destination }
    $dest = Read-FrpInteractiveLine -Prompt "Destination [$destDefault]: " -NoCompletion
    if ($null -eq $dest) { return }
    if (-not $dest) { $dest = $destDefault }
    $serviceDefault = ''
    if ($existing) { $serviceDefault = [string]$existing.service_object }
    $service = Read-FrpInteractiveLine -Prompt $(if ($serviceDefault) { "Service Object [$serviceDefault]: " } else { 'Service Object, as named on the Server (such as ssh): ' }) -NoCompletion
    if ($null -eq $service) { return }
    if (-not $service) { $service = $serviceDefault }
    if (-not $service) { Write-Host 'ERROR: Service Object is required. No changes were applied.'; return }
    $enabledDefault = 'enabled'
    if ($existing -and -not $existing.enabled) { $enabledDefault = 'disabled' }
    $enabled = Read-FrpInteractiveLine -Prompt "State (enabled/disabled) [$enabledDefault]: " -NoCompletion
    if ($null -eq $enabled) { return }
    if (-not $enabled) { $enabled = $enabledDefault }
    if ($enabled -notin @('enabled','disabled')) { Write-Host 'ERROR: invalid state. No changes were applied.'; return }
    Write-Host ("Remote Service: {0}; Destination: {1}; Service Object: {2}; State: {3}" -f $Name,$dest,$service,$enabled)
    $webChoice=$false; $webDefault=$false
    if (-not $existing -and $catalog) {
        $obj=@($catalog.serviceObjects | Where-Object { $_ -and $_.name -ieq $service })
        if ($obj.Count -eq 1 -and $obj[0].type -ceq 'tcp' -and
            (Test-FrpV24PendingWebCatalogMarker -Catalog $catalog)) {
            $webChoice=$true
            $webDefault=Test-FrpV24NewWebFqdnFirst -Name $Name -Service $service -Catalog $catalog
        }
    }
    if ($webChoice) {
        if ($webDefault) {
            Write-Host 'Publication (new Web service)'
            Write-Host '  1. FQDN (default)  2. Port (legacy)  0. Cancel'
            $answer=Read-FrpInteractiveLine -Prompt 'Select [1]: ' -NoCompletion
            if ($null -eq $answer -or $answer -eq '0') { Write-Host 'No changes were applied.'; return }
            $answer=@{''='f';'1'='f';'2'='y'}[[string]$answer]
            if (-not $answer) { Write-Host 'Invalid selection. No changes were applied.'; return }
        } else {
            $answer=Read-FrpInteractiveLine -Prompt 'Apply port service [y], publish by hostname instead [f], cancel [N]: ' -NoCompletion
        }
        if ($answer -ieq 'f') {
            try {
                $catalog=Get-FrpV24Catalog -ReadOnly -RequireLive
                $live=Get-FrpV24PendingWebRecord -Name $Name -Catalog $catalog
                if ($live) { throw 'ERROR: PUBLICATION_CONFLICT: FQDN appeared during review' }
                $objects=@($catalog.serviceObjects | Where-Object { $_ -and $_.name -ieq $service })
                if ($objects.Count -ne 1 -or $objects[0].type -cne 'tcp') {
                    throw 'ERROR: FQDN requires an ordinary TCP Service Object'
                }
                $app=$objects[0].application
                if ($app -cnotin @('http','https')) {
                    $app=Read-FrpInteractiveLine -Prompt 'Origin application (explicit http/https; empty cancels): ' -NoCompletion
                    if (-not $app) { Write-Host 'No changes were applied.'; return }
                    if ($app -cnotin @('http','https')) { throw 'ERROR: choose http or https' }
                }
                Invoke-FrpInteractivePendingWebWizard -Name $Name -Catalog $catalog -Current $null -Initial @{
                    name=$Name;publication='fqdn';destination=$dest;service=$service;enabled=($enabled -ieq 'enabled');application=$app
                }
            } catch { Write-Host $_.Exception.Message }
            return
        }
    } else {
        $answer = Read-FrpInteractiveLine -Prompt 'Apply changes? [y/N]: ' -NoCompletion
    }
    if ($answer -ine 'y' -and $answer -ine 'yes') { Write-Host 'No changes were applied.'; return }
    Invoke-FrpInteractiveCommand -Entry $Entry -Tokens @('set','remote-service',$Name,'destination',$dest,'service',$service,'publication','port',$enabled)
}

# The menu of the Linux Agent with what this platform supports. Kind: submenu, command, ask (a value completes the
# command) or wizard. Every command is one of the command line.
function Get-FrpInteractiveMenuItems {
    param([string]$Menu)
    function Item { param($Label, $Kind, $Target, $Help, $Prompt = '') [pscustomobject]@{ Label = $Label; Kind = $Kind; Target = $Target; Help = $Help; Prompt = $Prompt } }
    switch ($Menu) {
        'Data Relay Link - Agent Host' {
            Item 'Remote Services' 'submenu' 'Remote Services' 'List, create, change and delete the services of this host.'
            Item 'Agent' 'submenu' 'Agent' 'Pause, resume, restart, autostart and synchronize.'
            Item 'Configuration' 'submenu' 'Configuration' 'Test, compare, apply and export a ConfigurationBundle.'
            Item 'System' 'submenu' 'System' 'Status, diagnostics, proxy, AI execution, updates and support.'
            Item 'Help' 'command' 'help' 'The commands of this host.'
        }
        'Remote Services' {
            Item 'List Remote Services' 'command' 'show remote-services' 'Shows the services and their state.'
            Item 'Create or change Remote Service' 'wizard' '' 'A new name creates a service, an existing name changes it.'
            Item 'Show Remote Service' 'ask' 'show remote-service' 'Shows one service.' 'Remote Service name'
            Item 'Delete Remote Service' 'ask' 'unset remote-service' 'Deletes one service after a confirmation.' 'Remote Service name'
        }
        'Agent' {
            Item 'Show Agent' 'command' 'show agent' 'Shows the state and the version of the Agent.'
            Item 'Pause' 'command' 'system pause' 'Stops the Agent; active connections may be interrupted.'
            Item 'Resume' 'command' 'system resume' 'Starts the Agent again, with automatic startup.'
            Item 'Restart' 'command' 'system restart' 'Restarts the Agent; active connections may be interrupted.'
            Item 'Autostart' 'submenu' 'Autostart' 'Whether the Agent starts with Windows.'
            Item 'Synchronize Remote Services' 'command' 'system synchronize' 'Brings this Agent and the Server to the same state.'
        }
        'Autostart' {
            Item 'Show Autostart' 'command' 'system autostart' 'Shows the present setting.'
            Item 'Enable Autostart' 'command' 'system autostart enable' 'The Agent starts with Windows.'
            Item 'Disable Autostart' 'command' 'system autostart disable' 'It does not start with Windows; now it keeps running.'
        }
        'Configuration' {
            Item 'Test Configuration' 'ask' 'test configuration' 'Checks a file and shows what it would change.' 'Configuration file'
            Item 'Diff Configuration' 'ask' 'system diff configuration' 'The same plan as Test; one of the two is enough.' 'Configuration file'
            Item 'Apply Configuration' 'ask' 'system apply configuration' 'Shows the plan, asks and applies it.' 'Configuration file'
            Item 'Export Configuration' 'ask' 'system export configuration' 'Writes the present configuration to a new file.' 'Configuration file'
        }
        'System' {
            Item 'Status' 'command' 'show status' 'Shows the state and the connection.'
            Item 'Connection Information' 'command' 'system info' 'Shows the address of the Server and the connection.'
            Item 'Diagnostics' 'command' 'system diagnostics' 'Checks the configuration and the services of this host.'
            Item 'Proxy' 'command' 'show proxy' 'Shows the proxy that this Agent uses to reach the Server.'
            Item 'Set proxy' 'ask' 'set proxy' 'Uses an HTTP proxy to reach the Server; the connection restarts.' 'Proxy URL such as http://proxy.example:8080'
            Item 'Remove proxy' 'command' 'unset proxy' 'Reaches the Server without a proxy; the connection restarts.'
            Item 'AI execution on this host' 'submenu' 'AI execution on this host' 'What the Server approved here, and the stop of this host.'
            Item 'Support Bundle' 'command' 'system support-bundle' 'Collects diagnostic information for support.'
            Item 'Version Information' 'command' 'system version' 'Shows the installed versions.'
            Item 'Updates' 'submenu' 'Updates' 'Updates Data Relay Link or the Relay Engine (FRP).'
            Item 'Uninstall Data Relay Link' 'command' 'system uninstall' 'Removes Data Relay Link from this host.'
        }
        'AI execution on this host' {
            Item 'Show the state' 'command' 'system execution status' 'What the Server approved, and whether this host blocks AI commands.'
            Item 'Stop AI commands on this host' 'command' 'system execution withdraw' 'For an emergency; the Server cannot lift this stop.'
            Item 'Lift the stop of this host' 'command' 'system execution configure' 'Ends only a stop that was set here. Accounts are approved on the Server.'
        }
        'Updates' {
            Item 'Update Data Relay Link' 'command' 'system update product' 'Installs a verified update.'
            Item 'Update Relay Engine (FRP)' 'command' 'system update engine' 'Installs a verified Relay Engine.'
        }
    }
}

function Invoke-FrpInteractiveMenu {
    param([string]$Entry, [string]$Menu = '')
    $root = -not $Menu
    if ($root) { $Menu = 'Data Relay Link - Agent Host'; $script:FrpMenuInputEnded = $false }
    $items = @(Get-FrpInteractiveMenuItems -Menu $Menu)
    while ($true) {
        Write-Host ''
        Write-Host $Menu
        for ($i = 0; $i -lt $items.Count; $i++) { Write-Host ('  {0}. {1}' -f ($i + 1), $items[$i].Label) }
        Write-Host $(if ($root) { '  0. Back / Exit' } else { '  0. Back' })
        Write-Host '  ?. Help'
        $choice = Read-FrpInteractiveLine -Prompt 'Select: ' -NoCompletion
        if ($null -eq $choice) { $script:FrpMenuInputEnded = $true; return }
        $choice = $choice.Trim()
        if ($choice -eq '0' -or ($root -and $choice -ieq 'exit')) { return }
        if ($choice -eq '?') {
            foreach ($item in $items) { Write-Host ('  {0}  {1}' -f $item.Label.PadRight(32), $item.Help) }
            continue
        }
        $number = 0
        if ($choice -notmatch '^[0-9]{1,3}$' -or -not [int]::TryParse($choice, [ref]$number) -or $number -lt 1 -or $number -gt $items.Count) {
            Write-Host ('ERROR: Invalid selection. Enter a number from 1 to {0}, 0 to {1}, or ? for help.' -f $items.Count, $(if ($root) { 'leave the menu' } else { 'go back' }))
            continue
        }
        $item = $items[$number - 1]
        switch ($item.Kind) {
            'submenu' { Invoke-FrpInteractiveMenu -Entry $Entry -Menu $item.Target }
            'wizard' { Invoke-FrpInteractiveRemoteWizard -Entry $Entry }
            'command' { Invoke-FrpInteractiveCommand -Entry $Entry -Tokens $item.Target.Split(' ') }
            'ask' {
                $value = Read-FrpInteractiveLine -Prompt ('{0} (0 or empty cancels): ' -f $item.Prompt) -NoCompletion
                if ($null -eq $value) { $script:FrpMenuInputEnded = $true }
                elseif (-not $value.Trim() -or $value.Trim() -eq '0') { Write-Host 'Cancelled. No changes were applied.' }
                else { Invoke-FrpInteractiveCommand -Entry $Entry -Tokens ($item.Target.Split(' ') + $value.Trim()) }
            }
        }
        if ($script:FrpMenuInputEnded) { return }
    }
}

function Invoke-FrpInteractive {
    param([string]$Entry)
    Write-Host ("Data Relay Link: {0}" -f (Get-FrpProjectVersion))
    Write-Host 'Role: DRLink Agent Host'
    Write-Host ''
    Write-Host "Type '?' for commands, 'menu' for guided menu, or 'exit' to leave."
    Write-Host 'Press Tab to complete commands and Remote Service names.'
    while ($true) {
        $line = Read-FrpInteractiveLine
        if ($null -eq $line) { return }
        if (-not $line.Trim()) { continue }
        try { $tokens = @(Split-FrpInteractiveLine $line) } catch { Write-Host $_.Exception.Message; continue }
        if ($tokens.Count -eq 1 -and $tokens[0] -ieq 'exit') { return }
        if ($tokens.Count -eq 1 -and $tokens[0] -ieq 'menu') { Invoke-FrpInteractiveMenu -Entry $Entry; continue }
        if ($tokens.Count -in @(2,3) -and $tokens[0] -ieq 'set' -and $tokens[1] -ieq 'remote-service' -and ($tokens.Count -eq 2 -or $tokens[2] -ne '?')) {
            $name = if ($tokens.Count -eq 3) {$tokens[2]} else {''}
            Invoke-FrpInteractiveRemoteWizard -Entry $Entry -Name $name
            continue
        }
        Invoke-FrpInteractiveCommand -Entry $Entry -Tokens $tokens
    }
}
