# Schema and existing-resource patch semantics must agree for JSON and YAML.
. (Join-Path $PSScriptRoot '_import.ps1')
function Get-FrpV24Catalog { return [pscustomobject]@{ serviceObjects=@([pscustomobject]@{name='ssh';type='tcp';port=22}); managedHosts=@();networkObjects=@() } }
function Read-FrpClientState { return [pscustomobject]@{machine_id='aabbcc';hostname='test-agent'} }
function Get-FrpV24RemoteRecord {
    param([string]$Name)
    if ($Name -eq 'keep') { return [pscustomobject]@{id='keep';destination='this-host';service_object='ssh';enabled=$false;v24_remote_service=$true;public_hostname='old.example.com'} }
    return $null
}
function ConvertTo-FrpV24RemoteMap { return @{keep=(Get-FrpV24RemoteRecord 'keep')} }
$failures = New-Object System.Collections.Generic.List[string]
try {
    $cases = @(
        @{name='absent-plus-fields';valid=$false;item=@{name='keep';state='absent';enabled=$false}},
        @{name='invalid-enabled';valid=$false;item=@{name='keep';destination='this-host';service='ssh';enabled='sometimes'}},
        @{name='unknown-item-field';valid=$false;item=@{name='keep';destination='this-host';service='ssh';typo='x'}},
        @{name='existing-omitted-fields';valid=$true;item=@{name='keep'}},
        @{name='explicit-port';valid=$true;item=@{name='keep';publication='port'}},
        @{name='port-web-conflict';valid=$false;item=@{name='keep';publication='port';application='http'}},
        @{name='existing-enabled-patch';valid=$true;item=@{name='keep';enabled=$true}},
        @{name='hostname-change';valid=$true;op='UPDATE';hostname='new.example.com';item=@{name='keep';publicHostname='NEW.Example.com.'}},
        @{name='hostname-equivalent';valid=$true;op='NO_CHANGE';hostname='old.example.com';item=@{name='keep';publicHostname='OLD.Example.com.'}},
        @{name='hostname-clear';valid=$true;op='UPDATE';hostname='';item=@{name='keep';publicHostname=$null}},
        @{name='hostname-unicode-intent';valid=$true;op='UPDATE';hostname='faß.example';item=@{name='keep';publicHostname='faß.example'}},
        @{name='hostname-bool';valid=$false;item=@{name='keep';publicHostname=$true}},
        @{name='hostname-ip';valid=$false;item=@{name='keep';publicHostname='192.0.2.1'}},
        @{name='hostname-wildcard';valid=$false;item=@{name='keep';publicHostname='*.example.com'}},
        @{name='hostname-reserved';valid=$false;item=@{name='keep';publicHostname='foo.localhost'}},
        @{name='new-missing-fields';valid=$false;item=@{name='new'}}
    )
    foreach ($format in @('json','yaml')) {
        foreach ($case in $cases) {
            $body = @{context='agent';remoteServices=@($case.item)}
            if ($format -eq 'json') { $text = @{configurationBundle=$body} | ConvertTo-Json -Depth 8 }
            else {
                $lines = @('configurationBundle:','  context: agent','  remoteServices:',('    - name: ' + $case.item.name))
                foreach ($key in @($case.item.Keys | Where-Object { $_ -ne 'name' })) {
                    $value = $case.item[$key]
                    if ($value -is [bool]) { $value = $value.ToString().ToLowerInvariant() }
                    if ($null -eq $value) { $value = 'null' }
                    $lines += ('      ' + $key + ': ' + $value)
                }
                $text = $lines -join "`n"
            }
            $file = Join-Path $env:FRP_WINDOWS_ROOT ('schema.' + $format)
            Set-Content -Encoding UTF8 -LiteralPath $file -Value $text
            $valid = $true; $detail = ''
            try {
                $bundle = Read-FrpV24AgentBundle -Path $file
                $plan = Get-FrpV24BundlePlan -Bundle $bundle
                if ($case.ContainsKey('op')) {
                    if ($plan.Count -ne 1 -or $plan[0].op -ne $case.op -or [string]$plan[0].item.publicHostname -cne $case.hostname) { throw 'hostname intent or plan mismatch' }
                }
                if ($case.name -eq 'existing-omitted-fields') {
                    if ($plan.Count -ne 1 -or $plan[0].op -ne 'NO_CHANGE' -or $plan[0].item.enabled -ne $false) { throw 'omitted fields must preserve existing disabled state' }
                }
            } catch { $valid = $false; $detail = $_.Exception.Message }
            if ($valid -ne $case.valid) { $failures.Add(($format + '/' + $case.name + ': ' + $detail)) }
        }
    }
    foreach ($body in @(@{context='agent'}, @{context='agent';networkObjects=@()})) {
        $file = Join-Path $env:FRP_WINDOWS_ROOT 'section.json'
        @{configurationBundle=$body} | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 -LiteralPath $file
        $valid = $true
        try { Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $file) | Out-Null } catch { $valid = $false }
        if ($valid -ne (-not $body.ContainsKey('networkObjects'))) { $failures.Add('section validation: ' + ($body.Keys -join ',')) }
    }
    $text = Export-FrpV24AgentBundleText
    Assert-FrpTrue ($text -match "publicHostname: 'old.example.com'") 'export retains hostname'
    Assert-FrpTrue ($text -match 'publication: port') 'export pins Port mode for future Web defaults'
    $file=Join-Path $env:FRP_WINDOWS_ROOT 'port-snapshot.yaml'
    Set-Content -Encoding UTF8 -LiteralPath $file -Value $text
    $roundtrip=Get-FrpV24BundlePlan -Bundle (Read-FrpV24AgentBundle -Path $file)
    Assert-FrpEqual 'NO_CHANGE' $roundtrip[0].op 'explicit Port export roundtrip'
    Assert-FrpEqual 'port' $roundtrip[0].item.publication 'review preserves explicit Port intent'
    $record = ConvertTo-FrpServiceRecord -Item @{id='keep';local_port=22;public_hostname=''}
    Assert-FrpTrue (Test-FrpObjectHasProperty -Object $record -Name 'public_hostname') 'state normalization retains explicit clear'
    Assert-FrpEqual '' $record.public_hostname 'empty hostname survives normalization'
    if ($failures.Count) { throw ($failures -join "`n") }
    Write-FrpTestPass 'v24-bundle-schema-parity'
} finally { Remove-FrpWindowsTestRoot }
