# The Windows Agent parser must accept and reject exactly what the Python
# ConfigurationBundle parser does for the same text (F-10/F-11): duplicate keys,
# a missing/foreign root, an invalid sourceRevision, and field order.
. (Join-Path $PSScriptRoot '_import.ps1')
function Get-FrpV24Catalog { return [pscustomobject]@{ serviceObjects=@([pscustomobject]@{name='ssh';type='tcp';port=22}); managedHosts=@();networkObjects=@() } }
function Read-FrpClientState { return [pscustomobject]@{machine_id='aabbcc';hostname='test-agent'} }
function Get-FrpV24RemoteRecord { param([string]$Name) return $null }
function ConvertTo-FrpV24RemoteMap { return @{} }

$failures = New-Object System.Collections.Generic.List[string]
function Join-Lines { param([string[]]$Lines) return ($Lines -join "`n") }
$item = '{"name":"a","destination":"this-host","service":"ssh"}'
$cases = @(
    # --- JSON ---
    @{n='json-valid';f='json';valid=$true;t="{`"configurationBundle`":{`"context`":`"agent`",`"remoteServices`":[$item]}}"},
    @{n='json-duplicate-enabled';f='json';valid=$false;t='{"configurationBundle":{"context":"agent","remoteServices":[{"name":"a","destination":"this-host","service":"ssh","enabled":false,"enabled":true}]}}'},
    @{n='json-duplicate-context';f='json';valid=$false;t='{"configurationBundle":{"context":"agent","context":"agent","remoteServices":[]}}'},
    @{n='json-duplicate-root';f='json';valid=$false;t='{"configurationBundle":{"context":"agent"},"configurationBundle":{"context":"agent"}}'},
    @{n='json-extra-root-field';f='json';valid=$false;t='{"configurationBundle":{"context":"agent","remoteServices":[]},"extra":1}'},
    @{n='json-missing-root';f='json';valid=$false;t='{"context":"agent","remoteServices":[]}'},
    @{n='json-key-text-inside-string';f='json';valid=$true;t='{"configurationBundle":{"context":"agent","remoteServices":[{"name":"x\",\"enabled\":1,\"enabled\"","destination":"this-host","service":"ssh"}]}}'},
    @{n='json-revision-int';f='json';valid=$true;rev=7;t='{"configurationBundle":{"context":"agent","sourceRevision":7,"remoteServices":[]}}'},
    @{n='json-revision-quoted-int';f='json';valid=$true;rev=7;t='{"configurationBundle":{"context":"agent","sourceRevision":"7","remoteServices":[]}}'},
    @{n='json-revision-null';f='json';valid=$true;t='{"configurationBundle":{"context":"agent","sourceRevision":null,"remoteServices":[]}}'},
    @{n='json-revision-text';f='json';valid=$false;t='{"configurationBundle":{"context":"agent","sourceRevision":"abc","remoteServices":[]}}'},
    @{n='json-revision-negative';f='json';valid=$false;t='{"configurationBundle":{"context":"agent","sourceRevision":-1,"remoteServices":[]}}'},
    @{n='json-revision-float';f='json';valid=$false;t='{"configurationBundle":{"context":"agent","sourceRevision":1.5,"remoteServices":[]}}'},
    @{n='json-revision-bool';f='json';valid=$false;t='{"configurationBundle":{"context":"agent","sourceRevision":true,"remoteServices":[]}}'},
    # --- YAML ---
    @{n='yaml-valid';f='yaml';valid=$true;t=(Join-Lines @('configurationBundle:','  context: agent','  remoteServices:','    - name: a','      destination: this-host','      service: ssh','      enabled: true'))},
    @{n='yaml-duplicate-enabled';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  remoteServices:','    - name: a','      destination: this-host','      service: ssh','      enabled: false','      enabled: true'))},
    @{n='yaml-duplicate-context';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  context: agent','  remoteServices: []'))},
    @{n='yaml-duplicate-remote-services';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  remoteServices: []','  remoteServices: []'))},
    @{n='yaml-missing-root';f='yaml';valid=$false;t=(Join-Lines @('  context: agent','  remoteServices: []'))},
    @{n='yaml-indented-root';f='yaml';valid=$false;t=(Join-Lines @('  configurationBundle:','  context: agent','  remoteServices: []'))},
    @{n='yaml-duplicate-root';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','configurationBundle:','  remoteServices: []'))},
    @{n='yaml-revision-int';f='yaml';valid=$true;rev=12;t=(Join-Lines @('configurationBundle:','  context: agent','  sourceRevision: 12','  remoteServices: []'))},
    @{n='yaml-revision-quoted';f='yaml';valid=$true;rev=12;t=(Join-Lines @('configurationBundle:','  context: agent','  sourceRevision: ''12''','  remoteServices: []'))},
    @{n='yaml-revision-duplicate';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  sourceRevision: 1','  sourceRevision: 2','  remoteServices: []'))},
    @{n='yaml-revision-text';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  sourceRevision: abc','  remoteServices: []'))},
    @{n='yaml-revision-negative';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  sourceRevision: -1','  remoteServices: []'))},
    @{n='yaml-revision-float';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  sourceRevision: 1.5','  remoteServices: []'))},
    @{n='yaml-revision-bool';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  sourceRevision: true','  remoteServices: []'))},
    @{n='yaml-reordered-item-fields';f='yaml';valid=$true;t=(Join-Lines @('configurationBundle:','  context: agent','  remoteServices:','    - destination: this-host','      name: a','      service: ssh'))},
    @{n='yaml-reordered-name-last';f='yaml';valid=$true;t=(Join-Lines @('configurationBundle:','  context: agent','  remoteServices:','    - service: ssh','      destination: this-host','      name: a'))},
    @{n='yaml-item-without-name';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  remoteServices:','    - destination: this-host','      service: ssh'))},
    @{n='yaml-duplicate-item-name-field';f='yaml';valid=$false;t=(Join-Lines @('configurationBundle:','  context: agent','  remoteServices:','    - name: a','      name: b','      destination: this-host','      service: ssh'))}
)
try {
    foreach ($case in $cases) {
        $file = Join-Path $env:FRP_WINDOWS_ROOT ('strict.' + $case.f)
        Set-Content -LiteralPath $file -Value $case.t
        $valid = $true; $detail = ''
        try {
            $bundle = Read-FrpV24AgentBundle -Path $file
            Get-FrpV24BundlePlan -Bundle $bundle | Out-Null
            if ($case.ContainsKey('rev') -and [string]$bundle.sourceRevision -ne [string]$case.rev) { throw ('sourceRevision not carried: ' + [string]$bundle.sourceRevision) }
        } catch { $valid = $false; $detail = $_.Exception.Message }
        if ($valid -ne $case.valid) { $failures.Add(($case.n + ' expected valid=' + $case.valid + ' got ' + $valid + ' ' + $detail)) }
    }
    if ($failures.Count) { throw ($failures -join "`n") }
    Write-FrpTestPass 'v24-bundle-strict-parity'
} finally { Remove-FrpWindowsTestRoot }
