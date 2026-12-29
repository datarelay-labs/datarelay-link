. (Join-Path $PSScriptRoot '_import.ps1')
# F-12: a ConfigurationBundle operation that fails after it already changed local state must be
# compensated too, not only the operations that finished. Real Invoke-FrpV24AgentBundleApply,
# fixture mutators that change an in-memory map and then throw.
try {
    $script:map = [ordered]@{}
    $script:failOn = ''
    function Read-FrpV24AgentBundle { param($Path) return [pscustomobject]@{} }
    function Get-FrpV24BundlePlan {
        param($Bundle)
        if ($script:map.Contains('partial')) {
            return @([pscustomobject]@{op='UPDATE'; name='partial'; before=$script:map['partial']
                item=[pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true; publicHostname=''}})
        }
        return @(
            [pscustomobject]@{op='CREATE'; name='partial'; before=$null
                item=[pscustomobject]@{destination='this-host'; service='ssh'; enabled=$true}}
        )
    }
    function Write-FrpV24BundlePlan { param($Changes) }
    function Confirm-FrpV24Destructive { param($Prompt) return $true }
    function Update-FrpV24Runtime { }
    function Get-FrpV24RemoteRecord { param($Name) foreach ($k in @($script:map.Keys)) { if ([string]$k -ieq $Name) { return $script:map[$k] } } return $null }
    function Invoke-FrpV24SetRemoteService {
        param([string]$Name, [string]$Destination, [string]$Service, $Enabled = $null, [switch]$SkipRuntime, [switch]$Quiet,
            [AllowEmptyString()][string]$PublicHostname)
        # The mutation lands before the failure, exactly like a Server/engine step that throws late.
        $script:map[$Name.ToLowerInvariant()] = [pscustomobject]@{id=$Name; destination=$Destination; service_object=$Service; enabled=[bool]$Enabled}
        if ($PSBoundParameters.ContainsKey('PublicHostname')) {
            $script:map[$Name.ToLowerInvariant()] | Add-Member -NotePropertyName public_hostname -NotePropertyValue $PublicHostname
        }
        if ($script:failOn -eq $Name) { $script:failOn=''; throw 'ERROR: simulated failure after local mutation' }
        return 0
    }
    function Invoke-FrpV24UnsetRemoteService {
        param([string]$Name, [switch]$NoConfirm, [switch]$SkipRuntime, [switch]$Quiet)
        foreach ($k in @($script:map.Keys)) { if ([string]$k -ieq $Name) { $script:map.Remove($k) } }
        return 0
    }

    $script:failOn = 'partial'
    $result = & { Invoke-FrpV24AgentBundleApply -Path 'unused.json' } 6>&1
    $text = (@($result) | ForEach-Object { [string]$_ }) -join "`n"
    Assert-FrpEqual 0 $script:map.Count 'the failing operation is compensated; nothing remains after the rollback'
    Assert-FrpTrue ($text -match 'Previous configuration was restored') 'rollback is reported only after the state is really restored'

    $script:map['partial']=[pscustomobject]@{id='partial';destination='this-host';service_object='ssh';enabled=$true;public_hostname='old.example.com'}
    $script:failOn='partial'
    $result = & { Invoke-FrpV24AgentBundleApply -Path 'unused.json' } 6>&1
    $text = (@($result) | ForEach-Object { [string]$_ }) -join "`n"
    Assert-FrpEqual 'old.example.com' $script:map['partial'].public_hostname 'rollback restores prior hostname after explicit clear failed'
    Assert-FrpTrue ($text -match 'Previous configuration was restored') 'hostname compensation verified'
    Write-FrpTestPass 'v24-bundle-partial-rollback'
} finally { Remove-FrpWindowsTestRoot }
