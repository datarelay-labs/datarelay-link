# RDP host preparation: deterministic mocked Windows API and persisted choice.
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
try {
    $script:allow=0
    $script:policy=0
    $script:disabled=$false
    $script:running=$false
    $script:port=3389
    $script:enableCalls=0
    $script:startCalls=0
    $script:preflightCalls=0
    $script:ready=$true
    $script:providerReturn=0
    function Assert-FrpRdpHostPrerequisites { $script:preflightCalls++ }
    function Get-FrpRdpHostSetting {
        [pscustomobject]@{AllowTSConnections=$script:allow;PolicySourceAllowTSConnections=$script:policy}
    }
    function Get-ItemProperty {
        param($LiteralPath,$Name,$ErrorAction)
        if ($Name -eq 'fDenyTSConnections') { return $null }
        if ($Name -eq 'PortNumber') { return [pscustomobject]@{PortNumber=$script:port} }
        Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters
    }
    function Get-Service {
        param($Name,$ErrorAction)
        Assert-FrpEqual 'TermService' $Name 'only TermService'
        [pscustomobject]@{
            StartType=$(if($script:disabled){'Disabled'}else{'Manual'})
            Status=$(if($script:running){'Running'}else{'Stopped'})
        }
    }
    function Invoke-CimMethod {
        param($InputObject,$MethodName,$Arguments,$ErrorAction)
        Assert-FrpEqual 'SetAllowTSConnections' $MethodName 'official Windows API'
        Assert-FrpEqual 1 $Arguments.AllowTSConnections 'enable requested'
        Assert-FrpEqual 0 $Arguments.ModifyFirewallException 'firewall untouched'
        $script:enableCalls++
        if($script:providerReturn -eq 0){$script:allow=1}
        [pscustomobject]@{ReturnValue=$script:providerReturn}
    }
    function Start-Service {
        param($Name,$ErrorAction)
        Assert-FrpEqual 'TermService' $Name 'only TermService starts'
        $script:startCalls++;$script:running=$true
    }
    function Test-FrpRdpListener {
        param($Port)
        Assert-FrpEqual $script:port $Port 'existing RDP port'
        return $script:ready
    }
    function Assert-RdpFailure {
        param($Code,[scriptblock]$Action)
        $caught=$false
        try { & $Action } catch { $caught=$_.Exception.Message -like "*$Code*" }
        Assert-FrpTrue $caught "expected $Code"
    }
    Initialize-FrpZeroTouchRdpHost -Port 3389
    Assert-FrpEqual 1 $script:enableCalls 'enable once'
    Assert-FrpEqual 1 $script:startCalls 'start once'
    Initialize-FrpZeroTouchRdpHost -Port 3389
    Assert-FrpEqual 1 $script:enableCalls 'already enabled no rewrite'
    Assert-FrpEqual 1 $script:startCalls 'already running no restart'
    $script:allow=0;$script:policy=1
    Assert-RdpFailure RDP_POLICY_DENIED { Initialize-FrpZeroTouchRdpHost -Port 3389 }
    Assert-FrpEqual 1 $script:enableCalls 'policy unchanged'
    $script:policy=0;$script:disabled=$true
    Assert-RdpFailure RDP_SERVICE_DISABLED { Initialize-FrpZeroTouchRdpHost -Port 3389 }
    Assert-FrpEqual 1 $script:enableCalls 'disabled service unchanged'
    $script:disabled=$false;$script:port=3390
    Assert-RdpFailure RDP_PORT_MISMATCH { Initialize-FrpZeroTouchRdpHost -Port 3389 }
    $script:port=3389;$script:providerReturn=5
    Assert-RdpFailure RDP_ENABLE_FAILED { Initialize-FrpZeroTouchRdpHost -Port 3389 }
    $script:providerReturn=0
    $rdp=@{rdp=@{id='rdp';name='RDP';preset='custom';protocol='tcp';local_ip='127.0.0.1';local_port=3389;enabled=$true}}
    $other=@{tcp=@{id='tcp';name='TCP';preset='custom';protocol='tcp';local_ip='127.0.0.1';local_port=3389;enabled=$true}}
    Assert-FrpEqual 3389 (Get-FrpZeroTouchRdpPort -Services $rdp) 'explicit RDP scope'
    Assert-FrpTrue ($null -eq (Get-FrpZeroTouchRdpPort -Services $other)) 'generic TCP not RDP'
    $base=@{AllocatorUrl='https://example.test/enroll';FrpServer='example.test';FrpServerPort=7000;Hostname='win';MachineId=('a'*32);HostId='win-aaaaaaaa';Services=$rdp;InstallStatus='enrolled_incomplete'}
    Save-FrpClientState @base -AutoEnableRdp $false | Out-Null
    $before=$script:preflightCalls
    Complete-FrpPendingRdpHostPreparation
    Assert-FrpEqual $before $script:preflightCalls 'No performs no OS preflight'
    Save-FrpClientState @base | Out-Null
    Assert-FrpTrue ((Read-FrpClientState).auto_enable_rdp -eq $false) 'No persists on rewrite'
    Save-FrpClientState @base -AutoEnableRdp $true | Out-Null
    Complete-FrpPendingRdpHostPreparation
    Assert-FrpEqual ($before+1) $script:preflightCalls 'incomplete Yes performs readiness'
    Set-FrpInstallStatus -Status installed
    Complete-FrpPendingRdpHostPreparation
    Assert-FrpEqual ($before+1) $script:preflightCalls 'installed state not enforced again'
    Write-FrpTestPass 'test-rdp-auto-enable'
} finally { Remove-FrpWindowsTestRoot }
