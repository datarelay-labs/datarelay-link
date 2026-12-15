# Read-only baseline/receipt for the explicit RDP readiness scenario.
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:ProgramData 'drlink'
$legacy = Join-Path $env:ProgramData 'frp-auto-deploy'
$setting = @(Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TerminalServiceSetting)
if ($setting.Count -ne 1) { throw 'RDP host provider unavailable' }
$svc = Get-CimInstance Win32_Service -Filter "Name='TermService'"
$rdp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$policy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name fDenyTSConnections -ErrorAction SilentlyContinue
$statePath = Join-Path $base 'state\client-state.json'
$state = if (Test-Path -LiteralPath $statePath -PathType Leaf) { Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json } else { $null }
$service = if ($state) { $state.services.rdp } else { $null }
$identity = if ($state) {
    [ordered]@{machine_id=[string]$state.machine_id;host_id=[string]$state.host_id;install_status=[string]$state.install_status;auto_enable_rdp=$state.auto_enable_rdp;local_port=$service.local_port;local_ip=$service.local_ip;remote_port=$service.remote_port;enabled=$service.enabled}
} else { $null }
$listener = @()
if ($svc.ProcessId -gt 0) {
    $listener = @(Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $svc.ProcessId -and $_.LocalAddress -in @('0.0.0.0','127.0.0.1','::') })
}
[ordered]@{
    admin=(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    installed=(Test-Path -LiteralPath $base)
    legacy=(Test-Path -LiteralPath $legacy)
    allow=[int]$setting[0].AllowTSConnections
    term_service=[string]$svc.State
    owned_listener=($listener.Count -gt 0)
    identity=$identity
    security=[ordered]@{
        nla=$rdp.UserAuthentication
        security_layer=$rdp.SecurityLayer
        port=$rdp.PortNumber
        policy_source=$setting[0].PolicySourceAllowTSConnections
        policy_deny=$policy.fDenyTSConnections
        start_mode=$svc.StartMode
        firewall=@(Get-NetFirewallRule -Name 'RemoteDesktop*' -ErrorAction Stop | Sort-Object Name | Select-Object Name,Enabled,Action,Profile,Direction,PolicyStoreSourceType)
    }
} | ConvertTo-Json -Depth 7 -Compress
