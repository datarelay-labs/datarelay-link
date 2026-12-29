# test-target-health.ps1 - a published target that stopped listening is not HEALTHY
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
Assert-FrpTrue (Test-FrpV24Target -TargetHost '127.0.0.1' -TargetPort $port) 'a local listener is found'
Assert-FrpTrue (Test-FrpV24Target -TargetHost 'localhost' -TargetPort $port) 'localhost is this host'
Assert-FrpTrue (-not $listener.Pending()) 'the lookup makes no connection'
$listener.Stop()
Assert-FrpTrue (-not (Test-FrpV24Target -TargetHost '127.0.0.1' -TargetPort $port)) 'a listener that went away is noticed'

# A target on another host: 192.0.2.1 answers nobody (RFC 5737).
$script:FrpTargetAnswered['192.0.2.1|9'] = [DateTime]::UtcNow.AddSeconds(-20)
Assert-FrpTrue (Test-FrpV24Target -TargetHost '192.0.2.1' -TargetPort 9) 'a recent answer counts'
$script:FrpTargetAnswered['192.0.2.1|9'] = [DateTime]::UtcNow.AddSeconds(-301)
Assert-FrpTrue (-not (Test-FrpV24Target -TargetHost '192.0.2.1' -TargetPort 9)) 'an old answer is checked again'
Assert-FrpTrue (-not $script:FrpTargetAnswered.ContainsKey('192.0.2.1|9')) 'and then forgotten'
Write-FrpTestPass 'test-target-health'
