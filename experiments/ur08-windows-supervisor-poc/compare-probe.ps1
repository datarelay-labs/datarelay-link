# Fixture-only, same-host launch-probe comparison; not a service benchmark.
param([Parameter(Mandatory=$true)][string]$Executable)
$ErrorActionPreference='Stop'
$exe=(Resolve-Path -LiteralPath $Executable).Path
if ([IO.Path]::GetFileName($exe) -ne 'ur08-windows-supervisor-poc.exe') {
    throw 'Only the PoC fixture executable is supported'
}
$root=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source=Get-Content -LiteralPath (Join-Path $root 'windows/lib/FrpProcess.ps1') -Raw
$match=[regex]::Match($source,'(?ms)^function Invoke-FrpEngineVersionProbe \{.*?\n\}')
if (-not $match.Success) { throw 'Product baseline probe not found' }
Invoke-Expression $match.Value
function Measure-ProductProbe {
    for ($i=0;$i -lt 3;$i++) {
        if ((Invoke-FrpEngineVersionProbe -Path $exe) -ne 0) { throw 'warm-up failed' }
    }
    $values=@(for ($i=0;$i -lt 30;$i++) {
        $watch=[Diagnostics.Stopwatch]::StartNew()
        if ((Invoke-FrpEngineVersionProbe -Path $exe) -ne 0) { throw 'baseline probe failed' }
        $watch.Stop()
        $watch.Elapsed.TotalMilliseconds
    })
    $values=@($values | Sort-Object)
    [ordered]@{mode='powershell-product-probe';samples=30;p50_ms=$values[14];p95_ms=$values[28]} | ConvertTo-Json -Compress
}
# Both orders mitigate warm-up/order bias. These are launch-probe numbers,
# not WMI, SYSTEM, traffic, or service-memory metrics.
Measure-ProductProbe
& $exe --probe-benchmark
if ($LASTEXITCODE -ne 0) { throw 'Rust benchmark failed' }
& $exe --probe-benchmark
if ($LASTEXITCODE -ne 0) { throw 'Rust benchmark failed' }
Measure-ProductProbe
Write-Host 'UR08_PROBE_COMPARISON=PASS (fixture only)'
