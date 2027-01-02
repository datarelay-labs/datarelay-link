# run-all.ps1 — Windows client test suite
# Invoke child tests with the current host engine so a "PowerShell 5.1" CI job
# actually runs powershell.exe, while PS7 / Linux CI continue to use pwsh.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$failed = 0
$passed = 0

$tests = @(
    'test-crypto.ps1',
    'test-native-ai-executor.ps1',
    'test-ai-lanes.ps1',
    'test-execution-policy.ps1',
    'test-native-ai-jobs.ps1',
    'test-legacy-upgrade-root.ps1',
    'test-token-decrypt.ps1',
    'test-canonical-sign.ps1',
    'test-config.ps1',
    'test-customer-proxy.ps1',
    'test-host-id.ps1',
    'test-security.ps1',
    'test-tls-hostname-negative.ps1',
    'test-persistence.ps1',
    'test-state-schema-compatibility.ps1',
    'test-process-control.ps1',
    'test-services-independent.ps1',
    'test-runtime-restart-preflight.ps1',
    'test-restrictive-runtime-transition.ps1',
    'test-zero-touch-command.ps1',
    'test-frpclient-entrypoint.ps1',
    'test-interactive-cli.ps1',
    'test-rdp-service.ps1',
    'test-zero-service.ps1',
    'test-ticket-scope.ps1',
    'test-backup-acl.ps1',
    'test-client-id-recovery.ps1',
    'test-client-id-reinstall.ps1',
    'test-uninstall-defers-running-launcher.ps1',
    'test-bootstrap-rejection-message.ps1',
    'test-zero-touch-lock.ps1',
    'test-path-shim.ps1',
    'test-runtime-log.ps1',
    'test-install-start-failure.ps1',
    'test-partial-resume.ps1',
    'test-resume-server-confirm.ps1',
    'test-directory-owner.ps1',
    'test-pending-enroll-recovery.ps1',
    'test-update-rollback.ps1',
    'test-update-rollback-absent-engine.ps1',
    'test-engine-staging.ps1',
    'test-pid-ownership.ps1',
    'test-acl-fail-closed.ps1',
    'test-install-code-acl.ps1',
    'test-multi-service.ps1',
    'test-ca-pinning.ps1',
    'test-uninstall.ps1',
    'test-cross-language.ps1',
    'test-installed-cli-persistence.ps1',
    'test-project-version.ps1',
    'test-source-provenance.ps1',
    'test-qualified-product-update.ps1',
    'test-support-source-provenance.ps1',
    'test-bundle-stdin-reader.ps1',
    'test-v24-binding-uniqueness.ps1',
    'test-v24-managed-remote-service-requests.ps1',
    'test-v24-lifecycle-sync-pending-delete.ps1',
    'test-v24-bundle-partial-rollback.ps1',
    'test-v24-bundle-strict-parity.ps1',
    'test-v24-managed-lifecycle-wire.ps1',
    'test-v24-bundle-yaml-indentation.ps1',
    'test-v24-bundle-schema-parity.ps1',
    'test-lifecycle-status-intent.ps1',
    'test-doctor-readiness.ps1',
    'test-service-cli.ps1',
    'test-canonical-cli.ps1',
    'test-public-operator-guidance.ps1',
    'test-v24-cli-convergence.ps1',
    'test-legacy-service-authority.ps1',
    'test-publication-version-intent.ps1',
    'test-pending-delete-schema.ps1',
    'test-v24-runtime-verification.ps1',
    'test-v24-pending-web.ps1',
    'test-v24-mixed-port-receipt.ps1',
    'test-public-hostname.ps1',
    'test-autostart.ps1',
    'test-autostart-cli.ps1',
    'test-resume-healthy-tasks.ps1',
    'test-agent-supervision.ps1',
    'test-agent-robustness.ps1',
    'test-web-connection.ps1',
    'test-client-lock.ps1',
    'test-dpapi-localmachine.ps1',
    'test-target-health.ps1'
)

if ($env:OS -eq 'Windows_NT') { $tests += @('test-cli-stdin-transport.ps1', 'test-cli-bundle-stdin.ps1') }

# A test that is listed twice counts twice, and one that is not listed never runs.
$twice = @($tests | Group-Object | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
if ($twice.Count) { throw ('listed more than once: ' + ($twice -join ', ')) }
$onlyWindows = @('test-cli-stdin-transport.ps1', 'test-cli-bundle-stdin.ps1')
$unlisted = @(Get-ChildItem -LiteralPath $root -Filter 'test-*.ps1' | ForEach-Object { $_.Name } | Where-Object { $tests -notcontains $_ -and $onlyWindows -notcontains $_ })
if ($unlisted.Count) { throw ('not listed: ' + ($unlisted -join ', ')) }

function Get-FrpTestHostExe {
    try {
        $p = (Get-Process -Id $PID -ErrorAction Stop).Path
        if ($p -and (Test-Path -LiteralPath $p)) { return $p }
    } catch { }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        return 'powershell.exe'
    }
    return 'pwsh'
}

$hostExe = Get-FrpTestHostExe
Write-Host ("=== Data Relay Link Windows client tests (host={0} PS={1}) ===" -f $hostExe, $PSVersionTable.PSVersion)
foreach ($t in $tests) {
    $path = Join-Path $root $t
    Write-Host ""
    Write-Host "--- $t ---"
    try {
        & $hostExe -NoProfile -File $path
        if ($LASTEXITCODE -ne 0) {
            Write-Host "FAIL $t (exit $LASTEXITCODE)"
            $failed++
        } else {
            $passed++
        }
    } catch {
        Write-Host "FAIL $t : $($_.Exception.Message)"
        $failed++
    }
}

Write-Host ''
Write-Host ("Summary: passed={0} failed={1}" -f $passed, $failed)
if ($failed -gt 0) { exit 1 }
exit 0
