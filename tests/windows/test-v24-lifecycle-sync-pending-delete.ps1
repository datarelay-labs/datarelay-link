. (Join-Path $PSScriptRoot '_import.ps1')
# F-15: an acknowledged-healthy runtime status must not hide an outstanding local delete
# intent. Invoke-FrpV24LifecycleSync has to run the explicit synchronization whenever a
# pending Server release exists, and must not churn when nothing is outstanding.
try {
    $script:statusResult = $true
    $script:syncCalls = 0
    function Update-FrpV24RuntimeStatus { return $script:statusResult }
    function Invoke-FrpV24Synchronize { $script:syncCalls++; return 0 }

    # A. healthy status + queued delete: synchronization runs and the pending delete is its job.
    Add-FrpV24PendingDelete -Name 'gone'
    $rc = Invoke-FrpV24LifecycleSync
    Assert-FrpEqual 0 $rc 'sync result is propagated'
    Assert-FrpEqual 1 $script:syncCalls 'healthy status must not skip an outstanding pending delete'
    Remove-FrpV24PendingDelete -Name 'gone'

    # B. healthy status and nothing outstanding: the stable fast path is kept (no churn).
    $script:syncCalls = 0
    $rc = Invoke-FrpV24LifecycleSync
    Assert-FrpEqual 0 $rc 'stable heartbeat succeeds'
    Assert-FrpEqual 0 $script:syncCalls 'stable heartbeat does not synchronize'

    # C. status not acknowledged: synchronization still runs.
    $script:statusResult = $false
    $rc = Invoke-FrpV24LifecycleSync
    Assert-FrpEqual 1 $script:syncCalls 'unacknowledged status falls back to synchronization'

    Write-FrpTestPass 'v24-lifecycle-sync-pending-delete'
} finally { Remove-FrpWindowsTestRoot }
