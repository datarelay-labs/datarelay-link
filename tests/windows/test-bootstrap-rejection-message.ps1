# Regression: a rejected Zero-Touch registration (for example a consumed one-time
# ticket replayed from a different machine) must tell the operator why, with the
# same classes and guidance as the Linux/macOS client, instead of the generic
# "invalid registration response".
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot '_import.ps1')

try {
    $invalid = [pscustomobject]@{ error = 'bootstrap ticket is invalid'; error_class = 'BOOTSTRAP_TICKET_INVALID' }
    $msg = Get-FrpEntryRejectionMessage -Response $invalid
    Assert-FrpTrue ($msg -match 'registration rejected \(BOOTSTRAP_TICKET_INVALID\)') 'ticket class is named'
    Assert-FrpTrue ($msg -match 'unset managed-host') 'previous Managed Host removal is explained'
    Assert-FrpTrue ($msg -match 'one-time command') 'asks for a new one-time command'

    $limit = [pscustomobject]@{ error = 'bootstrap unavailable'; error_class = 'BOOTSTRAP_RATE_LIMIT' }
    $msg = Get-FrpEntryRejectionMessage -Response $limit
    Assert-FrpTrue ($msg -match 'BOOTSTRAP_RATE_LIMIT') 'rate-limit class is named'
    Assert-FrpTrue ($msg -notmatch 'unset managed-host') 'rate limit does not suggest removing the host'

    # Unknown or missing classes collapse to the generic redeem failure and never echo server text.
    $odd = [pscustomobject]@{ error = 'secret-ish detail'; error_class = 'SOMETHING_ELSE' }
    $msg = Get-FrpEntryRejectionMessage -Response $odd
    Assert-FrpTrue ($msg -match 'BOOTSTRAP_REDEEM_FAILED') 'unknown class is generic'
    Assert-FrpTrue ($msg -notmatch 'secret-ish') 'server text is not echoed'
    $bare = [pscustomobject]@{ error = 'x' }
    $msg = Get-FrpEntryRejectionMessage -Response $bare
    Assert-FrpTrue ($msg -match 'BOOTSTRAP_REDEEM_FAILED') 'missing class is generic'

    # A successful response has no rejection message.
    $ok = [pscustomobject]@{ status = 'approved'; fingerprint = 'x'; challenge = ('a' * 64) }
    Assert-FrpTrue ($null -eq (Get-FrpEntryRejectionMessage -Response $ok)) 'no message for an approved response'
    Write-FrpTestPass 'test-bootstrap-rejection-message'
} finally {
    Remove-FrpWindowsTestRoot
}
