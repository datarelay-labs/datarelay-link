# entry-request.ps1 - what the Server answers when an Agent registers its key
# with a one-time command, for tests that replace Invoke-FrpHttpsJson.

function Get-FrpTestEntryRequestResponse {
    param([Parameter(Mandatory = $true)][string]$Body)
    $claim = ConvertFrom-FrpJson -Json $Body
    if ([string]$claim.locator -cnotmatch '^[A-Za-z0-9_-]{8}$' -or -not $claim.signature) { throw 'unsigned entry request' }
    $der = [Convert]::FromBase64String(([string]$claim.public_key -replace '-----[^-]+-----', '' -replace '\s', ''))
    return (Get-FrpCanonicalJson -Object ([ordered]@{
                status = 'approved'; challenge = ('c' * 64); fingerprint = (Get-FrpSha256Hex -Bytes $der)
            }))
}
