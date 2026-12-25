. (Join-Path $PSScriptRoot '_import.ps1')
$original = [Console]::In
try {
    $json = '{"configurationBundle":{"context":"agent","remoteServices":[]}}'
    foreach ($inputText in @($json, ($json + "`n:end`nignored input after sentinel"))) {
        [Console]::SetIn((New-Object IO.StringReader($inputText)))
        $bundle = Read-FrpV24AgentBundle -Path '-'
        Assert-FrpEqual 'agent' $bundle.context 'stdin JSON context'
        Assert-FrpEqual 0 @($bundle.remoteServices).Count 'stdin empty service list'
    }

    # A real pipe holds UTF-8, whatever the code page of the system is.
    $reader = Join-Path (Get-FrpWindowsRoot) 'read-stdin.ps1'
    [IO.File]::WriteAllText($reader, @'
param([string]$Paths)
. $Paths
Set-FrpStandardInputUtf8
$line = [Console]::In.ReadLine()
Write-Output ('CHARS=' + (@($line.ToCharArray() | ForEach-Object { [int]$_ }) -join ','))
'@)
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = (Get-Process -Id $PID).Path
    $start.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -Paths "{1}"' -f $reader, (Join-Path $script:WindowsLib 'FrpPaths.ps1')
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.EnvironmentVariables['LC_ALL'] = 'en_US.ISO-8859-1' # another code page where there is no console
    $child = [Diagnostics.Process]::Start($start)
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((-join [char[]](0xD3EC, 0xD138)) + "`n")
    $child.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $child.StandardInput.Close()
    $answer = $child.StandardOutput.ReadToEnd()
    $child.WaitForExit()
    Assert-FrpTrue ($answer -match 'CHARS=54252,53560\b') ('piped Hangul: ' + $answer)
    $entry = [IO.File]::ReadAllText((Join-Path $script:RepoRoot 'windows/tools/FrpClient.ps1'))
    Assert-FrpTrue ($entry.Contains("if (`$script:V24File -eq '-') { Set-FrpStandardInputUtf8 }")) 'the command line reads a piped Bundle this way'
    Write-FrpTestPass 'bundle-stdin-reader'
} finally { [Console]::SetIn($original); Remove-FrpWindowsTestRoot }
