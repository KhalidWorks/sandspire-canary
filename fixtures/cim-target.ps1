param([string] $State, [string] $Baseline)
$env:PSModulePath = $null
$ErrorActionPreference = 'Stop'
$timer = [Diagnostics.Stopwatch]::StartNew()
while ($timer.Elapsed.TotalMinutes -lt 24) {
    if (Test-Path -LiteralPath $Baseline) {
        try {
            $file = [IO.File]::Open($Baseline, 'Open', 'Read', 'None')
            $file.Dispose()
            break
        } catch [IO.IOException] {}
    }
    Start-Sleep -Milliseconds 50
}
if ($timer.Elapsed.TotalMinutes -ge 24) { throw 'CIM fixture did not see baseline close' }
$child = Start-Process -FilePath "$PSHOME/powershell.exe" -ArgumentList '-NoProfile -NonInteractive -Command "Start-Sleep -Seconds 1800"' -PassThru
try {
    $info = Get-CimInstance Win32_Process -Filter "ProcessId=$($child.Id)"
    [IO.File]::WriteAllText("$State/cim-target.tmp", "$($child.Id) $($info.CreationDate.Ticks)")
    [IO.File]::Move("$State/cim-target.tmp", "$State/cim-target.txt")
    while (!(Test-Path -LiteralPath "$State/collect") -and !$child.HasExited) {
        Start-Sleep -Milliseconds 100
    }
} finally {
    if (!$child.HasExited) { Stop-Process -InputObject $child -Force }
}
