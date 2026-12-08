param([Parameter(Mandatory)] [ValidatePattern('^\d+$')] [string] $RunId,
      [Parameter(Mandatory)] [string] $Destination)
$ErrorActionPreference = 'Stop'
$task = "SandspireCanaryObserver-$RunId"
$state = Join-Path $env:ProgramData $task
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
try {
    if (!(Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) {
        '{"through_collection":false,"post_collection":"NOT OBSERVED"}' |
            Set-Content -LiteralPath "$Destination/coverage.json"
        return
    }
    if ((Test-Path -LiteralPath "$state/staging-armed") -and
        !(Test-Path -LiteralPath "$state/staging-disarmed")) {
        $mode = (Get-Content -LiteralPath "$state/staging-mode.txt" -Raw).Trim()
        if ($mode -cnotin @('staging-block','staging-exit-8')) { throw 'Invalid staging fixture mode' }
        & "$PSScriptRoot/fault-hook.ps1" -Fault $mode -Phase Return
    }
    New-Item -ItemType File -Path "$state/collect" | Out-Null
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath "$state/coverage.json")) {
        if ($wait.Elapsed.TotalSeconds -ge 30) { throw 'Observer collection timeout' }
        Start-Sleep -Milliseconds 100
    }
    foreach ($name in @('ready.json', 'post-install.json', 'coverage.json', 'client-calls.txt',
                        'fault-evidence.txt', 'return-process.json', 'editor-child.json', 'probe.json', 'opaque-processes.json', 'cim-injected.json')) {
        if (Test-Path -LiteralPath "$state/$name") {
            Copy-Item -LiteralPath "$state/$name" -Destination $Destination
        }
    }
} finally {
    # Leave the child running through Execute teardown. Remove its task only after Return.
    $editorTask = "SandspireCanaryEditor-$RunId"
    if (Get-ScheduledTask -TaskName $editorTask -TaskPath '\' -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $editorTask -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
    }
    $cim = "SandspireCanaryCim-$RunId"
    if (Get-ScheduledTask -TaskName $cim -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $cim -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $cim -Confirm:$false -ErrorAction SilentlyContinue
    }
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
}
