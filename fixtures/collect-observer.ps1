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
    $cim = "SandspireCanaryCim-$RunId"
    if (Get-ScheduledTask -TaskName $cim -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $cim -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $cim -Confirm:$false -ErrorAction SilentlyContinue
    }
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath "$state/scheduler-child") {
        $editorTask = "SandspireCanaryEditor-$RunId"
        $registered = $null
        $query = @{ status = 'absent' }
        try {
            # Enumerate so a missing name is an empty match, while a failed query throws.
            $registered = Get-ScheduledTask -ErrorAction Stop |
                Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq $editorTask }
            if ($registered) { $query.status = 'found' }
        } catch {
            $query = @{ status = 'error'; message = $_.Exception.Message }
        }
        $coveragePath = "$Destination/coverage.json"
        $coverage = if (Test-Path -LiteralPath $coveragePath) {
            Get-Content -LiteralPath $coveragePath -Raw | ConvertFrom-Json -AsHashtable
        } else {
            @{ through_collection = $false; post_collection = 'NOT OBSERVED' }
        }
        $coverage['task_query'] = $query
        $coverage | ConvertTo-Json -Depth 8 -Compress | Set-Content -LiteralPath $coveragePath -Encoding utf8
        if ($registered) {
            if ($env:GITHUB_OUTPUT) {
                Add-Content -LiteralPath $env:GITHUB_OUTPUT 'scheduler_task_found=true'
            }
            Unregister-ScheduledTask -InputObject $registered -Confirm:$false
        }
    }
}
