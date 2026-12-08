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
    $cim = "SandspireCanaryCim-$RunId"
    if (Get-ScheduledTask -TaskName $cim -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $cim -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $cim -Confirm:$false -ErrorAction SilentlyContinue
    }
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath "$state/scheduler-child-folder") {
        $revoke = @{ folder = @{ hresult = '00000000' }; batch = $null }
        $failed = $false
        try {
            $scheduler = New-Object -ComObject 'Schedule.Service'
            $scheduler.Connect()
            $root = $scheduler.GetFolder('\')
            foreach ($folder in $root.GetFolders(0)) {
                if ($folder.Name -cne $editorTask) { continue }
                if (Get-ScheduledTask -TaskName Child -TaskPath "\$editorTask\" -ErrorAction SilentlyContinue) {
                    $folder.DeleteTask('Child', 0)
                }
                $root.DeleteFolder($editorTask, 0)
                break
            }
        } catch {
            $revoke.folder.hresult = $_.Exception.GetBaseException().HResult.ToString('X8')
            $failed = $true
        }

        $journal = "$state/scheduler-child-sid.txt"
        if (Test-Path -LiteralPath $journal) {
            try {
                Add-Type -Path "$state/SchedulerBatchRight.cs"
                $sid = [IO.File]::ReadAllText($journal)
                $status = [SchedulerBatchRight]::Set($sid, $false)
                $revoke.batch = @{ win32 = $status }
                if ($status -eq 0) {
                    Remove-Item -LiteralPath $journal
                } else {
                    $failed = $true
                }
            } catch {
                if (!$revoke.batch) { $revoke.batch = @{} }
                $revoke.batch.hresult = $_.Exception.GetBaseException().HResult.ToString('X8')
                $failed = $true
            }
        }
        $revoke | ConvertTo-Json -Compress | Set-Content -LiteralPath "$Destination/scheduler-revoke.json" -Encoding utf8
        if ($failed) {
            # Keep the diagnostic fields and withhold successful collection coverage.
            $coveragePath = "$Destination/coverage.json"
            if (Test-Path -LiteralPath $coveragePath) {
                $coverage = Get-Content -LiteralPath $coveragePath -Raw | ConvertFrom-Json
                $coverage.through_collection = $false
                $coverage | ConvertTo-Json -Depth 8 -Compress | Set-Content -LiteralPath $coveragePath -Encoding utf8
            }
            if ($env:GITHUB_OUTPUT) { Add-Content -LiteralPath $env:GITHUB_OUTPUT 'scheduler_revoke_failed=true' }
            throw 'Scheduler fixture cleanup failed'
        }
    }
}
