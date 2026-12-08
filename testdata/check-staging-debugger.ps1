param([string]$Debugger = (Join-Path $PSScriptRoot '../fixtures/staging-debugger.ps1'))

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ("sandspire-staging-check-" + [guid]::NewGuid().ToString('N'))
$shell = (Get-Process -Id $PID).Path
$names = @('SystemDrive', 'GITHUB_WORKSPACE', 'GITHUB_RUN_ID', 'ProgramData', 'TEMP', 'TMP',
           'PSModuleAnalysisCachePath')
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }

function Invoke-DebuggerCheck($Expected, [switch]$WrongDestination) {
    $destination = $project
    if ($WrongDestination) { $destination = Join-Path $root 'different project' }
    # Model IFEO's command line: executable, the two staging paths, then the exact harness flags.
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" "{1}" "{2}" "{3}" /E /XJ /XD .git /R:0 /W:0 /NFL /NDL /NJH /NJS /NP' -f
        $script, "$env:SystemRoot/System32/robocopy.exe", "$env:GITHUB_WORKSPACE/candidate", $destination
    $child = Start-Process -FilePath $shell -ArgumentList $arguments -WorkingDirectory $root -PassThru `
        -RedirectStandardOutput "$root/stdout.txt" -RedirectStandardError "$root/stderr.txt"
    try {
        # Keep the process handle open so Windows PowerShell 5.1 can retrieve ExitCode.
        $null = $child.Handle
        if ('block' -ceq $Expected) {
            $timer = [Diagnostics.Stopwatch]::StartNew()
            do {
                $record = ''
                try {
                    $record = [IO.File]::ReadAllText($evidence).Trim()
                } catch [IO.IOException] {
                    # The file may be absent or still open for writing.
                }
                if ($record -ceq 'staging_intercepted') { break }
                if ($child.WaitForExit(50) -or $timer.Elapsed.TotalSeconds -gt 15) { throw 'Debugger failed to intercept and block' }
            } while ($true)
            if ($child.WaitForExit(250)) { throw 'Debugger exited instead of blocking' }
            $record = [IO.File]::ReadAllText("$state/staging-process.txt")
            if ($record -ne "$($child.Id) $($child.StartTime.ToUniversalTime().Ticks)") { throw 'Invalid debugger process record' }
        } else {
            if (!$child.WaitForExit(15000)) { throw 'Debugger did not exit' }
            if ($child.ExitCode -ne $Expected) { throw "Expected exit $Expected, got $($child.ExitCode)" }
        }
    } finally {
        if (!$child.HasExited) { $child.Kill() }
        $child.WaitForExit()
        $child.Dispose()
    }
}

$null = New-Item -ItemType Directory -Path $root
try {
    # Resolve any short names in TEMP before constructing the debugger's expected path.
    $root = (Get-Item -LiteralPath $root).FullName
    $env:TEMP = $root
    $env:TMP = $root
    $env:PSModuleAnalysisCachePath = Join-Path $root 'module-cache'
    $env:SystemDrive = $root
    $env:GITHUB_WORKSPACE = Join-Path $root 'fake workspace'
    $env:GITHUB_RUN_ID = '12345'
    $env:ProgramData = $root
    $project = Join-Path $root 'sandspire-unity-12345/test/project'
    $state = Join-Path $root 'SandspireCanaryObserver-12345'
    $null = New-Item -ItemType Directory -Path $state
    $script = Join-Path $state 'staging-debugger.ps1'
    Copy-Item -LiteralPath $Debugger -Destination $script
    $mode = Join-Path $state 'staging-mode.txt'
    $evidence = Join-Path $state 'fault-evidence.txt'

    [IO.File]::WriteAllText($mode, 'staging-exit-8')
    Invoke-DebuggerCheck 9 -WrongDestination
    if ((Test-Path -LiteralPath $evidence) -or (Test-Path -LiteralPath "$state/staging-process.txt")) {
        throw 'Non-matching call recorded an interception'
    }
    Invoke-DebuggerCheck 8
    if ([IO.File]::ReadAllText($evidence).Trim() -cne 'staging_intercepted') { throw 'Exit 8 lacks interception evidence' }
    Remove-Item -LiteralPath $evidence

    [IO.File]::WriteAllText($mode, 'staging-block')
    Invoke-DebuggerCheck 'block'
    Remove-Item -LiteralPath $evidence

    Remove-Item -LiteralPath $mode
    Invoke-DebuggerCheck 10
    if ([IO.File]::ReadAllText($evidence) -cnotmatch '^staging_debugger_error ' -or
        [IO.File]::ReadAllText("$root/stderr.txt") -cnotmatch '^staging_debugger_error ') {
        throw 'Internal error lacks diagnostic evidence'
    }
    Write-Output 'Staging debugger checks passed (non-match, exit 8, block, internal error).'
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
    Remove-Item -LiteralPath $root -Recurse -Force
}
