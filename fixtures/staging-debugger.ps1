$ErrorActionPreference = 'Stop'
$state = $PSScriptRoot
try {
    $env:PSModulePath = $null
    $flags = @('/E','/XJ','/XD','.git','/R:0','/W:0','/NFL','/NDL','/NJH','/NJS','/NP')
    if ($args.Count -ne (3 + $flags.Count)) { exit 9 }
    $original = $args[0]
    $source = $args[1]
    $destination = $args[2]
    for ($i = 0; $i -lt $flags.Count; $i++) {
        if ($args[3 + $i] -cne $flags[$i]) { exit 9 }
    }
    if ([IO.Path]::GetFullPath($original) -ine "$env:SystemRoot\System32\robocopy.exe" -or
        [IO.Path]::GetFullPath($source) -ine [IO.Path]::GetFullPath("$env:GITHUB_WORKSPACE/candidate") -or
        [IO.Path]::GetFullPath($destination) -ine [IO.Path]::GetFullPath("${env:SystemDrive}\sandspire-unity-$env:GITHUB_RUN_ID/test/project") -or
        $state -ine "$env:ProgramData\SandspireCanaryObserver-$env:GITHUB_RUN_ID") { exit 9 }

    $mode = [IO.File]::ReadAllText("$state/staging-mode.txt").Trim()
    if ($mode -cne 'staging-exit-8' -and $mode -cne 'staging-block') { throw 'Invalid staging fault mode' }
    $process = [Diagnostics.Process]::GetCurrentProcess()
    try {
        [IO.File]::WriteAllText("$state/staging-process.txt", "$PID $($process.StartTime.ToUniversalTime().Ticks)")
    } finally {
        $process.Dispose()
    }
    if ($mode -ceq 'staging-block') {
        $signal = [Threading.ManualResetEvent]::new($false)
        try {
            [IO.File]::AppendAllText("$state/fault-evidence.txt", "staging_intercepted" + [Environment]::NewLine)
            $null = $signal.WaitOne([TimeSpan]::FromMinutes(30))
        } finally {
            $signal.Dispose()
        }
    } else {
        [IO.File]::AppendAllText("$state/fault-evidence.txt", "staging_intercepted" + [Environment]::NewLine)
    }
    exit 8
} catch {
    $record = "staging_debugger_error $($_.Exception.GetType().Name)"
    try {
        [IO.File]::AppendAllText("$state/fault-evidence.txt", $record + [Environment]::NewLine)
    } finally {
        # The runner can still diagnose an error if the evidence file is unwritable.
        try { [Console]::Error.WriteLine($record) } finally { exit 10 }
    }
}
