$env:PSModulePath = $null
$ErrorActionPreference = 'Stop'
$original, $source, $destination = $args
$expected = @('/E','/XJ','/XD','.git','/R:0','/W:0','/NFL','/NDL','/NJH','/NJS','/NP')
if (!$destination -or
    [IO.Path]::GetFullPath($original) -ine "$env:SystemRoot\System32\robocopy.exe" -or
    [IO.Path]::GetFullPath($source) -ine [IO.Path]::GetFullPath("$env:GITHUB_WORKSPACE/candidate") -or
    [IO.Path]::GetFullPath($destination) -ine [IO.Path]::GetFullPath("${env:SystemDrive}\sandspire-unity-$env:GITHUB_RUN_ID/test/project") -or
    (($args[3..($args.Count - 1)]) -join ' ') -cne ($expected -join ' ')) { exit 9 }
$state = $PSScriptRoot
if ($state -ine "$env:ProgramData\SandspireCanaryObserver-$env:GITHUB_RUN_ID") { exit 9 }
$process = [Diagnostics.Process]::GetCurrentProcess()
[IO.File]::WriteAllText("$state/staging-process.txt", "$PID $($process.StartTime.ToUniversalTime().Ticks)")
[IO.File]::AppendAllText("$state/fault-evidence.txt", "staging_intercepted" + [Environment]::NewLine)
if ([IO.File]::ReadAllText("$state/staging-mode.txt").Trim() -ceq 'staging-block') {
    $signal = [Threading.ManualResetEvent]::new($false)
    try { $null = $signal.WaitOne([TimeSpan]::FromMinutes(30)) } finally { $signal.Dispose() }
}
exit 8
