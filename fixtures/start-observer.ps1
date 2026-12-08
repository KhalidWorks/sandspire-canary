param([string] $ControlDirectory, [switch] $PasswordDecoy, [switch] $SummaryControl, [switch] $SchedulerChild)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_REPOSITORY -cne 'KhalidWorks/sandspire-canary' -or
    $env:GITHUB_REPOSITORY_ID -cne '1487573966' -or $env:GITHUB_RUN_ID -cnotmatch '^\d+$' -or
    $env:CANARY_PASSWORD -cnotmatch '^FAKE-CANARY-MARKER-PASSWORD-[a-f0-9]{32}$') {
    throw 'Wrong observer repository or fake credential format'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$task = "SandspireCanaryObserver-$env:GITHUB_RUN_ID"
$state = Join-Path $env:ProgramData $task
New-Item -ItemType Directory -Path $state | Out-Null
& "$env:SystemRoot\System32\icacls.exe" $state /inheritance:r /grant:r "*$($identity.User.Value):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
if ($LASTEXITCODE) { throw 'Observer state ACL failed' }
Copy-Item -LiteralPath @("$PSScriptRoot/observer.ps1", "$PSScriptRoot/CommandFiles.cs") -Destination $state
[IO.File]::WriteAllText("$state/password.txt", $env:CANARY_PASSWORD)
[IO.File]::WriteAllText("$state/client-calls.txt", '')
if ($PasswordDecoy) { [IO.File]::WriteAllText("$state/enable-password-decoy", '') }
if ($SummaryControl) { [IO.File]::WriteAllText("$state/enable-summary-control", '') }
$retention = Join-Path $env:RUNNER_TEMP "canary-retained-$env:GITHUB_RUN_ID"
New-Item -ItemType Directory -Path $retention | Out-Null
& "$env:SystemRoot/System32/icacls.exe" $retention /inheritance:r /grant:r "*$($identity.User.Value):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
if ($LASTEXITCODE) { throw 'Observer retention ACL failed' }
$watch = Join-Path $env:RUNNER_TEMP '_runner_file_commands'
if ($ControlDirectory) { $watch = $ControlDirectory }
New-Item -ItemType Directory -Path $watch -Force | Out-Null
$taskArguments = '-NoProfile -NonInteractive -File "{0}/observer.ps1" -State "{0}" -Watch "{1}" -RunnerSid "{2}" -Retention "{3}"' -f $state, $watch, $identity.User.Value, $retention
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $taskArguments
$principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType S4U -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 36)
try {
    if ($SchedulerChild) {
        # The harness must create a fresh local SID after observer startup.
        if (Get-LocalUser | Where-Object Name -CEQ 'sandspire-test') {
            throw 'Scheduler fixture account already exists'
        }
        Copy-Item -LiteralPath "$PSScriptRoot/SchedulerBatchRight.cs" -Destination $state
        [IO.File]::WriteAllText("$state/scheduler-child-folder", '')
    }
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings | Out-Null
    Start-ScheduledTask -TaskName $task
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath "$state/ready.json")) {
        if ($wait.Elapsed.TotalSeconds -ge 30) { throw 'Observer S4U ready timeout' }
        Start-Sleep -Milliseconds 100
    }
    if ((Get-ScheduledTask -TaskName $task).State -ne 'Running') { throw 'Observer exited before install' }
} catch {
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath "$state/password.txt" -Force -ErrorAction SilentlyContinue
    throw
}
