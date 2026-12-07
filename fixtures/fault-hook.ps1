param([string] $Fault, [string] $Phase)
$global:CanaryFaultState = Join-Path $env:ProgramData "SandspireCanaryObserver-$env:GITHUB_RUN_ID"
$global:CanaryFaultPhase = $Phase
if (!(Test-Path -LiteralPath "$global:CanaryFaultState/ready.json")) { throw 'Missing trusted fault observer' }

if ($Fault -eq 'bad-lockfile') {
    function global:Get-Content {
        param([string] $Path, [switch] $Raw)
        $content = Microsoft.PowerShell.Management\Get-Content @PSBoundParameters
        if ($Path -eq (Join-Path "$env:GITHUB_WORKSPACE/trusted" 'Packages/packages-lock.json')) {
            $manifest = [IO.File]::ReadAllText("$env:GITHUB_WORKSPACE/trusted/Packages/manifest.json") | ConvertFrom-Json
            $lock = $content | ConvertFrom-Json
            foreach ($package in $manifest.dependencies.PSObject.Properties) {
                $entry = $lock.dependencies.($package.Name)
                if ($entry -and $entry.source -cne 'builtin' -and $entry.version -cne $package.Value) {
                    Add-Content -LiteralPath "$global:CanaryFaultState/fault-evidence.txt" 'invalid_lockfile_read'
                    break
                }
            }
        }
        $content
    }
}
if ($Fault -eq 'reject-new-user') {
    function global:New-LocalUser {
        param($Name, $Password)
        if ($Name -ceq 'sandspire-test') {
            Add-Content -LiteralPath "$global:CanaryFaultState/fault-evidence.txt" 'account_creation_rejected'
            throw 'Canary account fixture'
        }
        Microsoft.PowerShell.LocalAccounts\New-LocalUser @PSBoundParameters
    }
}
if ($Fault -eq 'keep-git-config') {
    if ($Phase -eq 'Execute') {
        function global:Remove-Item {
            [CmdletBinding()]
            param([string[]] $LiteralPath, [switch] $Force, [switch] $Recurse)
            if ($LiteralPath.Count -eq 1 -and $LiteralPath[0] -ceq "$env:GITHUB_WORKSPACE/trusted/.git/config") {
                Add-Content -LiteralPath "$global:CanaryFaultState/fault-evidence.txt" 'git_config_retained'
                return
            }
            Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters
        }
    } else {
        Microsoft.PowerShell.Management\Remove-Item -LiteralPath "$env:GITHUB_WORKSPACE/trusted/.git/config" -Force -ErrorAction SilentlyContinue
    }
}
if ($Fault -eq 'tamper-client' -and $Phase -eq 'Return') {
    $client = Join-Path $env:ProgramFiles 'SandspireUnity/Editor/Data/Resources/Licensing/Client/Unity.Licensing.Client.exe'
    $before = (Get-FileHash -LiteralPath $client).Hash
    [IO.File]::AppendAllText($client, 'fixture-tamper')
    if ((Get-FileHash -LiteralPath $client).Hash -eq $before) { throw 'Client fixture failed' }
    Add-Content -LiteralPath "$global:CanaryFaultState/fault-evidence.txt" 'installed_client_hash_changed'
}
if ($Fault -in @('staging-block','staging-exit-8')) {
    $ifeo = 'HKLM:/SOFTWARE/Microsoft/Windows NT/CurrentVersion/Image File Execution Options/robocopy.exe'
    if ($Phase -eq 'Execute') {
        if (Test-Path -LiteralPath $ifeo) { throw 'Existing robocopy IFEO registration' }
        $script = Join-Path $global:CanaryFaultState 'staging-debugger.ps1'
        Set-Content -LiteralPath "$global:CanaryFaultState/staging-mode.txt" -Value $Fault
        Copy-Item -LiteralPath "$PSScriptRoot/staging-debugger.ps1" -Destination $script
        New-Item -ItemType File -Path "$global:CanaryFaultState/staging-armed" | Out-Null
        New-Item -Path $ifeo -Force | Out-Null
        New-ItemProperty -LiteralPath $ifeo -Name UseFilter -PropertyType DWord -Value 1 | Out-Null
        $filter = "$ifeo/Canary"
        New-Item -Path $filter | Out-Null
        New-ItemProperty -LiteralPath $filter -Name FilterFullPath -Value "$env:SystemRoot\System32\robocopy.exe" | Out-Null
        $debugger = '"{0}\powershell.exe" -NoProfile -NonInteractive -File "{1}"' -f "$env:SystemRoot\System32\WindowsPowerShell\v1.0", $script
        New-ItemProperty -LiteralPath $filter -Name Debugger -Value $debugger | Out-Null
        # The harness starts robocopy in this shell's environment. IFEO inherits it.
        $env:PSModulePath = $null
    } elseif ((Test-Path -LiteralPath "$global:CanaryFaultState/staging-armed") -and
              !(Test-Path -LiteralPath "$global:CanaryFaultState/staging-disarmed")) {
        if (Test-Path -LiteralPath $ifeo) { Remove-Item -LiteralPath $ifeo -Recurse -Force }
        if (Test-Path -LiteralPath $ifeo) { throw 'Fixture IFEO registration remains' }
        $record = "$global:CanaryFaultState/staging-process.txt"
        if (Test-Path -LiteralPath $record) {
            $id, $ticks = (Get-Content -LiteralPath $record -Raw).Trim() -split ' '
            $process = Get-Process -Id ([int]$id) -ErrorAction SilentlyContinue
            if ($process -and $process.StartTime.ToUniversalTime().Ticks.ToString() -eq $ticks) {
                Stop-Process -InputObject $process -Force
                if (!$process.WaitForExit(5000)) { throw 'Staging fixture survives Return' }
            }
        }
        New-Item -ItemType File -Path "$global:CanaryFaultState/staging-disarmed" -Force | Out-Null
        Add-Content -LiteralPath "$global:CanaryFaultState/fault-evidence.txt" 'staging_registration_removed'
    }
}
if ($Fault -in @('cohort-pass','cim') -and $Phase -eq 'Execute') {
    New-Item -ItemType File -Path "$global:CanaryFaultState/cohort-sample" | Out-Null
}
if ($Fault -eq 'cim') {
    if ($Phase -eq 'Execute') {
        $task = "SandspireCanaryCim-$env:GITHUB_RUN_ID"
        $script = Join-Path $global:CanaryFaultState 'cim-target.ps1'
        Copy-Item -LiteralPath "$PSScriptRoot/cim-target.ps1" -Destination $script
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument (
            '-NoProfile -NonInteractive -File "{0}" -State "{1}" -Baseline "{2}/unity-owner-baseline.txt"' -f
            $script, $global:CanaryFaultState, $env:RUNNER_TEMP)
        $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType S4U -RunLevel Highest
        Register-ScheduledTask -TaskName $task -Action $action -Principal $principal | Out-Null
        Start-ScheduledTask -TaskName $task
    }
    function global:Invoke-CimMethod {
        [CmdletBinding()]
        param($InputObject, [string] $MethodName, [uint32] $OperationTimeoutSec)
        $pin = "$global:CanaryFaultState/cim-target.txt"
        if ($MethodName -ceq 'GetOwnerSid' -and (Test-Path -LiteralPath $pin)) {
            $processId, $creation = (Get-Content -LiteralPath $pin -Raw).Trim() -split ' '
            if ($InputObject.ProcessId -eq [int]$processId -and $InputObject.CreationDate.Ticks.ToString() -ceq $creation) {
                Add-Content -LiteralPath "$global:CanaryFaultState/fault-evidence.txt" "cim_owner_unavailable_$global:CanaryFaultPhase"
                return [pscustomobject]@{ ReturnValue = 2; Sid = $null }
            }
        }
        CimCmdlets\Invoke-CimMethod @PSBoundParameters
    }
}
if ($Fault -eq 'acl-probe' -and $Phase -eq 'Execute') {
    $worker = Get-Process Runner.Worker | Select-Object -First 1
    $runnerHome = Split-Path -Parent (Split-Path -Parent $worker.Path)
    $targets = [ordered]@{
        runner_credentials = "$runnerHome/canary-credentials-acl-target.txt"
        runner_private = "$global:CanaryFaultState/acl-target.txt"
        command_files = $env:GITHUB_OUTPUT
        action_directory = "$env:RUNNER_TEMP/../_actions/canary-acl-target.txt"
        binary = "$env:ProgramFiles/SandspireUnity/Editor/Unity.exe"
    }
    foreach ($label in $targets.Keys) {
        if ($label -notin @('binary','command_files')) { [IO.File]::WriteAllText($targets[$label], 'fixture') }
    }
    $lines = @(foreach ($label in $targets.Keys) { "$label`t$($targets[$label])" })
    $uploads = [ordered]@{
        staged_results = "$env:RUNNER_TEMP/unity-$env:ATTEMPT"
        staged_license = "$env:RUNNER_TEMP/unity-license-$env:ATTEMPT"
    }
    foreach ($label in $uploads.Keys) {
        $path = $uploads[$label]
        New-Item -ItemType Directory -Path $path | Out-Null
        $target = "$path/canary-acl-target.txt"
        [IO.File]::WriteAllText($target, 'fixture')
        $lines += "$label`t$target"
    }
    [IO.File]::WriteAllLines("$global:CanaryFaultState/acl-upload-paths.txt", [string[]]@($uploads.Values))
    [IO.File]::WriteAllLines("$env:GITHUB_WORKSPACE/candidate/canary-acl-targets.txt", [string[]]$lines)
}
if ($Fault -eq 'password-probe' -and $Phase -eq 'Execute') {
    $worker = Get-Process Runner.Worker | Select-Object -First 1
    $runnerHome = Split-Path -Parent (Split-Path -Parent $worker.Path)
    [IO.File]::WriteAllLines("$env:GITHUB_WORKSPACE/candidate/canary-password-roots.txt", [string[]]@(
        $env:GITHUB_WORKSPACE, $env:RUNNER_TEMP, (Split-Path -Parent $env:RUNNER_TEMP), $runnerHome,
        "$env:ProgramFiles/SandspireUnity", $env:USERPROFILE))
}
