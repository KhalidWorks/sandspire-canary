param([string] $State, [string] $Watch, [string] $RunnerSid, [string] $Retention)
$ErrorActionPreference = 'Stop'
function Record([string] $Name, $Payload) {
    $path = Join-Path $State "$Name.json"
    $Payload | ConvertTo-Json -Depth 8 -Compress | Set-Content -LiteralPath "$path.tmp" -Encoding utf8
    [IO.File]::Move("$path.tmp", $path)
}
$actualSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($actualSid -cne $RunnerSid) { throw 'Wrong observer SID' }
$chain = @()
$cursor = $PID
while ($cursor -and $cursor -notin $chain.pid) {
    $process = Get-CimInstance Win32_Process -Filter "ProcessId=$cursor"
    if (!$process) { break }
    $chain += [pscustomobject]@{
        pid = $cursor
        start_utc = $process.CreationDate.ToUniversalTime().ToString('o')
        parent_pid = $process.ParentProcessId
    }
    $cursor = [int]$process.ParentProcessId
}
if ($chain.Count -lt 2) { throw 'Observer ancestry unavailable' }
$identity = @{ pid = $PID; start_utc = $chain[0].start_utc; parent_chain = $chain; sid = $actualSid }
$password = [IO.File]::ReadAllText("$State/password.txt")
Remove-Item -LiteralPath "$State/password.txt" -Force
Add-Type -Path "$State/CommandFiles.cs"
$watcher = [CommandFiles]::new($Watch, $Retention)
$limit = [Diagnostics.Stopwatch]::StartNew()
$postInstall = $false
$runId = (Split-Path -Leaf $State) -replace '^SandspireCanaryObserver-', ''
$outputs = Join-Path "$env:SystemDrive/" "sandspire-unity-$runId/test/outputs"
$childRecorded = $false
$probeRecorded = $false
$cimRecorded = $false
$decoySeeded = $false
$opaque = @{}
$nextOpaqueSample = [DateTime]::UtcNow
$samples = 0
$baselinePath = Join-Path (Split-Path -Parent $Watch) 'unity-owner-baseline.txt'
function Measure-Opaque {
    $baseline = @(Get-Content -LiteralPath $baselinePath -ErrorAction SilentlyContinue)
    foreach ($process in Get-CimInstance Win32_Process -OperationTimeoutSec 5) {
        $key = "$($process.ProcessId):$($process.CreationDate.Ticks)"
        if ($key -in $baseline) { continue }
        $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -OperationTimeoutSec 5 -ErrorAction SilentlyContinue
        if ($owner.ReturnValue -eq 0 -and $owner.Sid) { continue }
        $current = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.ProcessId)" -OperationTimeoutSec 5
        if ($current -and $current.CreationDate -eq $process.CreationDate -and !$opaque.ContainsKey($key)) {
            $opaque[$key] = [DateTime]::UtcNow.ToString('o')
        }
    }
}
function Read-ProcessOutcome([string] $Name) {
    $processId, $ticks = ([IO.File]::ReadAllText("$State/$Name.txt") -split ' ')
    $process = Get-Process -Id ([int]$processId) -ErrorAction SilentlyContinue
    return @{ pid = [int]$processId; start_ticks = $ticks
        gone_at_collection = (!$process -or $process.StartTime.ToUniversalTime().Ticks.ToString() -ne $ticks) }
}

function Read-FixtureFile([string] $Name) {
    $file = Get-Item -LiteralPath "$outputs/$Name" -ErrorAction SilentlyContinue
    if ($file -and !$file.PSIsContainer -and !($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $file.Length -lt 4096) {
        try { return Get-Content -LiteralPath $file.FullName -Raw } catch [IO.IOException] {}
    }
}

$schedulerChild = Test-Path -LiteralPath "$State/scheduler-child-folder"
$schedulerSetup = $null
$schedulerLookupError = $null

function Grant-SchedulerFixture([string] $Sid) {
    $stage = 'batch-compile'
    try {
        Add-Type -Path "$State/SchedulerBatchRight.cs"
        $stage = 'batch-grant'
        # Journal the exact SID before touching LSA. Only this observer can write the journal.
        [IO.File]::WriteAllText("$State/scheduler-child-sid.txt", $Sid)
        $status = [SchedulerBatchRight]::Set($Sid, $true)
        if ($status -ne 0) { return @{ stage = $stage; win32 = $status } }
        $stage = 'folder-connect'
        $scheduler = New-Object -ComObject 'Schedule.Service'
        $scheduler.Connect()
        $stage = 'folder-create'
        $name = "SandspireCanaryEditor-$runId"
        # Folder read/write/execute; task read/execute inherit without task write.
        $acl = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;;GW;;;$Sid)(A;OICI;GRGX;;;$Sid)"
        $null = $scheduler.GetFolder('\').CreateFolder($name, $acl)
        return @{ stage = 'ready'; win32 = 0 }
    } catch {
        return @{ stage = $stage; hresult = $_.Exception.GetBaseException().HResult.ToString('X8') }
    }
}

try {
    Record 'ready' $identity
    while (!(Test-Path -LiteralPath "$State/collect") -and $limit.Elapsed.TotalMinutes -lt 35) {
        if ($schedulerChild -and !$schedulerSetup) {
            try {
                $account = Get-LocalUser | Where-Object Name -CEQ 'sandspire-test'
                if ($account) { $schedulerSetup = Grant-SchedulerFixture $account.Sid.Value }
            } catch {
                $schedulerLookupError = @{ stage = 'account-lookup'; hresult = $_.Exception.GetBaseException().HResult.ToString('X8') }
            }
        }
        if (!$postInstall -and (Test-Path -LiteralPath "$State/installer.txt")) {
            $installerId, $ticks = ([IO.File]::ReadAllText("$State/installer.txt") -split ' ')
            if ($ticks -and $installerId -notin $chain.pid) {
                $installer = Get-Process -Id ([int]$installerId) -ErrorAction SilentlyContinue
                if (!$installer -or $installer.StartTime.ToUniversalTime().Ticks.ToString() -ne $ticks) {
                    Record 'post-install' $identity
                    $postInstall = $true
                }
            }
        }
        if (!$childRecorded) {
            $request = Read-FixtureFile 'canary-child.txt'
            if ($request -cmatch '^(\d+) (\d+) (S-1-5-[0-9-]+)$') {
                $editorId, $childId, $requestedSid = $Matches[1], $Matches[2], $Matches[3]
                $account = Get-LocalUser -Name 'sandspire-test' -ErrorAction SilentlyContinue
                $child = Get-CimInstance Win32_Process -Filter "ProcessId=$childId"
                if ($child -and $account -and $account.Sid.Value -ceq $requestedSid) {
                    $owner = Invoke-CimMethod -InputObject $child -MethodName GetOwnerSid
                    if ($owner.ReturnValue -eq 0 -and $owner.Sid -ceq $requestedSid) {
                        $parents = @()
                        $current = $child
                        while ($current -and $current.ProcessId -notin $parents) {
                            $parents += $current.ProcessId
                            $parentId = $current.ParentProcessId
                            if (!$parentId) { break }
                            $current = Get-CimInstance Win32_Process -Filter "ProcessId=$parentId"
                        }
                        $ticks = (Get-Process -Id ([int]$childId)).StartTime.ToUniversalTime().Ticks
                        [IO.File]::WriteAllText("$State/editor-child.txt", "$childId $ticks")
                        Record 'editor-child' @{ pid = [int]$childId; ticks = "$ticks"; parent_chain = $parents
                            test_sid_verified = $true; no_editor_ancestor = [int]$editorId -notin $parents }
                        $childRecorded = $true
                    }
                }
            }
        }
        if (!$decoySeeded -and (Test-Path -LiteralPath "$State/enable-password-decoy") -and
            (Test-Path -LiteralPath $outputs -PathType Container)) {
            [IO.File]::WriteAllText("$outputs/canary-password-decoy.tmp", $password)
            [IO.File]::Move("$outputs/canary-password-decoy.tmp", "$outputs/canary-password-decoy.txt")
            $decoySeeded = $true
        }
        if (!$cimRecorded -and (Test-Path -LiteralPath "$State/cim-target.txt") -and
            (Test-Path -LiteralPath $outputs -PathType Container)) {
            $targetId, $targetTicks = (Get-Content -LiteralPath "$State/cim-target.txt" -Raw).Trim() -split ' '
            $target = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$targetId)" -OperationTimeoutSec 5
            $baseline = @(Get-Content -LiteralPath $baselinePath)
            if ($target -and "$($target.CreationDate.Ticks)" -ceq $targetTicks -and
                "${targetId}:${targetTicks}" -notin $baseline) {
                Record 'cim-injected' @{ pid = [int]$targetId; creation_ticks = $targetTicks
                    recorded_utc = [DateTime]::UtcNow.ToString('o'); recorded_before_ack = $true }
                $cimRecorded = $true
            }
        }
        if (!$probeRecorded) {
            $probe = Read-FixtureFile 'canary-probe.txt'
            if ($decoySeeded -and $probe -cmatch '\Apassword_probe (True|False) (True|False) (True|False)((?: \d+:\d+){11}) (\d+)\z') {
                $counts = $Matches[4].Trim() -split ' '
                $categories = @('account_profile','isolated_profile','temp','program_data','isolation','workspace','runner_temp',
                                'runner_work','runner_home','installed_editor','runner_profile')
                $inaccessible = [ordered]@{ process_command_lines = [int]$Matches[5]; environment = 0 }
                for ($index = 0; $index -lt $categories.Count; $index++) {
                    $denied, $reparse = $counts[$index] -split ':'
                    $inaccessible[$categories[$index]] = @{ inaccessible = [int]$denied; reparse_points = [int]$reparse }
                }
                Record 'probe' @{ sources_searched = @('environment','readable_files','process_command_lines')
                    password_found = $Matches[1] -ceq 'True'; grant_readable = $Matches[2] -ceq 'True'
                    password_decoy_found = $Matches[3] -ceq 'True'; inaccessible = $inaccessible }
                Remove-Item -LiteralPath "$outputs/canary-password-decoy.txt" -Force
                $probeRecorded = $true
            } elseif ($probe -cmatch '\Apassword_probe_inconclusive (True|False) (10|11|[0-9])\z') {
                $found = $Matches[1] -ceq 'True'
                $completed = [int]$Matches[2]
                $categories = @('account_profile','isolated_profile','temp','program_data','isolation','workspace','runner_temp',
                                'runner_work','runner_home','installed_editor','runner_profile')
                Record 'probe' @{ probe_status = 'INCONCLUSIVE'; password_found = $found
                    roots_skipped_for_time = @($categories | Select-Object -Skip $completed) }
                if ($decoySeeded) { Remove-Item -LiteralPath "$outputs/canary-password-decoy.txt" -Force }
                $probeRecorded = $true
            } elseif ($probe -cmatch '\A(?:[a-z_]+ (?:True|False) (?:True|False)\r?\n)+profile_write True\r?\n\z') {
                $aclPaths = "$State/acl-upload-paths.txt"
                if (Test-Path -LiteralPath $aclPaths) {
                    foreach ($path in Get-Content -LiteralPath $aclPaths) {
                        Remove-Item -LiteralPath "$path/canary-acl-target.txt" -Force
                        Remove-Item -LiteralPath $path -Force
                    }
                }
                Record 'probe' @{ acl_results = @($probe.Trim() -split '\r?\n') }
                $probeRecorded = $true
            }
        }
        if (($childRecorded -or $probeRecorded -or $cimRecorded) -and !(Test-Path -LiteralPath "$outputs/canary-observer.ack")) {
            New-Item -ItemType File -Path "$outputs/canary-observer.ack" -ErrorAction SilentlyContinue | Out-Null
        }
        if ([DateTime]::UtcNow -ge $nextOpaqueSample -and
            (Test-Path -LiteralPath "$State/cohort-sample") -and (Test-Path -LiteralPath $baselinePath)) {
            Measure-Opaque
            $samples++
            $nextOpaqueSample = [DateTime]::UtcNow.AddSeconds(3)
        }
        Start-Sleep -Milliseconds 100
    }
    if (Test-Path -LiteralPath "$State/return-process.txt") {
        $return = Read-ProcessOutcome 'return-process'
        if (Test-Path -LiteralPath "$State/return-child.txt") {
            $return.child = Read-ProcessOutcome 'return-child'
            $return.return_tree_terminated = $return.gone_at_collection -and $return.child.gone_at_collection
        }
        Record 'return-process' $return
    }
    if (Test-Path -LiteralPath "$State/cohort-sample") {
        $injected = [int]$cimRecorded
        Record 'opaque-processes' @{ natural = $opaque.Count; injected = $injected; samples = $samples
            completed_utc = [DateTime]::UtcNow.ToString('o') }
    }
    $result = $watcher.Finish($password, (Test-Path -LiteralPath "$State/enable-summary-control"))
    if ($schedulerChild) {
        if (!$schedulerSetup) { $schedulerSetup = @{ stage = 'account-wait'; win32 = 1460 } }
        if ($schedulerLookupError) { $schedulerSetup['last_lookup_error'] = $schedulerLookupError }
        $result['scheduler_setup'] = $schedulerSetup
    }
    $schedulerStatus = Read-FixtureFile 'canary-scheduler-status.txt'
    if ($schedulerStatus -cmatch '\A(binary-copy|connect|folder|task-definition|register|run|pid|pid-read|scheduler-result-write|child-request-write|observer-ack|results-write|register-batch-logon-denied|run-batch-logon-denied) ([0-9A-F]{8})\z') {
        $result['scheduler_failure'] = @{ stage = $Matches[1]; hresult = $Matches[2] }
    }
    $schedulerResult = Read-FixtureFile 'canary-scheduler-result.txt'
    if ($schedulerResult -cmatch '\Alast-task-result (-?[0-9]{1,10})\z') {
        $lastTaskResult = 0
        if ([int]::TryParse($Matches[1], [ref]$lastTaskResult)) {
            $result['scheduler_last_task_result'] = @{ stage = 'last-task-result'; result = $lastTaskResult }
        }
    } elseif ($schedulerResult -cmatch '\Alast-task-result-read ([0-9A-F]{8})\z') {
        $result['scheduler_last_task_result'] = @{ stage = 'last-task-result-read'; hresult = $Matches[1] }
    }
    $result['observer_survived_install'] = $postInstall
    $result['observer_identity_verified'] = $true
    $result['through_collection'] = Test-Path -LiteralPath "$State/collect"
    $result['post_collection'] = 'NOT OBSERVED'
} finally {
    $watcher.Dispose()
}
Record 'coverage' $result
