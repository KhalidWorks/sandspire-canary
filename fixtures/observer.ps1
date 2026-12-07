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

try {
    Record 'ready' $identity
    while (!(Test-Path -LiteralPath "$State/collect") -and $limit.Elapsed.TotalMinutes -lt 35) {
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
        if (!$probeRecorded) {
            $probe = Read-FixtureFile 'canary-probe.txt'
            if ($probe -cmatch '^password_probe environment readable_files process_command_lines (found|absent) (grant_readable|grant_unreadable)$') {
                Record 'probe' @{ sources_searched = @('environment','readable_files','process_command_lines')
                                  password_found = $Matches[1] -ceq 'found'; grant_readable = $Matches[2] -ceq 'grant_readable' }
                $probeRecorded = $true
            } elseif ($probe -cmatch '\A(?:[a-z_]+ (?:True|False) (?:True|False)\r?\n)+profile_write True\r?\n\z') {
                Record 'probe' @{ acl_results = @($probe.Trim() -split '\r?\n') }
                $probeRecorded = $true
            }
        }
        if (($childRecorded -or $probeRecorded) -and !(Test-Path -LiteralPath "$outputs/canary-observer.ack")) {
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
        $cimPath = "$State/cim-target.txt"
        $injected = if (Test-Path -LiteralPath $cimPath) { 1 } else { 0 }
        Record 'opaque-processes' @{ natural = $opaque.Count; injected = $injected; samples = $samples
            completed_utc = [DateTime]::UtcNow.ToString('o') }
    }
    $result = $watcher.Finish($password)
    $result['observer_survived_install'] = $postInstall
    $result['observer_identity_verified'] = $true
    $result['through_collection'] = Test-Path -LiteralPath "$State/collect"
    $result['post_collection'] = 'NOT OBSERVED'
} finally {
    $watcher.Dispose()
}
Record 'coverage' $result
