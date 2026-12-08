param([Parameter(Mandatory)] [string] $Observer)
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Observer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join "`n") }
$functions = @($ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'Get-SchedulerProcessEvidence'
}, $true))
if ($functions.Count -ne 1) { throw 'Expected one scheduler ancestry function' }
. ([scriptblock]::Create($functions[0].Extent.Text))

$testSid = 'S-1-5-21-1-2-3-1001'
$identity = [Security.Principal.SecurityIdentifier]::new($testSid)
$sidBytes = [byte[]]::new($identity.BinaryLength)
$identity.GetBinaryForm($sidBytes, 0)
$processTrace = 'MockSchedulerTrace'
function Read-FixtureFile([string] $Name) {
    if ($Name -cne 'canary-scheduler-editor.txt') { throw "Unexpected fixture file: $Name" }
    "100 $testSid"
}
function Get-Event([string] $SourceIdentifier, $ErrorAction) {
    if ($SourceIdentifier -cne $processTrace) { throw "Unexpected trace: $SourceIdentifier" }
    $events
}
function New-StartEvent($Id, $Parent, $Name, $Time, $Sid) {
    [pscustomobject]@{ SourceEventArgs = [pscustomobject]@{ NewEvent = [pscustomobject]@{
        ProcessID = $Id; ParentProcessID = $Parent; ProcessName = $Name; TIME_CREATED = $Time; Sid = $Sid
    } } }
}
$editor = New-StartEvent 100 99 Unity.exe 1 $sidBytes
$child = New-StartEvent 101 100 helper.exe 2 $sidBytes
$grandchild = New-StartEvent 102 101 helper.exe 3 $sidBytes
$outside = New-StartEvent 103 99 helper.exe 4 $sidBytes
$unknown = New-StartEvent 104 99 helper.exe 5 $null
foreach ($row in @(
    @{ name = 'Editor'; events = @($editor); seen = $true; outside = 0; missing = 0 },
    @{ name = 'descendants in reversed arrival order'; events = @($grandchild, $child, $editor); seen = $true; outside = 0; missing = 0 },
    @{ name = 'outside process'; events = @($editor, $child, $outside); seen = $true; outside = 1; missing = 0 },
    @{ name = 'missing Editor event with descendants'; events = @($child, $grandchild); seen = $false; outside = 0; missing = 0 },
    @{ name = 'missing SID'; events = @($editor, $unknown); seen = $true; outside = 0; missing = 1 }
)) {
    $events = $row.events
    $actual = Get-SchedulerProcessEvidence
    if ($actual.editor_seen -cne $row.seen -or $actual.outside_editor -cne $row.outside -or
        $actual.missing_sid -cne $row.missing) {
        throw "Unexpected scheduler ancestry evidence for $($row.name): $($actual | ConvertTo-Json -Compress)"
    }
}
Write-Output '5 observer scheduler ancestry checks passed.'
