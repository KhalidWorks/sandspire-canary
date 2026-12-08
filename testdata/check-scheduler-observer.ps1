param([Parameter(Mandatory)] [string] $Observer)
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Observer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join "`n") }
# Run the production parser statements without starting the Windows observer.
$statements = @($ast.FindAll({
    param($node)
    ($node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left.Extent.Text -ceq '$schedulerStatus') -or
    ($node -is [System.Management.Automation.Language.IfStatementAst] -and
        $node.Clauses[0].Item1.Extent.Text -cmatch '^\$schedulerStatus -ceq ')
}, $true))
if ($statements.Count -ne 2) { throw 'Expected two scheduler parser statements' }
$parse = [scriptblock]::Create(($statements | ForEach-Object { $_.Extent.Text }) -join "`n")

function Read-FixtureFile([string] $Name) { $files[$Name] }
foreach ($row in @(
    @{ stage = 'register'; hresult = '80070569' },
    @{ stage = 'register'; hresult = '80070005' },
    @{ stage = 'folder'; hresult = '80070005' },
    @{ stage = 'registered'; hresult = '80070005' }
)) {
    $files = @{ 'canary-scheduler-status.txt' = "$($row.stage) $($row.hresult)" }
    $result = @{}
    & $parse
    if ($result.scheduler_failure.stage -cne $row.stage -or
        $result.scheduler_failure.hresult -cne $row.hresult) { throw "Unexpected parse of $row" }
}
$files = @{ 'canary-scheduler-status.txt' = 'registered 00000000' }
$result = @{}
& $parse
if ($result.scheduler_registered -ne $true -or $result.ContainsKey('scheduler_failure')) {
    throw 'Successful registration was not recorded'
}
foreach ($invalid in @('register 5', 'prefix register 80070005', 'run 80070569')) {
    $files = @{ 'canary-scheduler-status.txt' = $invalid }
    $result = @{}
    & $parse
    if ($result.Count) { throw "Accepted invalid scheduler status: $invalid" }
}
Write-Output '8 observer scheduler parser checks passed.'
