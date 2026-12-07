param([Parameter(Mandatory)] [string] $Trusted, [Parameter(Mandatory)] [string] $Manifest)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Trusted).Path
$expected = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($line in Get-Content -LiteralPath $Manifest) {
    if ($line -cnotmatch '^([0-9a-f]{64})  (\.github/unity/[A-Za-z0-9_./-]+)$' -or
        $Matches[2].Split('/') -contains '..' -or $expected.ContainsKey($Matches[2])) {
        throw 'Invalid harness manifest'
    }
    $expected.Add($Matches[2], $Matches[1])
}
$actual = @(Get-ChildItem -LiteralPath (Join-Path $root '.github/unity') -Recurse -File -Force)
if ($actual.Count -ne $expected.Count -or !$actual.Count) { throw 'Unexpected harness file inventory' }
foreach ($file in $actual) {
    $relative = [IO.Path]::GetRelativePath($root, $file.FullName).Replace('\','/')
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$expected.ContainsKey($relative) -or
        (Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant() -cne $expected[$relative]) {
        throw 'Harness byte mismatch'
    }
}
$paths = @($expected.Keys) + @('.github/workflows/unity-advisory.yml','.github/workflows/unity-editmode.yml')
foreach ($path in $paths) {
    if ((Test-Path -LiteralPath (Join-Path $root $path)) -and
        [IO.File]::ReadAllBytes((Join-Path $root $path)) -contains 13) { throw "Non-LF trusted bytes" }
    $attributes = @(git -C $root check-attr text eol -- $path)
    if ($LASTEXITCODE -or $attributes.Count -ne 2 -or $attributes[0] -cne "${path}: text: set" -or
        $attributes[1] -cne "${path}: eol: lf") {
        throw 'Unexpected Git LF attributes'
    }
}
Write-Output 'TRUSTED_MANIFEST_AND_ATTRIBUTES_OK'
