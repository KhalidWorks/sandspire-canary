param([ValidateSet('normal','ACTIVATE_FAIL_GRANT','ACTIVATE_HANG_GRANT','ACTIVATE_HANG_EMPTY',
                   'RETURN_FAIL','RETURN_KEEP','RETURN_HANG','QUERY_BAD','QUERY_HANG','ACTIVATION_JUNCTION')]
      [string] $Variant = 'normal')
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $manifest = Get-Content -LiteralPath SOURCES.sha256
    $seen = @{}
    foreach ($line in $manifest) {
        if ($line -cnotmatch '^([a-f0-9]{64})  ([A-Za-z0-9_./-]+)$' -or
            $Matches[2].StartsWith('/') -or $Matches[2].Split('/') -contains '..' -or
            $seen.ContainsKey($Matches[2])) { throw 'Invalid fixture source manifest' }
        $path, $hash = $Matches[2], $Matches[1]
        if ((Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -cne $hash) {
            throw "Fixture source hash mismatch: $path"
        }
        $seen[$path] = $true
    }
    foreach ($source in @('Fixture.csproj','packages.lock.json','global.json','build.ps1','Editor.cs','Client.cs','Installer.cs',
                          'SchedulerBatchRight.cs','SchedulerResult.cs')) {
        if (!$seen.ContainsKey($source)) { throw "Missing fixture source: $source" }
    }
    $version = (dotnet --version).Trim()
    if ($LASTEXITCODE -or $version -cne '8.0.408') { throw 'Wrong fixture SDK' }
    $sdkLine = dotnet --list-sdks | Where-Object { $_ -match '^8\.0\.408 \[(.+)\]$' }
    if ($sdkLine -notmatch '^8\.0\.408 \[(.+)\]$') { throw 'SDK path unavailable' }
    $csc = Join-Path $Matches[1] "$version/Roslyn/bincore/csc.dll"
    $compiler = (dotnet $csc -version).Trim()
    if ($LASTEXITCODE) { throw 'Compiler identity unavailable' }
    $build = Join-Path $PSScriptRoot "build/$Variant"
    $assetDir = Join-Path $build 'fixture-assets/Windows64EditorInstaller'
    New-Item -ItemType Directory -Path $assetDir -Force | Out-Null
    function Build-Executable($Source, $Assembly, $Output, $Define) {
        dotnet build Fixture.csproj -c Release -o $Output -p:Deterministic=true -p:ContinuousIntegrationBuild=true `
            "-p:FixtureSource=$Source" "-p:FixtureAssembly=$Assembly" "-p:DefineConstants=$Define" `
            "-p:FixtureResources=$build" "-p:BaseIntermediateOutputPath=$build/obj/$Source/" --nologo
        if ($LASTEXITCODE) { throw 'Fixture compilation failed' }
    }
    Build-Executable Editor Unity $build 'CANARY_NORMAL'
    $define = if ($Variant -eq 'normal') { 'CANARY_NORMAL' } else { $Variant }
    Build-Executable Client Unity.Licensing.Client $build $define
    Build-Executable Installer UnitySetup64-6000.6.10f1 $assetDir 'CANARY_NORMAL'
    $pin = [ordered]@{
        variant = $Variant
        sdk = $version
        compiler = $compiler
        compiler_sha256 = (Get-FileHash -LiteralPath $csc).Hash.ToLowerInvariant()
        nuget_lock_sha256 = (Get-FileHash -LiteralPath packages.lock.json).Hash.ToLowerInvariant()
        sources_sha256 = (Get-FileHash -LiteralPath SOURCES.sha256).Hash.ToLowerInvariant()
        installer_sha256 = (Get-FileHash -LiteralPath "$assetDir/UnitySetup64-6000.6.10f1.exe").Hash.ToLowerInvariant()
        editor_sha256 = (Get-FileHash -LiteralPath "$build/Unity.exe").Hash.ToLowerInvariant()
        client_sha256 = (Get-FileHash -LiteralPath "$build/Unity.Licensing.Client.exe").Hash.ToLowerInvariant()
        empty_entitlement_sha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
            [Text.Encoding]::UTF8.GetBytes('FAKE-CANARY-EMPTY-ENTITLEMENTS-v1'))).ToLowerInvariant()
    }
    $pin | ConvertTo-Json | Set-Content -LiteralPath "$build/pins.json" -Encoding utf8
} finally { Pop-Location }
