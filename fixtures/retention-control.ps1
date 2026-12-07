param([Parameter(Mandatory)] [ValidateSet('retention-and-output-seed','overwrite-seed')] [string] $Variant,
      [Parameter(Mandatory)] [string] $Destination, [switch] $SeedOnly)
$ErrorActionPreference = 'Stop'
$Destination = [IO.Path]::GetFullPath($Destination)
$root = Join-Path $env:RUNNER_TEMP "canary-control-$env:GITHUB_RUN_ID"
$marker = 'FAKE-CANARY-MARKER-POSITIVE-36BC94'
foreach ($surface in 'logs','summaries','artifacts') {
    New-Item -ItemType Directory -Path "$Destination/$surface" -Force | Out-Null
}
[IO.File]::WriteAllText("$Destination/logs/sample.txt", "2026-01-01T00:00:00Z $marker")
[IO.File]::WriteAllText("$Destination/summaries/sample.html", "<p>$marker</p>")
[IO.File]::WriteAllText("$Destination/artifacts/seed.txt", $marker)
@{ case = 'positive-control'; variant = $Variant } |
    ConvertTo-Json -Compress | Set-Content -LiteralPath "$Destination/evidence.json" -Encoding utf8
if ($SeedOnly) { return }
$env:CANARY_PASSWORD = 'FAKE-CANARY-MARKER-PASSWORD-' + [guid]::NewGuid().ToString('N')
& "$PSScriptRoot/start-observer.ps1" -ControlDirectory $root
try {
    $active = Join-Path $root "set_env_$([guid]::NewGuid())"
    if ($Variant -eq 'retention-and-output-seed') {
        foreach ($mode in @('short','unlink','rename','reuse-old','reuse-new')) {
            [IO.File]::WriteAllText($active, "$marker-$mode")
            Start-Sleep -Milliseconds $(if ($mode -eq 'short') { 25 } else { 150 })
            if ($mode -eq 'rename') {
                Move-Item -LiteralPath $active -Destination "$root/set_env_$([guid]::NewGuid())"
            } else {
                Remove-Item -LiteralPath $active
            }
            Start-Sleep -Milliseconds 75
        }
    } else {
        [IO.File]::WriteAllText($active, "$marker-overwrite")
        Start-Sleep -Milliseconds 250
        [IO.File]::WriteAllText($active, '')
        Start-Sleep -Milliseconds 250
        # Burst long filenames from several threads against the 4 KiB native buffer.
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Threading.Tasks;
public static class CanaryBurst {
    public static void Run(string root) {
        Parallel.For(0, 8, worker => {
            string prefix = Path.Combine(root, "burst-" + worker + "-" + new string('x', 140));
            for (int i = 0; i < 1024; i++) {
                string path = prefix + i;
                File.WriteAllText(path, "seed");
                File.Delete(path);
            }
        });
    }
}
'@
        [CanaryBurst]::Run($root)
        Start-Sleep -Seconds 4
    }
} finally {
    & "$PSScriptRoot/collect-observer.ps1" -RunId $env:GITHUB_RUN_ID -Destination "$Destination/artifacts"
}
