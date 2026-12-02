param([ValidateRange(1,65535)][int]$Port = 8000)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$entryPoint = Join-Path $repoRoot "showcase\index.html"
if (-not (Test-Path -LiteralPath $entryPoint -PathType Leaf)) { throw "Showcase entrypoint missing: $entryPoint" }
Write-Host "CodeGuardian: http://127.0.0.1:$Port/showcase/"
Write-Host "Serving $repoRoot. Press Ctrl+C to stop."
& python -m http.server $Port --bind 127.0.0.1 --directory $repoRoot
