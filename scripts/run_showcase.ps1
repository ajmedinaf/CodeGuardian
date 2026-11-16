# One-command, credential-free recreation of the CodeGuardian Technical Showcase.
# All mutations are limited to generated docs/showcase/ artifacts and an isolated
# .showcase_tmp/ Git checkout of the external Apache Commons Compress release.
[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SkipMedia,
    [switch]$SkipScreenshots,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $root '.venv\Scripts\python.exe'
$media = Join-Path $root 'docs\showcase\media\generate_media.py'
$pytest = Join-Path $root 'codeguardian-core\tests'

function Run-Checked([string]$commandName, [string[]]$arguments) {
    & $commandName @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "CodeGuardian Technical Showcase: command failed ($LASTEXITCODE): $commandName $($arguments -join ' ')"
    }
}

Push-Location $root
try {
    if (-not (Test-Path -LiteralPath $python)) {
        Run-Checked -commandName 'python' -arguments @('-m', 'venv', '.venv')
        Run-Checked -commandName $python -arguments @('-m', 'pip', 'install', '-r', 'codeguardian-core\requirements.txt')
    }
    if (-not $SkipMedia) {
        # PyMuPDF is optional (used only for reading back PDF page counts).
        # Do not modify an unrelated PyMuPDF installation or its tool dependencies.
        & $python -c 'import PIL, reportlab'
        if ($LASTEXITCODE -ne 0) {
            Run-Checked -commandName $python -arguments @('-m', 'pip', 'install', '--quiet', 'Pillow>=11,<14', 'reportlab>=4,<5')
        }
    }
    Write-Host '[1/8] Validating CodeGuardian safeguards and real cache implementation...'
    Run-Checked -commandName $python -arguments @('scripts\showcase_verify.py')

    Write-Host '[2/8] Validating the pinned Apache Commons Compress 1.28.0 checkout...'
    $demoArgs = @('scripts\showcase_demo.py')
    if ($Offline) { $demoArgs += '--no-clone' }
    Run-Checked -commandName $python -arguments $demoArgs

    if (-not $SkipTests) {
        Write-Host '[3/8] Running Python regression tests...'
        Run-Checked -commandName $python -arguments @('-m', 'pytest', '-q', $pytest)
    } else {
        Write-Host '[3/8] Skipped Python tests (explicit opt-out).'
    }

    if (-not $SkipMedia) {
        Write-Host '[4/8] Rendering the 8-page carousel and 36-second film...'
        Run-Checked -commandName $python -arguments @($media)
    } else {
        Write-Host '[4/8] Skipped media generation (explicit opt-out).'
    }

    Write-Host '[5/8] Verifying the showcase website...'
    if (Test-Path 'showcase\verify_site.py') {
        Run-Checked -commandName $python -arguments @('showcase\verify_site.py')
    }

    Write-Host '[6/8] Capturing genuine desktop and mobile browser screenshots...'
    $browserInstalled = (Test-Path 'C:\Program Files\Google\Chrome\Application\chrome.exe') -or (Test-Path 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe')
    if (-not $SkipScreenshots -and (Get-Command node -ErrorAction SilentlyContinue) -and $browserInstalled) {
        Run-Checked -commandName 'node' -arguments @('showcase\capture_screenshots.mjs')
    } else {
        Write-Host '  Browser captures skipped (Chrome/Edge or Node unavailable, or explicit opt-out).'
    }

    Write-Host '[7/8] Writing the checksummed evidence manifest...'
    Run-Checked -commandName $python -arguments @('scripts\showcase_audit.py')
    Write-Host '[8/8] Packaging the offline product demo and verifying the ZIP...'
    Run-Checked -commandName $python -arguments @('scripts\package_showcase.py')
    Write-Host 'SHOWCASE READY: showcase\index.html | docs\showcase\manifest.json' -ForegroundColor Green
} finally {
    Pop-Location
}
