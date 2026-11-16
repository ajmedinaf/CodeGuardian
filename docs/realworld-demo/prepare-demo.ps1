# Windows PowerShell 5.1 / PowerShell 7. Does not push or commit changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-zA-Z0-9_-]+$')]
    [string] $Workspace,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^https://bitbucket\.org/')]
    [string] $BitbucketRepoUrl,

    [string] $AgentRepoUrl,
    [ValidatePattern('^[a-zA-Z0-9._/-]+$')]
    [string] $AgentRepoRef = 'feature',
    [string] $OutputDir
)

$ErrorActionPreference = 'Stop'
$upstream = 'https://github.com/apache/commons-compress.git'
$tag = 'rel/commons-compress-1.28.0'
$expectedSha = '852d9c23b94127feafc1649d9c7f13d4df338845'

if (-not $OutputDir) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $OutputDir = Join-Path (Split-Path -Parent $repoRoot) 'codeguardian-commons-compress'
}

if (-not $AgentRepoUrl) {
    $AgentRepoUrl = 'https://github.com/medinafdzz/CodeGuardian.git'
}
if (-not $AgentRepoUrl.StartsWith('https://github.com/')) {
    throw 'AgentRepoUrl debe ser una URL HTTPS pública de GitHub para esta plantilla.'
}
if (Test-Path -LiteralPath $OutputDir) {
    throw "El destino ya existe; elige otro OutputDir: $OutputDir"
}
$templatePath = Join-Path $PSScriptRoot 'Jenkinsfile'
if (-not (Test-Path -LiteralPath $templatePath)) {
    throw "Falta la plantilla: $templatePath"
}

& git clone --depth 1 --single-branch --branch $tag $upstream $OutputDir
if ($LASTEXITCODE -ne 0) {
    throw 'Falló la descarga del repositorio original.'
}

$head = (& git -C $OutputDir rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $head -ne $expectedSha) {
    throw "La revisión de origen no coincide con la fijada. Esperada: $expectedSha. Obtenida: $head"
}

& git -C $OutputDir switch -c main
if ($LASTEXITCODE -ne 0) {
    throw 'No se pudo crear la rama base main.'
}
& git -C $OutputDir remote add bitbucket $BitbucketRepoUrl
if ($LASTEXITCODE -ne 0) {
    throw 'No se pudo registrar el remoto Bitbucket.'
}

$template = [System.IO.File]::ReadAllText($templatePath)
$template = $template.Replace('https://github.com/medinafdzz/CodeGuardian.git', $AgentRepoUrl)
$template = $template.Replace('REPLACE_WORKSPACE', $Workspace)
$template = $template.Replace("AGENT_REPO_REF = 'feature'", "AGENT_REPO_REF = '$AgentRepoRef'")
[System.IO.File]::WriteAllText((Join-Path $OutputDir 'Jenkinsfile'), $template, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Origen: $upstream"
Write-Host "Tag: $tag"
Write-Host "Commit verificado: $head"
Write-Host "Preparado: $OutputDir"
Write-Host 'Siguiente: crea un repositorio vacío en Bitbucket, revisa Jenkinsfile, confirma el commit y publica main.'
Write-Host ('  git -C "' + $OutputDir + '" add Jenkinsfile')
Write-Host ('  git -C "' + $OutputDir + '" commit -m "Add CodeGuardian demo pipeline"')
Write-Host ('  git -C "' + $OutputDir + '" push -u bitbucket main')
