<#
.SYNOPSIS
    GitOps rollback: reverts the latest GitOps commit and redeploys the previous image tag.
#>
param(
    [string]$TargetCommit = "HEAD"
)

$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    git revert --no-commit $TargetCommit
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to revert GitOps commit $TargetCommit."
    }
    git commit -m "gitops: revert $TargetCommit" -m "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>"
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to commit the GitOps rollback."
    }
    $versionLine = Get-Content version.env | Where-Object { $_ -match '^APP_VERSION=' } | Select-Object -First 1
    if (-not $versionLine) {
        throw "GitOps version.env must define APP_VERSION after rollback."
    }
    $version = $versionLine.Substring('APP_VERSION='.Length)
    if (-not (Test-Path .env)) {
        Copy-Item .env.example .env
    }
    $environment = @(Get-Content .env)
    $foundVersion = $false
    for ($i = 0; $i -lt $environment.Count; $i++) {
        if ($environment[$i] -match '^APP_VERSION=') {
            $environment[$i] = "APP_VERSION=$version"
            $foundVersion = $true
        }
    }
    if (-not $foundVersion) {
        $environment += "APP_VERSION=$version"
    }
    Set-Content -Path .env -Value $environment
    $env:APP_VERSION = $version
    docker compose up -d --remove-orphans
    docker compose ps
}
finally {
    Pop-Location
}
