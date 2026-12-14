<#
.SYNOPSIS
    GitOps rollout: pulls the latest deployment config from Git and applies it via Docker Compose.
#>
param(
    [string]$Version = ""
)

$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    if (-not (Test-Path .env)) {
        Copy-Item .env.example .env
    }

    if ($Version) {
        $environment = @(Get-Content .env)
        $foundVersion = $false
        for ($i = 0; $i -lt $environment.Count; $i++) {
            if ($environment[$i] -match '^APP_VERSION=') {
                $environment[$i] = "APP_VERSION=$Version"
                $foundVersion = $true
            }
        }
        if (-not $foundVersion) {
            $environment += "APP_VERSION=$Version"
        }
        Set-Content -Path .env -Value $environment
        Set-Content -Path version.env -Value "APP_VERSION=$Version"
        git add version.env
        git commit -m "gitops: bump APP_VERSION to $Version" -m "Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>"
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to commit the GitOps version change."
        }
    } else {
        git pull --ff-only
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to pull the latest GitOps configuration."
        }
        $versionLine = Get-Content version.env | Where-Object { $_ -match '^APP_VERSION=' } | Select-Object -First 1
        if (-not $versionLine) {
            throw "GitOps version.env must define APP_VERSION."
        }
        $Version = $versionLine.Substring('APP_VERSION='.Length)
        $environment = @(Get-Content .env)
        $foundVersion = $false
        for ($i = 0; $i -lt $environment.Count; $i++) {
            if ($environment[$i] -match '^APP_VERSION=') {
                $environment[$i] = "APP_VERSION=$Version"
                $foundVersion = $true
            }
        }
        if (-not $foundVersion) {
            $environment += "APP_VERSION=$Version"
        }
        Set-Content -Path .env -Value $environment
    }
    $env:APP_VERSION = $Version
    docker compose up -d --remove-orphans
    docker compose ps
}
finally {
    Pop-Location
}
