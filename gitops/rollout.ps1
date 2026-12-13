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
    if ($Version) {
        (Get-Content .env) -replace '^APP_VERSION=.*', "APP_VERSION=$Version" | Set-Content .env
        git add .env
        git commit -m "gitops: bump APP_VERSION to $Version"
    } else {
        git pull --ff-only
    }
    docker compose up -d --remove-orphans
    docker compose ps
}
finally {
    Pop-Location
}
