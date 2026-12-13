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
    git revert --no-edit $TargetCommit
    docker compose up -d --remove-orphans
    docker compose ps
}
finally {
    Pop-Location
}
