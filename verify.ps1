<#
.SYNOPSIS
    Local verification script for the DevOps project (tests, SAST, config syntax).
#>
$ErrorActionPreference = 'Stop'
$WorkspaceRoot = Split-Path -Parent $PSScriptRoot
$Python = Join-Path $WorkspaceRoot 'android-anomaly\.venv\Scripts\python.exe'

if (-not (Test-Path $Python)) {
    throw "Python 3.12 environment not found at $Python"
}

Push-Location $PSScriptRoot
try {
    Write-Host "[1/3] Running FastAPI + PostgreSQL + APK unit/integration tests..." -ForegroundColor Cyan
    & $Python -m pytest -v tests/test_app.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[2/3] Checking Dockerfile security and YAML/JSON configs..." -ForegroundColor Cyan
    if (-not ((Get-Content Dockerfile) -match '^USER appuser')) {
        throw "Security check failed: Dockerfile must switch to non-root USER appuser."
    }
    & $Python -c "import json, yaml; [yaml.safe_load(open(p, encoding='utf-8')) for p in ['docker-compose.yml', '.github/workflows/ci.yml', 'jenkins/casc.yaml', 'monitoring/prometheus/prometheus.yml', 'monitoring/prometheus/alerts.yml', 'monitoring/alertmanager/alertmanager.yml', 'monitoring/grafana/provisioning/datasources/prometheus.yml', 'monitoring/grafana/provisioning/dashboards/dashboards.yml', 'gitops/docker-compose.yml', 'gitops/argocd/application.yaml']]; json.load(open('monitoring/grafana/dashboards/container_monitoring.json', encoding='utf-8')); print('CONFIGS_OK')"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[3/3] Checking Python static syntax across app/..." -ForegroundColor Cyan
    & $Python -m compileall -q app tests
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "DEVOPS LOCAL CHECKS PASSED." -ForegroundColor Green
}
finally {
    Pop-Location
}
