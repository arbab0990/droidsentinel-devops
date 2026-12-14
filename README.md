# End-to-End DevOps Project (`DroidSentinel Web + PostgreSQL`)

Complete DevOps workflow covering **Git -> GitHub -> Jenkins -> Docker -> Monitoring -> GitOps + Security**.

## Architecture & Directory Layout

- `app/` — Self-contained FastAPI web service (`main.py`, `db.py`, `apk_scanner.py`) with static APK manifest/DEX analysis, SQLAlchemy PostgreSQL persistence, `/health`, and Prometheus `/metrics`.
- `tests/` — Pytest API + persistence + APK parser tests (`tests/test_app.py`).
- `Dockerfile` & `.dockerignore` — Python 3.12 non-root container image (`USER appuser`, port `8000`, `/health` check).
- `docker-compose.yml` — Full containerized stack connected on bridge network `droidsentinel_net`:
  - `postgres` (`5432`, `pg_isready` healthcheck, persistent volume `pg_data`)
  - `webapp` (`8000`, depends on healthy `postgres`)
  - `cadvisor` (`8088 -> 8080`, container CPU/memory/status metrics)
  - `prometheus` (`9090`, scrapes `webapp` + `cadvisor`, evaluates `alerts.yml`)
  - `grafana` (`3000`, pre-provisioned Prometheus datasource + `container_monitoring.json` dashboard)
  - `jenkins` (`8081`, optional `--profile jenkins` service)
- `Jenkinsfile` & `jenkins/README.md` — Automated CI/CD pipeline: Checkout -> Pytest -> Security (`bandit` + `trivy` + non-root `Dockerfile` check) -> Docker Build -> Deploy Compose Stack -> Health/Monitoring Verification.
- `.github/workflows/ci.yml` & `.github/pull_request_template.md` — GitHub Actions CI & PR template.
- `monitoring/` — Prometheus scrape & alert rules (`WebAppDown`, `ContainerHighCPU`, `ContainerHighMemory`), Grafana datasource/dashboard provisioning.
- `gitops/` — Git-driven Docker Compose deployment (`docker-compose.yml`, `.env`, `rollout.ps1`, `rollback.ps1`) plus Kubernetes + ArgoCD manifests (`k8s/`, `argocd/application.yaml`).
- `docs/TEAM_WORKFLOW.md` — Step-by-step guide for the two-student Git/GitHub, Docker, Jenkins, Monitoring, and GitOps demo.

## Quick Start

```powershell
# 1. Verify code, tests, security, and configs locally
powershell -ExecutionPolicy Bypass -File .\verify.ps1

# 2. Start the full Docker + PostgreSQL + Monitoring stack (requires Docker Desktop running)
if (-not (Test-Path .\.env)) { Copy-Item .\.env.example .\.env }
docker compose up -d --build

# To use a reachable GitHub repository for Jenkins instead of the mounted local workspace,
# set JENKINS_SCM_URL in .env and restart Jenkins. A private GitHub repository also needs
# Jenkins credentials; the default /workspace/repo keeps local builds reproducible.

# 3. Open services
# Web App:    http://localhost:8000  (health: /health, metrics: /metrics)
# cAdvisor:   http://localhost:8088
# Prometheus: http://localhost:9090  (alerts: /alerts)
# Grafana:    http://localhost:3000  (credentials configured locally)
```
