# Team Workflow & Lab Demonstration Guide (Tasks 1–7)

## Task 1 & 2: Git & GitHub Collaboration
- This repository was initialized locally with a clean commit history on `main`, plus demonstrated feature branches (`feature/partner-a-api-banner`, `feature/partner-b-ui-title`) that modified the same line in `app/main.py` and resolved a real merge conflict.
- Push to your shared GitHub repo:
  ```powershell
  git remote add origin https://github.com/<YOUR-USERNAME>/<YOUR-DEVOPS-REPO>.git
  git push -u origin main
  ```
- For partner PR demonstration: each partner branches from `main` (`git checkout -b feature/<name>`), edits a shared file, pushes, and opens a GitHub PR using `.github/pull_request_template.md`.

## Task 3: Docker & Networking
- `docker compose up -d --build postgres webapp` starts PostgreSQL 16 and the FastAPI app on `droidsentinel_net`.
- Verify DB connectivity: `curl http://localhost:8000/health` returns `{"status":"ok","database":"connected",...}`.

## Task 4 & 5: Jenkins CI/CD & Security
- Start Jenkins (`docker compose --profile jenkins up -d jenkins`) or point your Jenkins Pipeline job at `Jenkinsfile`.
- Every GitHub push webhook triggers:
  1. `git checkout`
  2. `pytest -v`
  3. Security checks (`bandit -r app -ll`, `USER appuser` check, and `trivy` if installed)
  4. `docker build -t droidsentinel-web:1.0.<BUILD_NUMBER> .`
  5. `docker compose up -d` replacing the old container and verifying `/health` + `/metrics`.

## Task 6: Container Monitoring (cAdvisor + Prometheus + Grafana)
- `docker compose up -d cadvisor prometheus grafana`
- Grafana automatically loads the `Prometheus` datasource and `DroidSentinel Container & App Monitoring` dashboard showing CPU, memory, container `up` status, HTTP request rate, and APK scan counts.
- Alert rules in `monitoring/prometheus/alerts.yml` fire if `webapp` goes down (`WebAppDown`), CPU exceeds 80% (`ContainerHighCPU`), or memory exceeds 512 MiB (`ContainerHighMemory`).

## Task 7: GitOps (Docker Compose + ArgoCD)
- **Docker Compose GitOps**:
  - If `gitops\.env` does not exist, copy `gitops\.env.example` to `gitops\.env` before the rollout.
  - If the main stack is already using port `8000`, set `$env:APP_HOST_PORT = '8001'` before running the GitOps commands below; the setting defaults to `8000`.
  - The rollout scripts commit the image version in `gitops\version.env`; local database credentials remain in the ignored `.env` file.
  - Roll out `1.0.1`: `.\gitops\rollout.ps1 -Version 1.0.1`
  - Roll back via Git: `.\gitops\rollback.ps1`
- **ArgoCD GitOps**:
  - Before sync, create the `droidsentinel-db` Secret in namespace `default` with `postgres-password` and `database-url` keys; do not commit secret values.
  - Update `repoURL` in `gitops/argocd/application.yaml` and apply: `kubectl apply -f gitops/argocd/application.yaml`
  - ArgoCD continuously syncs `gitops/k8s/` with `prune: true` and `selfHeal: true`, and supports one-click/CLI rollback via `argocd app rollback droidsentinel-gitops` or `git revert`.
