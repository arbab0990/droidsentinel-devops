# Jenkins CI/CD Setup Guide

1. **Start Jenkins** (or use an existing Jenkins server on port `8081`):
   ```powershell
   docker compose --profile jenkins up -d jenkins
   docker exec droidsentinel-jenkins cat /var/jenkins_home/secrets/initialAdminPassword
   ```
2. **Install Recommended Plugins**:
   - *Git*, *GitHub*, *Pipeline*, *Docker Pipeline*.
3. **Create the Pipeline Job**:
   - New Item -> **Pipeline** -> name: `droidsentinel-devops`.
   - Under **Build Triggers**, check **GitHub hook trigger for GITScm polling**.
   - Under **Pipeline**, choose **Pipeline script from SCM** -> **Git** -> paste your GitHub repo URL, branch `*/main`, Script Path `Jenkinsfile`.
4. **Configure GitHub Webhook**:
   - In GitHub Repo -> **Settings -> Webhooks -> Add webhook**:
   - Payload URL: `http://<your-jenkins-host>:8081/github-webhook/` (use `ngrok http 8081` if Jenkins runs locally).
   - Content type: `application/json`, Event: **Just the push event**.
5. **Automated Flow on Every Push**:
   - Jenkins pulls the commit -> runs `pytest -v` -> runs `bandit` + `trivy` + Dockerfile non-root check -> builds `droidsentinel-web:1.0.<BUILD_NUMBER>` -> restarts the Compose stack -> verifies `/health`, `/metrics`, and Prometheus readiness.
