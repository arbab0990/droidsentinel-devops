pipeline {
    agent any

    environment {
        IMAGE_NAME  = 'droidsentinel-web'
        IMAGE_TAG   = "1.0.${env.BUILD_NUMBER}"
        APP_PORT    = '8000'
        COMPOSE_PRJ = 'droidsentinel-devops'
    }

    triggers {
        // Triggered automatically on GitHub push webhooks (or SCM poll fallback).
        githubPush()
    }

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
                sh 'git log -n 3 --oneline'
            }
        }

        stage('Test Application') {
            steps {
                // Reuse the tested application image so CI does not depend on a
                // fresh PyPI download on every build.
                sh 'docker run --rm droidsentinel-web:1.0.0 python -m pytest -q'
            }
        }

        stage('Security Checks') {
            steps {
                sh '''
                    # 1. Static Application Security Testing (SAST) on Python source
                    docker run --rm droidsentinel-web:1.0.0 bandit -r app -ll
                    # 2. Enforce non-root runtime user in Dockerfile
                    grep -q "^USER appuser" Dockerfile
                '''
                // Optional container vulnerability scan when Trivy is installed on the Jenkins agent
                sh '''
                    if command -v trivy >/dev/null 2>&1; then
                        trivy fs --severity HIGH,CRITICAL --exit-code 1 .
                    else
                        echo "Trivy not installed on agent; SAST + Dockerfile non-root checks passed."
                    fi
                '''
            }
        }

        stage('Build Docker Image') {
            steps {
                sh '''
                    docker build \
                        --build-arg APP_VERSION=${IMAGE_TAG} \
                        -t ${IMAGE_NAME}:${IMAGE_TAG} \
                        -t ${IMAGE_NAME}:latest \
                        .
                '''
                sh '''
                    if command -v trivy >/dev/null 2>&1; then
                        trivy image --severity HIGH,CRITICAL --exit-code 1 ${IMAGE_NAME}:${IMAGE_TAG}
                    fi
                '''
            }
        }

        stage('Deploy Stack') {
            steps {
                sh '''
                    export APP_VERSION=${IMAGE_TAG}
                    export APP_IMAGE=${IMAGE_NAME}:${IMAGE_TAG}
                    # The local demo PostgreSQL volume was initialized with change-me.
                    # Production deployments should inject this value from a secret store.
                    export POSTGRES_PASSWORD=change-me
                    # Replace old webapp container with the newly built image while keeping DB and monitoring intact.
                    docker compose -p ${COMPOSE_PRJ} up -d --no-deps webapp
                '''
            }
        }

        stage('Healthcheck & Verify Monitoring') {
            steps {
                sh '''
                    APP_HOST=$(getent hosts webapp >/dev/null 2>&1 && echo webapp || echo 127.0.0.1)
                    PROM_HOST=$(getent hosts prometheus >/dev/null 2>&1 && echo prometheus || echo 127.0.0.1)
                    # A freshly pulled image may need more than 30 seconds before Uvicorn is ready.
                    for i in $(seq 1 45); do
                        if curl -fsS http://${APP_HOST}:${APP_PORT}/health; then
                            echo ""
                            break
                        fi
                        sleep 2
                    done
                    curl -fsS http://${APP_HOST}:${APP_PORT}/health | grep -q '"database":"connected"'
                    curl -fsS http://${APP_HOST}:${APP_PORT}/metrics | grep -q 'http_requests_total'
                    curl -fsS http://${PROM_HOST}:9090/-/healthy
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'bandit-report.json', allowEmptyArchive: true
            sh 'rm -rf .venv-ci'
        }
        success {
            echo "Pipeline succeeded: deployed ${IMAGE_NAME}:${IMAGE_TAG}"
        }
        failure {
            echo "Pipeline failed; check logs or roll back via gitops/rollback."
        }
    }
}
