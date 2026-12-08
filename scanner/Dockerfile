# The Snare engine API: pull request checks, the in-session change check, and the live-run dispatcher.
# Built from the repository root:  docker build -f scanner/Dockerfile -t snare-scanner .
# Engine versions match the ones the test suite runs against.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
      | tar -xz -C /usr/local/bin gitleaks \
    && curl -fsSL -o /usr/local/bin/osv-scanner https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64 \
    && chmod +x /usr/local/bin/osv-scanner \
    && curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz \
      | tar -xz -C /usr/local/bin trivy \
    && gitleaks version && osv-scanner --version && trivy --version
RUN pip install --no-cache-dir uv==0.5.11
WORKDIR /app
COPY scanner/pyproject.toml scanner/uv.lock ./
COPY scanner/src ./src
RUN uv pip install --system --no-cache .
RUN useradd --create-home snare
USER snare
EXPOSE 8080
CMD ["uvicorn", "snare_scanner.api:main", "--factory", "--host", "0.0.0.0", "--port", "8080"]
