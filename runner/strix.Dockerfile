# Runner for attack runs: Python runner, Node + e2e + Chromium, Nuclei, Strix, and a Docker daemon for Strix's sandbox.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip gnupg docker.io nodejs npm \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip \
    && unzip /tmp/nuclei.zip -d /usr/local/bin nuclei && rm /tmp/nuclei.zip && nuclei -update-templates -silent || true
RUN curl -fsSL -o /tmp/k6.tgz https://github.com/grafana/k6/releases/download/v2.3.0/k6-v2.3.0-linux-amd64.tar.gz \
    && tar -xzf /tmp/k6.tgz -C /tmp && mv /tmp/k6-v2.3.0-linux-amd64/k6 /usr/local/bin/k6 && rm -rf /tmp/k6*
RUN pip install --no-cache-dir uv==0.5.11 strix-agent==1.7.0
WORKDIR /app
COPY runner/e2e/package.json runner/e2e/package-lock.json ./e2e/
WORKDIR /app/e2e
RUN npm ci && npx playwright install --with-deps chromium
WORKDIR /app
COPY scanner/pyproject.toml scanner/uv.lock ./
COPY scanner/src ./src
RUN uv pip install --system --no-cache .
COPY runner/strix-entry.sh /usr/local/bin/strix-entry.sh
RUN chmod +x /usr/local/bin/strix-entry.sh
ENV PRISM_E2E_DIR=/app/e2e
CMD ["/usr/local/bin/strix-entry.sh"]
