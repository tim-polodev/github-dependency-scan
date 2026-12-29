FROM aquasec/trivy:0.58.2 AS trivy
FROM node:22.23.4-slim AS node
FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive

# Install minimal OS utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy Trivy binary
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

# Copy Node.js 20 and npm
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx

WORKDIR /app

# Install Python dependencies (includes pip-audit)
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy scanner package
COPY scanner/ /app/scanner/

# Create non-root user and writable data directory
RUN useradd -u 1000 -m -s /bin/bash scanner \
    && mkdir -p /data/trivy-cache \
    && chown -R scanner:scanner /data /app

USER 1000:1000

ENV DATA_DIR=/data \
    TRIVY_CACHE_DIR=/data/trivy-cache \
    PIP_NO_CACHE_DIR=1 \
    NPM_CONFIG_CACHE=/tmp/.npm

ENTRYPOINT ["python3", "-m", "scanner"]
