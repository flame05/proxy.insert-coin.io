#!/usr/bin/env bash
# One-time VM bootstrap for the Caddy proxy.
# Run as root on a fresh Ubuntu 22.04 e2-micro instance.
set -euo pipefail

GCP_PROJECT_ID="insert-coindotio"
REGION="europe-west1"
IMAGE="${REGION}-docker.pkg.dev/${GCP_PROJECT_ID}/proxy/proxy:latest"

echo "==> Installing Docker"
apt-get update
apt-get install -y ca-certificates curl gnupg
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
chmod a+r /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin

systemctl enable docker
systemctl start docker

echo "==> Authenticating to Artifact Registry"
gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet

echo "==> Creating /opt/proxy"
mkdir -p /opt/proxy

echo "==> Writing .env from Secret Manager"
cat > /opt/proxy/.env <<EOF
REGISTRY_API_URL=$(gcloud secrets versions access latest --secret=registry-api-url)
REGISTRY_API_KEY=$(gcloud secrets versions access latest --secret=registry-api-key)
INVALIDATE_SECRET=$(gcloud secrets versions access latest --secret=caddy-invalidate-secret)
GCS_CERT_BUCKET=caddy-certs-insert-coindotio
GCP_PROJECT_ID=${GCP_PROJECT_ID}
CACHE_REFRESH_INTERVAL=5m
EOF

echo "==> Writing Caddyfile"
cat > /opt/proxy/Caddyfile <<'CADDYFILE'
{
	storage gcs {
		bucket-name {$GCS_CERT_BUCKET}
	}

	on_demand_tls {
		ask http://localhost:5555/check-domain
	}

	order registry_proxy before reverse_proxy
}

https:// {
	tls {
		on_demand
	}

	registry_proxy {
		registry_url {$REGISTRY_API_URL}
		registry_api_key {$REGISTRY_API_KEY}
		invalidate_secret {$INVALIDATE_SECRET}
		refresh_interval {$CACHE_REFRESH_INTERVAL}
	}
}
CADDYFILE

echo "==> Writing docker-compose.yml"
cat > /opt/proxy/docker-compose.yml <<'COMPOSE'
services:
  caddy:
    image: europe-west1-docker.pkg.dev/insert-coindotio/proxy/proxy:latest
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
      - "5556:5556"
    env_file: .env
    volumes:
      - caddy_data:/data
      - ./Caddyfile:/etc/caddy/Caddyfile:ro

volumes:
  caddy_data:
COMPOSE

echo "==> Pulling image and starting container"
docker pull "${IMAGE}"
cd /opt/proxy
docker compose up -d

echo "==> Done! Caddy proxy is running."
echo "    Static IP should be pointed to proxy.insert-coin.io"
