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
chmod 600 /opt/proxy/.env

echo "==> Writing Caddyfile (same as the repo Caddyfile; TestVMSetupInSync checks it)"
cat > /opt/proxy/Caddyfile <<'CADDYFILE'
{
	storage gcs {
		bucket-name {$GCS_CERT_BUCKET}
	}

	on_demand_tls {
		ask http://localhost:5555/check-domain
		# Optional, instead of `ask`: the same decision made in process, plus a
		# per-client budget for certificate checks (docs/adding-a-project.md).
		# permission registry_proxy
	}

	order registry_proxy before reverse_proxy
}

https:// {
	tls {
		on_demand
	}

	registry_proxy {
		# Strategy platforms: the domain registry (unchanged).
		registry_url {$REGISTRY_API_URL}
		registry_api_key {$REGISTRY_API_KEY}
		invalidate_secret {$INVALIDATE_SECRET}
		refresh_interval {$CACHE_REFRESH_INTERVAL}

		# Optional tuning; the values shown are the defaults.
		# positive_ttl 10m        # how long an app's "yes" (ask) is cached
		# negative_ttl 30s        # how long a "no" is cached (errors: 5s)
		# max_hosts 10000         # bound of every per-host / per-source table
		# lookup_timeout 10s      # one registry / ask call
		# lookup_concurrency 16   # outbound lookups in flight
		# lookup_rate 20 50       # outbound lookups of new names per second, burst
		# source_rate 1 20        # the same per client address ("off" to disable)
		# ask_listen 127.0.0.1:5555
		# invalidate_listen :5556
		# status_listen 127.0.0.1:5557
		# access_log on

		# BEGIN papergust: uncomment and set the PAPERGUST_* variables in .env.
		# Every *.papergust.com name gets its own Let's Encrypt certificate
		# here, once the app's ask endpoint says yes (50 per week for the
		# whole papergust.com domain); see docs/adding-a-project.md for a
		# wildcard certificate instead.
		# backend papergust {
		# 	upstream {$PAPERGUST_UPSTREAM}
		# 	hosts papergust.com www.papergust.com *.papergust.com
		# 	ask {$PAPERGUST_ASK_URL}
		# 	ask_token {$PAPERGUST_ASK_TOKEN}
		# 	secret_header X-Proxy-Secret {$PAPERGUST_PROXY_SECRET}
		# 	real_ip_header X-Real-IP
		# 	invalidate_secret {$PAPERGUST_INVALIDATE_SECRET}
		# 	response_header_timeout 60s
		# 	max_body 10MB
		# 	health /api/v1/health
		# }
		# END papergust
	}
}
CADDYFILE

echo "==> Writing docker-compose.yml (same as the repo docker-compose.yml)"
cat > /opt/proxy/docker-compose.yml <<'COMPOSE'
services:
  caddy:
    image: europe-west1-docker.pkg.dev/${GCP_PROJECT_ID}/proxy/proxy:latest
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
      - "5556:5556"
    env_file: .env
    volumes:
      - caddy_data:/data
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
    # Liveness of the proxy process (registry_proxy status listener,
    # loopback only inside the container). Registry or app outages do not
    # make it unhealthy: restarting would not fix them.
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:5557/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 30s
    # Docker's default json-file log never rotates; on a 10 GB disk that
    # eventually fills it.
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "5"
    ulimits:
      nofile:
        soft: 65536
        hard: 65536

volumes:
  caddy_data:
COMPOSE

echo "==> Pulling image and starting container"
docker pull "${IMAGE}"
cd /opt/proxy
docker compose up -d

echo "==> Done! Caddy proxy is running."
echo "    Static IP should be pointed to proxy.insert-coin.io"
