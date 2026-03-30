# Proxy Infrastructure

## Overview

The proxy is a custom **Caddy reverse proxy** running on a GCP Compute Engine VM. It routes incoming HTTPS requests to upstream services based on domain-to-target mappings stored in the [registry API](https://github.com/flame05/registry.insert-coin.io).

## Architecture

```
client request (*.example.com)
        │
        ▼
   Caddy (VM)          ──── on-demand TLS ────▶  Let's Encrypt
        │
        │  lookup domain
        ▼
   registry_proxy       ──── GET /domains ────▶  Registry API (Cloud Run)
   (Caddy module)                                     │
        │                                        Firestore
        │  reverse proxy
        ▼
   upstream service
   (Cloud Run / etc.)
```

## What It Does

- **Domain routing**: Looks up the incoming request's `Host` against the registry and reverse-proxies to the matching upstream target
- **On-demand TLS**: Automatically obtains Let's Encrypt certificates for any registered domain
- **TLS gating**: Internal `:5555` endpoint checks if a domain is registered before issuing a cert (prevents abuse)
- **Cache invalidation**: Internal `:5556` endpoint accepts push notifications from the registry when domains change
- **Background refresh**: Full cache reload from the registry every 5 minutes as a fallback

### Headers sent to upstream

| Header | Value |
|--------|-------|
| `X-Tenant` | Original request hostname |
| `X-Forwarded-Host` | Original request hostname |
| `X-Forwarded-Proto` | `https` |

## Infrastructure

| Resource | Detail |
|----------|--------|
| **VM** | `proxy` — e2-micro, ubuntu 22.04 |
| **Zone** | europe-west1-b |
| **Static IP** | 34.62.131.107 |
| **DNS** | proxy.insert-coin.io → 34.62.131.107 |
| **Ports** | 80, 443, 5556 |
| **Image** | `europe-west1-docker.pkg.dev/insert-coindotio/proxy/proxy` |
| **Cert storage** | GCS bucket `caddy-certs-insert-coindotio` |
| **Cert provider** | Let's Encrypt (ACME) |

## Why a VM (not Cloud Run)?

Caddy needs to listen on ports 80 and 443 for HTTP/HTTPS and handle its own TLS. Cloud Run only exposes a single port behind Google's load balancer, so on-demand TLS doesn't work there.

## Deployment

CI/CD is via GitHub Actions (`.github/workflows/deploy.yml`):

1. Build Docker image (xcaddy + custom `registry_proxy` module + `certmagic-gcs` plugin)
2. Push to Artifact Registry
3. SSH into the VM and `docker compose up -d --force-recreate`

Triggered on push to `main`.

## Environment Variables (on VM)

Stored in `/opt/proxy/.env`, populated from GCP Secret Manager during initial setup:

| Variable | Source |
|----------|--------|
| `REGISTRY_API_URL` | Secret Manager (`registry-api-url`) |
| `REGISTRY_API_KEY` | Secret Manager (`registry-api-key`) |
| `INVALIDATE_SECRET` | Secret Manager (`caddy-invalidate-secret`) |
| `GCS_CERT_BUCKET` | `caddy-certs-insert-coindotio` |
| `GCP_PROJECT_ID` | `insert-coindotio` |
| `CACHE_REFRESH_INTERVAL` | `5m` |

## Files on the VM

```
/opt/proxy/
├── .env                  # environment variables
├── Caddyfile             # caddy config (mounted read-only)
└── docker-compose.yml    # single caddy service
```

## Setup Scripts

- `scripts/gcp-create.sh` — provisions VM, static IP, firewall rules
- `scripts/vm-setup.sh` — bootstraps Docker, pulls image, writes config, starts container

## Useful Commands

```bash
# SSH into the VM
gcloud compute ssh proxy --zone=europe-west1-b

# Check container status
sudo docker ps

# View logs
sudo docker compose -f /opt/proxy/docker-compose.yml logs --tail=50

# Restart after config change
cd /opt/proxy && sudo docker compose up -d --force-recreate

# Manual image update
sudo docker pull europe-west1-docker.pkg.dev/insert-coindotio/proxy/proxy:latest
cd /opt/proxy && sudo docker compose up -d --force-recreate --no-deps caddy
```
