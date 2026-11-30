# Proxy Infrastructure

## Overview

The proxy is a custom **Caddy reverse proxy** running on a GCP Compute Engine VM. It
terminates HTTPS for every project and forwards each request by host:

1. static host patterns of a configured `backend` (a project's own domains),
2. the [registry API](https://github.com/flame05/registry.insert-coin.io) (the strategy
   platforms: behaviour unchanged since the first version),
3. backends whose app answers an `ask` endpoint (customer domains of e.g. papergust).

How to add a project or a domain: [adding-a-project.md](adding-a-project.md).

## Architecture

```
client request (any host)
        │
        ▼
   Caddy (VM)          ──── on-demand TLS ────▶  Let's Encrypt
        │   ▲  ask 127.0.0.1:5555 (same decision as routing)
        ▼   │
   registry_proxy  ── static hosts ──────────────▶  backend upstream
   (Caddy module)  ── GET /domains[/{d}] ────────▶  Registry API (Cloud Run) ─ Firestore
        │          ── GET {ask}?domain=&token= ──▶  app ask endpoint (e.g. papergust)
        │  reverse proxy (pooled, HTTP/2)
        ▼
   upstream service (Cloud Run / etc.)
```

## What It Does

- **Routing** by host as above; hosts are normalised (lower case, no port, no trailing
  dot) and IP literals / malformed names are refused before any lookup.
- **On-demand TLS** from Let's Encrypt for any host some backend or the registry
  vouches for; nothing else gets a certificate.
- **Caching and abuse limits**: registry entries in memory (full reload every
  `refresh_interval`, webhook for changes); negative answers cached 30 s (errors 5 s);
  app answers cached 10 min; one lookup per host at a time; at most 16 outbound lookups
  in flight, 20/s (burst 50) globally and 1/s (burst 20) per client; every per-host
  table bounded (10 000 entries).
- **Proxying**: one pooled transport per backend (HTTP/2 to TLS upstreams, 10 s dial,
  60 s response-header timeout by default), streaming (SSE flushed, WebSocket
  tunnelled), body limit per backend, neutral 502/504 pages.
- **Cache invalidation**: `:5556` accepts the registry webhook and per-backend evictions.

### Headers sent to upstream

Registry route (unchanged, covered by a byte-for-byte golden test):

| Header | Value |
|--------|-------|
| `X-Tenant` | Original request `Host` |
| `X-Forwarded-Host` | Original request `Host` |
| `X-Forwarded-Proto` | `https` |
| `X-Forwarded-For` | client's list + client address |

Backends: see the header contract in [adding-a-project.md](adding-a-project.md)
(`X-Forwarded-For` replaced by the peer address unless the peer is a trusted proxy,
`X-Real-IP` and secret headers always set by the proxy, client copies dropped).

## Internal endpoints

| Port | Bind | Purpose |
|---|---|---|
| 5555 | `127.0.0.1` (+`::1`) | `GET /check-domain?domain=` for `on_demand_tls { ask }` |
| 5556 | all interfaces, published by compose | `POST /cache/invalidate` (`X-Invalidate-Secret`, constant-time compare, 64 KB body, failed attempts throttled per address) |
| 5557 | `127.0.0.1` | `GET /healthz`, `GET /status` (JSON, no secrets) |

They are shared across config reloads (a reload no longer loses the ask endpoint) and
closed when the last config using them is stopped.

Invalidation payloads:

```json
{"domain":"shop.customer.com","action":"upsert","service":"strategy","target":"https://…"}   registry webhook (registry secret)
{"domain":"shop.customer.com","action":"delete"}                                             registry webhook (registry secret)
{"backend":"papergust","domain":"blog.customer.com","action":"delete"}                       backend secret or registry secret
```

## Infrastructure

| Resource | Detail |
|----------|--------|
| **VM** | `proxy` — e2-micro, ubuntu 22.04 |
| **Zone** | europe-west1-b |
| **Static IP** | 34.62.131.107 (reserved address `proxy-ip`) |
| **DNS** | proxy.insert-coin.io → 34.62.131.107 |
| **Ports** | 80, 443, 5556 (firewall: open to the world; the registry on Cloud Run has no fixed egress IP) |
| **Image** | `europe-west1-docker.pkg.dev/insert-coindotio/proxy/proxy` (`:<git sha>`, `:latest`; `:previous` on the VM) |
| **Build** | Caddy 2.9.1 + `certmagic-gcs` v0.1.7 + this module (pinned in `Dockerfile` and `tools/go.mod`) |
| **Cert storage** | GCS bucket `caddy-certs-insert-coindotio` |
| **Cert provider** | Let's Encrypt (ACME) |

## Why a VM (not Cloud Run)?

Caddy needs to listen on ports 80 and 443 for HTTP/HTTPS and handle its own TLS. Cloud
Run only exposes a single port behind Google's load balancer, so on-demand TLS doesn't
work there.

## Deployment

CI/CD is `.github/workflows/deploy.yml`:

1. **test** (also on pull requests): `go vet`, `go test -race`, and `caddy fmt` +
   `caddy validate` of the repo Caddyfile with the image's exact Caddy build
   (`tools/caddy`).
2. **deploy** (push to `main` / manual): build, push `:<sha>` and `:latest`; on the VM
   tag the running image `:previous`, pull `:<sha>`, recreate the container, wait up to
   ~90 s for `/healthz`; if it does not become healthy, restore `:previous` and fail.

The workflow ships only the image. `/opt/proxy/Caddyfile`, `docker-compose.yml` and
`.env` on the VM change only with `scripts/update-vm-config.sh` (diff, validate,
apply, automatic rollback if unhealthy) or by hand. An image update with an unchanged
Caddyfile keeps serving exactly as before.

### Rollback

Image (on the VM):

```bash
cd /opt/proxy && sudo docker tag europe-west1-docker.pkg.dev/insert-coindotio/proxy/proxy:previous \
  europe-west1-docker.pkg.dev/insert-coindotio/proxy/proxy:latest && sudo docker compose up -d --force-recreate --no-deps caddy
```

Any older build: `sudo docker pull …/proxy:<git sha>` and tag that as `:latest` the
same way. Config: `scripts/update-vm-config.sh` keeps each previous version in
`/opt/proxy/backup-<timestamp>/`; copy those files back and recreate the container.

### Local checks

```bash
go vet ./... && go test -race ./...            # unit, golden, in-process Caddy tests
bash scripts/e2e-local.sh                      # real Caddy binary, internal CA, fake services
(cd tools && go build -o /tmp/caddy ./caddy)   # the image's Caddy, without Docker
```

## Environment Variables (on VM)

Stored in `/opt/proxy/.env` (mode 600), populated from GCP Secret Manager during
initial setup; `.env.example` lists every name with placeholders.

| Variable | Source |
|----------|--------|
| `REGISTRY_API_URL` | `https://registry-nfj5ea5zxa-ew.a.run.app` (the registry service URL; not a secret) |
| `REGISTRY_API_KEY` | Secret Manager (`registry-api-key`) |
| `INVALIDATE_SECRET` | Secret Manager (`caddy-invalidate-secret`) |
| `GCS_CERT_BUCKET` | `caddy-certs-insert-coindotio` |
| `GCP_PROJECT_ID` | `insert-coindotio` (also used by docker-compose for the image path) |
| `CACHE_REFRESH_INTERVAL` | `5m` |
| `PAPERGUST_*` | only once the papergust backend is enabled (see `.env.example`) |

## Files on the VM

```
/opt/proxy/
├── .env                  # environment variables
├── Caddyfile             # caddy config (mounted read-only)
├── docker-compose.yml    # single caddy service
└── backup-*/             # previous Caddyfile/compose (update-vm-config.sh)
```

## Setup Scripts

- `scripts/gcp-create.sh` — provisions VM, static IP, firewall rules
- `scripts/vm-setup.sh` — bootstraps Docker, pulls image, writes config, starts container
  (embeds copies of `Caddyfile` and `docker-compose.yml`; a test keeps them identical)
- `scripts/update-vm-config.sh` — pushes the repo's Caddyfile/compose to the VM safely
- `scripts/e2e-local.sh` — local end-to-end run without Docker

## Capacity (e2-micro)

An e2-micro has 2 shared vCPUs with a **sustained share of 0.25 vCPU** (it may burst to
2 vCPUs for short periods) and 1 GB RAM, of which the OS and Docker take roughly
300–400 MB. Estimates, not measurements on this VM:

- **Proxying** keep-alive requests costs well under a millisecond of CPU each, so
  steady traffic of a few hundred requests per second is plausible while bursting, and
  roughly a quarter of that sustained. Cloud Run latency, not the proxy, dominates
  response times.
- **TLS handshakes** are the first CPU bottleneck: a full ECDSA handshake costs on the
  order of 1–2 ms of CPU, so sustained new-connection rates in the low hundreds per
  second exhaust the 0.25 vCPU share (browsers reuse connections and resume sessions,
  so this is a flood or crawler scenario). Certificate issuance itself is rare and
  bounded by Let's Encrypt.
- **Memory per connection**: about 10–40 KB per idle keep-alive connection (HTTP/2 and
  TLS buffers on the high side), plus Caddy's baseline of ~50–80 MB. Ten thousand
  open connections therefore need several hundred MB: the second bottleneck, and the
  one that takes the VM down (OOM) rather than just slowing it.

Watch: GCP console → VM → Observability (CPU utilisation persistently above ~25 %
means it is living on burst; install the Ops Agent for memory), `sudo docker stats`,
`free -m`, the container's `/status` (lookup counters, throttling) and the logs
(`sudo docker compose -f /opt/proxy/docker-compose.yml logs --tail=100`).

Resizing (e.g. to e2-small, 0.5 vCPU sustained / 2 GB, or e2-medium): stop → change
machine type → start. The reserved static IP stays attached, Docker and the container
come back by themselves (`restart: unless-stopped`); expect a minute or two of downtime.

```bash
gcloud compute instances stop proxy --zone=europe-west1-b
gcloud compute instances set-machine-type proxy --zone=europe-west1-b --machine-type=e2-small
gcloud compute instances start proxy --zone=europe-west1-b
```

## Useful Commands

```bash
# SSH into the VM
gcloud compute ssh proxy --zone=europe-west1-b

# Check container status (and health)
sudo docker ps

# View logs
sudo docker compose -f /opt/proxy/docker-compose.yml logs --tail=50

# Status page (backends, cache sizes, last registry refresh; no secrets)
sudo docker compose -f /opt/proxy/docker-compose.yml exec -T caddy wget -q -O - http://127.0.0.1:5557/status

# Would this host be served / get a certificate?
sudo docker compose -f /opt/proxy/docker-compose.yml exec -T caddy wget -S -O /dev/null 'http://127.0.0.1:5555/check-domain?domain=shop.customer.com'

# Restart after config change (prefer scripts/update-vm-config.sh)
cd /opt/proxy && sudo docker compose up -d --force-recreate

# Manual image update
sudo docker pull europe-west1-docker.pkg.dev/insert-coindotio/proxy/proxy:latest
cd /opt/proxy && sudo docker compose up -d --force-recreate --no-deps caddy
```
