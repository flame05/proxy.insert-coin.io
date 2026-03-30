#!/usr/bin/env bash
# Create GCP infrastructure for the Caddy proxy.
# Run locally with: bash scripts/gcp-create.sh
set -euo pipefail

GCP_PROJECT_ID="insert-coindotio"
REGION="europe-west1"
ZONE="${REGION}-b"
VM_NAME="proxy"
SA_EMAIL="proxy-cloudrun@${GCP_PROJECT_ID}.iam.gserviceaccount.com"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

gcloud config set project "${GCP_PROJECT_ID}"

echo "==> Enabling Compute Engine API"
gcloud services enable compute.googleapis.com --quiet

echo "==> Reserving static IP"
gcloud compute addresses create proxy-ip \
  --region="${REGION}" \
  --description="Static IP for Caddy proxy"

STATIC_IP=$(gcloud compute addresses describe proxy-ip --region="${REGION}" --format='value(address)')
echo "    Reserved: ${STATIC_IP}"

echo "==> Creating firewall rules"
gcloud compute firewall-rules create default-allow-http \
  --allow=tcp:80 \
  --target-tags=http-server \
  --source-ranges=0.0.0.0/0 \
  --description="Allow HTTP"

gcloud compute firewall-rules create default-allow-https \
  --allow=tcp:443 \
  --target-tags=https-server \
  --source-ranges=0.0.0.0/0 \
  --description="Allow HTTPS"

gcloud compute firewall-rules create allow-invalidation \
  --allow=tcp:5556 \
  --target-tags=https-server \
  --source-ranges=0.0.0.0/0 \
  --description="Allow cache invalidation from registry"

echo "==> Creating e2-micro VM with startup script"
gcloud compute instances create "${VM_NAME}" \
  --zone="${ZONE}" \
  --machine-type=e2-micro \
  --image-family=ubuntu-2204-lts \
  --image-project=ubuntu-os-cloud \
  --service-account="${SA_EMAIL}" \
  --scopes=cloud-platform \
  --address=proxy-ip \
  --tags=http-server,https-server \
  --metadata-from-file=startup-script="${SCRIPT_DIR}/vm-setup.sh"

echo ""
echo "==> Done!"
echo "    VM:        ${VM_NAME} (${ZONE})"
echo "    Static IP: ${STATIC_IP}"
echo "    Point proxy.insert-coin.io A record → ${STATIC_IP}"
echo ""
echo "    Monitor startup script progress:"
echo "    gcloud compute ssh ${VM_NAME} --zone=${ZONE} -- 'sudo journalctl -u google-startup-scripts -f'"
