#!/usr/bin/env bash
# Push the repo's Caddyfile and docker-compose.yml to the VM (/opt/proxy).
# The deploy workflow only ships the image; these two files (and .env) live
# on the VM and change only through this script (or by hand).
#
#   bash scripts/update-vm-config.sh            # show the diff, ask, apply
#   bash scripts/update-vm-config.sh --diff     # only show the diff
#   bash scripts/update-vm-config.sh --yes      # apply without asking
#
# What it does on the VM:
#   1. diff -u of the live files against the repo's;
#   2. lists environment variables the new files reference that are missing
#      or empty in /opt/proxy/.env (names only, never values);
#   3. `caddy validate` of the new Caddyfile in a throwaway container of the
#      image that is running now (with the VM's .env), and
#      `docker compose config` of the new compose file;
#   4. backs up the live files to /opt/proxy/backup-<timestamp>/, installs the
#      new ones and recreates the container;
#   5. waits up to ~90 s for /healthz; if the container is not healthy, the
#      backup is restored and the container recreated again (rollback).
#
# Deploy the image that understands the new config first (merge to main),
# then run this: the validation in step 3 fails on an older image.
set -euo pipefail

VM="${VM_NAME:-proxy}"
ZONE="${ZONE:-europe-west1-b}"
MODE="ask"
case "${1:-}" in
  --diff) MODE="diff" ;;
  --yes) MODE="yes" ;;
  "") ;;
  *) echo "usage: $0 [--diff|--yes]" >&2; exit 2 ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="/tmp/proxy-config-update"
LOCAL="$(mktemp -d)"
trap 'rm -rf "$LOCAL"' EXIT

cp "$ROOT/Caddyfile" "$ROOT/docker-compose.yml" "$LOCAL/"
cat > "$LOCAL/apply.sh" <<'REMOTE'
#!/usr/bin/env bash
set -euo pipefail
MODE="$1"
STAGE="$(cd "$(dirname "$0")" && pwd)"
LIVE=/opt/proxy
cd "$LIVE"

echo "==> diff: Caddyfile (live -> repo)"
diff -u "$LIVE/Caddyfile" "$STAGE/Caddyfile" && echo "   (no change)"
echo "==> diff: docker-compose.yml (live -> repo)"
diff -u "$LIVE/docker-compose.yml" "$STAGE/docker-compose.yml" && echo "   (no change)"

echo "==> variables referenced by the new files but missing or empty in $LIVE/.env"
missing=0
# Only non-comment lines count; only the presence of a non-empty value is
# checked, the value is never printed.
for v in $(cat "$STAGE/Caddyfile" "$STAGE/docker-compose.yml" | grep -vE '^[[:space:]]*#' \
           | grep -oE '\{\$[A-Za-z0-9_]+\}|\$\{[A-Za-z0-9_]+\}' | tr -d '{}$' | sort -u); do
  if ! grep -qE "^${v}=.+" "$LIVE/.env"; then
    echo "   MISSING: $v"; missing=1
  fi
done
[ "$missing" = 0 ] && echo "   (none)"

if cmp -s "$LIVE/Caddyfile" "$STAGE/Caddyfile" && cmp -s "$LIVE/docker-compose.yml" "$STAGE/docker-compose.yml"; then
  echo "==> nothing to do"; exit 0
fi
[ "$MODE" = "diff" ] && exit 0
if [ "$missing" = 1 ]; then echo "add the missing variables to $LIVE/.env first" >&2; exit 1; fi

CID="$(docker compose ps -q caddy || true)"
if [ -n "$CID" ]; then IMG="$(docker inspect --format '{{.Image}}' "$CID")"; else IMG="$(grep -oE 'image: .*' "$STAGE/docker-compose.yml" | cut -d' ' -f2 | sed "s/\${GCP_PROJECT_ID}/$(grep -E '^GCP_PROJECT_ID=' "$LIVE/.env" | cut -d= -f2)/")"; fi

echo "==> caddy validate (image $IMG, throwaway container)"
docker run --rm --env-file "$LIVE/.env" -v "$STAGE/Caddyfile:/etc/caddy/Caddyfile:ro" "$IMG" \
  caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
echo "==> docker compose config"
docker compose --project-directory "$LIVE" -f "$STAGE/docker-compose.yml" config -q

if [ "$MODE" != "yes" ]; then
  read -r -p "Apply these changes and restart the proxy? [y/N] " ans
  [ "$ans" = "y" ] || [ "$ans" = "Y" ] || { echo "aborted"; exit 1; }
fi

BACKUP="$LIVE/backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"
cp -p "$LIVE/Caddyfile" "$LIVE/docker-compose.yml" "$BACKUP/"
echo "==> backup in $BACKUP"

healthy() {
  for _ in $(seq 1 30); do
    sleep 3
    if docker compose exec -T caddy wget -q -O /dev/null http://127.0.0.1:5557/healthz 2>/dev/null; then return 0; fi
  done
  return 1
}

install -m 0644 "$STAGE/Caddyfile" "$LIVE/Caddyfile"
install -m 0644 "$STAGE/docker-compose.yml" "$LIVE/docker-compose.yml"
docker compose up -d --force-recreate --no-deps caddy
if healthy; then
  echo "==> applied; proxy healthy"
  docker compose ps
  exit 0
fi

echo "==> NOT healthy after restart; rolling back to $BACKUP" >&2
docker compose logs --tail=60 caddy >&2 || true
cp -p "$BACKUP/Caddyfile" "$BACKUP/docker-compose.yml" "$LIVE/"
docker compose up -d --force-recreate --no-deps caddy
echo "==> rolled back (the old image may not have /healthz; check: docker compose ps, logs)" >&2
exit 1
REMOTE

echo "==> copying files to $VM:$STAGE"
gcloud compute ssh "$VM" --zone="$ZONE" --command="rm -rf $STAGE && mkdir -p $STAGE"
gcloud compute scp --zone="$ZONE" "$LOCAL/Caddyfile" "$LOCAL/docker-compose.yml" "$LOCAL/apply.sh" "$VM:$STAGE/"
gcloud compute ssh "$VM" --zone="$ZONE" -- -t "sudo bash $STAGE/apply.sh $MODE; rc=\$?; rm -rf $STAGE; exit \$rc"
