#!/usr/bin/env bash
# Local end-to-end run without Docker: builds the same Caddy as the image
# (tools/caddy), starts fake registry / papergust app / legacy upstream
# (tools/e2e-fakes), runs Caddy on high ports with its internal CA
# (local_certs: no ACME directory is ever contacted) and checks with curl.
#
#   bash scripts/e2e-local.sh            # PERMISSION=1 to use `permission registry_proxy`
#
# Needs: go, curl, jq. Uses ports 18080-18083, 18443, 15555-15557.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/proxy-e2e.XXXXXX")"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

pass=0; fail=0
check() { # check <description> <condition-command...>
  local desc="$1"; shift
  if "$@"; then echo "  PASS  $desc"; pass=$((pass+1)); else echo "  FAIL  $desc"; fail=$((fail+1)); fi
}

echo "==> building caddy and fakes"
(cd "$ROOT/tools" && go build -o "$WORK/caddy" ./caddy && go build -o "$WORK/fakes" ./e2e-fakes)

ASK_LINE="ask http://localhost:15555/check-domain"
if [ "${PERMISSION:-0}" = "1" ]; then ASK_LINE="permission registry_proxy"; fi

cat > "$WORK/Caddyfile" <<EOF
{
	admin off
	storage file_system $WORK/data
	local_certs
	skip_install_trust
	http_port 18080
	https_port 18443
	on_demand_tls {
		$ASK_LINE
	}
	order registry_proxy before reverse_proxy
}

https:// {
	tls {
		on_demand
	}
	registry_proxy {
		registry_url http://127.0.0.1:18081
		registry_api_key e2e-key
		invalidate_secret e2e-registry-invalidate
		refresh_interval 5m
		ask_listen 127.0.0.1:15555
		invalidate_listen 127.0.0.1:15556
		status_listen 127.0.0.1:15557
		negative_ttl 10m
		access_log
		backend papergust {
			upstream http://127.0.0.1:18082
			hosts papergust.test *.papergust.test
			ask http://127.0.0.1:18082/api/v1/edge/domain-check
			ask_token e2e-ask-token
			secret_header X-Proxy-Secret e2e-proxy-secret
			real_ip_header X-Real-IP
			invalidate_secret e2e-papergust-invalidate
		}
	}
}
EOF

echo "==> starting fakes and caddy ($ASK_LINE)"
"$WORK/fakes" > "$WORK/fakes.log" 2>&1 & PIDS+=($!)
"$WORK/caddy" run --config "$WORK/Caddyfile" --adapter caddyfile > "$WORK/caddy.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 100); do curl -fsS http://127.0.0.1:15557/healthz >/dev/null 2>&1 && break; sleep 0.1; done

C="curl -sS -k --max-time 10"
R=18443

echo "==> 1. registry domain (strategy platform) served as before"
OUT=$($C --resolve client-platform.example.com:$R:127.0.0.1 -H "Host: client-platform.example.com" \
  -H "X-Proxy-Secret: forged" -H "X-Forwarded-For: 6.6.6.6" "https://client-platform.example.com:$R/dash?x=1")
echo "$OUT" | jq -c '{service, uri, host, tenant: .headers["X-Tenant"], xfh: .headers["X-Forwarded-Host"], xfp: .headers["X-Forwarded-Proto"], xff: .headers["X-Forwarded-For"]}'
check "routed to legacy upstream"            test "$(echo "$OUT" | jq -r .service)" = legacy
check "X-Tenant = original host"             test "$(echo "$OUT" | jq -r '.headers["X-Tenant"][0]')" = client-platform.example.com
check "X-Forwarded-Proto https"              test "$(echo "$OUT" | jq -r '.headers["X-Forwarded-Proto"][0]')" = https
check "XFF appended exactly as before"       test "$(echo "$OUT" | jq -r '.headers["X-Forwarded-For"][0]')" = "6.6.6.6, 127.0.0.1"

echo "==> 2. papergust customer domain accepted by the app's ask endpoint"
OUT=$($C --resolve blog.customer-domain.com:$R:127.0.0.1 \
  -H "X-Proxy-Secret: forged-by-client" -H "X-Real-IP: 6.6.6.6" -H "X-Forwarded-For: 6.6.6.6" -H "X-Forwarded-Host: victim.example" \
  "https://blog.customer-domain.com:$R/posts/1")
echo "$OUT" | jq -c '{service, uri, host, secret: .headers["X-Proxy-Secret"], real_ip: .headers["X-Real-Ip"], xff: .headers["X-Forwarded-For"], xfh: .headers["X-Forwarded-Host"], xfp: .headers["X-Forwarded-Proto"]}'
check "routed to papergust"                  test "$(echo "$OUT" | jq -r .service)" = papergust
check "Host = upstream host"                 test "$(echo "$OUT" | jq -r .host)" = 127.0.0.1:18082
check "X-Proxy-Secret is the proxy's (forged one dropped)" test "$(echo "$OUT" | jq -c '.headers["X-Proxy-Secret"]')" = '["e2e-proxy-secret"]'
check "X-Real-IP = client address (overwritten)" test "$(echo "$OUT" | jq -c '.headers["X-Real-Ip"]')" = '["127.0.0.1"]'
check "X-Forwarded-For = peer (client list replaced)" test "$(echo "$OUT" | jq -c '.headers["X-Forwarded-For"]')" = '["127.0.0.1"]'
check "X-Forwarded-Host = original host"     test "$(echo "$OUT" | jq -c '.headers["X-Forwarded-Host"]')" = '["blog.customer-domain.com"]'
check "X-Forwarded-Proto = https"            test "$(echo "$OUT" | jq -c '.headers["X-Forwarded-Proto"]')" = '["https"]'
CERT_SUBJ=$(echo | openssl s_client -connect 127.0.0.1:$R -servername blog.customer-domain.com 2>/dev/null | openssl x509 -noout -subject -issuer 2>/dev/null | tr '\n' ' ')
echo "    certificate: $CERT_SUBJ"
check "certificate issued by Caddy's local CA" bash -c "echo '$CERT_SUBJ' | grep -q 'Caddy Local Authority'"

echo "==> 3. unknown host: no certificate, and no lookup after the first negative answer"
for i in 1 2 3; do
  if $C --resolve unknown.example.org:$R:127.0.0.1 "https://unknown.example.org:$R/" -o /dev/null 2>"$WORK/err$i"; then
    echo "    attempt $i: unexpectedly served"
  else
    echo "    attempt $i: $(tr -d '\n' < "$WORK/err$i" | cut -c1-110)"
  fi
done
REG=$(curl -s http://127.0.0.1:18081/_stats | jq -r '."/domains/unknown.example.org" // 0')
ASKS=$(curl -s http://127.0.0.1:18082/_stats | jq -r '."ask:unknown.example.org" // 0')
echo "    registry lookups for unknown.example.org: $REG, app asks: $ASKS"
check "TLS refused for unknown host"          bash -c "! $C --resolve unknown.example.org:$R:127.0.0.1 https://unknown.example.org:$R/ -o /dev/null 2>/dev/null"
check "exactly one registry lookup"          test "$REG" = 1
check "exactly one app ask"                  test "$ASKS" = 1
check "no certificate stored for it"         bash -c "! find '$WORK/data' -path '*unknown.example.org*' | grep -q ."

echo "==> 4. per-backend invalidation"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:15556/cache/invalidate \
  -H 'X-Invalidate-Secret: wrong' -d '{"backend":"papergust","domain":"blog.customer-domain.com","action":"delete"}')
check "wrong secret -> 401"                  test "$CODE" = 401
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:15556/cache/invalidate \
  -H 'X-Invalidate-Secret: e2e-papergust-invalidate' -d '{"backend":"papergust","domain":"blog.customer-domain.com","action":"delete"}')
check "papergust secret evicts its host -> 200" test "$CODE" = 200
BEFORE=$(curl -s http://127.0.0.1:18082/_stats | jq -r '."ask:blog.customer-domain.com" // 0')
$C --resolve blog.customer-domain.com:$R:127.0.0.1 "https://blog.customer-domain.com:$R/" -o /dev/null
AFTER=$(curl -s http://127.0.0.1:18082/_stats | jq -r '."ask:blog.customer-domain.com" // 0')
check "next request asks the app again ($BEFORE -> $AFTER)" test "$AFTER" -gt "$BEFORE"

echo "==> 5. internal endpoints"
check "ask endpoint answers on loopback"     test "$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1:15555/check-domain?domain=client-platform.example.com')" = 200
curl -s http://127.0.0.1:15557/status | jq -c '.instances[0] | {registry: .registry | {url, entries, negative_cached}, backends: [.backends[] | {name, upstream, ask, cached_decisions}], lookups}'
check "status page has no secrets"           bash -c "! curl -s http://127.0.0.1:15557/status | grep -q -e e2e-key -e e2e-ask-token -e e2e-proxy-secret -e invalidate"
check "access log has no secrets"            bash -c "grep -q '\"msg\":\"proxied\"' '$WORK/caddy.log' && ! grep -q -e e2e-proxy-secret -e e2e-ask-token -e forged '$WORK/caddy.log'"

echo
echo "==> $pass passed, $fail failed"
if [ "$fail" -ne 0 ]; then
  echo "--- caddy.log (tail)"; tail -30 "$WORK/caddy.log"
  exit 1
fi
