# Adding a project or a domain

One Caddy on the `proxy` VM (34.62.131.107, `proxy.insert-coin.io`) serves every
project. For each request host the `registry_proxy` module decides, in this order:

1. **Static host patterns** of a `backend` block (`hosts papergust.com *.papergust.com`).
2. **The registry** (`registry.insert-coin.io`): the original behaviour for the strategy
   platforms, unchanged.
3. **Backends with an `ask` endpoint**, in the order they are declared: the project's
   own app says whether it serves the host.

Nobody claims the host → `502 domain not found`, and no certificate is ever issued
for it. The same decision gates on-demand TLS (the `:5555` ask endpoint Caddy calls
before ordering a certificate), with one stricter rule: a host matched only by a
*wildcard* pattern gets a certificate only if that backend's `ask` endpoint says yes
(otherwise anyone could make the proxy order a certificate for `random123.papergust.com`).

There are three ways to add something.

## A. A domain in the registry (strategy platforms, anything simple)

```bash
curl -X POST https://registry.insert-coin.io/domains \
  -H "X-API-Key: $REGISTRY_API_KEY" -H "Content-Type: application/json" \
  -d '{"domain":"shop.customer.com","service":"strategy","target":"https://app-xyz.a.run.app"}'
```

The registry notifies the proxy (`:5556` webhook), so the domain works within
seconds; the proxy also reloads the full list every `refresh_interval`. Requests are
forwarded to the target's scheme and host (its path is ignored) with exactly the
headers the platforms have always received:

| Header | Value |
|---|---|
| `Host` | the target's host |
| `X-Tenant`, `X-Forwarded-Host` | the `Host` header as the client sent it |
| `X-Forwarded-Proto` | `https` |
| `X-Forwarded-For` | the client's list with the client address appended |
| everything else | forwarded as sent by the client (including any `X-Real-IP`) |

An app reached this way must not trust `X-Real-IP`, `X-Forwarded-For` entries other
than the last one, or any header a client could send. If a registry-routed project
needs a shared secret or a trustworthy `X-Real-IP`, give it a backend that claims its
service name: its entries then use the backend header policy below, still sent to
each entry's own target.

```caddyfile
backend blog {
	registry_service blog
	secret_header X-Proxy-Secret {$BLOG_PROXY_SECRET}
	real_ip_header X-Real-IP
}
```

## B. A static host pattern (the project's own domains)

```caddyfile
backend papergust {
	upstream {$PAPERGUST_UPSTREAM}
	hosts papergust.com www.papergust.com *.papergust.com
	...
}
```

Exact names are served and get a certificate on demand. `*.example.com` matches
exactly one label (`a.example.com`, not `example.com` or `a.b.example.com`) and is
routed without asking anyone, but certificates for those names follow the wildcard
rule above. Let's Encrypt allows 50 certificates per registered domain per week, so a
project with many subdomains should instead terminate them with one wildcard
certificate in its own site block (e.g. a Cloudflare Origin CA certificate when
Cloudflare is in front), placed **before** the `https://` catch-all:

```caddyfile
papergust.com, *.papergust.com {
	tls /etc/caddy/certs/papergust-origin.pem /etc/caddy/certs/papergust-origin.key
	registry_proxy {
		import papergust_backend   # a snippet holding the backend block
	}
}
```

(A second `registry_proxy` needs no `registry_url` when it only has backends; the
internal endpoints are shared between instances.)

## C. An app with an ask endpoint (customer-owned domains, e.g. papergust)

The app decides which hosts it serves:

```
GET {ask}?domain=<host>&token=<ask_token>
→ 200            serve the host and issue a certificate
→ anything else  no (a 3xx is a no; 5xx/429 count as "app unavailable")
```

The proxy normalises the host first (lower case, no port, no trailing dot; IP literals
and malformed names are refused without asking), asks at most once per host at a time,
and caches the answer: yes for `positive_ttl` (10 min), no for `negative_ttl` (30 s),
app errors for 5 s. When the app adds or removes a domain it can make that take effect
at once:

```bash
curl -X POST http://34.62.131.107:5556/cache/invalidate \
  -H "X-Invalidate-Secret: $PAPERGUST_INVALIDATE_SECRET" \
  -d '{"backend":"papergust","domain":"blog.customer.com","action":"delete"}'
```

`action` is `delete` or `upsert`; both drop the cached decision so the next request
asks again. The backend's own `invalidate_secret` only works for that backend (the
registry's secret works for all). Removing a domain does not revoke its certificate;
it stops being served immediately and is not renewed.

### The backend block

```caddyfile
backend <name> {
	upstream https://app-xyz.a.run.app        # required with hosts/ask; a base path is prefixed
	hosts example.com *.example.com           # static patterns (optional)
	ask https://app-xyz.a.run.app/edge/check  # membership endpoint (optional)
	ask_token {$APP_ASK_TOKEN}                # sent as ?token=
	registry_service <service…>               # claim registry entries (optional)
	secret_header X-Proxy-Secret {$APP_PROXY_SECRET}  # verbatim; client copy dropped
	header_up X-Something {host}              # placeholders allowed; "-Name" deletes
	real_ip_header X-Real-IP                  # = {client_ip}; client copy dropped
	strip_request_headers X-Debug X-Internal  # removed from client requests
	dial_timeout 10s                          # default 10s
	response_header_timeout 60s               # default 60s; "off" for none
	max_body 10MB                             # default unlimited; 413 above it
	health /api/v1/health [30s]               # polled; shown on the status page only
	invalidate_secret {$APP_INVALIDATE_SECRET}
}
```

Values may use `{$ENV}` (substituted when the Caddyfile is read; an unset variable is
an error for one-argument options) or `{env.NAME}` (read at provisioning). A secret
that ends up empty is a configuration error, never an empty header.

### Header contract for backends (what the app receives)

| Header | Value | Notes |
|---|---|---|
| `Host` | upstream host | Cloud Run routes on it |
| `X-Forwarded-Host` | original host, normalised (`blog.customer.com`) | client value dropped |
| `X-Forwarded-Proto` | `https` | client value dropped |
| `X-Forwarded-For` | see below | |
| `real_ip_header` (`X-Real-IP`) | `{client_ip}` | overwrites any client value |
| `secret_header` (`X-Proxy-Secret`) | the configured secret | any client copy dropped |
| `X-Tenant`, `Forwarded` | not sent | client values dropped |
| hop-by-hop headers | removed | `Connection`, `Upgrade` handled for WebSocket |

**`X-Forwarded-For` policy: replace, unless the peer is a trusted proxy.** It is the
same rule as Caddy's own `reverse_proxy`: when the TCP peer is in the server's
`trusted_proxies` (e.g. Cloudflare's ranges), the incoming list is kept and the peer
appended; from anyone else the client's list is discarded and the header is just the
peer address. Either way the **last** entry is the address this proxy saw. Cloud Run
then appends one more entry, so an app trusting 2 hops (papergust:
`TRUSTED_PROXY_HOPS=2`) takes the entry 2 from the right, which is always the address
this proxy saw and never a value the client chose. Replacing (rather than appending to
an untrusted list) also keeps a client from inflating the header. The registry route
keeps its historical append behaviour for compatibility.

`{client_ip}` is the TCP peer unless the Caddyfile sets `servers { trusted_proxies …
client_ip_headers … }`; then it is the address the trusted proxy reports (needed if
Cloudflare fronts some hosts, otherwise every visitor looks like Cloudflare).

Streaming works as-is: Server-Sent Events are flushed immediately, WebSocket upgrades
are tunnelled. Upstream failures return a small neutral page (502, or 504 on timeout)
without internal details.

## DNS the customer sets

| Customer wants | Record |
|---|---|
| a subdomain (`blog.customer.com`) | `CNAME proxy.insert-coin.io` (or a branded name, e.g. `domains.papergust.com`, which is an `A 34.62.131.107`, **DNS only** if in Cloudflare) |
| the apex (`customer.com`) | `A 34.62.131.107` (or ALIAS/flattened CNAME where the DNS host offers it) |

Also: no `AAAA` record for the name (the VM has no IPv6, so clients using it fail and
Let's Encrypt may validate over IPv6), and if the zone has `CAA` records they must
allow `letsencrypt.org`.

## How certificates are issued and limited

* Issued on the first TLS handshake for a name that has no certificate yet, after the
  decision above says yes; Let's Encrypt validates over the same connection path, so
  the name's DNS must already point at the VM. Stored in the GCS bucket
  `caddy-certs-insert-coindotio`; renewals ask the same question, so a removed domain
  is not renewed.
* The ask endpoint listens on `127.0.0.1:5555` only. Unknown names cost at most one
  registry lookup and one ask per app per `negative_ttl`; outbound lookups for new names
  are capped globally (`lookup_rate 20 50`: 20/s, burst 50), at 16 in flight, 10 s
  each, and every per-host table is bounded (`max_hosts`, 10 000). A flood of random
  names therefore gets `no` answers from memory and a bounded trickle of lookups.
  During such a flood a genuinely new domain may be refused for a moment (Caddy
  simply retries on the next handshake).
* For a per-client budget on handshakes (the HTTP ask only ever sees Caddy as its
  caller) replace `ask …` with `permission registry_proxy` in `on_demand_tls`: the
  same decision, in process, with `source_rate` applied to each TLS client address.
* Let's Encrypt limits to keep in mind: 50 certificates per registered domain per week,
  300 new orders per account per 3 hours, 5 failed validations per hostname per hour.

## Testing a new host

1. **The decision**, on the VM (does not issue anything):
   ```bash
   gcloud compute ssh proxy --zone=europe-west1-b -- \
     "sudo docker compose -f /opt/proxy/docker-compose.yml exec -T caddy \
      wget -S -O /dev/null 'http://127.0.0.1:5555/check-domain?domain=blog.customer.com'"
   ```
   `200` = it would be served and get a certificate.
2. **Once the record exists at the authoritative DNS** but before resolvers have it
   (or to bypass a local cache), go straight to the VM:
   ```bash
   curl -v --resolve blog.customer.com:443:34.62.131.107 https://blog.customer.com/
   ```
   The first request triggers issuance (a few seconds). Do not do this while the
   authoritative DNS still points elsewhere: validation fails and counts against the
   5-failures-per-hour limit.
3. **The whole flow locally**, without any real DNS or ACME:
   `bash scripts/e2e-local.sh` runs the same Caddy build with its internal CA and fake
   registry/app and checks routing, headers and certificate decisions with
   `curl --resolve … -k`.
4. **The status page** (no secrets): backends, cache sizes, last registry refresh,
   lookup counters, health:
   ```bash
   gcloud compute ssh proxy --zone=europe-west1-b -- \
     "sudo docker compose -f /opt/proxy/docker-compose.yml exec -T caddy wget -q -O - http://127.0.0.1:5557/status"
   ```

## Adding a backend, step by step

1. Add the `backend` block to the repo `Caddyfile` (and the same text to
   `scripts/vm-setup.sh`; `go test` fails if they differ) and the new variable names to
   `.env.example`.
2. Merge to `main` (the workflow tests, builds and deploys the image; the VM's
   Caddyfile is not touched).
3. Add the variables to `/opt/proxy/.env` on the VM (`sudo nano /opt/proxy/.env`).
4. `bash scripts/update-vm-config.sh`: shows the diff and any missing variables,
   validates, applies, rolls back by itself if the proxy is unhealthy afterwards.
5. Test as above.
