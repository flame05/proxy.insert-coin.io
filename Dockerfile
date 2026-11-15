FROM caddy:2.9-builder AS builder

COPY go.mod go.sum /src/
WORKDIR /src
RUN go mod download

COPY . /src

# Versions are pinned: an unpinned certmagic-gcs resolves to its latest
# release, and v0.1.8+ require Go 1.26 and Caddy 2.11 (the build would fail
# or silently upgrade Caddy). v0.1.7 is what the image deployed on 2026-03-30
# was built with. tools/go.mod pins the same set for tests and CI validation;
# change both together.
RUN xcaddy build v2.9.1 \
    --output /usr/bin/caddy \
    --with github.com/grafana/certmagic-gcs@v0.1.7 \
    --with github.com/insert-coin/proxy=/src

FROM caddy:2.9-alpine

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY Caddyfile /etc/caddy/Caddyfile

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
