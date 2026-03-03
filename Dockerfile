FROM caddy:2.9-builder AS builder

COPY go.mod go.sum /src/
WORKDIR /src
RUN go mod download

COPY . /src

RUN xcaddy build \
    --output /usr/bin/caddy \
    --with github.com/grafana/certmagic-gcs \
    --with github.com/insert-coin/proxy=/src

FROM caddy:2.9-alpine

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY Caddyfile /etc/caddy/Caddyfile

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
