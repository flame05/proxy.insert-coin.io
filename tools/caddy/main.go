// Command caddy builds the same Caddy as the Dockerfile (Caddy 2.9.1 +
// certmagic-gcs v0.1.7 + this repo's registry_proxy module) without Docker or
// xcaddy. It is used to validate Caddyfiles in CI and for local end-to-end
// runs:
//
//	cd tools && go build -o /tmp/caddy ./caddy && /tmp/caddy adapt --config ../Caddyfile
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/grafana/certmagic-gcs"
	_ "github.com/insert-coin/proxy"
)

func main() {
	caddycmd.Main()
}
