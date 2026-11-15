package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/caddyserver/certmagic"
)

func init() {
	caddy.RegisterModule(Permission{})
}

// Permission is an optional on-demand TLS permission module that makes the
// same decision as the :5555 ask endpoint, in process:
//
//	on_demand_tls {
//		permission registry_proxy
//	}
//
// Unlike the HTTP ask endpoint (whose only caller is Caddy on loopback), it
// sees the TLS client's address, so the per-source lookup budget applies to
// the clients that trigger certificate checks with random SNI names.
type Permission struct{}

func (Permission) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.permission.registry_proxy",
		New: func() caddy.Module { return new(Permission) },
	}
}

// UnmarshalCaddyfile accepts `permission registry_proxy` with no options.
func (p *Permission) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	return nil
}

// CertificateAllowed implements caddytls.OnDemandPermission.
func (p *Permission) CertificateAllowed(ctx context.Context, name string) error {
	source := ""
	if hello, ok := ctx.Value(certmagic.ClientHelloInfoCtxKey).(*tls.ClientHelloInfo); ok && hello != nil && hello.Conn != nil {
		source = sourceKey(hello.Conn.RemoteAddr().String())
	}
	var lastErr error
	for _, rp := range activeInstances() {
		ok, err := rp.allowCertificate(ctx, name, source)
		if ok {
			return nil
		}
		if err != nil && !errors.Is(err, errAskDenied) && !errors.Is(err, errRegistryNotFound) {
			lastErr = err
		}
	}
	if lastErr != nil {
		return fmt.Errorf("%s: %w (%v)", name, caddytls.ErrPermissionDenied, sanitizeErr(lastErr))
	}
	return fmt.Errorf("%s: %w", name, caddytls.ErrPermissionDenied)
}

var (
	_ caddytls.OnDemandPermission = (*Permission)(nil)
	_ caddyfile.Unmarshaler       = (*Permission)(nil)
)
