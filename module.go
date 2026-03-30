package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(RegistryProxy{})
	httpcaddyfile.RegisterHandlerDirective("registry_proxy", parseCaddyfile)
}

// RegistryProxy is a Caddy module that routes requests based on the domain registry.
type RegistryProxy struct {
	RegistryURL      string `json:"registry_url"`
	RegistryAPIKey   string `json:"registry_api_key"`
	InvalidateSecret string `json:"invalidate_secret,omitempty"`
	RefreshInterval  string `json:"refresh_interval,omitempty"`

	cache     *DomainCache
	logger    *zap.Logger
	cancel    context.CancelFunc
	askSrv    *http.Server
	invSrv    *http.Server
}

func (RegistryProxy) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.registry_proxy",
		New: func() caddy.Module { return new(RegistryProxy) },
	}
}

func (rp *RegistryProxy) Provision(ctx caddy.Context) error {
	rp.logger = ctx.Logger()

	if rp.RegistryURL == "" {
		return fmt.Errorf("registry_url is required")
	}
	if rp.RegistryAPIKey == "" {
		return fmt.Errorf("registry_api_key is required")
	}

	// Allow env var fallback for invalidate secret
	if rp.InvalidateSecret == "" {
		rp.InvalidateSecret = os.Getenv("INVALIDATE_SECRET")
	}

	interval := 5 * time.Minute
	if rp.RefreshInterval != "" {
		d, err := time.ParseDuration(rp.RefreshInterval)
		if err != nil {
			return fmt.Errorf("invalid refresh_interval: %w", err)
		}
		interval = d
	}

	rp.cache = NewDomainCache(rp.RegistryURL, rp.RegistryAPIKey, rp.logger)

	// Load all domains at startup
	if err := rp.cache.LoadAll(ctx); err != nil {
		rp.logger.Warn("initial cache load failed, will retry in background", zap.Error(err))
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	rp.cancel = cancel
	rp.cache.StartBackgroundRefresh(bgCtx, interval)

	// Start internal ask endpoint for on-demand TLS gating
	askMux := http.NewServeMux()
	askMux.Handle("/check-domain", NewAskHandler(rp.cache))
	rp.askSrv = &http.Server{Addr: ":5555", Handler: askMux}
	go func() {
		rp.logger.Info("ask endpoint listening on :5555")
		if err := rp.askSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			rp.logger.Error("ask server error", zap.Error(err))
		}
	}()

	// Start internal invalidation endpoint
	if rp.InvalidateSecret != "" {
		invMux := http.NewServeMux()
		invMux.Handle("/cache/invalidate", NewInvalidateHandler(rp.cache, rp.InvalidateSecret, rp.logger))
		rp.invSrv = &http.Server{Addr: ":5556", Handler: invMux}
		go func() {
			rp.logger.Info("invalidation endpoint listening on :5556")
			if err := rp.invSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				rp.logger.Error("invalidation server error", zap.Error(err))
			}
		}()
	}

	return nil
}

func (rp *RegistryProxy) Cleanup() error {
	if rp.cancel != nil {
		rp.cancel()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if rp.askSrv != nil {
		rp.askSrv.Shutdown(shutdownCtx)
	}
	if rp.invSrv != nil {
		rp.invSrv.Shutdown(shutdownCtx)
	}
	return nil
}

func (rp *RegistryProxy) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	host := r.Host

	entry := rp.cache.Lookup(host)
	if entry == nil {
		// Cache miss — try the registry API directly
		entry = rp.cache.LookupFromAPI(r.Context(), host)
	}
	if entry == nil {
		http.Error(w, "domain not found", http.StatusBadGateway)
		return nil
	}

	target, err := url.Parse(entry.Target)
	if err != nil {
		rp.logger.Error("invalid target URL", zap.String("target", entry.Target), zap.Error(err))
		http.Error(w, "bad upstream", http.StatusBadGateway)
		return nil
	}

	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host

			// Set headers for the upstream service
			req.Header.Set("X-Tenant", host)
			req.Header.Set("X-Forwarded-Host", host)
			req.Header.Set("X-Forwarded-Proto", "https")
		},
	}

	proxy.ServeHTTP(w, r)
	return nil
}

func (rp *RegistryProxy) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume directive name
	for d.NextBlock(0) {
		switch d.Val() {
		case "registry_url":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rp.RegistryURL = d.Val()
		case "registry_api_key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rp.RegistryAPIKey = d.Val()
		case "invalidate_secret":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rp.InvalidateSecret = d.Val()
		case "refresh_interval":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rp.RefreshInterval = d.Val()
		default:
			return d.Errf("unknown subdirective: %s", d.Val())
		}
	}
	return nil
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var rp RegistryProxy
	err := rp.UnmarshalCaddyfile(h.Dispenser)
	return &rp, err
}

// InvalidateRequest is the JSON payload for cache invalidation.
type InvalidateRequest struct {
	Domain  string `json:"domain"`
	Action  string `json:"action"` // "upsert" or "delete"
	Service string `json:"service,omitempty"`
	Target  string `json:"target,omitempty"`
}

// NewInvalidateHandler creates an HTTP handler for cache invalidation.
func NewInvalidateHandler(cache *DomainCache, secret string, logger *zap.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if s := r.Header.Get("X-Invalidate-Secret"); s != secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		var req InvalidateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}

		switch req.Action {
		case "upsert":
			cache.Upsert(req.Domain, req.Service, req.Target)
		case "delete":
			cache.Delete(req.Domain)
		default:
			http.Error(w, "unknown action", http.StatusBadRequest)
			return
		}

		logger.Info("cache invalidated",
			zap.String("domain", req.Domain),
			zap.String("action", req.Action),
		)
		w.WriteHeader(http.StatusOK)
	})
}

// NewAskHandler creates an HTTP handler for on-demand TLS gating.
func NewAskHandler(cache *DomainCache) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := r.URL.Query().Get("domain")
		if domain == "" {
			http.Error(w, "missing domain param", http.StatusBadRequest)
			return
		}

		// Check local cache first
		if entry := cache.Lookup(domain); entry != nil {
			w.WriteHeader(http.StatusOK)
			return
		}

		// Cache miss — check registry API (also populates cache for next time)
		if entry := cache.LookupFromAPI(r.Context(), domain); entry != nil {
			w.WriteHeader(http.StatusOK)
			return
		}

		http.Error(w, "domain not registered", http.StatusNotFound)
	})
}

var (
	_ caddy.Provisioner           = (*RegistryProxy)(nil)
	_ caddy.CleanerUpper          = (*RegistryProxy)(nil)
	_ caddyhttp.MiddlewareHandler = (*RegistryProxy)(nil)
	_ caddyfile.Unmarshaler       = (*RegistryProxy)(nil)
)
