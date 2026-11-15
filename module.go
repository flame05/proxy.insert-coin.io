package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/dustin/go-humanize"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(RegistryProxy{})
	httpcaddyfile.RegisterHandlerDirective("registry_proxy", parseCaddyfile)
}

// RegistryProxy is a Caddy module that routes requests by host: static host
// patterns of configured backends first, then the domain registry (the
// original behaviour, unchanged), then backends whose app answers an ask
// endpoint. The same resolution gates on-demand TLS certificates.
type RegistryProxy struct {
	// Original options. Their JSON and Caddyfile forms are unchanged.
	RegistryURL      string `json:"registry_url"`
	RegistryAPIKey   string `json:"registry_api_key"`
	InvalidateSecret string `json:"invalidate_secret,omitempty"`
	RefreshInterval  string `json:"refresh_interval,omitempty"`

	// Backends are additional projects (see Backend).
	Backends []*Backend `json:"backends,omitempty"`

	// PositiveTTL is how long an app's "yes" from its ask endpoint is
	// cached (default 10m). Registry entries do not expire; they follow the
	// registry's full refresh and webhook.
	PositiveTTL caddy.Duration `json:"positive_ttl,omitempty"`
	// NegativeTTL is how long a "no" (registry 404 or ask non-200) is cached
	// (default 30s). Errors are cached for min(5s, NegativeTTL).
	NegativeTTL caddy.Duration `json:"negative_ttl,omitempty"`
	// MaxHosts bounds every per-host and per-source table (default 10000).
	MaxHosts int `json:"max_hosts,omitempty"`
	// LookupTimeout bounds one registry/ask lookup (default 10s, the
	// registry client's timeout before this change).
	LookupTimeout caddy.Duration `json:"lookup_timeout,omitempty"`
	// LookupConcurrency caps outbound lookups in flight (default 16).
	LookupConcurrency int `json:"lookup_concurrency,omitempty"`
	// LookupRate / LookupBurst is the global token bucket for outbound
	// lookups of uncached names, per second (default 20, burst 50).
	LookupRate  float64 `json:"lookup_rate,omitempty"`
	LookupBurst int     `json:"lookup_burst,omitempty"`
	// SourceRate / SourceBurst is the same per client address (IPv4, or
	// IPv6 /64), per second (default 1, burst 20). Negative disables it.
	SourceRate  float64 `json:"source_rate,omitempty"`
	SourceBurst int     `json:"source_burst,omitempty"`

	// Internal listeners; "off" disables one.
	AskListen        string `json:"ask_listen,omitempty"`        // default 127.0.0.1:5555
	InvalidateListen string `json:"invalidate_listen,omitempty"` // default :5556 (only with a secret)
	StatusListen     string `json:"status_listen,omitempty"`     // default 127.0.0.1:5557

	// AccessLog logs one line per proxied request (no query strings, no
	// header values).
	AccessLog bool `json:"access_log,omitempty"`

	cache             *DomainCache
	regNegative       *ttlLRU[string, struct{}]
	gate              *lookupGate
	matcher           *hostMatcher
	backends          []*backend
	backendByName     map[string]*backend
	askBackends       []*backend
	serviceBackend    map[string]*backend
	legacy            *httputil.ReverseProxy
	registryTransport *http.Transport
	lookupTransport   *http.Transport
	positiveTTL       time.Duration
	negativeTTL       time.Duration
	errorTTL          time.Duration
	provisioned       time.Time

	logger    *zap.Logger
	accessLog *zap.Logger
	cancel    context.CancelFunc
	wg        *sync.WaitGroup
	acquired  []string
}

const (
	defaultAskListen        = "127.0.0.1:5555"
	defaultInvalidateListen = ":5556"
	defaultStatusListen     = "127.0.0.1:5557"
)

func (RegistryProxy) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.registry_proxy",
		New: func() caddy.Module { return new(RegistryProxy) },
	}
}

func (rp *RegistryProxy) Provision(ctx caddy.Context) error {
	rp.wg = new(sync.WaitGroup)
	rp.logger = ctx.Logger()
	rp.accessLog = rp.logger.Named("access")

	if rp.RegistryURL == "" && len(rp.Backends) == 0 {
		return fmt.Errorf("registry_url is required")
	}
	if rp.RegistryURL != "" && rp.RegistryAPIKey == "" {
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
		if d <= 0 {
			return fmt.Errorf("invalid refresh_interval: must be positive")
		}
		interval = d
	}

	if err := rp.applyDefaults(); err != nil {
		return err
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	rp.cancel = cancel
	rp.gate = newLookupGate(bgCtx, rp.LookupConcurrency, time.Duration(rp.LookupTimeout),
		rp.LookupRate, rp.LookupBurst, max(rp.SourceRate, 0), rp.SourceBurst, rp.MaxHosts)
	rp.regNegative = newTTLLRU[string, struct{}](rp.MaxHosts)
	rp.lookupTransport = newUpstreamTransport(5*time.Second, time.Duration(rp.LookupTimeout), false)
	rp.registryTransport = newUpstreamTransport(10*time.Second, 0, false)
	rp.legacy = rp.newLegacyProxy()

	if err := rp.provisionBackends(); err != nil {
		return err
	}

	if rp.RegistryURL != "" {
		rp.cache = NewDomainCache(rp.RegistryURL, rp.RegistryAPIKey, rp.logger)
		// Load all domains at startup
		if err := rp.cache.LoadAll(ctx); err != nil {
			rp.logger.Warn("initial cache load failed, will retry in background", zap.String("error", sanitizeErr(err)))
		}
		rp.wg.Add(1)
		rp.cache.StartBackgroundRefresh(bgCtx, interval, rp.wg.Done)
	}
	for _, b := range rp.backends {
		if b.HealthPath != "" {
			rp.wg.Add(1)
			b.startHealth(bgCtx, rp.wg.Done)
		}
	}

	// Internal endpoints, shared across config reloads (see internal.go).
	rp.acquireInternal("ask", rp.AskListen, func() http.Handler {
		mux := http.NewServeMux()
		mux.Handle("/check-domain", newAskHandler(activeInstances))
		return mux
	})
	if rp.needsInvalidation() {
		rp.acquireInternal("invalidate", rp.InvalidateListen, func() http.Handler {
			return newInvalidateHandler(activeInstances)
		})
	}
	rp.acquireInternal("status", rp.StatusListen, func() http.Handler {
		return newStatusHandler(activeInstances)
	})

	rp.provisioned = time.Now()
	registerInstance(rp)
	return nil
}

func (rp *RegistryProxy) applyDefaults() error {
	if rp.PositiveTTL == 0 {
		rp.PositiveTTL = caddy.Duration(10 * time.Minute)
	}
	if rp.NegativeTTL == 0 {
		rp.NegativeTTL = caddy.Duration(30 * time.Second)
	}
	if rp.PositiveTTL < 0 || rp.NegativeTTL < 0 {
		return fmt.Errorf("cache TTLs must be positive")
	}
	rp.positiveTTL = time.Duration(rp.PositiveTTL)
	rp.negativeTTL = time.Duration(rp.NegativeTTL)
	rp.errorTTL = min(5*time.Second, rp.negativeTTL)
	if rp.MaxHosts == 0 {
		rp.MaxHosts = 10000
	}
	if rp.MaxHosts < 0 {
		return fmt.Errorf("max_hosts must be positive")
	}
	if rp.LookupTimeout == 0 {
		rp.LookupTimeout = caddy.Duration(10 * time.Second)
	}
	if rp.LookupTimeout < 0 {
		return fmt.Errorf("lookup_timeout must be positive")
	}
	if rp.LookupConcurrency == 0 {
		rp.LookupConcurrency = 16
	}
	if rp.LookupConcurrency < 0 {
		return fmt.Errorf("lookup_concurrency must be positive")
	}
	if rp.LookupRate == 0 {
		rp.LookupRate = 20
	}
	if rp.LookupBurst == 0 {
		rp.LookupBurst = 50
	}
	if rp.LookupRate < 0 || rp.LookupBurst < 0 {
		return fmt.Errorf("lookup_rate must be positive")
	}
	if rp.SourceRate == 0 {
		rp.SourceRate = 1
	}
	if rp.SourceBurst == 0 {
		rp.SourceBurst = 20
	}
	if rp.AskListen == "" {
		rp.AskListen = defaultAskListen
	}
	if rp.InvalidateListen == "" {
		rp.InvalidateListen = defaultInvalidateListen
	}
	if rp.StatusListen == "" {
		rp.StatusListen = defaultStatusListen
	}
	return nil
}

func (rp *RegistryProxy) provisionBackends() error {
	repl := caddy.NewReplacer()
	rp.matcher = newHostMatcher()
	rp.backendByName = map[string]*backend{}
	rp.serviceBackend = map[string]*backend{}
	for _, cfg := range rp.Backends {
		if cfg == nil {
			continue
		}
		b, err := rp.provisionBackend(cfg, repl)
		if err != nil {
			return err
		}
		if _, dup := rp.backendByName[b.Name]; dup {
			return fmt.Errorf("backend %q is defined twice", b.Name)
		}
		rp.backendByName[b.Name] = b
		rp.backends = append(rp.backends, b)
		for _, h := range b.Hosts {
			if err := rp.matcher.add(h, b); err != nil {
				return fmt.Errorf("backend %s: %w", b.Name, err)
			}
		}
		if b.askURL != nil {
			rp.askBackends = append(rp.askBackends, b)
		}
		for _, svc := range b.RegistryServices {
			if other, dup := rp.serviceBackend[svc]; dup {
				return fmt.Errorf("registry_service %q is claimed by backends %q and %q", svc, other.Name, b.Name)
			}
			rp.serviceBackend[svc] = b
		}
	}
	if len(rp.serviceBackend) > 0 && rp.RegistryURL == "" {
		return fmt.Errorf("registry_service needs registry_url")
	}
	return nil
}

func (rp *RegistryProxy) needsInvalidation() bool {
	if rp.InvalidateSecret != "" {
		return true
	}
	for _, b := range rp.backends {
		if b.InvalidateSecret != "" {
			return true
		}
	}
	return false
}

func (rp *RegistryProxy) Cleanup() error {
	unregisterInstance(rp)
	if rp.cancel != nil {
		rp.cancel()
	}
	if rp.wg != nil {
		rp.wg.Wait()
	}
	rp.releaseInternal()
	for _, t := range []*http.Transport{rp.registryTransport, rp.lookupTransport} {
		if t != nil {
			t.CloseIdleConnections()
		}
	}
	for _, b := range rp.backends {
		b.transport.CloseIdleConnections()
	}
	return nil
}

// clientAddrs returns {client_ip} (which honours the server's
// trusted_proxies / client_ip_headers), the TCP peer address and whether the
// peer is a trusted proxy.
func clientAddrs(r *http.Request) (clientIP, peerIP string, trusted bool) {
	peerIP = r.RemoteAddr
	if h, _, err := net.SplitHostPort(peerIP); err == nil {
		peerIP = h
	}
	clientIP = peerIP
	if v, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && v != "" {
		clientIP = v
	}
	trusted, _ = caddyhttp.GetVar(r.Context(), caddyhttp.TrustedProxyVarKey).(bool)
	return clientIP, peerIP, trusted
}

func (rp *RegistryProxy) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	start := time.Now()
	clientIP, peerIP, trusted := clientAddrs(r)

	host, ok := normalizeHost(r.Host)
	var rt *route
	var err error
	if ok {
		rt, err = rp.resolve(r.Context(), host, sourceKey(clientIP), false)
	}
	if rt == nil {
		if errors.Is(err, errThrottled) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return nil
		}
		http.Error(w, "domain not found", http.StatusBadGateway)
		return nil
	}

	ri := &reqInfo{host: host, rawHost: r.Host, clientIP: clientIP, peerIP: peerIP, trusted: trusted, scheme: "http"}
	if r.TLS != nil {
		ri.scheme = "https"
	}
	ri.repl, _ = r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)

	var p *httputil.ReverseProxy
	if rt.entry != nil {
		target, err := rt.entry.targetURL()
		if err != nil {
			rp.logger.Error("invalid target URL", zap.String("target", rt.entry.Target), zap.Error(err))
			http.Error(w, "bad upstream", http.StatusBadGateway)
			return nil
		}
		ri.target = target
	}
	if rt.backend == nil {
		p = rp.legacy
	} else {
		b := rt.backend
		if ri.target == nil {
			ri.target = b.upstream
		}
		if b.MaxBodyBytes > 0 {
			if r.ContentLength > b.MaxBodyBytes {
				writeErrorPage(w, r, http.StatusRequestEntityTooLarge)
				rp.logAccess(r, rt, ri, http.StatusRequestEntityTooLarge, 0, start)
				return nil
			}
			r.Body = http.MaxBytesReader(w, r.Body, b.MaxBodyBytes)
		}
		p = b.proxy
	}

	r = r.WithContext(context.WithValue(r.Context(), reqInfoKey{}, ri))
	if !rp.AccessLog {
		p.ServeHTTP(w, r)
		return nil
	}
	rec := &statusRecorder{ResponseWriter: w}
	p.ServeHTTP(rec, r)
	rp.logAccess(r, rt, ri, rec.status, rec.bytes, start)
	return nil
}

// logAccess writes one structured line: no query string, no header values,
// no secrets.
func (rp *RegistryProxy) logAccess(r *http.Request, rt *route, ri *reqInfo, status int, size int64, start time.Time) {
	if !rp.AccessLog {
		return
	}
	rp.accessLog.Info("proxied",
		zap.String("host", ri.host),
		zap.String("route", rt.name()),
		zap.String("via", rt.via),
		zap.String("upstream", redactedTarget(ri.target)),
		zap.String("method", r.Method),
		zap.String("path", r.URL.Path),
		zap.String("proto", r.Proto),
		zap.Int("status", status),
		zap.Int64("bytes", size),
		zap.String("client_ip", ri.clientIP),
		zap.Duration("duration", time.Since(start)),
	)
}

func (rp *RegistryProxy) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume directive name
	for d.NextBlock(0) {
		opt := d.Val()
		switch opt {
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

		// ---- options added with backends; all optional
		case "backend":
			b, err := parseBackend(d)
			if err != nil {
				return err
			}
			rp.Backends = append(rp.Backends, b)
		case "positive_ttl", "cache_ttl":
			v, err := durationArg(d)
			if err != nil {
				return err
			}
			rp.PositiveTTL = v
		case "negative_ttl":
			v, err := durationArg(d)
			if err != nil {
				return err
			}
			rp.NegativeTTL = v
		case "lookup_timeout":
			v, err := durationArg(d)
			if err != nil {
				return err
			}
			rp.LookupTimeout = v
		case "max_hosts":
			v, err := intArg(d)
			if err != nil {
				return err
			}
			rp.MaxHosts = v
		case "lookup_concurrency":
			v, err := intArg(d)
			if err != nil {
				return err
			}
			rp.LookupConcurrency = v
		case "lookup_rate":
			r, b, err := rateArgs(d, false)
			if err != nil {
				return err
			}
			rp.LookupRate, rp.LookupBurst = r, b
		case "source_rate":
			r, b, err := rateArgs(d, true)
			if err != nil {
				return err
			}
			rp.SourceRate, rp.SourceBurst = r, b
		case "ask_listen":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rp.AskListen = d.Val()
		case "invalidate_listen":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rp.InvalidateListen = d.Val()
		case "status_listen":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rp.StatusListen = d.Val()
		case "access_log":
			rp.AccessLog = true
			if d.NextArg() {
				switch d.Val() {
				case "on":
				case "off":
					rp.AccessLog = false
				default:
					return d.Errf("access_log: want on or off, got %q", d.Val())
				}
			}
		default:
			return d.Errf("unknown subdirective: %s", d.Val())
		}
		// The four original options are left exactly as they were (a
		// trailing argument is then read as an unknown subdirective, as
		// before). New options reject trailing arguments themselves.
		switch opt {
		case "registry_url", "registry_api_key", "invalidate_secret", "refresh_interval", "backend":
		default:
			if d.NextArg() {
				return d.Errf("%s: unexpected argument %q", opt, d.Val())
			}
		}
	}
	return nil
}

func parseBackend(d *caddyfile.Dispenser) (*Backend, error) {
	if !d.NextArg() {
		return nil, d.Errf("backend needs a name")
	}
	b := &Backend{Name: d.Val()}
	if !validBackendName(b.Name) {
		return nil, d.Errf("backend name %q: use letters, digits, '-' or '_'", b.Name)
	}
	if d.NextArg() {
		return nil, d.ArgErr()
	}
	sawBlock := false
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		sawBlock = true
		opt := d.Val()
		args := d.RemainingArgs()
		need := func(n int) error {
			if len(args) != n {
				return d.Errf("%s: want %d argument(s), got %d", opt, n, len(args))
			}
			return nil
		}
		atLeast := func(n int) error {
			if len(args) < n {
				return d.Errf("%s: want at least %d argument(s)", opt, n)
			}
			return nil
		}
		var err error
		switch opt {
		case "upstream":
			if err = need(1); err == nil {
				b.Upstream = args[0]
			}
		case "hosts":
			if err = atLeast(1); err == nil {
				b.Hosts = append(b.Hosts, args...)
			}
		case "ask":
			if err = need(1); err == nil {
				b.Ask = args[0]
			}
		case "ask_token":
			if err = need(1); err == nil {
				b.AskToken = args[0]
			}
		case "registry_service":
			if err = atLeast(1); err == nil {
				b.RegistryServices = append(b.RegistryServices, args...)
			}
		case "secret_header":
			if err = need(2); err == nil {
				b.SecretHeaders = append(b.SecretHeaders, HeaderValue{Name: args[0], Value: args[1]})
			}
		case "header_up":
			switch {
			case len(args) == 1 && len(args[0]) > 1 && args[0][0] == '-':
				b.HeaderUp = append(b.HeaderUp, HeaderValue{Name: args[0]})
			case len(args) == 2:
				b.HeaderUp = append(b.HeaderUp, HeaderValue{Name: args[0], Value: args[1]})
			default:
				err = d.Errf("header_up: want <name> <value> or -<name>")
			}
		case "real_ip_header":
			if err = need(1); err == nil {
				b.RealIPHeader = args[0]
			}
		case "strip_request_headers":
			if err = atLeast(1); err == nil {
				b.StripRequestHeaders = append(b.StripRequestHeaders, args...)
			}
		case "dial_timeout":
			if err = need(1); err == nil {
				b.DialTimeout, err = parseDur(d, opt, args[0])
			}
		case "response_header_timeout", "response_timeout":
			if err = need(1); err == nil {
				if args[0] == "off" {
					b.ResponseHeaderTimeout = -1
				} else {
					b.ResponseHeaderTimeout, err = parseDur(d, opt, args[0])
				}
			}
		case "max_body":
			if err = need(1); err == nil {
				var n uint64
				n, err = humanize.ParseBytes(args[0])
				if err != nil || n == 0 || n > 1<<40 {
					err = d.Errf("max_body: invalid size %q", args[0])
				}
				b.MaxBodyBytes = int64(n)
			}
		case "health":
			if len(args) < 1 || len(args) > 2 {
				err = d.Errf("health: want <path> [interval]")
			} else {
				b.HealthPath = args[0]
				if len(args) == 2 {
					b.HealthInterval, err = parseDur(d, opt, args[1])
				}
			}
		case "health_interval":
			if err = need(1); err == nil {
				b.HealthInterval, err = parseDur(d, opt, args[0])
			}
		case "invalidate_secret":
			if err = need(1); err == nil {
				b.InvalidateSecret = args[0]
			}
		default:
			err = d.Errf("backend %s: unknown option %q", b.Name, opt)
		}
		if err != nil {
			return nil, err
		}
	}
	if !sawBlock {
		return nil, d.Errf("backend %s: missing { … } block", b.Name)
	}
	return b, nil
}

func parseDur(d *caddyfile.Dispenser, opt, s string) (caddy.Duration, error) {
	v, err := caddy.ParseDuration(s)
	if err != nil || v <= 0 {
		return 0, d.Errf("%s: invalid duration %q", opt, s)
	}
	return caddy.Duration(v), nil
}

func durationArg(d *caddyfile.Dispenser) (caddy.Duration, error) {
	opt := d.Val()
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	return parseDur(d, opt, d.Val())
}

func intArg(d *caddyfile.Dispenser) (int, error) {
	opt := d.Val()
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	n, err := strconv.Atoi(d.Val())
	if err != nil || n <= 0 {
		return 0, d.Errf("%s: want a positive integer, got %q", opt, d.Val())
	}
	return n, nil
}

// rateArgs parses "<per-second> [burst]" (or "off" when allowOff).
func rateArgs(d *caddyfile.Dispenser, allowOff bool) (float64, int, error) {
	opt := d.Val()
	if !d.NextArg() {
		return 0, 0, d.ArgErr()
	}
	if allowOff && d.Val() == "off" {
		return -1, 0, nil
	}
	r, err := strconv.ParseFloat(d.Val(), 64)
	if err != nil || r <= 0 {
		return 0, 0, d.Errf("%s: want a positive rate per second, got %q", opt, d.Val())
	}
	burst := 0
	if d.NextArg() {
		burst, err = strconv.Atoi(d.Val())
		if err != nil || burst <= 0 {
			return 0, 0, d.Errf("%s: want a positive burst, got %q", opt, d.Val())
		}
	}
	return r, burst, nil
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var rp RegistryProxy
	err := rp.UnmarshalCaddyfile(h.Dispenser)
	return &rp, err
}

var (
	_ caddy.Provisioner           = (*RegistryProxy)(nil)
	_ caddy.CleanerUpper          = (*RegistryProxy)(nil)
	_ caddyhttp.MiddlewareHandler = (*RegistryProxy)(nil)
	_ caddyfile.Unmarshaler       = (*RegistryProxy)(nil)
)
