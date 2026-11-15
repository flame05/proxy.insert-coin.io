package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

// errAskDenied is an app's definitive "no" for a host.
var errAskDenied = errors.New("ask endpoint denied host")

// HeaderValue is one header set on requests to a backend.
type HeaderValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Backend is one project behind the proxy, configured with a `backend`
// block inside `registry_proxy`.
type Backend struct {
	// Name identifies the backend in logs, the status page and per-backend
	// invalidation requests.
	Name string `json:"name"`
	// Upstream is the base URL requests are proxied to (scheme and host,
	// optional base path that is prefixed to the request path).
	Upstream string `json:"upstream,omitempty"`
	// Hosts are static host patterns: exact names or "*.example.com".
	Hosts []string `json:"hosts,omitempty"`
	// Ask is the app's membership endpoint: GET {ask}?domain=<host>&token=<token>,
	// 200 = serve the host and issue a certificate, anything else = no.
	Ask      string `json:"ask,omitempty"`
	AskToken string `json:"ask_token,omitempty"`
	// RegistryServices claims registry entries whose `service` is one of
	// these: they are proxied to the entry's target with this backend's
	// header policy, timeouts and limits instead of the legacy registry
	// behaviour.
	RegistryServices []string `json:"registry_services,omitempty"`
	// SecretHeaders are sent verbatim (no placeholder expansion at request
	// time) and any client-sent header of the same name is dropped.
	SecretHeaders []HeaderValue `json:"secret_headers,omitempty"`
	// HeaderUp sets request headers; values may use request placeholders
	// such as {host} or {client_ip}. A name starting with "-" deletes it.
	HeaderUp []HeaderValue `json:"header_up,omitempty"`
	// RealIPHeader receives the client address ({client_ip}, which honours
	// the server's trusted_proxies), overwriting any client-sent value.
	RealIPHeader string `json:"real_ip_header,omitempty"`
	// StripRequestHeaders are removed from the client request.
	StripRequestHeaders []string `json:"strip_request_headers,omitempty"`

	DialTimeout           caddy.Duration `json:"dial_timeout,omitempty"`
	ResponseHeaderTimeout caddy.Duration `json:"response_header_timeout,omitempty"`
	MaxBodyBytes          int64          `json:"max_body_bytes,omitempty"`

	// HealthPath, when set, is polled on the upstream every HealthInterval;
	// the result is reported on the status page (routing is unaffected).
	HealthPath     string         `json:"health_path,omitempty"`
	HealthInterval caddy.Duration `json:"health_interval,omitempty"`

	// InvalidateSecret lets this backend's app evict its own hosts through
	// the invalidation endpoint without knowing the registry's secret.
	InvalidateSecret string `json:"invalidate_secret,omitempty"`
}

// backend is a provisioned Backend.
type backend struct {
	Backend

	upstream  *url.URL
	askURL    *url.URL
	transport *http.Transport
	proxy     *httputil.ReverseProxy
	askClient *http.Client
	decisions *ttlLRU[string, bool]
	logger    *zap.Logger

	stripSet []string // canonical header names removed from client requests

	healthMu     sync.Mutex
	healthOK     *bool
	healthStatus int
	healthAt     time.Time
	healthErr    string
}

const (
	defaultBackendDialTimeout     = 10 * time.Second
	defaultBackendResponseTimeout = 60 * time.Second
	defaultHealthInterval         = 30 * time.Second
)

// provisionBackend validates b and builds its transport and proxy.
func (rp *RegistryProxy) provisionBackend(cfg *Backend, repl *caddy.Replacer) (*backend, error) {
	b := &backend{Backend: *cfg, logger: rp.logger.With(zap.String("backend", cfg.Name))}
	if !validBackendName(b.Name) {
		return nil, fmt.Errorf("backend name %q: use letters, digits, '-' or '_'", b.Name)
	}
	expand := func(s string) string { return strings.TrimSpace(repl.ReplaceKnown(s, "")) }

	if u := expand(b.Upstream); u != "" {
		pu, err := parseUpstreamURL(u)
		if err != nil {
			return nil, fmt.Errorf("backend %s: upstream: %w", b.Name, err)
		}
		b.upstream = pu
	}
	if a := expand(b.Ask); a != "" {
		pu, err := parseUpstreamURL(a)
		if err != nil {
			return nil, fmt.Errorf("backend %s: ask: %w", b.Name, err)
		}
		b.askURL = pu
	}
	b.AskToken = expand(b.AskToken)
	b.InvalidateSecret = expand(b.InvalidateSecret)

	if b.upstream == nil && (len(b.Hosts) > 0 || b.askURL != nil) {
		return nil, fmt.Errorf("backend %s: upstream is required when hosts or ask is set", b.Name)
	}
	if len(b.Hosts) == 0 && b.askURL == nil && len(b.RegistryServices) == 0 {
		return nil, fmt.Errorf("backend %s: needs at least one of hosts, ask or registry_service", b.Name)
	}
	if b.AskToken != "" && b.askURL == nil {
		return nil, fmt.Errorf("backend %s: ask_token without ask", b.Name)
	}
	if b.HealthPath != "" {
		if b.upstream == nil {
			return nil, fmt.Errorf("backend %s: health needs an upstream", b.Name)
		}
		if !strings.HasPrefix(b.HealthPath, "/") {
			return nil, fmt.Errorf("backend %s: health path must start with /", b.Name)
		}
	}
	if b.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("backend %s: max_body must not be negative", b.Name)
	}

	seen := map[string]bool{}
	addStrip := func(name string) {
		c := textproto.CanonicalMIMEHeaderKey(strings.TrimPrefix(name, "-"))
		if c != "" && !seen[c] {
			seen[c] = true
			b.stripSet = append(b.stripSet, c)
		}
	}
	// Never forwarded from the client to a backend: our own routing and
	// client-address headers.
	for _, h := range []string{"X-Real-IP", "X-Tenant", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-For", "Forwarded"} {
		addStrip(h)
	}
	for i, h := range b.SecretHeaders {
		if !validHeaderName(h.Name) {
			return nil, fmt.Errorf("backend %s: invalid secret_header name %q", b.Name, h.Name)
		}
		v := expand(h.Value)
		if v == "" {
			return nil, fmt.Errorf("backend %s: secret_header %s has an empty value (is the environment variable set?)", b.Name, h.Name)
		}
		b.SecretHeaders[i].Value = v
		addStrip(h.Name)
	}
	for _, h := range b.HeaderUp {
		if !validHeaderName(strings.TrimPrefix(h.Name, "-")) {
			return nil, fmt.Errorf("backend %s: invalid header_up name %q", b.Name, h.Name)
		}
		addStrip(h.Name)
	}
	if b.RealIPHeader != "" {
		if !validHeaderName(b.RealIPHeader) {
			return nil, fmt.Errorf("backend %s: invalid real_ip_header %q", b.Name, b.RealIPHeader)
		}
		addStrip(b.RealIPHeader)
	}
	for _, h := range b.StripRequestHeaders {
		if !validHeaderName(h) {
			return nil, fmt.Errorf("backend %s: invalid strip_request_headers name %q", b.Name, h)
		}
		addStrip(h)
	}

	dial := time.Duration(b.DialTimeout)
	if dial <= 0 {
		dial = defaultBackendDialTimeout
	}
	respTimeout := time.Duration(b.ResponseHeaderTimeout)
	if respTimeout == 0 {
		respTimeout = defaultBackendResponseTimeout
	}
	if respTimeout < 0 {
		respTimeout = 0 // explicit "off"
	}
	b.transport = newUpstreamTransport(dial, respTimeout, true)
	b.proxy = &httputil.ReverseProxy{
		Rewrite:      b.rewrite,
		Transport:    b.transport,
		ErrorHandler: rp.errorHandler(b.Name),
		ErrorLog:     zap.NewStdLog(b.logger),
	}
	if b.askURL != nil {
		b.askClient = &http.Client{
			Transport: rp.lookupTransport,
			// A redirect is not a yes.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	b.decisions = newTTLLRU[string, bool](rp.MaxHosts)
	return b, nil
}

func parseUpstreamURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%q: scheme must be http or https", s)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%q: missing host", s)
	}
	if u.User != nil {
		return nil, fmt.Errorf("upstream URL must not contain credentials")
	}
	return u, nil
}

func validBackendName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 {
			continue
		}
		return false
	}
	return true
}

// ask calls the app's membership endpoint for host.
func (b *backend) ask(ctx context.Context, host string) (bool, error) {
	u := *b.askURL
	q := u.Query()
	q.Set("domain", host)
	if b.AskToken != "" {
		q.Set("token", b.AskToken)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "registry-proxy-ask/1")
	resp, err := b.askClient.Do(req)
	if err != nil {
		return false, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		return true, nil
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		// Not a decision about the host: cache briefly.
		return false, fmt.Errorf("ask endpoint returned %d", resp.StatusCode)
	default:
		return false, errAskDenied
	}
}

// reqInfo carries per-request data from ServeHTTP to the proxy callbacks.
type reqInfo struct {
	host     string   // normalised host
	rawHost  string   // Host header as received
	target   *url.URL // upstream (registry target or backend upstream)
	clientIP string   // {client_ip}: honours trusted_proxies
	peerIP   string   // TCP peer
	trusted  bool     // peer is a trusted proxy (server trusted_proxies)
	scheme   string
	repl     *caddy.Replacer
}

type reqInfoKey struct{}

func infoFrom(r *http.Request) *reqInfo {
	ri, _ := r.Context().Value(reqInfoKey{}).(*reqInfo)
	return ri
}

// rewrite applies the backend header policy. ReverseProxy has already
// removed hop-by-hop headers and Forwarded/X-Forwarded-* from pr.Out.
func (b *backend) rewrite(pr *httputil.ProxyRequest) {
	ri := infoFrom(pr.In)
	pr.SetURL(ri.target) // scheme, host, joined path; Host header = upstream host
	h := pr.Out.Header
	for _, name := range b.stripSet {
		h.Del(name)
	}

	// X-Forwarded-For: same policy as Caddy's reverse_proxy. From a peer in
	// the server's trusted_proxies the incoming list is kept and the peer
	// appended; from anyone else the client's list is discarded and replaced
	// by the peer address. Either way the last entry is the address this
	// proxy saw, which is what an app trusting N hops counts from.
	xff := ri.peerIP
	if ri.trusted {
		if prior := strings.Join(pr.In.Header.Values("X-Forwarded-For"), ", "); prior != "" {
			xff = prior + ", " + ri.peerIP
		}
	}
	h.Set("X-Forwarded-For", xff)
	h.Set("X-Forwarded-Host", ri.host)
	h.Set("X-Forwarded-Proto", ri.scheme)
	if b.RealIPHeader != "" {
		h.Set(b.RealIPHeader, ri.clientIP)
	}
	for _, hv := range b.HeaderUp {
		if strings.HasPrefix(hv.Name, "-") {
			h.Del(hv.Name[1:])
			continue
		}
		v := hv.Value
		if ri.repl != nil {
			v = ri.repl.ReplaceAll(v, "")
		}
		h.Set(hv.Name, v)
	}
	for _, hv := range b.SecretHeaders {
		h.Set(hv.Name, hv.Value)
	}
}

// startHealth polls HealthPath until ctx is done.
func (b *backend) startHealth(ctx context.Context, done func()) {
	interval := time.Duration(b.HealthInterval)
	if interval <= 0 {
		interval = defaultHealthInterval
	}
	u := *b.upstream
	u.Path = strings.TrimSuffix(u.Path, "/") + b.HealthPath
	u.RawQuery = ""
	client := &http.Client{Transport: b.transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	check := func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		req.Header.Set("User-Agent", "registry-proxy-health/1")
		for _, hv := range b.SecretHeaders {
			req.Header.Set(hv.Name, hv.Value)
		}
		resp, err := client.Do(req)
		status, errStr := 0, ""
		if err != nil {
			errStr = sanitizeErr(err)
		} else {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			status = resp.StatusCode
		}
		ok := err == nil && status >= 200 && status < 400
		b.healthMu.Lock()
		changed := b.healthOK == nil || *b.healthOK != ok
		b.healthOK, b.healthStatus, b.healthAt, b.healthErr = &ok, status, time.Now(), errStr
		b.healthMu.Unlock()
		if changed && ctx.Err() == nil {
			if ok {
				b.logger.Info("backend healthy", zap.Int("status", status))
			} else {
				b.logger.Warn("backend unhealthy", zap.Int("status", status), zap.String("error", errStr))
			}
		}
	}
	go func() {
		defer done()
		check()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				check()
			}
		}
	}()
}

type backendStatus struct {
	Name             string   `json:"name"`
	Upstream         string   `json:"upstream,omitempty"` // scheme://host only
	Hosts            []string `json:"hosts,omitempty"`
	Ask              string   `json:"ask,omitempty"` // scheme://host/path, no query
	RegistryServices []string `json:"registry_services,omitempty"`
	CachedDecisions  int      `json:"cached_decisions"`
	Health           *struct {
		OK        bool      `json:"ok"`
		Status    int       `json:"status,omitempty"`
		CheckedAt time.Time `json:"checked_at"`
		Error     string    `json:"error,omitempty"`
	} `json:"health,omitempty"`
}

func (b *backend) status() backendStatus {
	s := backendStatus{Name: b.Name, Hosts: b.Hosts, RegistryServices: b.RegistryServices, CachedDecisions: b.decisions.Len()}
	if b.upstream != nil {
		s.Upstream = b.upstream.Scheme + "://" + b.upstream.Host
	}
	if b.askURL != nil {
		s.Ask = b.askURL.Scheme + "://" + b.askURL.Host + b.askURL.Path
	}
	b.healthMu.Lock()
	if b.healthOK != nil {
		s.Health = &struct {
			OK        bool      `json:"ok"`
			Status    int       `json:"status,omitempty"`
			CheckedAt time.Time `json:"checked_at"`
			Error     string    `json:"error,omitempty"`
		}{*b.healthOK, b.healthStatus, b.healthAt, b.healthErr}
	}
	b.healthMu.Unlock()
	return s
}
