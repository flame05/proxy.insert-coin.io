package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
	"golang.org/x/time/rate"
)

// Internal endpoints (ask, invalidation, status) listen on fixed ports, but
// Caddy provisions the new config before it cleans up the old one on every
// reload. Binding the same port from the new instance would fail (that was
// the old behaviour: after a reload the ask endpoint was gone). Instead each
// address is one process-wide server kept in a UsagePool: every instance that
// uses it takes a reference in Provision and drops it in Cleanup, and the
// server only closes when the last reference goes. The handlers do not
// belong to an instance; they consult the set of live instances, so during a
// reload both old and new answer (either is correct) and afterwards only the
// new one does.

var (
	internalServers = caddy.NewUsagePool()

	activeMu  sync.RWMutex
	instances []*RegistryProxy
)

func registerInstance(rp *RegistryProxy) {
	activeMu.Lock()
	defer activeMu.Unlock()
	instances = append(instances, rp)
}

func unregisterInstance(rp *RegistryProxy) {
	activeMu.Lock()
	defer activeMu.Unlock()
	for i, x := range instances {
		if x == rp {
			instances = append(instances[:i:i], instances[i+1:]...)
			return
		}
	}
}

// activeInstances returns the live instances, newest first.
func activeInstances() []*RegistryProxy {
	activeMu.RLock()
	defer activeMu.RUnlock()
	out := make([]*RegistryProxy, len(instances))
	for i, x := range instances {
		out[len(instances)-1-i] = x
	}
	return out
}

type internalServer struct {
	kind  string
	addr  string
	srvs  []*http.Server
	done  sync.WaitGroup
	addrs []string
}

// Destruct implements caddy.Destructor: called when the last instance that
// uses this address is cleaned up.
func (s *internalServer) Destruct() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var errs []error
	for _, srv := range s.srvs {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, err)
			srv.Close()
		}
	}
	s.done.Wait()
	return errors.Join(errs...)
}

// listenInternal binds addr for kind. "127.0.0.1:P" / "localhost:P" also
// binds [::1]:P when available, because Caddy's ask URL says "localhost".
func listenInternal(kind, addr string, handler http.Handler, logger *zap.Logger) (*internalServer, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%s listen address %q: %w", kind, addr, err)
	}
	binds := []string{addr}
	optional := map[string]bool{}
	if host == "localhost" || host == "127.0.0.1" {
		binds = []string{net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)}
		optional[binds[1]] = true
	}
	s := &internalServer{kind: kind, addr: addr}
	for _, a := range binds {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			if optional[a] {
				continue
			}
			for _, srv := range s.srvs {
				srv.Close()
			}
			return nil, fmt.Errorf("%s endpoint: %w", kind, err)
		}
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          zap.NewStdLog(logger),
		}
		s.srvs = append(s.srvs, srv)
		s.addrs = append(s.addrs, ln.Addr().String())
		s.done.Add(1)
		go func() {
			defer s.done.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error(kind+" endpoint stopped", zap.Error(err))
			}
		}()
	}
	logger.Info(kind+" endpoint listening", zap.Strings("addresses", s.addrs))
	return s, nil
}

// acquireInternal takes a reference on the shared server for kind at addr,
// creating it if needed.
func (rp *RegistryProxy) acquireInternal(kind, addr string, handler func() http.Handler) {
	if addr == "" || addr == "off" {
		return
	}
	key := kind + "|" + addr
	_, _, err := internalServers.LoadOrNew(key, func() (caddy.Destructor, error) {
		return listenInternal(kind, addr, handler(), rp.logger.Named(kind))
	})
	if err != nil {
		// Same policy as before: a busy internal port must not keep the
		// proxy from serving traffic, but it is loud.
		rp.logger.Error("internal endpoint unavailable", zap.String("endpoint", kind), zap.String("address", addr), zap.Error(err))
		return
	}
	rp.acquired = append(rp.acquired, key)
}

func (rp *RegistryProxy) releaseInternal() {
	for _, key := range rp.acquired {
		if _, err := internalServers.Delete(key); err != nil {
			rp.logger.Warn("closing internal endpoint", zap.String("endpoint", key), zap.Error(err))
		}
	}
	rp.acquired = nil
}

// ---------------------------------------------------------------- ask

// allowCertificate is the single decision for "may a certificate be issued
// for this name": some static exact host, the registry, or an app's ask
// endpoint (also for hosts under a wildcard pattern) must vouch for it.
func (rp *RegistryProxy) allowCertificate(ctx context.Context, name, source string) (bool, error) {
	host, ok := normalizeHost(name)
	if !ok {
		return false, nil
	}
	r, err := rp.resolve(ctx, host, source, true)
	return r != nil, err
}

// newAskHandler serves GET /check-domain?domain=<name> for Caddy's
// on_demand_tls ask: 200 = issue, 404 = no, 400 = malformed, 429 = budget
// spent (Caddy treats every non-2xx as "no"). insts returns the instances to
// consult.
func newAskHandler(insts func() []*RegistryProxy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		domain := r.URL.Query().Get("domain")
		if domain == "" {
			http.Error(w, "missing domain param", http.StatusBadRequest)
			return
		}
		if _, ok := normalizeHost(domain); !ok {
			http.Error(w, "invalid domain", http.StatusBadRequest)
			return
		}
		// Caddy itself asks from loopback; per-source budgets only apply to
		// other callers (the endpoint is loopback-only by default anyway).
		source := sourceKey(r.RemoteAddr)
		throttled := false
		for _, rp := range insts() {
			ok, err := rp.allowCertificate(r.Context(), domain, source)
			if ok {
				w.WriteHeader(http.StatusOK)
				return
			}
			if errors.Is(err, errThrottled) {
				throttled = true
			}
		}
		if throttled {
			http.Error(w, "too many lookups", http.StatusTooManyRequests)
			return
		}
		http.Error(w, "domain not registered", http.StatusNotFound)
	})
}

// ---------------------------------------------------------- invalidate

// InvalidateRequest is the JSON payload for cache invalidation. Without
// Backend it is the registry webhook (unchanged). With Backend it evicts
// cached ask decisions for Domain in that backend, so the next request asks
// the app again.
type InvalidateRequest struct {
	Domain  string `json:"domain"`
	Action  string `json:"action"` // "upsert" or "delete"
	Service string `json:"service,omitempty"`
	Target  string `json:"target,omitempty"`
	Backend string `json:"backend,omitempty"`
}

const maxInvalidateBody = 64 << 10

// secretEqual compares in constant time, independent of length.
func secretEqual(got, want string) bool {
	if want == "" {
		return false
	}
	a := sha256.Sum256([]byte(got))
	b := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// invalidateLimiter throttles failed authentication per source.
type invalidateLimiter struct {
	perSource *ttlLRU[string, *rate.Limiter]
}

func newInvalidateHandler(insts func() []*RegistryProxy) http.Handler {
	lim := &invalidateLimiter{perSource: newTTLLRU[string, *rate.Limiter](4096)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cache/invalidate" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		src := r.RemoteAddr
		if h, _, err := net.SplitHostPort(src); err == nil {
			src = h
		}
		bucket := lim.perSource.GetOrSet(src, 10*time.Minute, func() *rate.Limiter {
			return rate.NewLimiter(rate.Every(6*time.Second), 10) // 10 bad tries, then 10/min
		})
		if bucket.Tokens() < 1 {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxInvalidateBody)
		var req InvalidateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid body", http.StatusBadRequest)
			return
		}
		secret := r.Header.Get("X-Invalidate-Secret")

		authorized, applied := false, false
		for _, rp := range insts() {
			a, ok, err := rp.applyInvalidation(req, secret)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			authorized = authorized || a
			applied = applied || ok
		}
		if !authorized {
			bucket.Allow() // spend a token only on failures
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !applied && req.Backend != "" {
			http.Error(w, "unknown backend", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

// applyInvalidation applies req to rp if secret authorises it. It reports
// whether the secret was accepted by this instance and whether anything was
// applied. A non-nil error is a malformed request.
func (rp *RegistryProxy) applyInvalidation(req InvalidateRequest, secret string) (authorized, applied bool, err error) {
	validAction := req.Action == "upsert" || req.Action == "delete"
	if req.Backend == "" {
		if rp.cache == nil || !secretEqual(secret, rp.InvalidateSecret) {
			return false, false, nil
		}
		if !validAction {
			return true, false, errors.New("unknown action")
		}
		host, ok := normalizeHost(req.Domain)
		if !ok {
			return true, false, errors.New("invalid domain")
		}
		switch req.Action {
		case "upsert":
			rp.cache.Upsert(req.Domain, req.Service, req.Target)
			rp.regNegative.Delete(host)
		case "delete":
			rp.cache.Delete(req.Domain)
		}
		rp.logger.Info("cache invalidated", zap.String("domain", req.Domain), zap.String("action", req.Action))
		return true, true, nil
	}

	b := rp.backendByName[req.Backend]
	if b == nil {
		// The registry secret is accepted for any backend name, so a typo
		// gets a clear 404 rather than 401.
		return secretEqual(secret, rp.InvalidateSecret), false, nil
	}
	if !secretEqual(secret, rp.InvalidateSecret) && !secretEqual(secret, b.InvalidateSecret) {
		return false, false, nil
	}
	if !validAction {
		return true, false, errors.New("unknown action")
	}
	host, ok := normalizeHost(req.Domain)
	if !ok {
		return true, false, errors.New("invalid domain")
	}
	b.decisions.Delete(host)
	rp.logger.Info("backend cache invalidated", zap.String("backend", b.Name), zap.String("domain", host), zap.String("action", req.Action))
	return true, true, nil
}

// --------------------------------------------------------------- status

type instanceStatus struct {
	Registry *struct {
		URL string `json:"url"` // scheme://host only
		registryStatus
		NegativeCached int `json:"negative_cached"`
	} `json:"registry,omitempty"`
	Backends []backendStatus `json:"backends"`
	Lookups  struct {
		Calls     int64 `json:"calls"`
		Throttled int64 `json:"throttled"`
		Failures  int64 `json:"failures"`
		InFlight  int   `json:"in_flight"`
	} `json:"lookups"`
	Provisioned time.Time `json:"provisioned"`
}

func (rp *RegistryProxy) status() instanceStatus {
	var s instanceStatus
	if rp.cache != nil {
		s.Registry = &struct {
			URL string `json:"url"`
			registryStatus
			NegativeCached int `json:"negative_cached"`
		}{URL: redactURL(rp.RegistryURL), registryStatus: rp.cache.status(), NegativeCached: rp.regNegative.Len()}
	}
	s.Backends = []backendStatus{}
	for _, b := range rp.backends {
		s.Backends = append(s.Backends, b.status())
	}
	s.Lookups.Calls = rp.gate.calls.Load()
	s.Lookups.Throttled = rp.gate.throttled.Load()
	s.Lookups.Failures = rp.gate.failures.Load()
	s.Lookups.InFlight = len(rp.gate.sem)
	s.Provisioned = rp.provisioned
	return s
}

func redactURL(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		if k := strings.LastIndexByte(rest, '@'); k >= 0 {
			rest = rest[k+1:]
		}
		return raw[:i+3] + rest
	}
	return ""
}

func newStatusHandler(insts func() []*RegistryProxy) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(insts()) == 0 {
			http.Error(w, "no active config", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		out := struct {
			Instances []instanceStatus `json:"instances"`
		}{Instances: []instanceStatus{}}
		for _, rp := range insts() {
			out.Instances = append(out.Instances, rp.status())
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(out)
	})
	return mux
}
