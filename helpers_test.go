package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// fakeRegistry is the registry API: GET /domains and GET /domains/{d}.
type fakeRegistry struct {
	*httptest.Server
	mu      sync.Mutex
	entries map[string]string // domain -> target
	service map[string]string // domain -> service (default "strategy")
	calls   map[string]int    // path -> count
	delay   time.Duration
	status  int // non-zero: answer every lookup with this status
}

func newFakeRegistry(t testing.TB, entries map[string]string) *fakeRegistry {
	f := &fakeRegistry{entries: entries, service: map[string]string{}, calls: map[string]int{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls[r.URL.Path]++
		delay, status := f.delay, f.status
		f.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		if r.Header.Get("X-API-Key") != "test-key" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if status != 0 {
			http.Error(w, "{}", status)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/domains" {
			list := []map[string]string{}
			for d, tgt := range f.entries {
				list = append(list, map[string]string{"domain": d, "service": f.svc(d), "target": tgt})
			}
			json.NewEncoder(w).Encode(list)
			return
		}
		d := strings.TrimPrefix(r.URL.Path, "/domains/")
		tgt, ok := f.entries[d]
		if !ok {
			http.Error(w, `{"error":"domain not found"}`, http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"domain": d, "service": f.svc(d), "target": tgt})
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeRegistry) svc(d string) string {
	if s, ok := f.service[d]; ok {
		return s
	}
	return "strategy"
}

func (f *fakeRegistry) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[path]
}

func (f *fakeRegistry) lookups() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for p, c := range f.calls {
		if strings.HasPrefix(p, "/domains/") {
			n += c
		}
	}
	return n
}

func (f *fakeRegistry) set(domain, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[domain] = target
}

// fakeApp is a papergust-like app: an ask endpoint and an echo upstream.
type fakeApp struct {
	*httptest.Server
	mu      sync.Mutex
	allowed map[string]bool
	token   string
	asks    atomic.Int64
	askHold chan struct{} // if non-nil, ask blocks until closed
	last    *http.Request
	lastHdr http.Header
	handler http.HandlerFunc // overrides echo when set
}

func newFakeApp(t testing.TB, token string, allowed ...string) *fakeApp {
	a := &fakeApp{allowed: map[string]bool{}, token: token}
	for _, h := range allowed {
		a.allowed[h] = true
	}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/edge/domain-check" {
			a.asks.Add(1)
			a.mu.Lock()
			hold := a.askHold
			a.mu.Unlock()
			if hold != nil {
				<-hold
			}
			q := r.URL.Query()
			a.mu.Lock()
			ok := q.Get("token") == a.token && a.allowed[q.Get("domain")]
			a.mu.Unlock()
			if ok {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		a.mu.Lock()
		a.last = r
		a.lastHdr = r.Header.Clone()
		h := a.handler
		a.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("app:" + r.Host + r.URL.RequestURI()))
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *fakeApp) allow(h string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.allowed[h] = true
}

func (a *fakeApp) lastHeader() http.Header {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastHdr
}

func (a *fakeApp) askURL() string { return a.URL + "/api/v1/edge/domain-check" }

// provisionTest provisions rp with internal listeners off (unless set) and
// cleans it up at the end of the test.
func provisionTest(t testing.TB, rp *RegistryProxy) *RegistryProxy {
	t.Helper()
	if rp.AskListen == "" {
		rp.AskListen = "off"
	}
	if rp.StatusListen == "" {
		rp.StatusListen = "off"
	}
	if rp.InvalidateListen == "" {
		rp.InvalidateListen = "off"
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	if err := rp.Provision(ctx); err != nil {
		cancel()
		t.Fatalf("provision: %v", err)
	}
	t.Cleanup(func() {
		rp.Cleanup()
		cancel()
	})
	return rp
}

// serve sends r through rp.ServeHTTP the way Caddy would (with a vars map
// in the context so {client_ip} logic can be exercised).
func serve(rp *RegistryProxy, r *http.Request, vars map[string]any) *httptest.ResponseRecorder {
	if vars == nil {
		vars = map[string]any{}
	}
	ctx := context.WithValue(r.Context(), caddyhttp.VarsCtxKey, vars)
	repl := caddy.NewReplacer()
	ctx = context.WithValue(ctx, caddy.ReplacerCtxKey, repl)
	r = r.WithContext(ctx)
	repl.Set("http.request.host", r.Host)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, r, nil)
	return w
}

func only(rp *RegistryProxy) func() []*RegistryProxy {
	return func() []*RegistryProxy { return []*RegistryProxy{rp} }
}

// caddyStorageDir is a certificate storage directory for in-process Caddy.
// Caddy's storage cleaner may still be writing lock files when a test ends,
// which makes t.TempDir's strict cleanup fail; remove it best-effort.
func caddyStorageDir(t testing.TB) string {
	dir, err := os.MkdirTemp("", "caddy-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		time.Sleep(50 * time.Millisecond)
		os.RemoveAll(dir)
	})
	return filepath.ToSlash(dir)
}
