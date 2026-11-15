package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/certmagic"
)

// papergust-like backend config used across tests.
func pgBackend(app *fakeApp) *Backend {
	return &Backend{
		Name:          "papergust",
		Upstream:      app.URL,
		Hosts:         []string{"papergust.com", "*.papergust.com"},
		Ask:           app.askURL(),
		AskToken:      "ask-token",
		SecretHeaders: []HeaderValue{{Name: "X-Proxy-Secret", Value: "real-secret"}},
		RealIPHeader:  "X-Real-IP",
	}
}

func TestResolutionOrder(t *testing.T) {
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "legacy") }))
	defer legacy.Close()
	reg := newFakeRegistry(t, map[string]string{
		"client.example.com": legacy.URL,
		"blog.papergust.com": legacy.URL, // static wildcard must win over registry
		"shared.example.org": legacy.URL, // registry must win over ask
	})
	app := newFakeApp(t, "ask-token", "custom.example.net", "shared.example.org")
	app2 := newFakeApp(t, "t2", "custom.example.net", "second.example.net")

	rp := provisionTest(t, &RegistryProxy{
		RegistryURL: reg.URL, RegistryAPIKey: "test-key",
		Backends: []*Backend{
			pgBackend(app),
			{Name: "second", Upstream: app2.URL, Ask: app2.askURL(), AskToken: "t2"},
		},
	})
	ctx := context.Background()
	cases := []struct {
		host, route, via string
	}{
		{"papergust.com", "papergust", "static"},
		{"blog.papergust.com", "papergust", "wildcard"},
		{"client.example.com", "registry", "registry"},
		{"shared.example.org", "registry", "registry"},
		{"custom.example.net", "papergust", "ask"}, // first ask backend in declaration order
		{"second.example.net", "second", "ask"},
		{"nobody.example.net", "", ""},
	}
	for _, c := range cases {
		r, err := rp.resolve(ctx, c.host, "", false)
		if c.route == "" {
			if r != nil {
				t.Errorf("%s: routed to %s, want none", c.host, r.name())
			}
			continue
		}
		if err != nil || r == nil {
			t.Errorf("%s: no route (%v)", c.host, err)
			continue
		}
		if r.name() != c.route || r.via != c.via {
			t.Errorf("%s: got %s/%s want %s/%s", c.host, r.name(), r.via, c.route, c.via)
		}
	}
	if n := app.asks.Load(); n == 0 {
		t.Error("ask backend never asked")
	}
	if reg.count("/domains/papergust.com") != 0 || reg.count("/domains/blog.papergust.com") != 0 {
		t.Error("static hosts must not hit the registry")
	}
}

func TestCertificateDecisions(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{"client.example.com": "http://127.0.0.1:1"})
	app := newFakeApp(t, "ask-token", "custom.example.net", "allowed.papergust.com")
	rp := provisionTest(t, &RegistryProxy{
		RegistryURL: reg.URL, RegistryAPIKey: "test-key",
		Backends: []*Backend{
			pgBackend(app),
			{Name: "static", Upstream: "http://127.0.0.1:1", Hosts: []string{"static.example.io", "*.wild.example.io"}},
		},
	})
	h := newAskHandler(only(rp))
	cases := map[string]int{
		"/check-domain?domain=papergust.com":           200, // exact static
		"/check-domain?domain=static.example.io":       200,
		"/check-domain?domain=x.wild.example.io":       404, // wildcard without ask: no cert
		"/check-domain?domain=allowed.papergust.com":   200, // wildcard + ask yes
		"/check-domain?domain=random123.papergust.com": 404, // wildcard + ask no
		"/check-domain?domain=client.example.com":      200, // registry
		"/check-domain?domain=custom.example.net":      200, // ask backend
		"/check-domain?domain=CUSTOM.example.net.":     200, // normalised
		"/check-domain?domain=unknown.example.net":     404,
		"/check-domain":                                      400,
		"/check-domain?domain=127.0.0.1":                     400,
		"/check-domain?domain=%5B::1%5D":                     400,
		"/check-domain?domain=a/../b.com":                    400,
		"/check-domain?domain=" + strings.Repeat("a", 300):   400,
		"/check-domain?domain=evil.com%00.papergust.com":     400,
		"/check-domain?domain=" + url.QueryEscape("x y.com"): 400,
	}
	for path, want := range cases {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "127.0.0.1:40000"
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/check-domain?domain=papergust.com", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
	// Invalid input never reached the registry or the app.
	for p := range reg.calls {
		if strings.Contains(p, "127.0.0.1") || strings.Contains(p, "..") || strings.Contains(p, " ") {
			t.Errorf("hostile input reached registry: %q", p)
		}
	}
}

func TestNegativeCacheAndSingleflight(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{})
	reg.delay = 100 * time.Millisecond
	app := newFakeApp(t, "ask-token")
	rp := provisionTest(t, &RegistryProxy{
		RegistryURL: reg.URL, RegistryAPIKey: "test-key",
		NegativeTTL: caddy.Duration(time.Hour),
		LookupBurst: 1000, LookupRate: 1000,
		Backends: []*Backend{pgBackend(app)},
	})
	h := newAskHandler(only(rp))
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", "/check-domain?domain=unknown.example.com", nil)
			r.RemoteAddr = "127.0.0.1:1"
			h.ServeHTTP(w, r)
			if w.Code != 404 {
				t.Errorf("code %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if n := reg.count("/domains/unknown.example.com"); n != 1 {
		t.Errorf("registry lookups for 50 concurrent asks = %d, want 1", n)
	}
	if n := app.asks.Load(); n != 1 {
		t.Errorf("app asks for 50 concurrent asks = %d, want 1", n)
	}
	// Repeats (TLS asks and HTTP requests alike) are answered from memory.
	for i := 0; i < 20; i++ {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/check-domain?domain=unknown.example.com", nil))
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = "unknown.example.com"
		if got := serve(rp, req, nil); got.Code != http.StatusBadGateway || got.Body.String() != "domain not found\n" {
			t.Errorf("unknown host: %d %q", got.Code, got.Body.String())
		}
	}
	if n := reg.count("/domains/unknown.example.com"); n != 1 {
		t.Errorf("registry lookups after repeats = %d, want 1", n)
	}
	if n := app.asks.Load(); n != 1 {
		t.Errorf("app asks after repeats = %d, want 1", n)
	}

	// Registry webhook upsert clears the negative entry at once.
	reg.set("unknown.example.com", app.URL)
	var req InvalidateRequest
	req.Domain, req.Action, req.Target, req.Service = "unknown.example.com", "upsert", app.URL, "strategy"
	rp.InvalidateSecret = "s"
	if a, ok, err := rp.applyInvalidation(req, "s"); !a || !ok || err != nil {
		t.Fatalf("upsert: %v %v %v", a, ok, err)
	}
	if r, _ := rp.resolve(context.Background(), "unknown.example.com", "", true); r == nil || r.via != "registry" {
		t.Error("upserted host not served")
	}
}

func TestErrorsAreCachedBriefly(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{})
	reg.status = http.StatusInternalServerError
	rp := provisionTest(t, &RegistryProxy{RegistryURL: reg.URL, RegistryAPIKey: "test-key", NegativeTTL: caddy.Duration(time.Hour)})
	now := time.Now()
	rp.regNegative.now = func() time.Time { return now }
	ctx := context.Background()
	if r, err := rp.resolve(ctx, "flaky.example.com", "", false); r != nil || err == nil {
		t.Fatalf("want error, got %v %v", r, err)
	}
	rp.resolve(ctx, "flaky.example.com", "", false)
	if n := reg.count("/domains/flaky.example.com"); n != 1 {
		t.Fatalf("lookups = %d, want 1 (error cached)", n)
	}
	reg.mu.Lock()
	reg.status = 0
	reg.entries["flaky.example.com"] = "http://127.0.0.1:1"
	reg.mu.Unlock()
	now = now.Add(6 * time.Second) // past the 5 s error TTL, far below the 1 h negative TTL
	if r, _ := rp.resolve(ctx, "flaky.example.com", "", false); r == nil {
		t.Fatal("registry recovered but host still refused")
	}
}

func TestRandomHostFloodIsBounded(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{"client.example.com": "http://127.0.0.1:1"})
	app := newFakeApp(t, "ask-token")
	rp := provisionTest(t, &RegistryProxy{
		RegistryURL: reg.URL, RegistryAPIKey: "test-key",
		MaxHosts:   200,
		LookupRate: 50, LookupBurst: 100,
		SourceRate: -1,
		Backends:   []*Backend{pgBackend(app)},
	})
	h := newAskHandler(only(rp))
	rnd := rand.New(rand.NewSource(1))
	codes := map[int]int{}
	start := time.Now()
	for i := 0; i < 5000; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", fmt.Sprintf("/check-domain?domain=r%d-%d.attacker.example", i, rnd.Int()), nil)
		r.RemoteAddr = "127.0.0.1:1"
		h.ServeHTTP(w, r)
		codes[w.Code]++
	}
	elapsed := time.Since(start)
	if codes[200] != 0 {
		t.Errorf("flood got %d certificates approved", codes[200])
	}
	// Budget: burst 100 plus 50/s. Each name needs a registry and an ask
	// lookup, each spending one unit.
	maxLookups := int64(100 + 50*elapsed.Seconds() + 50)
	calls := rp.gate.calls.Load()
	if calls > maxLookups {
		t.Errorf("outbound lookups = %d, budget allows about %d", calls, maxLookups)
	}
	if codes[429] == 0 {
		t.Error("flood was never throttled")
	}
	if n := rp.regNegative.Len(); n > 200 {
		t.Errorf("negative cache holds %d entries, cap 200", n)
	}
	if n := rp.backendByName["papergust"].decisions.Len(); n > 200 {
		t.Errorf("ask decision cache holds %d entries, cap 200", n)
	}
	if n := rp.gate.perSource.Len(); n > 200 {
		t.Errorf("per-source table holds %d entries", n)
	}
	// Registry domains still work during and after the flood.
	if r, _ := rp.resolve(context.Background(), "client.example.com", "", true); r == nil {
		t.Error("registry domain refused after flood")
	}
	t.Logf("5000 random names: %v codes, %d outbound lookups in %v", codes, calls, elapsed)
}

func TestPerSourceBudget(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{})
	rp := provisionTest(t, &RegistryProxy{
		RegistryURL: reg.URL, RegistryAPIKey: "test-key",
		SourceRate: 0.001, SourceBurst: 3, LookupRate: 1000, LookupBurst: 1000,
	})
	ctx := context.Background()
	throttled := 0
	for i := 0; i < 10; i++ {
		_, err := rp.resolve(ctx, fmt.Sprintf("n%d.example.com", i), "198.51.100.1", false)
		if errors.Is(err, errThrottled) {
			throttled++
		}
	}
	if throttled != 7 {
		t.Errorf("throttled %d of 10 from one source, want 7", throttled)
	}
	// Another source is unaffected, and so is loopback (Caddy's ask).
	if _, err := rp.resolve(ctx, "other.example.com", "198.51.100.2", false); errors.Is(err, errThrottled) {
		t.Error("second source throttled")
	}
	if _, err := rp.resolve(ctx, "local.example.com", "", false); errors.Is(err, errThrottled) {
		t.Error("loopback throttled")
	}
	// Over HTTP the throttled answer is a 429, not a cached "no".
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "n20.example.com"
	req.RemoteAddr = "198.51.100.1:5000"
	if w := serve(rp, req, nil); w.Code != http.StatusTooManyRequests {
		t.Errorf("throttled HTTP request: %d", w.Code)
	}
}

type fakeConn struct{ net.Conn }

func (fakeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("198.51.100.9"), Port: 4444}
}

func TestPermissionModule(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{"client.example.com": "http://127.0.0.1:1"})
	rp := provisionTest(t, &RegistryProxy{RegistryURL: reg.URL, RegistryAPIKey: "test-key", SourceRate: 0.001, SourceBurst: 2})
	_ = rp
	hello := &tls.ClientHelloInfo{ServerName: "x", Conn: fakeConn{}}
	ctx := context.WithValue(context.Background(), certmagic.ClientHelloInfoCtxKey, hello)
	var p Permission
	if err := p.CertificateAllowed(ctx, "client.example.com"); err != nil {
		t.Errorf("registry domain refused: %v", err)
	}
	if err := p.CertificateAllowed(ctx, "nope1.example.com"); err == nil {
		t.Error("unknown domain allowed")
	}
	p.CertificateAllowed(ctx, "nope2.example.com")
	err := p.CertificateAllowed(ctx, "nope3.example.com")
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Errorf("third unknown name from the same client should be throttled, got %v", err)
	}
	if n := reg.lookups(); n != 2 {
		t.Errorf("registry lookups = %d, want 2", n)
	}
}

func TestInvalidationEndpoint(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{})
	app := newFakeApp(t, "ask-token", "gone.example.net")
	b := pgBackend(app)
	b.InvalidateSecret = "pg-secret"
	rp := provisionTest(t, &RegistryProxy{
		RegistryURL: reg.URL, RegistryAPIKey: "test-key", InvalidateSecret: "reg-secret",
		PositiveTTL: caddy.Duration(time.Hour), NegativeTTL: caddy.Duration(time.Hour),
		Backends: []*Backend{b},
	})
	h := newInvalidateHandler(only(rp))
	do := func(method, path, secret, body, remote string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if secret != "" {
			r.Header.Set("X-Invalidate-Secret", secret)
		}
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const p = "/cache/invalidate"
	ip := "192.0.2.1:1"
	if c := do("GET", p, "reg-secret", "", ip); c != 405 {
		t.Errorf("GET: %d", c)
	}
	if c := do("POST", "/other", "reg-secret", "{}", ip); c != 404 {
		t.Errorf("other path: %d", c)
	}
	if c := do("POST", p, "wrong", `{"domain":"a.example.com","action":"upsert","target":"http://x"}`, ip); c != 401 {
		t.Errorf("wrong secret: %d", c)
	}
	if c := do("POST", p, "", `{"domain":"a.example.com","action":"upsert"}`, ip); c != 401 {
		t.Errorf("no secret: %d", c)
	}
	if c := do("POST", p, "reg-secret", `{"domain":"a.example.com","action":"upsert","service":"strategy","target":"http://127.0.0.1:1"}`, ip); c != 200 {
		t.Errorf("registry upsert: %d", c)
	}
	if rp.cache.Lookup("a.example.com") == nil {
		t.Error("upsert not applied")
	}
	if c := do("POST", p, "reg-secret", `{"domain":"a.example.com","action":"delete"}`, ip); c != 200 || rp.cache.Lookup("a.example.com") != nil {
		t.Errorf("registry delete: %d", c)
	}
	if c := do("POST", p, "reg-secret", `{"domain":"a.example.com","action":"explode"}`, ip); c != 400 {
		t.Errorf("unknown action: %d", c)
	}
	if c := do("POST", p, "reg-secret", strings.Repeat("x", 100<<10), ip); c != 400 {
		t.Errorf("oversized body: %d", c)
	}

	// Per-backend eviction.
	ctx := context.Background()
	if r, _ := rp.resolve(ctx, "gone.example.net", "", true); r == nil {
		t.Fatal("ask host refused")
	}
	app.mu.Lock()
	delete(app.allowed, "gone.example.net")
	app.mu.Unlock()
	if r, _ := rp.resolve(ctx, "gone.example.net", "", true); r == nil {
		t.Fatal("positive decision should still be cached")
	}
	// The app's own secret may evict its own hosts, not registry entries.
	if c := do("POST", p, "pg-secret", `{"domain":"a.example.com","action":"upsert","target":"http://x"}`, ip); c != 401 {
		t.Errorf("backend secret on registry: %d", c)
	}
	if c := do("POST", p, "pg-secret", `{"backend":"papergust","domain":"Gone.Example.net","action":"delete"}`, ip); c != 200 {
		t.Errorf("backend delete: %d", c)
	}
	if r, _ := rp.resolve(ctx, "gone.example.net", "", true); r != nil {
		t.Error("evicted host still served")
	}
	if c := do("POST", p, "reg-secret", `{"backend":"nope","domain":"x.example.com","action":"delete"}`, ip); c != 404 {
		t.Errorf("unknown backend: %d", c)
	}
	if c := do("POST", p, "pg-secret", `{"backend":"papergust","domain":"127.0.0.1","action":"delete"}`, ip); c != 400 {
		t.Errorf("invalid domain: %d", c)
	}

	// Brute force from one address is cut off.
	bad := "10.9.8.7:1"
	got429 := false
	for i := 0; i < 15; i++ {
		if do("POST", p, fmt.Sprintf("guess%d", i), `{"domain":"a.example.com","action":"delete"}`, bad) == 429 {
			got429 = true
		}
	}
	if !got429 {
		t.Error("repeated bad secrets never throttled")
	}
	// ...while the real caller from elsewhere is unaffected.
	if c := do("POST", p, "reg-secret", `{"domain":"a.example.com","action":"delete"}`, ip); c != 200 {
		t.Errorf("legit caller after brute force: %d", c)
	}
}

func TestSecretEqual(t *testing.T) {
	if !secretEqual("abc", "abc") || secretEqual("abc", "abd") || secretEqual("", "") || secretEqual("abc", "") || secretEqual("ab", "abc") {
		t.Error("secretEqual wrong")
	}
}
