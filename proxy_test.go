package proxy

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestBackendHeaderPolicy(t *testing.T) {
	app := newFakeApp(t, "ask-token", "custom.example.net")
	b := pgBackend(app)
	b.HeaderUp = []HeaderValue{{Name: "X-Edge-Host", Value: "{http.request.host}"}, {Name: "-X-Debug"}}
	b.StripRequestHeaders = []string{"X-Internal-Role"}
	rp := provisionTest(t, &RegistryProxy{Backends: []*Backend{b}})

	send := func(host string, vars map[string]any, hdr map[string]string) http.Header {
		t.Helper()
		req := httptest.NewRequest("GET", "/p?q=1", nil)
		req.Host = host
		req.RemoteAddr = "203.0.113.50:5555"
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := serve(rp, req, vars)
		if w.Code != 200 {
			t.Fatalf("%s: status %d %s", host, w.Code, w.Body.String())
		}
		return app.lastHeader()
	}

	hostile := map[string]string{
		"X-Proxy-Secret":    "forged",
		"X-Real-IP":         "6.6.6.6",
		"X-Forwarded-For":   "6.6.6.6, 7.7.7.7",
		"X-Forwarded-Host":  "victim.example",
		"X-Forwarded-Proto": "gopher",
		"Forwarded":         "for=6.6.6.6;host=victim.example",
		"X-Tenant":          "victim.example",
		"X-Debug":           "1",
		"X-Internal-Role":   "admin",
		"Cookie":            "sid=1",
	}
	h := send("Custom.Example.NET:443", nil, hostile)
	want := map[string]string{
		"X-Proxy-Secret":    "real-secret",
		"X-Real-Ip":         "203.0.113.50",
		"X-Forwarded-For":   "203.0.113.50", // untrusted peer: client list replaced
		"X-Forwarded-Host":  "custom.example.net",
		"X-Forwarded-Proto": "http", // httptest request has no TLS; https in production
		"X-Edge-Host":       "Custom.Example.NET:443",
		"Cookie":            "sid=1",
	}
	for k, v := range want {
		if got := h.Values(k); len(got) != 1 || got[0] != v {
			t.Errorf("%s = %q, want [%q]", k, got, v)
		}
	}
	for _, k := range []string{"Forwarded", "X-Tenant", "X-Debug", "X-Internal-Role"} {
		if v := h.Values(k); len(v) != 0 {
			t.Errorf("%s forwarded: %q", k, v)
		}
	}
	app.mu.Lock()
	gotHost := app.last.Host
	app.mu.Unlock()
	if gotHost != strings.TrimPrefix(app.URL, "http://") {
		t.Errorf("Host = %q, want upstream host", gotHost)
	}

	// Behind a trusted proxy (Caddy's trusted_proxies, e.g. Cloudflare):
	// {client_ip} is the visitor, the incoming X-Forwarded-For is kept and
	// the peer appended.
	h = send("blog.papergust.com", map[string]any{
		caddyhttp.ClientIPVarKey:     "198.51.100.77",
		caddyhttp.TrustedProxyVarKey: true,
	}, map[string]string{"X-Forwarded-For": "198.51.100.77", "X-Real-IP": "6.6.6.6", "X-Proxy-Secret": "forged"})
	if got := h.Get("X-Forwarded-For"); got != "198.51.100.77, 203.0.113.50" {
		t.Errorf("trusted XFF = %q", got)
	}
	if got := h.Get("X-Real-IP"); got != "198.51.100.77" {
		t.Errorf("trusted X-Real-IP = %q", got)
	}
	if got := h.Values("X-Proxy-Secret"); len(got) != 1 || got[0] != "real-secret" {
		t.Errorf("secret = %q", got)
	}
}

func TestRegistryServiceClaimedByBackend(t *testing.T) {
	app := newFakeApp(t, "")
	reg := newFakeRegistry(t, map[string]string{"blog.customer.com": app.URL, "client.example.com": app.URL})
	reg.service["blog.customer.com"] = "papergust"
	rp := provisionTest(t, &RegistryProxy{
		RegistryURL: reg.URL, RegistryAPIKey: "test-key",
		Backends: []*Backend{{Name: "pg", RegistryServices: []string{"papergust"},
			SecretHeaders: []HeaderValue{{Name: "X-Proxy-Secret", Value: "s3"}}, RealIPHeader: "X-Real-IP"}},
	})
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "blog.customer.com"
	req.Header.Set("X-Proxy-Secret", "forged")
	if w := serve(rp, req, nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	h := app.lastHeader()
	if h.Get("X-Proxy-Secret") != "s3" || h.Get("X-Tenant") != "" || h.Get("X-Real-IP") == "" {
		t.Errorf("claimed registry entry headers: %v", h)
	}
	// An unclaimed service keeps the legacy behaviour.
	req = httptest.NewRequest("GET", "/", nil)
	req.Host = "client.example.com"
	req.Header.Set("X-Proxy-Secret", "forged")
	serve(rp, req, nil)
	h = app.lastHeader()
	if h.Get("X-Proxy-Secret") != "forged" || h.Get("X-Tenant") != "client.example.com" {
		t.Errorf("legacy registry entry changed: %v", h)
	}
}

func TestLegacyRouteHostNormalisation(t *testing.T) {
	// Intentional, documented change: a Host with a port or upper case used
	// to miss the cache and 502; it now finds the entry. X-Tenant still
	// carries the Host header exactly as received.
	app := newFakeApp(t, "")
	reg := newFakeRegistry(t, map[string]string{"client.example.com": app.URL})
	rp := provisionTest(t, &RegistryProxy{RegistryURL: reg.URL, RegistryAPIKey: "test-key"})
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "Client.Example.com:443"
	if w := serve(rp, req, nil); w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	if got := app.lastHeader().Get("X-Tenant"); got != "Client.Example.com:443" {
		t.Errorf("X-Tenant = %q", got)
	}
	for _, bad := range []string{"127.0.0.1", "[::1]:443", ""} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = bad
		if w := serve(rp, req, nil); w.Code != http.StatusBadGateway || w.Body.String() != "domain not found\n" {
			t.Errorf("Host %q: %d %q", bad, w.Code, w.Body.String())
		}
	}
	if n := reg.lookups(); n != 0 {
		t.Errorf("invalid hosts caused %d registry lookups", n)
	}
}

func TestTimeoutsAndErrorPages(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "http://" + ln.Addr().String()
	ln.Close()

	rp := provisionTest(t, &RegistryProxy{Backends: []*Backend{
		{Name: "slow", Upstream: slow.URL, Hosts: []string{"slow.example.com"}, ResponseHeaderTimeout: caddy.Duration(200 * time.Millisecond)},
		{Name: "dead", Upstream: dead, Hosts: []string{"dead.example.com"}, DialTimeout: caddy.Duration(time.Second)},
	}})
	cases := []struct {
		host, accept string
		status       int
		ctype        string
	}{
		{"slow.example.com", "text/html,*/*", 504, "text/html; charset=utf-8"},
		{"dead.example.com", "", 502, "text/plain; charset=utf-8"},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", "/x?token=supersecret", nil)
		req.Host = c.host
		if c.accept != "" {
			req.Header.Set("Accept", c.accept)
		}
		start := time.Now()
		w := serve(rp, req, nil)
		if w.Code != c.status || w.Header().Get("Content-Type") != c.ctype {
			t.Errorf("%s: %d %q", c.host, w.Code, w.Header().Get("Content-Type"))
		}
		body := w.Body.String()
		for _, leak := range []string{"127.0.0.1", "dial", "timeout", "supersecret", "Go", "caddy"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: error page leaks %q: %s", c.host, leak, body)
			}
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: error page cacheable", c.host)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s took %v", c.host, d)
		}
	}
}

func TestBodyLimit(t *testing.T) {
	app := newFakeApp(t, "")
	app.handler = func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return
		}
		io.WriteString(w, "read "+strings.Repeat("x", 0)+string(rune('0'+n%10)))
	}
	rp := provisionTest(t, &RegistryProxy{Backends: []*Backend{
		{Name: "app", Upstream: app.URL, Hosts: []string{"app.example.com"}, MaxBodyBytes: 1024},
	}})
	// Declared length over the limit: refused before contacting the app.
	req := httptest.NewRequest("POST", "/", bytes.NewReader(make([]byte, 4096)))
	req.Host = "app.example.com"
	if w := serve(rp, req, nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("content-length over limit: %d", w.Code)
	}
	// Streaming body (unknown length) that grows past the limit.
	req = httptest.NewRequest("POST", "/", io.MultiReader(bytes.NewReader(make([]byte, 4096))))
	req.ContentLength = -1
	req.Host = "app.example.com"
	if w := serve(rp, req, nil); w.Code != http.StatusRequestEntityTooLarge && w.Code != http.StatusBadGateway {
		t.Errorf("streamed body over limit: %d", w.Code)
	} else if w.Code != http.StatusRequestEntityTooLarge {
		t.Logf("streamed body over limit answered %d (upstream closed first)", w.Code)
	}
	// Within the limit.
	req = httptest.NewRequest("POST", "/", bytes.NewReader(make([]byte, 1000)))
	req.Host = "app.example.com"
	if w := serve(rp, req, nil); w.Code != 200 {
		t.Errorf("small body: %d", w.Code)
	}
}
