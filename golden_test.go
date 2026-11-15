package proxy

// Golden test of the registry route: what an upstream receives (method, URL,
// Host, headers, body) and what the client gets back, for a fixed set of
// requests sent through a real in-process Caddy with the registry_proxy
// directive configured exactly like production.
//
// testdata/golden_registry.json was captured from the implementation that was
// in production before the multi-backend work (commit 37a991f) with
//
//	go test -run TestGoldenRegistryRoute -update-golden
//
// and must not change: it is the proof that existing client platforms see
// byte-for-byte the same upstream requests after the upgrade.

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden_registry.json")

type goldenUpstreamReq struct {
	Method     string              `json:"method"`
	RequestURI string              `json:"request_uri"`
	Host       string              `json:"host"`
	Proto      string              `json:"proto"`
	Header     map[string][]string `json:"header"`
	Body       string              `json:"body"`
}

type goldenCase struct {
	Name           string              `json:"name"`
	Upstream       *goldenUpstreamReq  `json:"upstream"` // nil: upstream not called
	Status         int                 `json:"status"`
	ResponseHeader map[string][]string `json:"response_header"`
	ResponseBody   string              `json:"response_body"`
}

type goldenRegistryReq struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	APIKey string `json:"api_key"`
	UA     string `json:"user_agent"`
}

type goldenFile struct {
	Cases []goldenCase `json:"cases"`
	// First registry lookup made for a host that is not in the list.
	RegistryLookup *goldenRegistryReq `json:"registry_lookup"`
}

// freePort returns a currently free TCP port on 127.0.0.1.
func freePort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// loadCaddyfile adapts a Caddyfile and loads it into the in-process Caddy.
func loadCaddyfile(t testing.TB, body string) {
	t.Helper()
	adapter := caddyconfig.GetAdapter("caddyfile")
	cfg, warn, err := adapter.Adapt([]byte(body), nil)
	if err != nil {
		t.Fatalf("adapt: %v\n%s", err, body)
	}
	for _, w := range warn {
		t.Logf("adapt warning: %s", w.String())
	}
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatalf("load: %v", err)
	}
}

func stopCaddy(t testing.TB) {
	t.Helper()
	if err := caddy.Stop(); err != nil {
		t.Logf("stop: %v", err)
	}
}

func waitTCP(t testing.TB, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s did not come up", addr)
}

func sortedHeader(h http.Header, drop ...string) map[string][]string {
	out := map[string][]string{}
	for k, v := range h {
		skip := false
		for _, d := range drop {
			if strings.EqualFold(k, d) {
				skip = true
			}
		}
		if skip {
			continue
		}
		vv := append([]string(nil), v...)
		out[k] = vv
	}
	return out
}

func TestGoldenRegistryRoute(t *testing.T) {
	var (
		mu       sync.Mutex
		captured *goldenUpstreamReq
		regReqs  []goldenRegistryReq
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured = &goldenUpstreamReq{
			Method:     r.Method,
			RequestURI: r.RequestURI,
			Host:       r.Host,
			Proto:      r.Proto,
			Header:     sortedHeader(r.Header),
			Body:       string(body),
		}
		mu.Unlock()
		w.Header().Set("X-Upstream", "echo")
		w.Header().Add("Set-Cookie", "s=1; Path=/; HttpOnly")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.URL.Path == "/created" {
			w.WriteHeader(http.StatusCreated)
		}
		fmt.Fprintf(w, "upstream saw %s %s", r.Method, r.URL.RequestURI())
	}))
	defer upstream.Close()
	upHost := upstream.Listener.Addr().String()

	entries := map[string]string{
		"legacy.example.com": "http://" + upHost,
		"based.example.com":  "http://" + upHost + "/base/path",
	}
	lazy := map[string]string{
		"lazy.example.com": "http://" + upHost,
	}
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		regReqs = append(regReqs, goldenRegistryReq{Method: r.Method, Path: r.URL.Path, APIKey: r.Header.Get("X-API-Key"), UA: r.Header.Get("User-Agent")})
		mu.Unlock()
		if r.Header.Get("X-API-Key") != "golden-key" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/domains" {
			var list []map[string]string
			for d, tgt := range entries {
				list = append(list, map[string]string{"domain": d, "service": "strategy", "target": tgt, "created_at": "2026-03-03T18:00:00Z"})
			}
			json.NewEncoder(w).Encode(list)
			return
		}
		d := strings.TrimPrefix(r.URL.Path, "/domains/")
		tgt, ok := lazy[d]
		if !ok {
			tgt, ok = entries[d]
		}
		if !ok {
			http.Error(w, `{"error":"domain not found"}`, http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"domain": d, "service": "strategy", "target": tgt})
	}))
	defer registry.Close()

	port := freePort(t)
	loadCaddyfile(t, fmt.Sprintf(`{
	admin off
	storage file_system %s
	auto_https off
	order registry_proxy before reverse_proxy
}

http://:%d {
	registry_proxy {
		registry_url %s
		registry_api_key golden-key
		refresh_interval 1h
	}
}
`, caddyStorageDir(t), port, registry.URL))
	defer stopCaddy(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitTCP(t, addr)

	client := &http.Client{
		Transport: &http.Transport{DisableCompression: true, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	type reqSpec struct {
		name   string
		method string
		host   string
		uri    string
		header [][2]string
		body   string
	}
	specs := []reqSpec{
		{
			name: "get_with_hostile_and_custom_headers", method: "GET", host: "legacy.example.com", uri: "/some/path?q=1&x=%2F&y=a+b",
			header: [][2]string{
				{"User-Agent", "golden/1.0"},
				{"Accept", "text/html"},
				{"Accept-Encoding", "br"},
				{"Cookie", "a=b; c=d"},
				{"X-Forwarded-For", "203.0.113.9"},
				{"X-Forwarded-Host", "evil.example"},
				{"X-Forwarded-Proto", "http"},
				{"X-Tenant", "evil.example"},
				{"X-Real-IP", "198.51.100.7"},
				{"X-Proxy-Secret", "forged"},
				{"X-Custom", "v1"},
				{"X-Custom", "v2"},
				{"Authorization", "Bearer abc"},
			},
		},
		{
			name: "post_json_without_user_agent", method: "POST", host: "legacy.example.com", uri: "/api/items",
			header: [][2]string{{"User-Agent", ""}, {"Content-Type", "application/json"}},
			body:   `{"name":"x"}`,
		},
		{
			name: "hop_by_hop_headers", method: "GET", host: "legacy.example.com", uri: "/hop",
			header: [][2]string{{"User-Agent", "golden/1.0"}, {"Connection", "X-Hop, keep-alive"}, {"X-Hop", "drop-me"}, {"Te", "trailers"}, {"Keep-Alive", "timeout=5"}, {"Proxy-Authorization", "Basic xyz"}, {"Upgrade-Insecure-Requests", "1"}},
		},
		{
			name: "target_with_base_path", method: "GET", host: "based.example.com", uri: "/p?z=1",
			header: [][2]string{{"User-Agent", "golden/1.0"}},
		},
		{
			name: "upstream_status_passthrough", method: "PUT", host: "legacy.example.com", uri: "/created",
			header: [][2]string{{"User-Agent", "golden/1.0"}, {"Content-Type", "text/plain"}},
			body:   "hello",
		},
		{
			name: "lazy_registry_lookup", method: "GET", host: "lazy.example.com", uri: "/",
			header: [][2]string{{"User-Agent", "golden/1.0"}},
		},
		{
			name: "unknown_host", method: "GET", host: "unknown.example.com", uri: "/",
			header: [][2]string{{"User-Agent", "golden/1.0"}},
		},
	}

	var got goldenFile
	for _, s := range specs {
		mu.Lock()
		captured = nil
		mu.Unlock()
		var body io.Reader
		if s.body != "" {
			body = strings.NewReader(s.body)
		}
		req, err := http.NewRequest(s.method, "http://"+addr+s.uri, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = s.host
		for _, h := range s.header {
			req.Header.Add(h[0], h[1])
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		mu.Lock()
		c := goldenCase{
			Name:           s.name,
			Upstream:       captured,
			Status:         resp.StatusCode,
			ResponseHeader: sortedHeader(resp.Header, "Date"),
			ResponseBody:   string(rb),
		}
		mu.Unlock()
		got.Cases = append(got.Cases, c)
	}
	mu.Lock()
	for _, r := range regReqs {
		if r.Path == "/domains/lazy.example.com" {
			rr := r
			got.RegistryLookup = &rr
			break
		}
	}
	mu.Unlock()

	raw, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	// Normalise the only run-dependent values: the upstream's random port.
	raw = bytes.ReplaceAll(raw, []byte(upHost), []byte("UPSTREAM"))

	path := filepath.Join("testdata", "golden_registry.json")
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v (run with -update-golden on the reference implementation)", err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(raw)) {
		t.Errorf("registry route differs from golden capture\n--- want\n%s\n--- got\n%s", want, raw)
	}
}
