package proxy

// Tests that run the module inside a real in-process Caddy: streaming
// (SSE, WebSocket) through Caddy's own response writers, the internal
// endpoints, config reloads and Caddyfile parsing.

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
)

func caddyLoad(cfg []byte) error { return caddy.Load(cfg, true) }

// streamingUpstream serves /sse (two events with a pause the client
// controls) and /ws (a minimal WebSocket handshake followed by a raw byte
// echo, enough to prove the tunnel is transparent).
func streamingUpstream(t *testing.T, gate chan struct{}, seen chan http.Header) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r.Header.Clone():
		default:
		}
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(200)
			fmt.Fprint(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-gate: // the client has received "one"
			case <-time.After(5 * time.Second):
				return
			}
			fmt.Fprint(w, "data: two\n\n")
		case "/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "want websocket", 400)
				return
			}
			key := r.Header.Get("Sec-WebSocket-Key")
			h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(h[:]))
			brw.Flush()
			buf := make([]byte, 64)
			for {
				n, err := brw.Read(buf)
				if err != nil {
					return
				}
				conn.Write(buf[:n])
			}
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestStreamingThroughCaddy(t *testing.T) {
	gate := make(chan struct{}, 4)
	seen := make(chan http.Header, 16)
	up := streamingUpstream(t, gate, seen)
	reg := newFakeRegistry(t, map[string]string{"client.example.com": up.URL})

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
		registry_api_key test-key
		refresh_interval 1h
		ask_listen off
		status_listen off
		access_log
		backend papergust {
			upstream %s
			hosts papergust.com *.papergust.com
			secret_header X-Proxy-Secret real-secret
			real_ip_header X-Real-IP
		}
	}
}
`, caddyStorageDir(t), port, reg.URL, up.URL))
	defer stopCaddy(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitTCP(t, addr)

	for _, host := range []string{"client.example.com", "blog.papergust.com"} {
		t.Run("sse/"+host, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "http://"+addr+"/sse", nil)
			req.Host = host
			resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			got := make(chan string, 1)
			go func() {
				line, _ := br.ReadString('\n')
				got <- line
			}()
			select {
			case line := <-got:
				if line != "data: one\n" {
					t.Fatalf("first line %q", line)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("first SSE event was buffered (not flushed)")
			}
			gate <- struct{}{}
			rest, _ := io.ReadAll(br)
			if !strings.Contains(string(rest), "data: two") {
				t.Errorf("rest %q", rest)
			}
		})
		t.Run("websocket/"+host, func(t *testing.T) {
			for len(seen) > 0 {
				<-seen
			}
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Proxy-Secret: forged\r\n\r\n", host)
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
				t.Fatalf("handshake: %d %v", resp.StatusCode, resp.Header)
			}
			for _, msg := range []string{"ping", "second frame"} {
				io.WriteString(c, msg)
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(br, buf); err != nil || string(buf) != msg {
					t.Fatalf("echo %q: %q %v", msg, buf, err)
				}
			}
			h := <-seen
			if host == "blog.papergust.com" && h.Get("X-Proxy-Secret") != "real-secret" {
				t.Errorf("upgrade request carried secret %q", h.Get("X-Proxy-Secret"))
			}
		})
	}
}

func askStatus(t *testing.T, askAddr, domain string) int {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Get("http://" + askAddr + "/check-domain?domain=" + domain)
	if err != nil {
		t.Fatalf("ask %s: %v", domain, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func reloadConfig(dir string, port, askPort, statusPort int, regURL, upstream, backendName, host string) string {
	return fmt.Sprintf(`{
	admin off
	storage file_system %s
	auto_https off
	order registry_proxy before reverse_proxy
}
http://:%d {
	registry_proxy {
		registry_url %s
		registry_api_key test-key
		refresh_interval 50ms
		ask_listen 127.0.0.1:%d
		status_listen 127.0.0.1:%d
		invalidate_listen off
		backend %s {
			upstream %s
			hosts %s
			health /health 50ms
		}
	}
}
`, dir, port, regURL, askPort, statusPort, backendName, upstream, host)
}

func TestReloadKeepsInternalEndpoints(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{"client.example.com": "http://127.0.0.1:1"})
	app := newFakeApp(t, "")
	dir := caddyStorageDir(t)
	port, askPort, statusPort := freePort(t), freePort(t), freePort(t)
	askAddr := fmt.Sprintf("127.0.0.1:%d", askPort)

	runtime.GC()
	baseline := runtime.NumGoroutine()

	loadCaddyfile(t, reloadConfig(dir, port, askPort, statusPort, reg.URL, app.URL, "one", "one.example.com"))
	waitTCP(t, askAddr)
	if c := askStatus(t, askAddr, "one.example.com"); c != 200 {
		t.Fatalf("before reload: %d", c)
	}

	for i := 0; i < 5; i++ {
		name, host := "two", "two.example.com"
		if i%2 == 1 {
			name, host = "one", "one.example.com"
		}
		loadCaddyfile(t, reloadConfig(dir, port, askPort, statusPort, reg.URL, app.URL, name, host))
		other := map[string]string{"one.example.com": "two.example.com", "two.example.com": "one.example.com"}[host]
		if c := askStatus(t, askAddr, host); c != 200 {
			t.Fatalf("reload %d: new host %s: %d", i, host, c)
		}
		if c := askStatus(t, askAddr, other); c != 404 {
			t.Fatalf("reload %d: old host %s still allowed: %d", i, other, c)
		}
		if c := askStatus(t, askAddr, "client.example.com"); c != 200 {
			t.Fatalf("reload %d: registry host: %d", i, c)
		}
		if n := len(activeInstances()); n != 1 {
			t.Fatalf("reload %d: %d live instances, want 1", i, n)
		}
	}

	// Status page: backends, cache sizes, no secrets.
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/status", statusPort))
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Instances []instanceStatus `json:"instances"`
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err := json.Unmarshal(body, &st); err != nil || len(st.Instances) != 1 || st.Instances[0].Registry == nil || st.Instances[0].Registry.Entries != 1 {
		t.Fatalf("status: %v %s", err, body)
	}
	if strings.Contains(string(body), "test-key") {
		t.Error("status page leaks the registry key")
	}
	resp, _ = http.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", statusPort))
	if resp == nil || resp.StatusCode != 200 {
		t.Fatal("healthz not ok")
	}
	resp.Body.Close()

	// A broken new config is rejected and leaves the running one intact.
	bad := strings.Replace(reloadConfig(dir, port, askPort, statusPort, reg.URL, app.URL, "one", "one.example.com"), "upstream ", "upstream ftp://", 1)
	cfg, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(bad), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddyLoad(cfg); err == nil {
		t.Fatal("bad config accepted")
	}
	if c := askStatus(t, askAddr, "two.example.com"); c != 200 { // last good config (i=4)
		t.Fatalf("after rejected reload: %d", c)
	}

	stopCaddy(t)
	// Ports released, nothing left running.
	for _, p := range []int{askPort, statusPort} {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			t.Errorf("port %d still bound after stop: %v", p, err)
		} else {
			ln.Close()
		}
	}
	if n := len(activeInstances()); n != 0 {
		t.Errorf("%d instances still registered after stop", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	var n int
	for time.Now().Before(deadline) {
		runtime.GC()
		n = runtime.NumGoroutine()
		if n <= baseline+3 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if n > baseline+3 {
		buf := make([]byte, 1<<20)
		t.Errorf("goroutines: %d before, %d after stop\n%s", baseline, n, buf[:runtime.Stack(buf, true)])
	}
}

// Two registry_proxy instances in one config (a backends-only one in its
// own site block, with the backend in a snippet) share the internal
// endpoints; the ask endpoint consults both.
func TestTwoInstancesAndSnippet(t *testing.T) {
	reg := newFakeRegistry(t, map[string]string{"client.example.com": "http://127.0.0.1:1"})
	app := newFakeApp(t, "")
	p1, p2, askPort, statusPort := freePort(t), freePort(t), freePort(t), freePort(t)
	loadCaddyfile(t, fmt.Sprintf(`{
	admin off
	storage file_system %s
	auto_https off
	order registry_proxy before reverse_proxy
}
(pg_backend) {
	backend papergust {
		upstream %s
		hosts papergust.com *.papergust.com
	}
}
http://:%d {
	registry_proxy {
		import pg_backend
		ask_listen 127.0.0.1:%d
		status_listen 127.0.0.1:%d
	}
}
http://:%d {
	registry_proxy {
		registry_url %s
		registry_api_key test-key
		ask_listen 127.0.0.1:%d
		status_listen 127.0.0.1:%d
	}
}
`, caddyStorageDir(t), app.URL, p1, askPort, statusPort, p2, reg.URL, askPort, statusPort))
	defer stopCaddy(t)
	askAddr := fmt.Sprintf("127.0.0.1:%d", askPort)
	waitTCP(t, askAddr)
	if n := len(activeInstances()); n != 2 {
		t.Fatalf("%d instances", n)
	}
	for host, want := range map[string]int{"papergust.com": 200, "client.example.com": 200, "x.papergust.com": 404, "nope.example.com": 404} {
		if c := askStatus(t, askAddr, host); c != want {
			t.Errorf("%s: %d want %d", host, c, want)
		}
	}
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/hello", p1), nil)
	req.Host = "blog.papergust.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(string(body), "app:") {
		t.Errorf("backend-only instance: %d %s", resp.StatusCode, body)
	}
}
