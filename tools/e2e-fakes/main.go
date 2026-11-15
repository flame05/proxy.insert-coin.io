// Command e2e-fakes runs the three fake services used by scripts/e2e-local.sh:
//
//	-registry  the registry API (GET /domains, GET /domains/{d}, X-API-Key)
//	-app       a papergust-like app: GET /api/v1/edge/domain-check?domain=&token=
//	           plus an upstream that echoes the request it received as JSON
//	-legacy    a strategy-platform upstream that echoes its request as JSON
//
// Every service answers GET /_stats with its call counters.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strings"
	"sync"
)

type counters struct {
	mu sync.Mutex
	m  map[string]int
}

func (c *counters) inc(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k]++
}

func (c *counters) serve(w http.ResponseWriter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(c.m)
}

func echo(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"service": name,
			"method":  r.Method,
			"uri":     r.RequestURI,
			"host":    r.Host,
			"headers": r.Header,
		})
	}
}

func main() {
	registryAddr := flag.String("registry", "127.0.0.1:18081", "")
	appAddr := flag.String("app", "127.0.0.1:18082", "")
	legacyAddr := flag.String("legacy", "127.0.0.1:18083", "")
	apiKey := flag.String("api-key", "e2e-key", "")
	askToken := flag.String("ask-token", "e2e-ask-token", "")
	appHosts := flag.String("app-hosts", "blog.customer-domain.com", "comma-separated hosts the app accepts")
	flag.Parse()

	legacyURL := "http://" + *legacyAddr
	domains := map[string]map[string]string{
		"client-platform.example.com": {"domain": "client-platform.example.com", "service": "strategy", "target": legacyURL},
	}

	// Registry.
	regStats := &counters{m: map[string]int{}}
	reg := http.NewServeMux()
	reg.HandleFunc("/_stats", func(w http.ResponseWriter, r *http.Request) { regStats.serve(w) })
	reg.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		regStats.inc(r.URL.Path)
		log.Printf("registry: %s %s", r.Method, r.URL.Path)
		if r.Header.Get("X-API-Key") != *apiKey {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/domains" {
			list := []map[string]string{}
			for _, d := range domains {
				list = append(list, d)
			}
			json.NewEncoder(w).Encode(list)
			return
		}
		d, ok := domains[strings.TrimPrefix(r.URL.Path, "/domains/")]
		if !ok {
			http.Error(w, `{"error":"domain not found"}`, http.StatusNotFound)
			return
		}
		json.NewEncoder(w).Encode(d)
	})

	// Papergust-like app.
	allowed := map[string]bool{}
	for _, h := range strings.Split(*appHosts, ",") {
		allowed[strings.TrimSpace(h)] = true
	}
	appStats := &counters{m: map[string]int{}}
	app := http.NewServeMux()
	app.HandleFunc("/_stats", func(w http.ResponseWriter, r *http.Request) { appStats.serve(w) })
	app.HandleFunc("/api/v1/edge/domain-check", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		appStats.inc("ask:" + q.Get("domain"))
		log.Printf("app ask: domain=%s token_ok=%v", q.Get("domain"), q.Get("token") == *askToken)
		if q.Get("token") == *askToken && allowed[q.Get("domain")] {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	app.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		appStats.inc("request")
		echo("papergust")(w, r)
	})

	// Legacy upstream.
	legStats := &counters{m: map[string]int{}}
	leg := http.NewServeMux()
	leg.HandleFunc("/_stats", func(w http.ResponseWriter, r *http.Request) { legStats.serve(w) })
	leg.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		legStats.inc("request")
		echo("legacy")(w, r)
	})

	errc := make(chan error, 3)
	for addr, h := range map[string]http.Handler{*registryAddr: reg, *appAddr: app, *legacyAddr: leg} {
		go func(addr string, h http.Handler) { errc <- http.ListenAndServe(addr, h) }(addr, h)
	}
	log.Printf("fakes: registry=%s app=%s legacy=%s", *registryAddr, *appAddr, *legacyAddr)
	log.Fatal(<-errc)
}
