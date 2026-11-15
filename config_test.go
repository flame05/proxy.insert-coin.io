package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// The repo's Caddyfile minus the papergust backend block must adapt to
// exactly the production JSON captured before the multi-backend change: the
// registry route is untouched by adding a backend.
func TestRepoCaddyfileMatchesProduction(t *testing.T) {
	setEnv(t, productionEnv)
	src, err := os.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(stripPapergust(t, string(src))), nil)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "golden_caddyfile_production.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	gj, _ := json.Marshal(g)
	wj, _ := json.Marshal(w)
	if !bytes.Equal(gj, wj) {
		t.Errorf("repo Caddyfile (without the papergust block) differs from production\n%s", got)
	}
}

// stripPapergust removes the papergust backend block of a Caddyfile.
func stripPapergust(t testing.TB, src string) string {
	var out []string
	in, found := false, false
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "# BEGIN papergust"):
			in, found = true, true
			continue
		case strings.HasPrefix(trim, "# END papergust"):
			in = false
			continue
		}
		if !in {
			out = append(out, line)
		}
	}
	if !found {
		t.Fatal("papergust block not found")
	}
	return strings.Join(out, "\n")
}

var papergustEnv = map[string]string{
	"PAPERGUST_UPSTREAM":          "https://papergust-xyz.a.run.app",
	"PAPERGUST_ASK_URL":           "https://papergust-xyz.a.run.app/api/v1/edge/domain-check",
	"PAPERGUST_ASK_TOKEN":         "ask-token-placeholder",
	"PAPERGUST_PROXY_SECRET":      "proxy-secret-placeholder",
	"PAPERGUST_INVALIDATE_SECRET": "pg-invalidate-placeholder",
}

func TestExampleCaddyfileWithPapergust(t *testing.T) {
	setEnv(t, productionEnv)
	setEnv(t, papergustEnv)
	src, err := os.ReadFile("Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	cfg, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(body), nil)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Handle []json.RawMessage `json:"handle"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	var rp RegistryProxy
	if err := json.Unmarshal(doc.Apps.HTTP.Servers["srv0"].Routes[0].Handle[0], &rp); err != nil {
		t.Fatal(err)
	}
	if rp.RegistryURL != "https://registry.invalid" || len(rp.Backends) != 1 {
		t.Fatalf("registry_proxy: %+v", rp)
	}
	b := rp.Backends[0]
	if b.Name != "papergust" || b.Upstream != papergustEnv["PAPERGUST_UPSTREAM"] ||
		strings.Join(b.Hosts, " ") != "papergust.com www.papergust.com *.papergust.com" ||
		b.Ask != papergustEnv["PAPERGUST_ASK_URL"] || b.AskToken != "ask-token-placeholder" ||
		len(b.SecretHeaders) != 1 || b.SecretHeaders[0] != (HeaderValue{"X-Proxy-Secret", "proxy-secret-placeholder"}) ||
		b.RealIPHeader != "X-Real-IP" || b.MaxBodyBytes != 10_000_000 || b.HealthPath != "" ||
		b.InvalidateSecret != "" || time.Duration(b.ResponseHeaderTimeout) != time.Minute {
		t.Errorf("backend parsed wrong: %+v", b)
	}

	// It also provisions (internal listeners off; registry unreachable is
	// only a warning, as before).
	rp.AskListen, rp.StatusListen, rp.InvalidateListen = "off", "off", "off"
	rp.RegistryURL = "http://127.0.0.1:1"
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := rp.Provision(ctx); err != nil {
		t.Fatalf("provision: %v", err)
	}
	rp.Cleanup()
}

func parseDirective(src string) (*RegistryProxy, error) {
	d := caddyfile.NewTestDispenser(src)
	var rp RegistryProxy
	err := rp.UnmarshalCaddyfile(d)
	return &rp, err
}

func TestBackendBlockParseErrors(t *testing.T) {
	// Each entry is the body of a registry_proxy block (one option per line).
	bad := map[string]string{
		"unknown option":     "backend pg {\nupstream http://x\ncolour blue\n}",
		"missing name":       "backend {\nupstream http://x\n}",
		"two names":          "backend a b {\nupstream http://x\n}",
		"bad name":           "backend p.g {\nupstream http://x\n}",
		"no block":           "backend pg",
		"upstream two args":  "backend pg {\nupstream http://x http://y\n}",
		"upstream no args":   "backend pg {\nupstream\n}",
		"hosts no args":      "backend pg {\nhosts\n}",
		"secret one arg":     "backend pg {\nsecret_header X-Proxy-Secret\n}",
		"header_up one arg":  "backend pg {\nheader_up X-A\n}",
		"bad duration":       "backend pg {\ndial_timeout soon\n}",
		"negative duration":  "backend pg {\nresponse_header_timeout -5s\n}",
		"bad size":           "backend pg {\nmax_body lots\n}",
		"zero size":          "backend pg {\nmax_body 0\n}",
		"health three args":  "backend pg {\nhealth /h 5s x\n}",
		"bad ttl":            "negative_ttl forever",
		"bad max_hosts":      "max_hosts -1",
		"bad rate":           "lookup_rate fast",
		"bad burst":          "lookup_rate 5 many",
		"extra arg new opt":  "max_hosts 10 20",
		"access_log garbage": "access_log maybe",
		"unknown subdir":     "colour blue",
	}
	for name, body := range bad {
		src := "registry_proxy {\n" + body + "\n}"
		if _, err := parseDirective(src); err == nil {
			t.Errorf("%s: accepted\n%s", name, src)
		}
	}
	// The original options behave exactly as before: a trailing argument
	// was (and is) read as an unknown subdirective.
	_, err := parseDirective("registry_proxy {\nregistry_url http://r extra\nregistry_api_key k\n}")
	if err == nil || !strings.Contains(err.Error(), "unknown subdirective: extra") {
		t.Errorf("old option with trailing arg: %v", err)
	}
	// header_up deletion and response timeout off parse.
	var rp *RegistryProxy
	rp, err = parseDirective(`registry_proxy {
		backend pg {
			upstream http://x
			hosts a.example.com
			header_up -X-Debug
			header_up X-Host {host}
			response_header_timeout off
			strip_request_headers X-A X-B
			registry_service papergust blog
			health /h 10s
		}
		source_rate off
		lookup_rate 5
		access_log
	}`)
	if err != nil {
		t.Fatal(err)
	}
	b := rp.Backends[0]
	if len(b.HeaderUp) != 2 || b.HeaderUp[0].Name != "-X-Debug" || b.ResponseHeaderTimeout != -1 ||
		len(b.StripRequestHeaders) != 2 || len(b.RegistryServices) != 2 || time.Duration(b.HealthInterval) != 10*time.Second ||
		rp.SourceRate != -1 || rp.LookupRate != 5 || !rp.AccessLog {
		t.Errorf("parsed: %+v %+v", rp, b)
	}
}

func TestBackendProvisionErrors(t *testing.T) {
	t.Setenv("EMPTY_SECRET", "")
	bad := map[string]*RegistryProxy{
		"nothing configured":      {},
		"registry without key":    {RegistryURL: "http://r"},
		"backend matches nothing": {Backends: []*Backend{{Name: "pg", Upstream: "http://x"}}},
		"hosts without upstream":  {Backends: []*Backend{{Name: "pg", Hosts: []string{"a.example.com"}}}},
		"ftp upstream":            {Backends: []*Backend{{Name: "pg", Upstream: "ftp://x", Hosts: []string{"a.example.com"}}}},
		"upstream no host":        {Backends: []*Backend{{Name: "pg", Upstream: "http://", Hosts: []string{"a.example.com"}}}},
		"upstream credentials":    {Backends: []*Backend{{Name: "pg", Upstream: "https://u:p@x", Hosts: []string{"a.example.com"}}}},
		"bad host pattern":        {Backends: []*Backend{{Name: "pg", Upstream: "http://x", Hosts: []string{"*.*.example.com"}}}},
		"ip host":                 {Backends: []*Backend{{Name: "pg", Upstream: "http://x", Hosts: []string{"10.0.0.1"}}}},
		"duplicate host": {Backends: []*Backend{
			{Name: "a", Upstream: "http://x", Hosts: []string{"a.example.com"}},
			{Name: "b", Upstream: "http://y", Hosts: []string{"A.example.com"}}}},
		"duplicate name": {Backends: []*Backend{
			{Name: "a", Upstream: "http://x", Hosts: []string{"a.example.com"}},
			{Name: "a", Upstream: "http://y", Hosts: []string{"b.example.com"}}}},
		"empty secret env": {Backends: []*Backend{{Name: "pg", Upstream: "http://x", Hosts: []string{"a.example.com"},
			SecretHeaders: []HeaderValue{{"X-Proxy-Secret", "{env.EMPTY_SECRET}"}}}}},
		"bad header name": {Backends: []*Backend{{Name: "pg", Upstream: "http://x", Hosts: []string{"a.example.com"},
			HeaderUp: []HeaderValue{{"X Bad", "v"}}}}},
		"ask_token without ask":    {Backends: []*Backend{{Name: "pg", Upstream: "http://x", Hosts: []string{"a.example.com"}, AskToken: "t"}}},
		"relative health path":     {Backends: []*Backend{{Name: "pg", Upstream: "http://x", Hosts: []string{"a.example.com"}, HealthPath: "h"}}},
		"service without registry": {Backends: []*Backend{{Name: "pg", RegistryServices: []string{"blog"}}}},
	}
	for name, rp := range bad {
		rp.AskListen, rp.StatusListen, rp.InvalidateListen = "off", "off", "off"
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		err := rp.Provision(ctx)
		rp.Cleanup()
		cancel()
		if err == nil {
			t.Errorf("%s: provisioned", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// Placeholders: {env.*} expands in upstream, ask, token and secrets.
	t.Setenv("PG_UP", "http://127.0.0.1:9")
	t.Setenv("PG_SECRET", "from-env")
	rp := provisionTest(t, &RegistryProxy{Backends: []*Backend{{Name: "pg", Upstream: "{env.PG_UP}", Hosts: []string{"a.example.com"},
		SecretHeaders: []HeaderValue{{"X-Proxy-Secret", "{env.PG_SECRET}"}}}}})
	b := rp.backendByName["pg"]
	if b.upstream.Host != "127.0.0.1:9" || b.SecretHeaders[0].Value != "from-env" {
		t.Errorf("placeholders not expanded: %v %v", b.upstream, b.SecretHeaders)
	}
}

// scripts/vm-setup.sh embeds the Caddyfile and docker-compose.yml; they must
// stay identical to the repo's.
func TestVMSetupInSync(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("scripts", "vm-setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	embedded := func(marker string) string {
		s := string(script)
		head := "<<'" + marker + "'\n"
		i := strings.Index(s, head)
		if i < 0 {
			t.Fatalf("heredoc %s not found", marker)
		}
		s = s[i+len(head):]
		j := strings.Index(s, "\n"+marker+"\n")
		if j < 0 {
			t.Fatalf("heredoc %s not terminated", marker)
		}
		return s[:j+1]
	}
	for marker, file := range map[string]string{"CADDYFILE": "Caddyfile", "COMPOSE": "docker-compose.yml"} {
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := embedded(marker); got != string(want) {
			t.Errorf("scripts/vm-setup.sh embedded %s differs from %s", marker, file)
		}
	}
}
