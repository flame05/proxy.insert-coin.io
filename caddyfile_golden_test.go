package proxy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/certmagic"
)

// stubGCSStorage stands in for github.com/grafana/certmagic-gcs in this
// package's tests so the production Caddyfile (which has `storage gcs`) can be
// adapted without pulling that plugin into this module's dependency graph.
// The real plugin is exercised by tools/caddy (see README there).
type stubGCSStorage struct {
	BucketName string `json:"bucket-name,omitempty"`
}

func (stubGCSStorage) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.storage.gcs", New: func() caddy.Module { return new(stubGCSStorage) }}
}

func (s *stubGCSStorage) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	for d.NextBlock(0) {
		switch d.Val() {
		case "bucket-name":
			if !d.NextArg() {
				return d.ArgErr()
			}
			s.BucketName = d.Val()
		default:
			return d.Errf("unknown gcs option %s", d.Val())
		}
	}
	return nil
}

func (s *stubGCSStorage) CertMagicStorage() (certmagic.Storage, error) {
	return &certmagic.FileStorage{Path: os.TempDir()}, nil
}

func init() {
	if _, err := caddy.GetModule("caddy.storage.gcs"); err != nil {
		caddy.RegisterModule(stubGCSStorage{})
	}
}

// productionEnv are placeholder values for the variables the production
// Caddyfile reads; they are fake and only shape the adapted JSON.
var productionEnv = map[string]string{
	"GCS_CERT_BUCKET":        "bucket-placeholder",
	"REGISTRY_API_URL":       "https://registry.invalid",
	"REGISTRY_API_KEY":       "key-placeholder",
	"INVALIDATE_SECRET":      "secret-placeholder",
	"CACHE_REFRESH_INTERVAL": "5m",
}

func setEnv(t testing.TB, env map[string]string) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func adaptFile(t testing.TB, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := caddyconfig.GetAdapter("caddyfile").Adapt(body, map[string]any{"filename": path})
	if err != nil {
		t.Fatalf("adapt %s: %v", path, err)
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, cfg, "", "  "); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestProductionCaddyfileAdaptsUnchanged adapts the Caddyfile that is on the
// VM today (testdata/Caddyfile.production, a verbatim copy of the repo's
// Caddyfile at commit 37a991f) and compares it with the JSON the pre-upgrade
// module produced. The new module must parse the old directive identically.
func TestProductionCaddyfileAdaptsUnchanged(t *testing.T) {
	setEnv(t, productionEnv)
	got := adaptFile(t, filepath.Join("testdata", "Caddyfile.production"))
	golden := filepath.Join("testdata", "golden_caddyfile_production.json")
	if *updateGolden {
		if err := os.WriteFile(golden, append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		t.Errorf("adapted production Caddyfile changed\n--- want\n%s\n--- got\n%s", want, got)
	}
}
