package proxy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNormalizeHost(t *testing.T) {
	good := map[string]string{
		"example.com":                    "example.com",
		"Example.COM":                    "example.com",
		"example.com.":                   "example.com",
		"example.com:443":                "example.com",
		"Blog.Example.com.:8443":         "blog.example.com",
		"xn--bcher-kva.example":          "xn--bcher-kva.example",
		"a-b.c-d.example.co.uk":          "a-b.c-d.example.co.uk",
		"  spaced.example.com  ":         "spaced.example.com",
		"1password.com":                  "1password.com",
		strings.Repeat("a", 63) + ".com": strings.Repeat("a", 63) + ".com",
	}
	for in, want := range good {
		got, ok := normalizeHost(in)
		if !ok || got != want {
			t.Errorf("normalizeHost(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	bad := []string{
		"", " ", ".", "localhost", "com", "127.0.0.1", "127.0.0.1:443", "10.0.0.1.",
		"::1", "[::1]", "[::1]:443", "2001:db8::1", "1.2.3.4.5",
		"exa mple.com", "exa_mple.com", "-bad.example.com", "bad-.example.com",
		"a..b.com", "example.com:abc", "example.com:", "ex*ample.com", "*.example.com",
		"bücher.example", "example.com/../x", "example.com?x", "a/b.com", "%2e.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 127) + "com", // 257 chars
		"example.com\x00evil.com",
	}
	for _, in := range bad {
		if got, ok := normalizeHost(in); ok {
			t.Errorf("normalizeHost(%q) = %q, accepted; want rejected", in, got)
		}
	}
}

func TestHostMatcher(t *testing.T) {
	m := newHostMatcher()
	pg := &backend{Backend: Backend{Name: "papergust"}}
	other := &backend{Backend: Backend{Name: "other"}}
	for _, p := range []string{"papergust.com", "www.papergust.com", "*.papergust.com"} {
		if err := m.add(p, pg); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.add("*.other.io", other); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host     string
		want     *backend
		wildcard bool
	}{
		{"papergust.com", pg, false},
		{"www.papergust.com", pg, false}, // exact wins over wildcard
		{"blog.papergust.com", pg, true},
		{"a.b.papergust.com", nil, false}, // single label only
		{"papergust.com.evil.com", nil, false},
		{"evilpapergust.com", nil, false},
		{"x.other.io", other, true},
		{"other.io", nil, false},
	}
	for _, c := range cases {
		b, w := m.match(c.host)
		if b != c.want || w != c.wildcard {
			t.Errorf("match(%q) = %v,%v; want %v,%v", c.host, name(b), w, name(c.want), c.wildcard)
		}
	}

	for _, p := range []string{"*.*.x.com", "a.*.x.com", "*x.com", "*", "*.com.", "http://x.com", "x.com:443", "1.2.3.4", "*.localhost"} {
		if err := newHostMatcher().add(p, pg); err == nil {
			t.Errorf("add(%q) accepted; want error", p)
		}
	}
	if err := m.add("PAPERGUST.com", other); err == nil {
		t.Error("duplicate exact host across backends accepted")
	}
	if err := m.add("*.papergust.com", other); err == nil {
		t.Error("duplicate wildcard across backends accepted")
	}
}

func name(b *backend) string {
	if b == nil {
		return "<nil>"
	}
	return b.Name
}

func TestTTLLRUBoundAndExpiry(t *testing.T) {
	c := newTTLLRU[string, int](100)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	for i := 0; i < 100000; i++ {
		c.Set(fmt.Sprintf("h%d.example.com", i), i, time.Minute)
	}
	if c.Len() != 100 {
		t.Fatalf("len = %d, want 100", c.Len())
	}
	if _, ok := c.Get("h0.example.com"); ok {
		t.Error("oldest entry survived the flood")
	}
	if v, ok := c.Get("h99999.example.com"); !ok || v != 99999 {
		t.Error("newest entry missing")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := c.Get("h99999.example.com"); ok {
		t.Error("expired entry returned")
	}
	c.Set("forever", 1, 0)
	now = now.Add(24 * time.Hour)
	if _, ok := c.Get("forever"); !ok {
		t.Error("ttl 0 entry expired")
	}
}

func TestSourceKey(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:5555":                "",
		"[::1]:1":                       "",
		"203.0.113.7:1234":              "203.0.113.7",
		"203.0.113.7":                   "203.0.113.7",
		"[2001:db8:1:2:3:4:5:6]:443":    "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff:4:5:6]:443": "2001:db8:1:2::/64",
		"garbage":                       "",
	}
	for in, want := range cases {
		if got := sourceKey(in); got != want {
			t.Errorf("sourceKey(%q) = %q, want %q", in, got, want)
		}
	}
}
