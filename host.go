package proxy

import (
	"fmt"
	"net"
	"strings"
)

// maxHostLen is the longest DNS name we accept (RFC 1035, without the root dot).
const maxHostLen = 253

// normalizeHost turns a Host header or SNI value into the canonical form used
// for every lookup: lower-case, no port, no trailing dot. It reports false for
// anything that is not a plausible public DNS name — IP literals, empty or
// over-long names, single-label names, labels that are empty, too long, start
// or end with '-', or contain anything but [a-z0-9-] (internationalised names
// arrive as punycode "xn--…"). Invalid input never reaches a registry or app
// lookup.
func normalizeHost(raw string) (string, bool) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", false
	}
	// Strip a port. A bracketed IPv6 literal (with or without port) is never
	// a valid name, so reject it outright.
	if strings.HasPrefix(h, "[") {
		return "", false
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		if strings.Count(h, ":") > 1 { // bare IPv6 literal
			return "", false
		}
		port := h[i+1:]
		if port == "" || len(port) > 5 {
			return "", false
		}
		for _, c := range port {
			if c < '0' || c > '9' {
				return "", false
			}
		}
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > maxHostLen {
		return "", false
	}
	h = strings.ToLower(h)
	if net.ParseIP(h) != nil {
		return "", false
	}
	labels := 0
	for _, label := range strings.Split(h, ".") {
		if !validLabel(label) {
			return "", false
		}
		labels++
	}
	if labels < 2 {
		return "", false
	}
	// A name whose last label is all digits is an IPv4-ish literal in some
	// form (e.g. "1.2.3.4.5" or "0x7f.1"); no public TLD is numeric.
	last := h[strings.LastIndexByte(h, '.')+1:]
	if allDigits(last) {
		return "", false
	}
	return h, true
}

func validLabel(l string) bool {
	if len(l) == 0 || len(l) > 63 {
		return false
	}
	if l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// hostMatcher maps static host patterns to backends. Exact names win over
// wildcards; a wildcard "*.example.com" matches exactly one extra label
// ("a.example.com", not "example.com" nor "a.b.example.com").
type hostMatcher struct {
	exact    map[string]*backend
	wildcard map[string]*backend // key: parent domain ("example.com")
}

func newHostMatcher() *hostMatcher {
	return &hostMatcher{exact: map[string]*backend{}, wildcard: map[string]*backend{}}
}

// add registers a pattern for b. It rejects malformed patterns and patterns
// already claimed by another backend.
func (m *hostMatcher) add(pattern string, b *backend) error {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if strings.HasPrefix(p, "*.") {
		parent, ok := normalizeHost(p[2:])
		if !ok || parent != strings.TrimSuffix(p[2:], ".") {
			return fmt.Errorf("invalid host pattern %q (want a DNS name or *.<name>)", pattern)
		}
		if other, dup := m.wildcard[parent]; dup {
			return fmt.Errorf("host pattern %q is used by backends %q and %q", pattern, other.Name, b.Name)
		}
		m.wildcard[parent] = b
		return nil
	}
	if strings.Contains(p, "*") {
		return fmt.Errorf("invalid host pattern %q: only a leading single-label wildcard (*.example.com) is supported", pattern)
	}
	h, ok := normalizeHost(p)
	if !ok || h != strings.TrimSuffix(p, ".") {
		return fmt.Errorf("invalid host pattern %q (want a DNS name or *.<name>)", pattern)
	}
	if other, dup := m.exact[h]; dup {
		return fmt.Errorf("host %q is used by backends %q and %q", pattern, other.Name, b.Name)
	}
	m.exact[h] = b
	return nil
}

// match returns the backend for an already normalised host and whether the
// match was through a wildcard.
func (m *hostMatcher) match(host string) (b *backend, wildcard bool) {
	if b, ok := m.exact[host]; ok {
		return b, false
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		if b, ok := m.wildcard[host[i+1:]]; ok {
			return b, true
		}
	}
	return nil, false
}
