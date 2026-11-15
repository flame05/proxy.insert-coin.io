package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"go.uber.org/zap"
)

// DomainEntry represents a cached domain mapping from the registry API.
type DomainEntry struct {
	Domain  string `json:"domain"`
	Service string `json:"service"`
	Target  string `json:"target"`

	parseOnce sync.Once
	target    *url.URL
	targetErr error
}

// targetURL parses Target once.
func (e *DomainEntry) targetURL() (*url.URL, error) {
	e.parseOnce.Do(func() {
		e.target, e.targetErr = url.Parse(e.Target)
	})
	return e.target, e.targetErr
}

// errRegistryNotFound is the registry's definitive "no such domain" (404).
var errRegistryNotFound = errors.New("domain not in registry")

// DomainCache is the in-memory copy of the registry: every entry from the
// last full load plus entries learned one by one (lookup on miss, webhook
// upsert). Keys are normalised host names. It only holds names the registry
// vouches for, so it is bounded by the registry's size, not by traffic;
// unknown names are remembered separately in a bounded negative LRU.
type DomainCache struct {
	mu      sync.RWMutex
	entries map[string]*DomainEntry

	client *http.Client
	apiURL string
	apiKey string
	logger *zap.Logger

	statusMu    sync.Mutex
	lastRefresh time.Time
	lastError   string
	lastCount   int
}

// NewDomainCache creates an empty cache for the registry at apiURL.
func NewDomainCache(apiURL, apiKey string, logger *zap.Logger) *DomainCache {
	return &DomainCache{
		entries: make(map[string]*DomainEntry),
		// Same client settings as before (10 s timeout, default transport):
		// requests to the registry are unchanged.
		client: &http.Client{Timeout: 10 * time.Second},
		apiURL: apiURL,
		apiKey: apiKey,
		logger: logger,
	}
}

func cacheKey(domain string) string {
	if h, ok := normalizeHost(domain); ok {
		return h
	}
	return ""
}

// LoadAll fetches all domains from the registry API and replaces the cache.
func (c *DomainCache) LoadAll(ctx context.Context) error {
	err := c.loadAll(ctx)
	c.statusMu.Lock()
	if err != nil {
		c.lastError = sanitizeErr(err)
	} else {
		c.lastError = ""
		c.lastRefresh = time.Now()
	}
	c.statusMu.Unlock()
	return err
}

func (c *DomainCache) loadAll(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiURL+"/domains", nil)
	if err != nil {
		return fmt.Errorf("cache load: %w", err)
	}
	req.Header.Set("X-API-Key", c.apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("cache load: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("cache load: registry returned %d: %s", resp.StatusCode, string(body))
	}

	var domains []DomainEntry
	if err := json.NewDecoder(resp.Body).Decode(&domains); err != nil {
		return fmt.Errorf("cache load: %w", err)
	}

	next := make(map[string]*DomainEntry, len(domains))
	for i := range domains {
		d := &domains[i]
		k := cacheKey(d.Domain)
		if k == "" {
			c.logger.Warn("registry entry is not a valid host name; ignored", zap.String("domain", d.Domain))
			continue
		}
		next[k] = &DomainEntry{Domain: d.Domain, Service: d.Service, Target: d.Target}
	}
	c.mu.Lock()
	c.entries = next
	c.mu.Unlock()

	c.statusMu.Lock()
	c.lastCount = len(next)
	c.statusMu.Unlock()
	c.logger.Info("cache loaded", zap.Int("domains", len(domains)))
	return nil
}

// Lookup returns the entry for a domain, or nil if not cached.
func (c *DomainCache) Lookup(domain string) *DomainEntry {
	k := cacheKey(domain)
	if k == "" {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.entries[k]
}

// Upsert adds or updates a domain in the cache. It reports false (and
// stores nothing) for a name that is not a valid host.
func (c *DomainCache) Upsert(domain, service, target string) bool {
	k := cacheKey(domain)
	if k == "" {
		return false
	}
	c.mu.Lock()
	c.entries[k] = &DomainEntry{Domain: domain, Service: service, Target: target}
	c.mu.Unlock()
	c.logger.Info("cache upsert", zap.String("domain", domain), zap.String("target", target))
	return true
}

// Delete removes a domain from the cache.
func (c *DomainCache) Delete(domain string) {
	k := cacheKey(domain)
	c.mu.Lock()
	delete(c.entries, k)
	c.mu.Unlock()
	c.logger.Info("cache delete", zap.String("domain", domain))
}

// Len is the number of cached registry entries.
func (c *DomainCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// fetch asks the registry for one (normalised) domain and caches a hit. It
// returns errRegistryNotFound for a definitive "no" (404) and another error
// for anything else (network, 5xx, bad JSON) so callers can cache those for
// less time.
func (c *DomainCache) fetch(ctx context.Context, domain string) (*DomainEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiURL+"/domains/"+url.PathEscape(domain), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", c.apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, errRegistryNotFound
	case resp.StatusCode != http.StatusOK:
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("registry returned %d", resp.StatusCode)
	}

	var entry DomainEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&entry); err != nil {
		return nil, fmt.Errorf("registry lookup decode: %w", err)
	}
	stored := &DomainEntry{Domain: entry.Domain, Service: entry.Service, Target: entry.Target}
	c.mu.Lock()
	c.entries[domain] = stored
	c.mu.Unlock()
	return stored, nil
}

// LookupFromAPI fetches a single domain from the registry and caches it.
// The proxy itself goes through the resolver, which adds negative caching,
// singleflight and limits around fetch.
func (c *DomainCache) LookupFromAPI(ctx context.Context, domain string) *DomainEntry {
	k := cacheKey(domain)
	if k == "" {
		return nil
	}
	e, err := c.fetch(ctx, k)
	if err != nil {
		if !errors.Is(err, errRegistryNotFound) {
			c.logger.Error("api lookup failed", zap.String("error", sanitizeErr(err)))
		}
		return nil
	}
	return e
}

// StartBackgroundRefresh periodically reloads the full domain list until ctx
// is cancelled. done is called when the goroutine exits.
func (c *DomainCache) StartBackgroundRefresh(ctx context.Context, interval time.Duration, done func()) {
	go func() {
		if done != nil {
			defer done()
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := c.LoadAll(ctx); err != nil && ctx.Err() == nil {
					c.logger.Error("background refresh failed", zap.String("error", sanitizeErr(err)))
				}
			}
		}
	}()
}

type registryStatus struct {
	Entries     int        `json:"entries"`
	LastRefresh *time.Time `json:"last_refresh,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	LastCount   int        `json:"last_load_count"`
}

func (c *DomainCache) status() registryStatus {
	n := c.Len()
	c.statusMu.Lock()
	defer c.statusMu.Unlock()
	s := registryStatus{Entries: n, LastError: c.lastError, LastCount: c.lastCount}
	if !c.lastRefresh.IsZero() {
		t := c.lastRefresh
		s.LastRefresh = &t
	}
	return s
}

// sanitizeErr renders an error without the request URL (which could carry a
// query-string token) for logs and the status page.
func sanitizeErr(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}
