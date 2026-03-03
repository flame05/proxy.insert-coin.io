package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
)

// DomainEntry represents a cached domain mapping.
type DomainEntry struct {
	Domain  string `json:"domain"`
	Service string `json:"service"`
	Target  string `json:"target"`
}

// DomainCache is a thread-safe in-memory cache of domain→upstream mappings.
type DomainCache struct {
	entries sync.Map // map[string]*DomainEntry
	client  *http.Client
	apiURL  string
	apiKey  string
	logger  *zap.Logger
}

// NewDomainCache creates a new cache and loads all domains from the registry.
func NewDomainCache(apiURL, apiKey string, logger *zap.Logger) *DomainCache {
	c := &DomainCache{
		client: &http.Client{Timeout: 10 * time.Second},
		apiURL: apiURL,
		apiKey: apiKey,
		logger: logger,
	}
	return c
}

// LoadAll fetches all domains from the registry API and populates the cache.
func (c *DomainCache) LoadAll(ctx context.Context) error {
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
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("cache load: registry returned %d: %s", resp.StatusCode, string(body))
	}

	var domains []DomainEntry
	if err := json.NewDecoder(resp.Body).Decode(&domains); err != nil {
		return fmt.Errorf("cache load: %w", err)
	}

	// Build a set of loaded domains to detect removals
	loaded := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		loaded[d.Domain] = struct{}{}
		c.entries.Store(d.Domain, &DomainEntry{
			Domain:  d.Domain,
			Service: d.Service,
			Target:  d.Target,
		})
	}

	// Remove entries not in the registry anymore
	c.entries.Range(func(key, _ any) bool {
		if _, ok := loaded[key.(string)]; !ok {
			c.entries.Delete(key)
		}
		return true
	})

	c.logger.Info("cache loaded", zap.Int("domains", len(domains)))
	return nil
}

// Lookup returns the entry for a domain, or nil if not cached.
func (c *DomainCache) Lookup(domain string) *DomainEntry {
	val, ok := c.entries.Load(domain)
	if !ok {
		return nil
	}
	return val.(*DomainEntry)
}

// Upsert adds or updates a domain in the cache.
func (c *DomainCache) Upsert(domain, service, target string) {
	c.entries.Store(domain, &DomainEntry{
		Domain:  domain,
		Service: service,
		Target:  target,
	})
	c.logger.Info("cache upsert", zap.String("domain", domain), zap.String("target", target))
}

// Delete removes a domain from the cache.
func (c *DomainCache) Delete(domain string) {
	c.entries.Delete(domain)
	c.logger.Info("cache delete", zap.String("domain", domain))
}

// LookupFromAPI fetches a single domain from the registry and caches it.
func (c *DomainCache) LookupFromAPI(ctx context.Context, domain string) *DomainEntry {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiURL+"/domains/"+domain, nil)
	if err != nil {
		c.logger.Error("api lookup failed", zap.Error(err))
		return nil
	}
	req.Header.Set("X-API-Key", c.apiKey)

	resp, err := c.client.Do(req)
	if err != nil {
		c.logger.Error("api lookup failed", zap.Error(err))
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var entry DomainEntry
	if err := json.NewDecoder(resp.Body).Decode(&entry); err != nil {
		c.logger.Error("api lookup decode failed", zap.Error(err))
		return nil
	}

	c.entries.Store(domain, &entry)
	return &entry
}

// StartBackgroundRefresh periodically reloads the full domain list.
func (c *DomainCache) StartBackgroundRefresh(ctx context.Context, interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := c.LoadAll(ctx); err != nil {
					c.logger.Error("background refresh failed", zap.Error(err))
				}
			}
		}
	}()
}
