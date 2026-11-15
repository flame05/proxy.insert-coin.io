package proxy

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
)

// errThrottled means a lookup was needed but the global or per-source budget
// for outbound lookups is spent. It is never cached.
var errThrottled = errors.New("lookup budget exhausted")

// lookupGate bounds the outbound lookups (registry API, app ask endpoints)
// that unknown host names can trigger: one in flight per key
// (singleflight), at most `concurrency` at once, each with a timeout, and a
// token-bucket budget globally and per source address.
type lookupGate struct {
	sf      singleflight.Group
	sem     chan struct{}
	timeout time.Duration
	base    context.Context // cancelled on Cleanup

	global    *rate.Limiter
	srcRate   rate.Limit
	srcBurst  int
	perSource *ttlLRU[string, *rate.Limiter]

	calls     atomic.Int64 // outbound lookups actually made
	throttled atomic.Int64
	failures  atomic.Int64
}

func newLookupGate(base context.Context, concurrency int, timeout time.Duration, globalRate float64, globalBurst int, srcRate float64, srcBurst, maxSources int) *lookupGate {
	g := &lookupGate{
		sem:       make(chan struct{}, concurrency),
		timeout:   timeout,
		base:      base,
		global:    rate.NewLimiter(rate.Limit(globalRate), globalBurst),
		srcRate:   rate.Limit(srcRate),
		srcBurst:  srcBurst,
		perSource: newTTLLRU[string, *rate.Limiter](maxSources),
	}
	return g
}

// allow spends one unit of budget for source ("" = unknown / trusted local
// caller, which only spends the global budget).
func (g *lookupGate) allow(source string) bool {
	if source != "" && g.srcRate > 0 {
		lim := g.perSource.GetOrSet(source, 10*time.Minute, func() *rate.Limiter {
			return rate.NewLimiter(g.srcRate, g.srcBurst)
		})
		if !lim.Allow() {
			g.throttled.Add(1)
			return false
		}
	}
	if !g.global.Allow() {
		g.throttled.Add(1)
		return false
	}
	return true
}

// do runs fn once per key at a time, under the concurrency cap, with a
// context that carries the lookup timeout and is detached from any single
// caller (so one impatient client cannot fail the lookup for the others) but
// cancelled when the module is cleaned up. The caller's ctx still bounds how
// long the caller waits.
func (g *lookupGate) do(ctx context.Context, key string, fn func(context.Context) (any, error)) (any, error) {
	ch := g.sf.DoChan(key, func() (any, error) {
		lctx, cancel := context.WithTimeout(g.base, g.timeout)
		defer cancel()
		select {
		case g.sem <- struct{}{}:
		case <-lctx.Done():
			g.failures.Add(1)
			return nil, lctx.Err()
		}
		defer func() { <-g.sem }()
		g.calls.Add(1)
		v, err := fn(lctx)
		if err != nil && !errors.Is(err, errRegistryNotFound) && !errors.Is(err, errAskDenied) {
			g.failures.Add(1)
		}
		return v, err
	})
	select {
	case res := <-ch:
		return res.Val, res.Err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// route is where a request goes.
type route struct {
	backend *backend     // nil: legacy registry route
	entry   *DomainEntry // set for registry routes
	via     string       // "static", "wildcard", "registry", "ask"
}

func (r *route) name() string {
	switch {
	case r.backend != nil && r.entry != nil:
		return "registry:" + r.backend.Name
	case r.backend != nil:
		return r.backend.Name
	default:
		return "registry"
	}
}

// resolve finds the route for an already normalised host. forCert selects
// the stricter certificate rules: a wildcard static pattern only vouches for
// a certificate when its backend has an ask endpoint that says yes (otherwise
// any random label under the wildcard would get a certificate). source is the
// client address for per-source budgets ("" when unknown or local).
func (rp *RegistryProxy) resolve(ctx context.Context, host, source string, forCert bool) (*route, error) {
	var askedWildcard *backend

	// 1. Static host patterns.
	if b, wildcard := rp.matcher.match(host); b != nil {
		if !wildcard || !forCert {
			via := "static"
			if wildcard {
				via = "wildcard"
			}
			return &route{backend: b, via: via}, nil
		}
		if b.askURL == nil {
			return nil, nil
		}
		ok, err := rp.askBackend(ctx, b, host, source)
		if err != nil && !errors.Is(err, errAskDenied) {
			return nil, err
		}
		if ok {
			return &route{backend: b, via: "wildcard"}, nil
		}
		askedWildcard = b
	}

	// 2. Registry (unchanged semantics for existing entries).
	if rp.cache != nil {
		entry, err := rp.registryLookup(ctx, host, source)
		if err != nil && !errors.Is(err, errRegistryNotFound) {
			// Registry unavailable or throttled: still give app-owned
			// hosts a chance below, but report the error if nobody claims
			// the host.
			if r, aerr := rp.resolveAsk(ctx, host, source, askedWildcard); r != nil || aerr != nil {
				return r, aerr
			}
			return nil, err
		}
		if entry != nil {
			return &route{backend: rp.serviceBackend[entry.Service], entry: entry, via: "registry"}, nil
		}
	}

	// 3. Backends with an ask endpoint, in declaration order.
	return rp.resolveAsk(ctx, host, source, askedWildcard)
}

func (rp *RegistryProxy) resolveAsk(ctx context.Context, host, source string, skip *backend) (*route, error) {
	var firstErr error
	for _, b := range rp.askBackends {
		if b == skip {
			continue
		}
		ok, err := rp.askBackend(ctx, b, host, source)
		if ok {
			return &route{backend: b, via: "ask"}, nil
		}
		if err != nil && !errors.Is(err, errAskDenied) && firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

// registryLookup answers from the registry cache, then the negative cache,
// then (budget permitting) one deduplicated API call.
func (rp *RegistryProxy) registryLookup(ctx context.Context, host, source string) (*DomainEntry, error) {
	if e := rp.cache.Lookup(host); e != nil {
		return e, nil
	}
	if _, neg := rp.regNegative.Get(host); neg {
		return nil, errRegistryNotFound
	}
	if !rp.gate.allow(source) {
		return nil, errThrottled
	}
	v, err := rp.gate.do(ctx, "registry\x00"+host, func(lctx context.Context) (any, error) {
		e, err := rp.cache.fetch(lctx, host)
		switch {
		case err == nil:
			rp.regNegative.Delete(host)
		case errors.Is(err, errRegistryNotFound):
			rp.regNegative.Set(host, struct{}{}, rp.negativeTTL)
		default:
			rp.regNegative.Set(host, struct{}{}, rp.errorTTL)
			rp.logger.Warn("registry lookup failed", zap.String("host", host), zap.String("error", sanitizeErr(err)))
		}
		return e, err
	})
	if err != nil {
		return nil, err
	}
	return v.(*DomainEntry), nil
}

// askBackend reports whether backend b's app vouches for host, from its
// decision cache or (budget permitting) one deduplicated ask call.
func (rp *RegistryProxy) askBackend(ctx context.Context, b *backend, host, source string) (bool, error) {
	if ok, cached := b.decisions.Get(host); cached {
		if ok {
			return true, nil
		}
		return false, errAskDenied
	}
	if !rp.gate.allow(source) {
		return false, errThrottled
	}
	v, err := rp.gate.do(ctx, "ask\x00"+b.Name+"\x00"+host, func(lctx context.Context) (any, error) {
		ok, err := b.ask(lctx, host)
		switch {
		case err == nil && ok:
			b.decisions.Set(host, true, rp.positiveTTL)
		case err == nil || errors.Is(err, errAskDenied):
			b.decisions.Set(host, false, rp.negativeTTL)
		default:
			b.decisions.Set(host, false, rp.errorTTL)
			rp.logger.Warn("ask lookup failed", zap.String("backend", b.Name), zap.String("host", host), zap.String("error", sanitizeErr(err)))
		}
		return ok, err
	})
	if err != nil {
		return false, err
	}
	if v.(bool) {
		return true, nil
	}
	return false, errAskDenied
}

// sourceKey turns an address into the key used for per-source budgets.
// Loopback callers (Caddy's own ask request) get "" — they only spend the
// global budget. IPv6 addresses are grouped by /64, since one client
// usually owns a whole /64.
func sourceKey(addr string) string {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}
