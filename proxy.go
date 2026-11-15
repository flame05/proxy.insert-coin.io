package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"go.uber.org/zap"
	"golang.org/x/net/http2"
)

// newUpstreamTransport builds one pooled transport. HTTP/2 is negotiated
// with TLS upstreams (Cloud Run speaks it); withH2Pings additionally enables
// HTTP/2 health pings so dead pooled connections are detected.
func newUpstreamTransport(dial, responseHeader time.Duration, withH2Pings bool) *http.Transport {
	d := &net.Dialer{Timeout: dial, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: responseHeader,
	}
	if withH2Pings {
		if h2, err := http2.ConfigureTransports(t); err == nil {
			h2.ReadIdleTimeout = 30 * time.Second
			h2.PingTimeout = 15 * time.Second
		}
	}
	return t
}

// legacyProxy is the registry route exactly as before: scheme and host from
// the entry's target (its path is ignored, as it always was), Host = target
// host, X-Tenant / X-Forwarded-Host = the Host header as received,
// X-Forwarded-Proto = https, X-Forwarded-For appended by ReverseProxy, every
// other client header forwarded unchanged. Only the transport (shared and
// pooled instead of per-request ReverseProxy on http.DefaultTransport with 2
// idle connections per host) and the error page differ.
func (rp *RegistryProxy) newLegacyProxy() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			ri := infoFrom(req)
			req.URL.Scheme = ri.target.Scheme
			req.URL.Host = ri.target.Host
			req.Host = ri.target.Host

			// Set headers for the upstream service
			req.Header.Set("X-Tenant", ri.rawHost)
			req.Header.Set("X-Forwarded-Host", ri.rawHost)
			req.Header.Set("X-Forwarded-Proto", "https")
		},
		Transport:    rp.registryTransport,
		ErrorHandler: rp.errorHandler("registry"),
		ErrorLog:     zap.NewStdLog(rp.logger),
	}
}

// errorHandler maps proxy errors to a status and a small neutral page. The
// error itself is logged without the URL (which may contain a client's query
// string) and never shown to the client.
func (rp *RegistryProxy) errorHandler(name string) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		status := http.StatusBadGateway
		var mbe *http.MaxBytesError
		var ne net.Error
		switch {
		case errors.As(err, &mbe):
			status = http.StatusRequestEntityTooLarge
		case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
			// The client went away; nobody will read the answer.
			status = 499
		case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
			status = http.StatusGatewayTimeout
		}
		if status != 499 {
			upstream := ""
			if ri := infoFrom(r); ri != nil && ri.target != nil {
				upstream = ri.target.Host
			}
			level := rp.logger.Warn
			if status == http.StatusRequestEntityTooLarge {
				level = rp.logger.Info // the client's fault, not the upstream's
			}
			level("upstream error",
				zap.String("route", name),
				zap.String("upstream", upstream),
				zap.Int("status", status),
				zap.String("error", sanitizeErr(err)))
			writeErrorPage(w, r, status)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}
}

// writeErrorPage writes a short page that reveals nothing about the setup.
func writeErrorPage(w http.ResponseWriter, r *http.Request, status int) {
	text := http.StatusText(status)
	msg := "The site is temporarily unavailable. Please try again in a moment."
	if status == http.StatusRequestEntityTooLarge {
		msg = "The request is too large."
	}
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		fmt.Fprintf(w, "<!doctype html><html><head><meta charset=\"utf-8\"><title>%d %s</title></head><body><h1>%s</h1><p>%s</p></body></html>\n", status, text, text, msg)
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, "%d %s: %s\n", status, text, msg)
}

// statusRecorder records status and size for the access log. It exposes
// Unwrap so http.ResponseController (used by ReverseProxy for Flush and
// Hijack) reaches the underlying writer: SSE and WebSocket keep working.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(p)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Flush is kept for callers that type-assert http.Flusher directly.
func (s *statusRecorder) Flush() {
	_ = http.NewResponseController(s.ResponseWriter).Flush()
}

// redactedTarget is scheme://host of a URL, for logs.
func redactedTarget(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
