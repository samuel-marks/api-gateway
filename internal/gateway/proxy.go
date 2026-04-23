package gateway

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/samuel-marks/api-gateway/internal/metrics"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// ReverseProxy routes inbound requests to upstream backends based on path-prefix matching.
// Route definitions are loaded from PostgreSQL and cached in-memory with periodic refresh.
type ReverseProxy struct {
	mu      sync.RWMutex
	routes  []models.Route           // sorted: longest prefix first
	proxies map[string]*httputil.ReverseProxy // keyed by backend URL string
	metrics *metrics.Metrics
	logger  *zap.Logger
}

// NewReverseProxy creates an empty ReverseProxy. Call UpdateRoutes to load routes.
func NewReverseProxy(m *metrics.Metrics, logger *zap.Logger) *ReverseProxy {
	return &ReverseProxy{
		proxies: make(map[string]*httputil.ReverseProxy),
		metrics: m,
		logger:  logger,
	}
}

// UpdateRoutes atomically replaces the route table.
func (rp *ReverseProxy) UpdateRoutes(routes []models.Route) {
	rp.mu.Lock()
	defer rp.mu.Unlock()

	rp.routes = routes
	// Pre-build a httputil.ReverseProxy for each unique backend.
	rp.proxies = make(map[string]*httputil.ReverseProxy, len(routes))
	for _, r := range routes {
		if _, exists := rp.proxies[r.Backend]; exists {
			continue
		}
		target, err := url.Parse(r.Backend)
		if err != nil {
			rp.logger.Error("invalid backend URL", zap.String("backend", r.Backend), zap.Error(err))
			continue
		}
		rp.proxies[r.Backend] = buildProxy(target, rp.metrics, rp.logger)
	}
}

// ServeHTTP proxies the request to the matching upstream or returns 502.
func (rp *ReverseProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rp.mu.RLock()
	route, proxy := rp.match(r.URL.Path)
	rp.mu.RUnlock()

	if proxy == nil {
		http.Error(w, `{"error":"no upstream route matched"}`, http.StatusBadGateway)
		return
	}

	if route.StripPrefix {
		r = r.Clone(r.Context())
		r.URL.Path = strings.TrimPrefix(r.URL.Path, route.PathPrefix)
		if r.URL.Path == "" {
			r.URL.Path = "/"
		}
		r.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, route.PathPrefix)
	}

	proxy.ServeHTTP(w, r)
}

// match returns the best (longest prefix) route and its cached proxy.
// Must be called with rp.mu held (at least for reading).
func (rp *ReverseProxy) match(path string) (models.Route, *httputil.ReverseProxy) {
	for _, route := range rp.routes { // already sorted longest-first
		if strings.HasPrefix(path, route.PathPrefix) {
			return route, rp.proxies[route.Backend]
		}
	}
	return models.Route{}, nil
}

// buildProxy creates a httputil.ReverseProxy with custom transport settings and
// error handling.
func buildProxy(target *url.URL, m *metrics.Metrics, logger *zap.Logger) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(target)

	// Custom transport: tuned for gateway workloads.
	proxy.Transport = &http.Transport{
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableCompression:  false,
	}

	// Wrap the Director to add tracing headers.
	originalDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		originalDirector(req)
		req.Header.Set("X-Forwarded-By", "api-gateway")
		req.Header.Set("X-Gateway-Request-ID", req.Header.Get("X-Request-ID"))
		// Remove hop-by-hop headers that must not be forwarded.
		req.Header.Del("X-API-Key")
	}

	// Error handler: record metrics and return structured JSON.
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		backend := fmt.Sprintf("%s://%s", target.Scheme, target.Host)
		logger.Error("upstream error",
			zap.String("backend", backend),
			zap.String("path", r.URL.Path),
			zap.Error(err),
		)
		m.UpstreamErrorsTotal.WithLabelValues(backend, classifyErr(err)).Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, `{"error":"upstream unavailable","detail":%q}`, err.Error())
	}

	// ModifyResponse: record upstream latency.
	proxy.ModifyResponse = func(resp *http.Response) error {
		if start, ok := resp.Request.Context().Value(upstreamStartKey{}).(time.Time); ok {
			backend := fmt.Sprintf("%s://%s", target.Scheme, target.Host)
			dur := time.Since(start)
			m.UpstreamDuration.WithLabelValues(backend, resp.Request.Method,
				fmt.Sprintf("%d", resp.StatusCode)).Observe(dur.Seconds())
		}
		return nil
	}

	return proxy
}

type upstreamStartKey struct{}

func classifyErr(err error) string {
	if err == nil {
		return "none"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "connection refused"):
		return "connection_refused"
	case strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "no such host"):
		return "dns_failure"
	default:
		return "other"
	}
}
