package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"go.uber.org/zap"

	"github.com/samuel-marks/api-gateway/internal/auth"
	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/internal/metrics"
	"github.com/samuel-marks/api-gateway/internal/storage"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// NewRouter assembles the full chi router with all middleware layers and route handlers.
//
// Middleware stack (outermost → innermost):
//  1. Recover         – panic → 500
//  2. RequestID       – attach / echo X-Request-ID
//  3. CORS            – CORS headers
//  4. chimw.RealIP    – normalise RemoteAddr from proxy headers
//  5. BlocklistCheck  – hard block banned IPs
//  6. JWT/OAuth2 auth – validate token, inject tenant context
//  7. RateLimit       – token bucket per tenant
//  8. Observe         – metrics + logging + Kafka + anomaly
//  9. ReverseProxy    – forward to upstream
func NewRouter(
	cfg *config.Config,
	mw *Middlewares,
	proxy *ReverseProxy,
	jwtValidator *auth.JWTValidator,
	m *metrics.Metrics,
	db *storage.PostgresDB,
	logger *zap.Logger,
) http.Handler {
	r := chi.NewRouter()

	// ── Global middlewares ────────────────────────────────────────────────────
	r.Use(Recover(logger))
	r.Use(RequestID)
	r.Use(CORS)
	r.Use(chimw.RealIP)

	// ── Health / readiness ────────────────────────────────────────────────────
	// These must remain accessible to load-balancers and health-check tooling
	// regardless of whether the caller's IP is on the blocklist.
	r.Get("/health", healthHandler)
	r.Get("/ready", readyHandler(db))

	// ── Metrics scrape endpoint ───────────────────────────────────────────────
	r.Handle("/metrics", metrics.Handler())

	// ── Token issue endpoint (for testing; not for production) ───────────────
	r.Post("/auth/token", issueTokenHandler(jwtValidator, cfg))

	// ── Admin API (JWT-protected, "admin" scope required) ─────────────────────
	// BlocklistCheck applied here so operators can always reach /auth/token to
	// obtain an admin token, then call /admin/v1/blocklist/{ip}/remove.
	r.Route("/admin/v1", func(r chi.Router) {
		r.Use(mw.BlocklistCheck)
		r.Use(jwtValidator.Middleware)
		r.Use(requireScope("admin"))
		r.Get("/tenants/{id}", getTenantHandler(db))
		r.Get("/anomalies", listAnomaliesHandler(db))
		r.Post("/blocklist/{ip}/remove", removeBlockHandler(mw))
	})

	// ── Proxied API routes (blocklist + auth + rate-limit + observe) ──────────
	r.Route("/api", func(r chi.Router) {
		r.Use(mw.BlocklistCheck)
		r.Use(jwtValidator.Middleware)
		r.Use(mw.RateLimit)
		r.Use(mw.Observe)
		r.HandleFunc("/*", proxy.ServeHTTP)
	})

	return r
}

// ─────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `{"status":"ok"}`)
}

func readyHandler(db *storage.PostgresDB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		// A SELECT 1 ping is enough to confirm the DB pool is alive.
		if _, err := db.ListActiveRoutes(ctx); err != nil {
			http.Error(w, `{"status":"not_ready","reason":"db_unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ready"}`)
	}
}

func getTenantHandler(db *storage.PostgresDB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		tenant, err := db.GetTenantByID(r.Context(), id)
		if err != nil {
			jsonError(w, "db error", http.StatusInternalServerError)
			return
		}
		if tenant == nil {
			jsonError(w, "tenant not found", http.StatusNotFound)
			return
		}
		jsonOK(w, tenant)
	}
}

func listAnomaliesHandler(db *storage.PostgresDB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID := r.URL.Query().Get("tenant_id")
		since := time.Now().Add(-24 * time.Hour)
		events, err := db.ListAnomalyEvents(r.Context(), tenantID, since, 100)
		if err != nil {
			jsonError(w, "db error", http.StatusInternalServerError)
			return
		}
		jsonOK(w, events)
	}
}

func removeBlockHandler(mw *Middlewares) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := chi.URLParam(r, "ip")
		if err := mw.redis.UnblockIP(r.Context(), ip); err != nil {
			jsonError(w, "redis error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"unblocked":%q}`, ip)
	}
}

func issueTokenHandler(v *auth.JWTValidator, cfg *config.Config) http.HandlerFunc {
	type req struct {
		TenantID string   `json:"tenant_id"`
		Subject  string   `json:"subject"`
		Scopes   []string `json:"scopes"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		var body req
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		token, err := v.IssueToken(body.TenantID, body.Subject, body.Scopes, cfg.Auth.TokenExpiry)
		if err != nil {
			jsonError(w, "token generation failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":%q,"expires_in":%d}`, token, int(cfg.Auth.TokenExpiry.Seconds()))
	}
}

// ─────────────────────────────────────────────
// Scope middleware
// ─────────────────────────────────────────────

func requireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !auth.HasScope(r.Context(), scope) {
				jsonError(w, "forbidden: missing scope "+scope, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ─────────────────────────────────────────────
// JSON helpers
// ─────────────────────────────────────────────

func jsonOK(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"error":%q}`, msg)
}

// ─────────────────────────────────────────────
// Route refresh loop
// ─────────────────────────────────────────────

// StartRouteRefresher periodically reloads routes from PostgreSQL and pushes them
// to the ReverseProxy. This allows zero-downtime route updates without redeployment.
func StartRouteRefresher(
	ctx context.Context,
	db *storage.PostgresDB,
	proxy *ReverseProxy,
	interval time.Duration,
	logger *zap.Logger,
) {
	refresh := func() {
		routes, err := db.ListActiveRoutes(ctx)
		if err != nil {
			logger.Error("route refresh failed", zap.Error(err))
			return
		}
		proxy.UpdateRoutes(routes)
		logger.Debug("routes refreshed", zap.Int("count", len(routes)))
	}

	refresh() // load immediately on startup

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				refresh()
			case <-ctx.Done():
				return
			}
		}
	}()
}

// Ensure models.Route is visible in this package (avoids unused import).
var _ = models.Route{}
