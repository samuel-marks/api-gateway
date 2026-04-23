package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/samuel-marks/api-gateway/internal/anomaly"
	"github.com/samuel-marks/api-gateway/internal/auth"
	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/internal/kafka"
	"github.com/samuel-marks/api-gateway/internal/metrics"
	"github.com/samuel-marks/api-gateway/internal/storage"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// ─────────────────────────────────────────────
// responseWriter wrapper
// ─────────────────────────────────────────────

// responseWriter wraps http.ResponseWriter to capture status code and body size.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
	bodyBytes  int64
	body       bytes.Buffer // only used when anomaly analysis needs the response
}

func newResponseWriter(w http.ResponseWriter) *responseWriter {
	return &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	n, err := rw.ResponseWriter.Write(b)
	rw.bodyBytes += int64(n)
	return n, err
}

// ─────────────────────────────────────────────
// Middleware chain
// ─────────────────────────────────────────────

// Middlewares bundles all gateway middlewares and their dependencies.
type Middlewares struct {
	cfg      *config.Config
	redis    *storage.RedisClient
	postgres *storage.PostgresDB
	detector *anomaly.Detector
	producer *kafka.Producer
	metrics  *metrics.Metrics
	rl       RateLimiter
	logger   *zap.Logger
}

// RateLimiter is satisfied by both TokenBucket and LeakyBucket.
type RateLimiter interface {
	AllowTenant(ctx context.Context, tenantID string, capacity int64, rateRPS float64) (models.RateLimitResult, error)
}

// NewMiddlewares constructs the Middlewares struct.
func NewMiddlewares(
	cfg *config.Config,
	redis *storage.RedisClient,
	postgres *storage.PostgresDB,
	detector *anomaly.Detector,
	producer *kafka.Producer,
	m *metrics.Metrics,
	rl RateLimiter,
	logger *zap.Logger,
) *Middlewares {
	return &Middlewares{
		cfg: cfg, redis: redis, postgres: postgres,
		detector: detector, producer: producer,
		metrics: m, rl: rl, logger: logger,
	}
}

// ─────────────────────────────────────────────
// RequestID
// ─────────────────────────────────────────────

// RequestID attaches a unique UUID to every request and echoes it back in
// X-Request-ID so clients can correlate logs.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if id == "" {
			id = uuid.New().String()
		}
		w.Header().Set("X-Request-ID", id)
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type requestIDKey struct{}

func RequestIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		return id
	}
	return ""
}

// ─────────────────────────────────────────────
// BlocklistCheck
// ─────────────────────────────────────────────

// BlocklistCheck rejects requests from IPs on the Redis blocklist before any
// further processing, including auth and rate limiting.
func (mw *Middlewares) BlocklistCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		blocked, entry, err := mw.redis.IsBlocked(r.Context(), ip)
		if err != nil {
			mw.logger.Warn("blocklist check failed", zap.String("ip", ip), zap.Error(err))
		}

		if blocked {
			tenantID := auth.TenantIDFromContext(r.Context())
			mw.metrics.BlockedRequests.WithLabelValues(tenantID, string(entry.ThreatType)).Inc()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Blocked-Reason", string(entry.ThreatType))
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"error":"request blocked","reason":%q}`, entry.ThreatType)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// ─────────────────────────────────────────────
// RateLimit
// ─────────────────────────────────────────────

// RateLimit enforces per-tenant token bucket limits. Tenants without explicit
// limits fall back to the global defaults from config.
func (mw *Middlewares) RateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenantID := auth.TenantIDFromContext(r.Context())
		if tenantID == "" {
			tenantID = "anonymous"
		}

		// Fetch tenant limits (could be cached; simplified here).
		capacity := int64(mw.cfg.RateLimit.DefaultBurst)
		rateRPS := float64(mw.cfg.RateLimit.DefaultRPS)

		result, err := mw.rl.AllowTenant(r.Context(), tenantID, capacity, rateRPS)
		if err != nil {
			mw.logger.Error("rate limit check failed", zap.Error(err))
			// Fail open: allow request to proceed on limiter errors.
			next.ServeHTTP(w, r)
			return
		}

		// Write standard rate-limit response headers (IETF draft).
		w.Header().Set("X-RateLimit-Limit", fmt.Sprintf("%d", result.Limit))
		w.Header().Set("X-RateLimit-Remaining", fmt.Sprintf("%d", result.Remaining))
		w.Header().Set("X-RateLimit-Reset", fmt.Sprintf("%d", result.ResetAt.Unix()))

		if !result.Allowed {
			mw.metrics.RateLimitedTotal.WithLabelValues(tenantID, mw.cfg.RateLimit.Algorithm).Inc()
			w.Header().Set("Retry-After", fmt.Sprintf("%d", result.RetryAfterSecs))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprintf(w, `{"error":"rate limit exceeded","retry_after_secs":%d}`, result.RetryAfterSecs)
			return
		}

		mw.metrics.TokenBucketTokens.WithLabelValues(tenantID).Set(float64(result.Remaining))
		next.ServeHTTP(w, r)
	})
}

// ─────────────────────────────────────────────
// Observe (logging + metrics + Kafka)
// ─────────────────────────────────────────────

// Observe wraps every request with full telemetry:
//  1. Structured request log entry in PostgreSQL (async via goroutine).
//  2. Prometheus metrics update.
//  3. KafkaRequestEvent published for anomaly-detection consumer.
//  4. Anomaly detection + blocklist update on high-score events.
func (mw *Middlewares) Observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ip := clientIP(r)

		// Buffer body size without consuming the stream.
		bodySize := r.ContentLength
		if bodySize < 0 {
			bodySize = 0
		}

		rw := newResponseWriter(w)
		next.ServeHTTP(rw, r)

		dur := time.Since(start)
		tenantID := auth.TenantIDFromContext(r.Context())
		reqID := RequestIDFromContext(r.Context())
		pathPattern := normalisePath(r.URL.Path)

		// ── Prometheus ────────────────────────────────────────────────────────
		mw.metrics.RecordRequest(tenantID, r.Method, pathPattern, rw.statusCode, dur, bodySize, rw.bodyBytes)

		// ── Build log entry ───────────────────────────────────────────────────
		logEntry := models.RequestLog{
			ID:          reqID,
			TenantID:    tenantID,
			IP:          ip,
			Method:      r.Method,
			Path:        r.URL.Path,
			StatusCode:  rw.statusCode,
			Latency:     dur,
			UserAgent:   r.UserAgent(),
			ContentType: r.Header.Get("Content-Type"),
			BodySize:    bodySize,
			Timestamp:   start,
		}

		// ── Kafka publish (async, non-blocking) ───────────────────────────────
		event := models.KafkaRequestEvent{
			RequestID:   reqID,
			TenantID:    tenantID,
			IP:          ip,
			Method:      r.Method,
			Path:        r.URL.Path,
			UserAgent:   r.UserAgent(),
			ContentType: r.Header.Get("Content-Type"),
			BodySize:    bodySize,
			Timestamp:   start,
		}
		if err := mw.producer.PublishRequest(event); err != nil {
			mw.logger.Warn("kafka publish failed", zap.Error(err))
		}

		// ── Increment IP counters in Redis ────────────────────────────────────
		win := mw.cfg.Anomaly.WindowDuration
		_, _ = mw.redis.IncrIPCounter(r.Context(), ip, win)
		if rw.statusCode >= 400 && rw.statusCode < 500 && isAuthPath(r.URL.Path) {
			_, _ = mw.redis.IncrAuthFailure(r.Context(), ip, win)
		}

		// ── Anomaly detection (async to avoid adding latency) ─────────────────
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			det, err := mw.detector.Analyze(ctx, r, &logEntry)
			if err != nil {
				mw.logger.Warn("anomaly detection failed", zap.Error(err))
				return
			}

			logEntry.ThreatScore = det.Score
			logEntry.Blocked = det.Action == models.ActionBlock

			// Record anomaly metrics.
			mw.metrics.AnomalyScore.WithLabelValues(tenantID).Observe(det.Score)
			if det.Action != "" {
				mw.metrics.ThreatsDetected.WithLabelValues(
					tenantID, string(det.ThreatType), string(det.Action)).Inc()
			}

			// Persist threat event.
			if det.Score >= mw.cfg.Anomaly.ScoreLog {
				ae := models.AnomalyEvent{
					ID:         reqID,
					TenantID:   tenantID,
					IP:         ip,
					ThreatType: det.ThreatType,
					Score:      det.Score,
					Details:    det.Details,
					Timestamp:  start,
				}
				_ = mw.postgres.InsertAnomalyEvent(ctx, ae)
				_ = mw.producer.PublishThreat(ctx, ae)
			}

			// Block IP if warranted.
			_ = mw.detector.BlockIfNeeded(ctx, det, ip, tenantID)

			// Persist request log.
			_ = mw.postgres.InsertRequestLog(ctx, logEntry)
		}()
	})
}

// ─────────────────────────────────────────────
// CORS
// ─────────────────────────────────────────────

// CORS adds permissive CORS headers. Tighten AllowedOrigins in production.
func CORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization,Content-Type,X-Request-ID")
		w.Header().Set("Access-Control-Expose-Headers", "X-RateLimit-Limit,X-RateLimit-Remaining,X-Request-ID")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ─────────────────────────────────────────────
// Recover
// ─────────────────────────────────────────────

// Recover catches panics and returns 500 rather than crashing the server.
func Recover(logger *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if v := recover(); v != nil {
					logger.Error("panic recovered", zap.Any("panic", v))
					http.Error(w, `{"error":"internal server error"}`, http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// ─────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────

// clientIP extracts the real client IP from X-Forwarded-For or RemoteAddr.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// normalisePath collapses dynamic path segments into a pattern to keep
// Prometheus label cardinality bounded.
func normalisePath(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if isUUID(p) || isNumeric(p) {
			parts[i] = ":id"
		}
	}
	result := strings.Join(parts, "/")
	if len(result) > 64 {
		return result[:64]
	}
	return result
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for _, c := range s {
		if !(c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isNumeric(s string) bool {
	if len(s) == 0 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isAuthPath(path string) bool {
	lp := strings.ToLower(path)
	return strings.HasPrefix(lp, "/auth") || strings.HasPrefix(lp, "/login") ||
		strings.HasPrefix(lp, "/token") || strings.HasPrefix(lp, "/oauth")
}

// drainBody reads and discards the request body, returning its size.
func drainBody(r *http.Request) int64 {
	if r.Body == nil {
		return 0
	}
	n, _ := io.Copy(io.Discard, r.Body)
	return n
}
