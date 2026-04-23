package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds all Prometheus instruments for the gateway.
type Metrics struct {
	// HTTP layer
	RequestsTotal     *prometheus.CounterVec
	RequestDuration   *prometheus.HistogramVec
	RequestSize       *prometheus.HistogramVec
	ResponseSize      *prometheus.HistogramVec
	ActiveConnections prometheus.Gauge

	// Rate limiting
	RateLimitedTotal   *prometheus.CounterVec
	TokenBucketTokens  *prometheus.GaugeVec

	// Anomaly detection
	AnomalyScore       *prometheus.HistogramVec
	ThreatsDetected    *prometheus.CounterVec
	BlockedRequests    *prometheus.CounterVec
	BlocklistSize      prometheus.Gauge

	// Kafka
	KafkaMessagesProduced  *prometheus.CounterVec
	KafkaProducerErrors    *prometheus.CounterVec
	KafkaConsumerLag       *prometheus.GaugeVec

	// Upstream proxy
	UpstreamDuration      *prometheus.HistogramVec
	UpstreamErrorsTotal   *prometheus.CounterVec
}

// New registers all metrics with the default Prometheus registry and returns
// a Metrics struct. All metrics use the "gateway" namespace.
func New() *Metrics {
	m := &Metrics{}

	m.RequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gateway",
		Name:      "requests_total",
		Help:      "Total number of HTTP requests received, labelled by tenant, method, path_pattern, and status code.",
	}, []string{"tenant_id", "method", "path_pattern", "status_code"})

	m.RequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "gateway",
		Name:      "request_duration_seconds",
		Help:      "End-to-end request latency in seconds.",
		Buckets:   prometheus.DefBuckets,
	}, []string{"tenant_id", "method", "path_pattern", "status_code"})

	m.RequestSize = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "gateway",
		Name:      "request_body_bytes",
		Help:      "Incoming request body size in bytes.",
		Buckets:   prometheus.ExponentialBuckets(64, 4, 10),
	}, []string{"tenant_id", "method"})

	m.ResponseSize = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "gateway",
		Name:      "response_body_bytes",
		Help:      "Outgoing response body size in bytes.",
		Buckets:   prometheus.ExponentialBuckets(64, 4, 10),
	}, []string{"tenant_id", "status_code"})

	m.ActiveConnections = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "gateway",
		Name:      "active_connections",
		Help:      "Number of currently active HTTP connections.",
	})

	// ── Rate limiting ─────────────────────────────────────────────────────────
	m.RateLimitedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gateway",
		Name:      "rate_limited_requests_total",
		Help:      "Total requests rejected by the rate limiter.",
	}, []string{"tenant_id", "algorithm"}) // algorithm: token_bucket | leaky_bucket

	m.TokenBucketTokens = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "gateway",
		Name:      "token_bucket_remaining_tokens",
		Help:      "Remaining tokens in the token bucket per tenant (sampled).",
	}, []string{"tenant_id"})

	// ── Anomaly ───────────────────────────────────────────────────────────────
	m.AnomalyScore = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "gateway",
		Name:      "anomaly_score",
		Help:      "Distribution of composite anomaly scores (0-100).",
		Buckets:   []float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100},
	}, []string{"tenant_id"})

	m.ThreatsDetected = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gateway",
		Name:      "threats_detected_total",
		Help:      "Total detected threats by type.",
	}, []string{"tenant_id", "threat_type", "action"})

	m.BlockedRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gateway",
		Name:      "blocked_requests_total",
		Help:      "Requests blocked due to IP blocklist.",
	}, []string{"tenant_id", "reason"})

	m.BlocklistSize = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "gateway",
		Name:      "blocklist_size",
		Help:      "Current number of IPs on the blocklist.",
	})

	// ── Kafka ─────────────────────────────────────────────────────────────────
	m.KafkaMessagesProduced = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gateway",
		Name:      "kafka_messages_produced_total",
		Help:      "Total Kafka messages produced by topic.",
	}, []string{"topic"})

	m.KafkaProducerErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gateway",
		Name:      "kafka_producer_errors_total",
		Help:      "Total Kafka producer errors by topic.",
	}, []string{"topic"})

	m.KafkaConsumerLag = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "gateway",
		Name:      "kafka_consumer_lag",
		Help:      "Consumer group lag per topic/partition.",
	}, []string{"group", "topic", "partition"})

	// ── Upstream ──────────────────────────────────────────────────────────────
	m.UpstreamDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "gateway",
		Name:      "upstream_request_duration_seconds",
		Help:      "Latency of upstream service calls.",
		Buckets:   prometheus.DefBuckets,
	}, []string{"backend", "method", "status_code"})

	m.UpstreamErrorsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gateway",
		Name:      "upstream_errors_total",
		Help:      "Total errors from upstream services.",
	}, []string{"backend", "error_type"})

	return m
}

// Handler returns the Prometheus HTTP handler for scraping.
func Handler() http.Handler {
	return promhttp.Handler()
}

// RecordRequest is a convenience method that records all HTTP-layer metrics in one call.
func (m *Metrics) RecordRequest(
	tenantID, method, pathPattern string,
	statusCode int,
	duration time.Duration,
	reqBodyBytes, respBodyBytes int64,
) {
	sc := strconv.Itoa(statusCode)
	m.RequestsTotal.WithLabelValues(tenantID, method, pathPattern, sc).Inc()
	m.RequestDuration.WithLabelValues(tenantID, method, pathPattern, sc).Observe(duration.Seconds())
	m.RequestSize.WithLabelValues(tenantID, method).Observe(float64(reqBodyBytes))
	m.ResponseSize.WithLabelValues(tenantID, sc).Observe(float64(respBodyBytes))
}
