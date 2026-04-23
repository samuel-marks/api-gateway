package models

import "time"

// ─────────────────────────────────────────────
// Tenant
// ─────────────────────────────────────────────

// Tenant represents an API consumer with its own rate-limit policy.
type Tenant struct {
	ID            string    `json:"id" db:"id"`
	Name          string    `json:"name" db:"name"`
	APIKey        string    `json:"-" db:"api_key"`         // hashed bcrypt
	RateLimit     int       `json:"rate_limit" db:"rate_limit"`       // requests/sec
	BurstCapacity int       `json:"burst_capacity" db:"burst_capacity"` // token bucket capacity
	Active        bool      `json:"active" db:"active"`
	CreatedAt     time.Time `json:"created_at" db:"created_at"`
	UpdatedAt     time.Time `json:"updated_at" db:"updated_at"`
}

// ─────────────────────────────────────────────
// Request log
// ─────────────────────────────────────────────

// RequestLog is the canonical record written to PostgreSQL for every proxied request.
type RequestLog struct {
	ID          string        `json:"id" db:"id"`
	TenantID    string        `json:"tenant_id" db:"tenant_id"`
	IP          string        `json:"ip" db:"ip"`
	Method      string        `json:"method" db:"method"`
	Path        string        `json:"path" db:"path"`
	StatusCode  int           `json:"status_code" db:"status_code"`
	Latency     time.Duration `json:"latency_ns" db:"latency_ns"`
	UserAgent   string        `json:"user_agent" db:"user_agent"`
	ContentType string        `json:"content_type" db:"content_type"`
	BodySize    int64         `json:"body_size" db:"body_size"`
	ThreatScore float64       `json:"threat_score" db:"threat_score"`
	Blocked     bool          `json:"blocked" db:"blocked"`
	Timestamp   time.Time     `json:"timestamp" db:"timestamp"`
}

// ─────────────────────────────────────────────
// Anomaly / threat
// ─────────────────────────────────────────────

// ThreatType classifies detected threats.
type ThreatType string

const (
	ThreatCredentialStuffing ThreatType = "credential_stuffing"
	ThreatDDoSPrecursor      ThreatType = "ddos_precursor"
	ThreatPayloadAnomaly     ThreatType = "payload_anomaly"
	ThreatBotActivity        ThreatType = "bot_activity"
	ThreatRateLimitAbuse     ThreatType = "rate_limit_abuse"
	ThreatUnusualGeo         ThreatType = "unusual_geo"
)

// AnomalyEvent is published to Kafka topic "gateway.threats" and persisted in PostgreSQL.
type AnomalyEvent struct {
	ID         string                 `json:"id"`
	TenantID   string                 `json:"tenant_id"`
	IP         string                 `json:"ip"`
	ThreatType ThreatType             `json:"threat_type"`
	Score      float64                `json:"score"` // 0-100
	Details    map[string]interface{} `json:"details"`
	Resolved   bool                   `json:"resolved"`
	Timestamp  time.Time              `json:"timestamp"`
}

// ThreatAction is the action taken in response to an anomaly.
type ThreatAction string

const (
	ActionLog      ThreatAction = "log"
	ActionThrottle ThreatAction = "throttle"
	ActionBlock    ThreatAction = "block"
	ActionCaptcha  ThreatAction = "captcha"
)

// ─────────────────────────────────────────────
// Rate limit
// ─────────────────────────────────────────────

// RateLimitResult is returned by the token bucket / leaky bucket implementations.
type RateLimitResult struct {
	Allowed        bool
	Remaining      int64
	Limit          int64
	ResetAt        time.Time
	RetryAfterSecs int64
}

// ─────────────────────────────────────────────
// Kafka messages
// ─────────────────────────────────────────────

// KafkaRequestEvent is published to "gateway.requests" for every inbound request.
type KafkaRequestEvent struct {
	RequestID   string    `json:"request_id"`
	TenantID    string    `json:"tenant_id"`
	IP          string    `json:"ip"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	UserAgent   string    `json:"user_agent"`
	ContentType string    `json:"content_type"`
	BodySize    int64     `json:"body_size"`
	Headers     map[string]string `json:"headers"`
	Timestamp   time.Time `json:"timestamp"`
}

// ─────────────────────────────────────────────
// Auth
// ─────────────────────────────────────────────

// Claims holds validated JWT payload fields used throughout the gateway.
type Claims struct {
	Subject  string   `json:"sub"`
	TenantID string   `json:"tenant_id"`
	Scopes   []string `json:"scopes"`
	IssuedAt int64    `json:"iat"`
	Expiry   int64    `json:"exp"`
}

// ─────────────────────────────────────────────
// Backend route
// ─────────────────────────────────────────────

// Route maps a path prefix to an upstream backend.
type Route struct {
	ID          string `json:"id" db:"id"`
	PathPrefix  string `json:"path_prefix" db:"path_prefix"`
	Backend     string `json:"backend" db:"backend"` // http://service:port
	StripPrefix bool   `json:"strip_prefix" db:"strip_prefix"`
	Active      bool   `json:"active" db:"active"`
}

// ─────────────────────────────────────────────
// Blocklist entry
// ─────────────────────────────────────────────

// BlocklistEntry stored in Redis with a TTL.
type BlocklistEntry struct {
	IP        string     `json:"ip"`
	ThreatType ThreatType `json:"threat_type"`
	Score     float64    `json:"score"`
	ExpiresAt time.Time  `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}
