package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration structure loaded from configs/config.yaml.
type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Redis     RedisConfig     `yaml:"redis"`
	Postgres  PostgresConfig  `yaml:"postgres"`
	Kafka     KafkaConfig     `yaml:"kafka"`
	Auth      AuthConfig      `yaml:"auth"`
	Anomaly   AnomalyConfig   `yaml:"anomaly"`
	RateLimit RateLimitConfig `yaml:"rate_limit"`
	Log       LogConfig       `yaml:"log"`
	MLPlugin  MLPluginConfig  `yaml:"ml_plugin"`
}

type ServerConfig struct {
	Port            int           `yaml:"port"`
	ReadTimeout     time.Duration `yaml:"read_timeout"`
	WriteTimeout    time.Duration `yaml:"write_timeout"`
	IdleTimeout     time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

type RedisConfig struct {
	Addr         string        `yaml:"addr"`
	Password     string        `yaml:"password"`
	DB           int           `yaml:"db"`
	PoolSize     int           `yaml:"pool_size"`
	MinIdleConns int           `yaml:"min_idle_conns"`
	DialTimeout  time.Duration `yaml:"dial_timeout"`
	ReadTimeout  time.Duration `yaml:"read_timeout"`
	WriteTimeout time.Duration `yaml:"write_timeout"`
}

type PostgresConfig struct {
	DSN             string        `yaml:"dsn"`
	MaxConns        int32         `yaml:"max_conns"`
	MinConns        int32         `yaml:"min_conns"`
	MaxConnLifetime time.Duration `yaml:"max_conn_lifetime"`
	MaxConnIdleTime time.Duration `yaml:"max_conn_idle_time"`
}

type KafkaConfig struct {
	Brokers          []string      `yaml:"brokers"`
	RequestsTopic    string        `yaml:"requests_topic"`
	ThreatsTopic     string        `yaml:"threats_topic"`
	MetricsTopic     string        `yaml:"metrics_topic"`
	ConsumerGroupID  string        `yaml:"consumer_group_id"`
	BatchSize        int           `yaml:"batch_size"`
	BatchTimeout     time.Duration `yaml:"batch_timeout"`
	ReadTimeout      time.Duration `yaml:"read_timeout"`
	WriteTimeout     time.Duration `yaml:"write_timeout"`
}

type AuthConfig struct {
	JWTSecret          string        `yaml:"jwt_secret"`
	JWTIssuer          string        `yaml:"jwt_issuer"`
	JWTAudience        string        `yaml:"jwt_audience"`
	TokenExpiry        time.Duration `yaml:"token_expiry"`
	OAuth2IntrospectURL string       `yaml:"oauth2_introspect_url"`
	OAuth2ClientID     string        `yaml:"oauth2_client_id"`
	OAuth2ClientSecret string        `yaml:"oauth2_client_secret"`
}

type AnomalyConfig struct {
	// EWMA smoothing factor alpha ∈ (0,1]. Higher = more reactive.
	EWMAAlpha float64 `yaml:"ewma_alpha"`

	// Z-score threshold above which a request is flagged as anomalous.
	ZScoreThreshold float64 `yaml:"zscore_threshold"`

	// Sliding window duration for per-IP counters.
	WindowDuration time.Duration `yaml:"window_duration"`

	// Credential stuffing: % of 4xx on /auth/* to trigger flag.
	AuthFailureRateThreshold float64 `yaml:"auth_failure_rate_threshold"`

	// DDoS: request rate growth multiplier within window to trigger flag.
	DDoSGrowthFactor float64 `yaml:"ddos_growth_factor"`

	// Score thresholds that drive actions.
	ScoreLog      float64 `yaml:"score_log"`
	ScoreThrottle float64 `yaml:"score_throttle"`
	ScoreBlock    float64 `yaml:"score_block"`

	// Block TTL in Redis.
	BlockTTL time.Duration `yaml:"block_ttl"`
}

type RateLimitConfig struct {
	// Default limits applied when no tenant-level overrides exist.
	DefaultRPS   int `yaml:"default_rps"`
	DefaultBurst int `yaml:"default_burst"`

	// Which algorithm to use: "token_bucket" or "leaky_bucket".
	Algorithm string `yaml:"algorithm"`
}

type LogConfig struct {
	Level  string `yaml:"level"` // debug, info, warn, error
	Format string `yaml:"format"` // json, console
}

// MLPluginConfig controls the optional ML-based anomaly detection plugin.
// Set enabled: true in config.yaml (or feature/ml-plugin branch) to activate.
type MLPluginConfig struct {
	// Enabled activates the ML plugin; when false the statistical detector is used.
	Enabled bool `yaml:"enabled"`

	// ForestEnabled turns on the in-process Isolation Forest scorer.
	ForestEnabled bool `yaml:"forest_enabled"`
	// ForestTrees is the number of isolation trees (default 100).
	ForestTrees int `yaml:"forest_trees"`
	// ForestSamples is the sub-sample size used to build each tree (default 256).
	ForestSamples int `yaml:"forest_samples"`

	// ExternalURL is the HTTP endpoint of an external ML scoring service.
	// Leave empty to disable the HTTP client.
	// Expected contract: POST JSON body → {"score": 0-100, "threat_type": "..."}
	ExternalURL     string        `yaml:"external_url"`
	ExternalTimeout time.Duration `yaml:"external_timeout"`

	// Ensemble weights (must sum > 0; normalised internally).
	EnsembleForestWeight   float64 `yaml:"ensemble_forest_weight"`
	EnsembleExternalWeight float64 `yaml:"ensemble_external_weight"`
}

// Load reads the YAML config file and overrides fields with env vars.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	var cfg Config
	if err := yaml.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}

	// Allow env-var overrides for sensitive fields.
	if v := os.Getenv("JWT_SECRET"); v != "" {
		cfg.Auth.JWTSecret = v
	}
	if v := os.Getenv("POSTGRES_DSN"); v != "" {
		cfg.Postgres.DSN = v
	}
	if v := os.Getenv("REDIS_ADDR"); v != "" {
		cfg.Redis.Addr = v
	}
	if v := os.Getenv("REDIS_PASSWORD"); v != "" {
		cfg.Redis.Password = v
	}

	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}

	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Auth.JWTSecret == "" {
		return fmt.Errorf("auth.jwt_secret is required")
	}
	if len(c.Kafka.Brokers) == 0 {
		return fmt.Errorf("kafka.brokers must not be empty")
	}
	if c.Postgres.DSN == "" {
		return fmt.Errorf("postgres.dsn is required")
	}
	if c.Anomaly.EWMAAlpha <= 0 || c.Anomaly.EWMAAlpha > 1 {
		return fmt.Errorf("anomaly.ewma_alpha must be in (0,1]")
	}
	return nil
}
