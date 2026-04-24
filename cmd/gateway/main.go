package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/samuel-marks/api-gateway/internal/anomaly"
	"github.com/samuel-marks/api-gateway/internal/auth"
	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/internal/gateway"
	kafkapkg "github.com/samuel-marks/api-gateway/internal/kafka"
	"github.com/samuel-marks/api-gateway/internal/metrics"
	"github.com/samuel-marks/api-gateway/internal/ratelimit"
	"github.com/samuel-marks/api-gateway/internal/storage"
	"github.com/samuel-marks/api-gateway/pkg/models"
	"github.com/samuel-marks/api-gateway/plugins/ml"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	// ── 1. Load configuration ─────────────────────────────────────────────────
	cfgPath := envOr("CONFIG_PATH", "configs/config.yaml")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	// ── 2. Build logger ───────────────────────────────────────────────────────
	logger, err := buildLogger(cfg.Log)
	if err != nil {
		return fmt.Errorf("build logger: %w", err)
	}
	defer logger.Sync()

	logger.Info("starting api-gateway",
		zap.Int("port", cfg.Server.Port),
		zap.String("rate_limit_algorithm", cfg.RateLimit.Algorithm),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ── 3. Storage clients ────────────────────────────────────────────────────
	redisClient, err := storage.NewRedisClient(cfg.Redis)
	if err != nil {
		return fmt.Errorf("redis: %w", err)
	}
	defer redisClient.Close()

	pgDB, err := storage.NewPostgresDB(ctx, cfg.Postgres)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer pgDB.Close()

	// ── 4. Kafka producer ─────────────────────────────────────────────────────
	producer, err := kafkapkg.NewProducer(cfg.Kafka, logger)
	if err != nil {
		return fmt.Errorf("kafka producer: %w", err)
	}
	defer producer.Close()

	// ── 5. Prometheus metrics ─────────────────────────────────────────────────
	m := metrics.New()

	// ── 6. Auth ───────────────────────────────────────────────────────────────
	jwtValidator := auth.NewJWTValidator(cfg.Auth.JWTSecret, cfg.Auth.JWTIssuer, cfg.Auth.JWTAudience)

	// ── 7. Rate limiter ───────────────────────────────────────────────────────
	var rl gateway.RateLimiter
	switch cfg.RateLimit.Algorithm {
	case "leaky_bucket":
		rl = ratelimit.NewLeakyBucket(redisClient.Raw())
	default:
		rl = ratelimit.NewTokenBucket(redisClient.Raw())
	}

	// ── 8. Anomaly detector ───────────────────────────────────────────────────
	// Default: built-in statistical detector (EWMA + Z-score).
	// When ml_plugin.enabled: true in config, the ML plugin takes over.
	var analyzer anomaly.Analyzer = anomaly.NewDetector(cfg.Anomaly, redisClient, logger)

	if cfg.MLPlugin.Enabled {
		mlAnalyzer, mlErr := ml.NewMLAnalyzer(cfg.MLPlugin, cfg.Anomaly, redisClient, logger)
		if mlErr != nil {
			return fmt.Errorf("ml plugin: %w", mlErr)
		}
		analyzer = mlAnalyzer
		logger.Info("ml anomaly plugin active",
			zap.Bool("forest", cfg.MLPlugin.ForestEnabled),
			zap.String("external_url", cfg.MLPlugin.ExternalURL),
		)
	}

	// ── 9. Reverse proxy + route refresh ──────────────────────────────────────
	proxy := gateway.NewReverseProxy(m, logger)
	gateway.StartRouteRefresher(ctx, pgDB, proxy, 30*time.Second, logger)

	// ── 10. Middleware chain ───────────────────────────────────────────────────
	mw := gateway.NewMiddlewares(cfg, redisClient, pgDB, analyzer, producer, m, rl, logger)

	// ── 11. HTTP router ────────────────────────────────────────────────────────
	router := gateway.NewRouter(cfg, mw, proxy, jwtValidator, m, pgDB, logger)

	// ── 12. Kafka consumers ────────────────────────────────────────────────────
	threatResponder := kafkapkg.NewThreatResponder(
		cfg.Kafka,
		redisClient,
		func(ctx context.Context, event models.AnomalyEvent) error {
			// Update blocklist on threat events that originated from a different
			// gateway replica (so all pods share blocklist state).
			entry := models.BlocklistEntry{
				IP:         event.IP,
				ThreatType: event.ThreatType,
				Score:      event.Score,
				ExpiresAt:  time.Now().Add(cfg.Anomaly.BlockTTL),
				CreatedAt:  time.Now(),
			}
			return redisClient.BlockIP(ctx, entry, cfg.Anomaly.BlockTTL)
		},
		logger,
	)
	go func() {
		if err := threatResponder.Run(ctx); err != nil {
			logger.Error("threat-responder exited", zap.Error(err))
		}
	}()
	defer threatResponder.Close()

	// ── 13. HTTP server ────────────────────────────────────────────────────────
	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", cfg.Server.Port),
		Handler:      router,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	// ── 14. Graceful shutdown ──────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		logger.Info("server listening", zap.String("addr", srv.Addr))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatal("server error", zap.Error(err))
		}
	}()

	<-quit
	logger.Info("shutdown signal received")
	cancel() // stop background goroutines

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("server shutdown error", zap.Error(err))
	}

	logger.Info("gateway stopped cleanly")
	return nil
}

// ─────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────

func buildLogger(cfg config.LogConfig) (*zap.Logger, error) {
	level := zap.NewAtomicLevel()
	if err := level.UnmarshalText([]byte(cfg.Level)); err != nil {
		level.SetLevel(zapcore.InfoLevel)
	}

	zapCfg := zap.NewProductionConfig()
	zapCfg.Level = level
	if cfg.Format == "console" {
		zapCfg.Encoding = "console"
	}
	return zapCfg.Build()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
