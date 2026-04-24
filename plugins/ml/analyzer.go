// Package ml provides an ML-based anomaly detection plugin for the API gateway.
//
// It implements the anomaly.Analyzer interface and can be dropped in as a
// replacement for (or alongside) the built-in statistical detector by setting
// ml_plugin.enabled: true in configs/config.yaml.
//
// Two scoring backends are supported and can be used individually or as an
// ensemble:
//
//   - Isolation Forest (pure Go, in-process, trains on live traffic)
//   - External HTTP service (delegate scoring to e.g. a Python FastAPI model)
//
// When both are enabled their scores are combined using configurable weights.
package ml

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/samuel-marks/api-gateway/internal/anomaly"
	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/internal/storage"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// MLAnalyzer implements anomaly.Analyzer using an Isolation Forest and/or an
// external HTTP ML scoring service.
type MLAnalyzer struct {
	forest  *IsolationForest // nil when ForestEnabled == false
	client  *ExternalClient  // nil when ExternalURL == ""
	cfg     config.MLPluginConfig
	baseCfg config.AnomalyConfig
	redis   *storage.RedisClient
	logger  *zap.Logger
}

// NewMLAnalyzer constructs an MLAnalyzer from config. At least one of
// ForestEnabled or ExternalURL must be active; otherwise an error is returned.
func NewMLAnalyzer(
	cfg config.MLPluginConfig,
	baseCfg config.AnomalyConfig,
	redis *storage.RedisClient,
	logger *zap.Logger,
) (*MLAnalyzer, error) {
	if !cfg.ForestEnabled && cfg.ExternalURL == "" {
		return nil, fmt.Errorf("ml_plugin: at least one of forest_enabled or external_url must be set")
	}

	a := &MLAnalyzer{cfg: cfg, baseCfg: baseCfg, redis: redis, logger: logger}

	if cfg.ForestEnabled {
		a.forest = NewIsolationForest(cfg.ForestTrees, cfg.ForestSamples)
	}
	if cfg.ExternalURL != "" {
		timeout := cfg.ExternalTimeout
		if timeout <= 0 {
			timeout = 200 * time.Millisecond
		}
		a.client = NewExternalClient(cfg.ExternalURL, timeout)
	}

	return a, nil
}

// Analyze scores the request using the configured ML backends and returns a
// Detection compatible with the rest of the gateway pipeline.
func (a *MLAnalyzer) Analyze(
	ctx context.Context,
	r *http.Request,
	log *models.RequestLog,
) (anomaly.Detection, error) {
	// ── 1. Fetch Redis counters (same as the statistical detector) ────────────
	total, authFails, err := a.redis.GetIPCounters(ctx, log.IP)
	if err != nil {
		a.logger.Warn("ml: failed to fetch ip counters",
			zap.String("ip", log.IP), zap.Error(err))
	}

	// ── 2. Extract features ──────────────────────────────────────────────────
	// growthRatio is not tracked by the ML analyzer independently; use 1.0 as a
	// neutral baseline (forest learns the distribution over time).
	const growthRatio = 1.0
	features := anomaly.ExtractFeatures(r, log, total, authFails, growthRatio)
	fm := featureMap(features)

	// ── 3. Score via available backends ─────────────────────────────────────
	var (
		forestScore   float64
		externalScore float64
		externalThreat string

		forestWeight   = a.cfg.EnsembleForestWeight
		externalWeight = a.cfg.EnsembleExternalWeight
	)

	if a.forest != nil {
		vec := toVector(fm)
		// Score returns [0,1]; scale to [0,100] to match the gateway convention.
		forestScore = a.forest.Score(vec) * 100

		// Online learning: fit the forest with this request's feature vector.
		go a.forest.Fit(vec)
	}

	if a.client != nil {
		s, t, clientErr := a.client.Score(ctx, fm)
		if clientErr != nil {
			a.logger.Warn("ml: external service error, using forest fallback",
				zap.String("ip", log.IP), zap.Error(clientErr))
			externalWeight = 0 // exclude failed backend from ensemble
		} else {
			externalScore = s
			externalThreat = t
		}
	}

	// ── 4. Ensemble combination ──────────────────────────────────────────────
	score := a.ensemble(forestScore, externalScore, forestWeight, externalWeight)

	// ── 5. Determine threat type ─────────────────────────────────────────────
	threatType := a.resolveThreatType(features, score, externalThreat)

	// ── 6. Map score → action ────────────────────────────────────────────────
	action := a.thresholdAction(score)

	if action == models.ActionBlock || action == models.ActionThrottle {
		a.logger.Warn("ml: threat detected",
			zap.String("ip", log.IP),
			zap.String("tenant", log.TenantID),
			zap.String("threat_type", string(threatType)),
			zap.Float64("score", score),
			zap.Float64("forest_score", forestScore),
			zap.Float64("external_score", externalScore),
			zap.String("action", string(action)),
		)
	}

	return anomaly.Detection{
		Score:      score,
		ThreatType: threatType,
		Action:     action,
		Details: map[string]interface{}{
			"backend":        a.backendName(),
			"forest_score":   forestScore,
			"external_score": externalScore,
			"features":       fm,
		},
	}, nil
}

// BlockIfNeeded writes the IP to the Redis blocklist when the action warrants it.
func (a *MLAnalyzer) BlockIfNeeded(ctx context.Context, det anomaly.Detection, ip, tenantID string) error {
	if det.Action != models.ActionBlock {
		return nil
	}
	entry := models.BlocklistEntry{
		IP:         ip,
		ThreatType: det.ThreatType,
		Score:      det.Score,
		ExpiresAt:  time.Now().Add(a.baseCfg.BlockTTL),
		CreatedAt:  time.Now(),
	}
	if err := a.redis.BlockIP(ctx, entry, a.baseCfg.BlockTTL); err != nil {
		return fmt.Errorf("ml: block ip %s: %w", ip, err)
	}
	a.logger.Info("ml: ip blocked",
		zap.String("ip", ip),
		zap.String("tenant", tenantID),
		zap.Float64("score", det.Score),
		zap.Duration("ttl", a.baseCfg.BlockTTL),
	)
	return nil
}

// ─────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────

func (a *MLAnalyzer) ensemble(forestScore, externalScore, fw, ew float64) float64 {
	totalWeight := 0.0
	score := 0.0
	if a.forest != nil && fw > 0 {
		score += forestScore * fw
		totalWeight += fw
	}
	if a.client != nil && ew > 0 {
		score += externalScore * ew
		totalWeight += ew
	}
	if totalWeight == 0 {
		return 0
	}
	return score / totalWeight
}

func (a *MLAnalyzer) resolveThreatType(
	f anomaly.RequestFeatures,
	score float64,
	externalThreat string,
) models.ThreatType {
	// Rule-based overrides take highest priority (same logic as statistical detector).
	if f.IsAuthPath && f.AuthFailRate >= a.baseCfg.AuthFailureRateThreshold {
		return models.ThreatCredentialStuffing
	}
	if f.GrowthRatio >= a.baseCfg.DDoSGrowthFactor {
		return models.ThreatDDoSPrecursor
	}
	if f.IsKnownBotUA && f.RequestsPerWindow > 50 {
		return models.ThreatBotActivity
	}
	// Fall back to external service classification if available.
	if externalThreat != "" {
		return models.ThreatType(externalThreat)
	}
	if score >= a.baseCfg.ScoreBlock {
		return models.ThreatPayloadAnomaly
	}
	return "statistical_anomaly"
}

func (a *MLAnalyzer) thresholdAction(score float64) models.ThreatAction {
	switch {
	case score >= a.baseCfg.ScoreBlock:
		return models.ActionBlock
	case score >= a.baseCfg.ScoreThrottle:
		return models.ActionThrottle
	case score >= a.baseCfg.ScoreLog:
		return models.ActionLog
	default:
		return ""
	}
}

func (a *MLAnalyzer) backendName() string {
	switch {
	case a.forest != nil && a.client != nil:
		return "ensemble"
	case a.forest != nil:
		return "isolation_forest"
	default:
		return "external_http"
	}
}
