package anomaly

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/internal/storage"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// Detection is the result returned by Detector.Analyze for a single request.
type Detection struct {
	Score      float64
	ThreatType models.ThreatType
	Action     models.ThreatAction
	Details    map[string]interface{}
}

// Detector orchestrates all anomaly detection signals and returns a composite
// threat score plus a recommended action for each incoming request.
//
// Architecture:
//
//	Request → feature extraction → per-feature Z-scoring
//	        → rule-based overrides (credential stuffing, DDoS precursor)
//	        → IsolationScore combiner
//	        → action thresholding (log / throttle / block)
type Detector struct {
	cfg    config.AnomalyConfig
	redis  *storage.RedisClient
	logger *zap.Logger

	// Per-IP running stats for EWMA baseline and Welford variance.
	// Key: IP address string.
	statsMu sync.RWMutex
	stats   map[string]*RunningStats

	// Global EWMA of request rate across all IPs, used as a reference baseline.
	globalEWMA *EWMA

	// DDoS growth tracker — rotated every cfg.WindowDuration.
	growthMu      sync.RWMutex
	growthTrackers map[string]*ExponentialGrowthDetector

	// Feature Z-score stats per feature name.
	featureStatsMu sync.RWMutex
	featureStats   map[string]*RunningStats
}

// NewDetector creates a ready-to-use Detector.
func NewDetector(cfg config.AnomalyConfig, redis *storage.RedisClient, logger *zap.Logger) *Detector {
	d := &Detector{
		cfg:            cfg,
		redis:          redis,
		logger:         logger,
		stats:          make(map[string]*RunningStats),
		globalEWMA:     NewEWMA(cfg.EWMAAlpha),
		growthTrackers: make(map[string]*ExponentialGrowthDetector),
		featureStats:   make(map[string]*RunningStats),
	}

	// Rotate growth windows periodically.
	go d.rotateGrowthWindows()

	return d
}

// Analyze evaluates a completed request log entry and returns a detection result.
func (d *Detector) Analyze(
	ctx context.Context,
	r *http.Request,
	log *models.RequestLog,
) (Detection, error) {
	ip := log.IP

	// ── 1. Fetch sliding-window counters from Redis ───────────────────────────
	total, authFails, err := d.redis.GetIPCounters(ctx, ip)
	if err != nil {
		d.logger.Warn("failed to fetch ip counters", zap.String("ip", ip), zap.Error(err))
	}

	// ── 2. Compute growth ratio for this IP ──────────────────────────────────
	growthRatio := d.getGrowthRatio(ip)

	// ── 3. Extract numeric features ──────────────────────────────────────────
	features := ExtractFeatures(r, log, total, authFails, growthRatio)
	featureMap := features.ToMap()

	// ── 4. Update per-feature running stats and compute Z-scores ─────────────
	zScores := d.computeZScores(featureMap)

	// ── 5. Compute composite isolation score ─────────────────────────────────
	score := IsolationScore(zScores, FeatureWeights, 10.0)

	// ── 6. Rule-based overrides (higher confidence than statistical signal) ───
	threatType, score := d.applyRuleOverrides(features, score)

	// ── 7. Update global EWMA baseline ───────────────────────────────────────
	d.globalEWMA.Update(float64(total))
	d.updateIPStats(ip, float64(total))

	// ── 8. Determine action from score thresholds ─────────────────────────────
	action := d.thresholdAction(score)

	det := Detection{
		Score:      score,
		ThreatType: threatType,
		Action:     action,
		Details: map[string]interface{}{
			"z_scores":     zScores,
			"features":     featureMap,
			"growth_ratio": growthRatio,
			"total_reqs":   total,
			"auth_fails":   authFails,
		},
	}

	if action == models.ActionBlock || action == models.ActionThrottle {
		d.logger.Warn("threat detected",
			zap.String("ip", ip),
			zap.String("tenant", log.TenantID),
			zap.String("threat_type", string(threatType)),
			zap.Float64("score", score),
			zap.String("action", string(action)),
		)
	}

	return det, nil
}

// BlockIfNeeded writes the IP to the Redis blocklist when the action warrants it.
func (d *Detector) BlockIfNeeded(ctx context.Context, det Detection, ip, tenantID string) error {
	if det.Action != models.ActionBlock {
		return nil
	}

	entry := models.BlocklistEntry{
		IP:         ip,
		ThreatType: det.ThreatType,
		Score:      det.Score,
		ExpiresAt:  time.Now().Add(d.cfg.BlockTTL),
		CreatedAt:  time.Now(),
	}

	if err := d.redis.BlockIP(ctx, entry, d.cfg.BlockTTL); err != nil {
		return fmt.Errorf("block ip %s: %w", ip, err)
	}

	d.logger.Info("ip blocked",
		zap.String("ip", ip),
		zap.String("tenant", tenantID),
		zap.Float64("score", det.Score),
		zap.Duration("ttl", d.cfg.BlockTTL),
	)
	return nil
}

// ─────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────

// computeZScores returns a Z-score for each feature relative to its historical distribution.
func (d *Detector) computeZScores(features map[string]float64) map[string]float64 {
	d.featureStatsMu.Lock()
	defer d.featureStatsMu.Unlock()

	zScores := make(map[string]float64, len(features))
	for name, val := range features {
		rs, ok := d.featureStats[name]
		if !ok {
			rs = &RunningStats{}
			d.featureStats[name] = rs
		}
		rs.Update(val)
		zScores[name] = rs.ZScore(val)
	}
	return zScores
}

// applyRuleOverrides applies deterministic rules on top of the statistical score.
// Returns the (possibly updated) threat type and score.
func (d *Detector) applyRuleOverrides(f RequestFeatures, score float64) (models.ThreatType, float64) {
	var threatType models.ThreatType = "statistical_anomaly"

	// Credential stuffing: high auth-failure rate on auth paths.
	if f.IsAuthPath && f.AuthFailRate >= d.cfg.AuthFailureRateThreshold {
		threatType = models.ThreatCredentialStuffing
		score = max64(score, 80.0)
	}

	// DDoS precursor: request rate grew more than DDoSGrowthFactor within window.
	if f.GrowthRatio >= d.cfg.DDoSGrowthFactor {
		threatType = models.ThreatDDoSPrecursor
		score = max64(score, 75.0)
	}

	// Known bot UA combined with high request rate.
	if f.IsKnownBotUA && f.RequestsPerWindow > 50 {
		threatType = models.ThreatBotActivity
		score = max64(score, 65.0)
	}

	// Missing UA is a weaker signal — boost score slightly.
	if !f.HasUA {
		score = max64(score, score*1.2)
	}

	return threatType, min64(score, 100.0)
}

func (d *Detector) thresholdAction(score float64) models.ThreatAction {
	switch {
	case score >= d.cfg.ScoreBlock:
		return models.ActionBlock
	case score >= d.cfg.ScoreThrottle:
		return models.ActionThrottle
	case score >= d.cfg.ScoreLog:
		return models.ActionLog
	default:
		return "" // benign
	}
}

func (d *Detector) updateIPStats(ip string, count float64) {
	d.statsMu.Lock()
	defer d.statsMu.Unlock()
	rs, ok := d.stats[ip]
	if !ok {
		rs = &RunningStats{}
		d.stats[ip] = rs
	}
	rs.Update(count)
}

func (d *Detector) getGrowthRatio(ip string) float64 {
	d.growthMu.RLock()
	gt, ok := d.growthTrackers[ip]
	d.growthMu.RUnlock()
	if !ok {
		d.growthMu.Lock()
		gt = &ExponentialGrowthDetector{}
		d.growthTrackers[ip] = gt
		d.growthMu.Unlock()
	}
	gt.Increment()
	return gt.GrowthRatio()
}

// rotateGrowthWindows periodically advances the growth tracker window for all IPs.
func (d *Detector) rotateGrowthWindows() {
	ticker := time.NewTicker(d.cfg.WindowDuration)
	defer ticker.Stop()
	for range ticker.C {
		d.growthMu.Lock()
		for _, gt := range d.growthTrackers {
			gt.Rotate()
		}
		d.growthMu.Unlock()
	}
}

func max64(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func min64(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
