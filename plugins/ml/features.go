package ml

import (
	"math"

	"github.com/samuel-marks/api-gateway/internal/anomaly"
)

// featureOrder defines the canonical column order for the Isolation Forest
// feature vector. Keeping the order stable is critical for consistent scoring.
var featureOrder = []string{
	"requests_per_window",
	"auth_fail_rate",
	"body_size_bytes",
	"path_depth",
	"growth_ratio",
	"is_known_bot_ua",
	"missing_ua",
}

// toVector converts a RequestFeatures map into a normalised []float64 suitable
// for the Isolation Forest. Normalisation reduces scale differences between
// features (e.g. body_size_bytes can be millions while auth_fail_rate is 0–1).
func toVector(fm map[string]float64) []float64 {
	vec := make([]float64, len(featureOrder))
	for i, name := range featureOrder {
		val := fm[name]
		switch name {
		case "requests_per_window":
			// Log-scale: compresses large counts, keeps 0 at 0.
			vec[i] = math.Log1p(val) / math.Log1p(10000)
		case "body_size_bytes":
			// Log-scale: typical range 0 – ~10 MB.
			vec[i] = math.Log1p(val) / math.Log1p(10_000_000)
		case "growth_ratio":
			// Clamp extreme ratios (> 20× growth → saturate at 1.0).
			vec[i] = math.Min(val/20.0, 1.0)
		case "path_depth":
			// Clamp at depth 20.
			vec[i] = math.Min(val/20.0, 1.0)
		default:
			// auth_fail_rate, is_known_bot_ua, missing_ua — already in [0,1].
			vec[i] = val
		}
	}
	return vec
}

// featureMap builds the named map from anomaly.RequestFeatures, mirroring
// the anomaly package's own ToMap() so both detectors see identical inputs.
func featureMap(f anomaly.RequestFeatures) map[string]float64 {
	boolToFloat := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	return map[string]float64{
		"requests_per_window": f.RequestsPerWindow,
		"auth_fail_rate":      f.AuthFailRate,
		"body_size_bytes":     f.BodySizeBytes,
		"path_depth":          f.PathDepth,
		"growth_ratio":        f.GrowthRatio,
		"is_known_bot_ua":     boolToFloat(f.IsKnownBotUA),
		"missing_ua":          boolToFloat(!f.HasUA),
	}
}
