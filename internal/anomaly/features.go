package anomaly

import (
	"net/http"
	"strings"

	"github.com/samuel-marks/api-gateway/pkg/models"
)

// RequestFeatures captures the numeric signals extracted from an HTTP request
// that are fed into the anomaly scoring pipeline.
type RequestFeatures struct {
	// Volume signals (per IP, per window)
	RequestsPerWindow float64 // total request count in sliding window
	AuthFailRate      float64 // auth-endpoint 4xx rate: authFails / totalRequests

	// Payload signals
	BodySizeBytes float64
	PathDepth     float64 // number of "/" segments

	// Velocity signals
	GrowthRatio float64 // current window count / previous window count (DDoS indicator)

	// User-agent signals
	IsKnownBotUA bool // well-known scraper / headless UA
	HasUA        bool // false = missing UA (often scanners)

	// Auth signals
	IsAuthPath bool // request targets /auth/* or /login
}

// ExtractFeatures builds a RequestFeatures from the raw HTTP request plus
// counters already accumulated in Redis.
func ExtractFeatures(
	r *http.Request,
	log *models.RequestLog,
	totalInWindow int64,
	authFailsInWindow int64,
	growthRatio float64,
) RequestFeatures {
	f := RequestFeatures{}

	f.RequestsPerWindow = float64(totalInWindow)
	f.BodySizeBytes = float64(log.BodySize)
	f.PathDepth = float64(strings.Count(r.URL.Path, "/"))
	f.GrowthRatio = growthRatio
	f.HasUA = r.UserAgent() != ""
	f.IsKnownBotUA = isKnownBotUserAgent(r.UserAgent())
	f.IsAuthPath = isAuthPath(r.URL.Path)

	if totalInWindow > 0 {
		f.AuthFailRate = float64(authFailsInWindow) / float64(totalInWindow)
	}

	return f
}

// isKnownBotUserAgent returns true for headless browsers and common scanning tools.
func isKnownBotUserAgent(ua string) bool {
	ua = strings.ToLower(ua)
	knownBots := []string{
		"python-requests", "curl/", "wget/", "go-http-client",
		"scrapy", "phantomjs", "headlesschrome", "selenium",
		"masscan", "nmap", "sqlmap", "nikto", "burpsuite",
		"zgrab", "nuclei",
	}
	for _, bot := range knownBots {
		if strings.Contains(ua, bot) {
			return true
		}
	}
	return false
}

func isAuthPath(path string) bool {
	lp := strings.ToLower(path)
	return strings.HasPrefix(lp, "/auth") ||
		strings.HasPrefix(lp, "/login") ||
		strings.HasPrefix(lp, "/token") ||
		strings.HasPrefix(lp, "/oauth") ||
		strings.Contains(lp, "/sign-in") ||
		strings.Contains(lp, "/signin")
}

// ToMap converts RequestFeatures into a named map for the isolation scorer.
func (f RequestFeatures) ToMap() map[string]float64 {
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

// FeatureWeights defines the relative importance of each feature when computing
// the composite threat score.
var FeatureWeights = map[string]float64{
	"requests_per_window": 1.5,
	"auth_fail_rate":      2.5, // highest weight — direct credential-stuffing signal
	"body_size_bytes":     1.0,
	"path_depth":          0.5,
	"growth_ratio":        2.0, // strong DDoS precursor signal
	"is_known_bot_ua":     1.8,
	"missing_ua":          1.2,
}
