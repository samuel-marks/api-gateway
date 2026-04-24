package anomaly

import (
	"context"
	"net/http"

	"github.com/samuel-marks/api-gateway/pkg/models"
)

// Analyzer is the interface satisfied by both the built-in statistical Detector
// and any external plugin (e.g. the ML-based detector in plugins/ml).
//
// Implementations must be safe for concurrent use from multiple goroutines.
type Analyzer interface {
	// Analyze evaluates a completed request and returns a detection result with
	// a composite threat score, recommended action, and diagnostic details.
	Analyze(ctx context.Context, r *http.Request, log *models.RequestLog) (Detection, error)

	// BlockIfNeeded writes the IP to the Redis blocklist when the detection
	// action warrants it (i.e. Action == models.ActionBlock).
	BlockIfNeeded(ctx context.Context, det Detection, ip, tenantID string) error
}
