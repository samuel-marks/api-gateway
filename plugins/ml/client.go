package ml

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// ExternalClient calls an HTTP ML scoring service that accepts a JSON feature
// vector and returns a threat score.
//
// Expected request body (POST):
//
//	{"features": {"requests_per_window": 42, "auth_fail_rate": 0.1, ...}}
//
// Expected response body:
//
//	{"score": 72.5, "threat_type": "ddos_precursor"}
type ExternalClient struct {
	url    string
	client *http.Client
}

type externalRequest struct {
	Features map[string]float64 `json:"features"`
}

type externalResponse struct {
	Score      float64 `json:"score"`
	ThreatType string  `json:"threat_type"`
}

// NewExternalClient creates a client targeting url with the given timeout.
func NewExternalClient(url string, timeout time.Duration) *ExternalClient {
	if timeout <= 0 {
		timeout = 200 * time.Millisecond
	}
	return &ExternalClient{
		url: url,
		client: &http.Client{
			Timeout: timeout,
		},
	}
}

// Score calls the external service and returns (score 0-100, threatType, error).
// On any network or decode error the caller should fall back to the forest score.
func (c *ExternalClient) Score(ctx context.Context, features map[string]float64) (float64, string, error) {
	body, err := json.Marshal(externalRequest{Features: features})
	if err != nil {
		return 0, "", fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return 0, "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("call ml service: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("ml service returned %d", resp.StatusCode)
	}

	var out externalResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, "", fmt.Errorf("decode response: %w", err)
	}

	return out.Score, out.ThreatType, nil
}
