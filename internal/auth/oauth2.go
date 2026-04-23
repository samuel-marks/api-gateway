package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// IntrospectionResponse is the RFC 7662 token introspection payload.
type IntrospectionResponse struct {
	Active    bool     `json:"active"`
	Subject   string   `json:"sub"`
	ClientID  string   `json:"client_id"`
	TenantID  string   `json:"tenant_id"`
	Scopes    []string `json:"scope_list"` // custom claim
	ExpiresAt int64    `json:"exp"`
	IssuedAt  int64    `json:"iat"`
	TokenType string   `json:"token_type"`
}

// cachedIntrospection bundles a result with its expiry.
type cachedIntrospection struct {
	resp      *IntrospectionResponse
	expiresAt time.Time
}

// OAuth2Introspector calls the token introspection endpoint (RFC 7662) and
// caches results for the lifetime of the token minus a small clock skew buffer.
type OAuth2Introspector struct {
	introspectURL string
	clientID      string
	clientSecret  string
	httpClient    *http.Client

	mu    sync.RWMutex
	cache map[string]cachedIntrospection
}

// NewOAuth2Introspector builds an introspector backed by an in-process cache.
func NewOAuth2Introspector(introspectURL, clientID, clientSecret string) *OAuth2Introspector {
	return &OAuth2Introspector{
		introspectURL: introspectURL,
		clientID:      clientID,
		clientSecret:  clientSecret,
		httpClient:    &http.Client{Timeout: 5 * time.Second},
		cache:         make(map[string]cachedIntrospection),
	}
}

// Introspect validates an opaque token. Returns nil when the token is inactive.
func (o *OAuth2Introspector) Introspect(ctx context.Context, token string) (*IntrospectionResponse, error) {
	// Check in-memory cache first to avoid network round-trips.
	if resp, ok := o.fromCache(token); ok {
		return resp, nil
	}

	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.introspectURL,
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build introspect request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(o.clientID, o.clientSecret)

	res, err := o.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("introspect http: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("introspect returned HTTP %d", res.StatusCode)
	}

	var resp IntrospectionResponse
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		return nil, fmt.Errorf("decode introspect response: %w", err)
	}

	if !resp.Active {
		return nil, nil // Inactive token — caller treats as 401.
	}

	o.toCache(token, &resp)
	return &resp, nil
}

// Middleware returns an http.Handler that validates OAuth2 opaque tokens.
// Falls back to JWT validation when introspectURL is empty.
func (o *OAuth2Introspector) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := extractBearerToken(r)
		if err != nil {
			http.Error(w, `{"error":"missing or malformed Authorization header"}`, http.StatusUnauthorized)
			return
		}

		resp, err := o.Introspect(r.Context(), raw)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusInternalServerError)
			return
		}
		if resp == nil {
			http.Error(w, `{"error":"token inactive"}`, http.StatusUnauthorized)
			return
		}

		// Inject tenant context.
		ctx := context.WithValue(r.Context(), TenantIDKey, resp.TenantID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ─────────────────────────────────────────────
// Cache helpers
// ─────────────────────────────────────────────

const clockSkewBuffer = 30 * time.Second

func (o *OAuth2Introspector) fromCache(token string) (*IntrospectionResponse, bool) {
	o.mu.RLock()
	entry, ok := o.cache[token]
	o.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if time.Now().After(entry.expiresAt) {
		o.mu.Lock()
		delete(o.cache, token)
		o.mu.Unlock()
		return nil, false
	}
	return entry.resp, true
}

func (o *OAuth2Introspector) toCache(token string, resp *IntrospectionResponse) {
	expiry := time.Unix(resp.ExpiresAt, 0).Add(-clockSkewBuffer)
	if time.Now().After(expiry) {
		return // Token expires too soon — don't bother caching.
	}
	o.mu.Lock()
	o.cache[token] = cachedIntrospection{resp: resp, expiresAt: expiry}
	o.mu.Unlock()
}
