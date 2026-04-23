package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// contextKey is an unexported type for context keys to avoid collisions.
type contextKey int

const (
	ClaimsKey contextKey = iota
	TenantIDKey
)

// JWTValidator validates HS256/RS256 JWTs and injects claims into the request context.
type JWTValidator struct {
	secret   []byte
	issuer   string
	audience string
}

// NewJWTValidator creates a validator that accepts tokens signed with secret.
func NewJWTValidator(secret, issuer, audience string) *JWTValidator {
	return &JWTValidator{
		secret:   []byte(secret),
		issuer:   issuer,
		audience: audience,
	}
}

// Middleware is an http.Handler wrapper that enforces JWT authentication.
func (v *JWTValidator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := extractBearerToken(r)
		if err != nil {
			http.Error(w, `{"error":"missing or malformed Authorization header"}`, http.StatusUnauthorized)
			return
		}

		claims, err := v.Parse(raw)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), ClaimsKey, claims)
		ctx = context.WithValue(ctx, TenantIDKey, claims.TenantID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Parse validates a raw JWT string and returns the parsed claims.
func (v *JWTValidator) Parse(raw string) (*models.Claims, error) {
	token, err := jwt.Parse(raw,
		func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
			}
			return v.secret, nil
		},
		jwt.WithIssuer(v.issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, fmt.Errorf("jwt parse: %w", err)
	}

	mapClaims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token claims")
	}

	// Manual audience validation (jwt.WithAudiences not available in v5.2.x).
	if v.audience != "" {
		aud, err := mapClaims.GetAudience()
		if err != nil {
			return nil, fmt.Errorf("get audience claim: %w", err)
		}
		found := false
		for _, a := range aud {
			if a == v.audience {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("token audience %v does not include %q", aud, v.audience)
		}
	}

	claims := &models.Claims{}
	if sub, ok := mapClaims["sub"].(string); ok {
		claims.Subject = sub
	}
	if tid, ok := mapClaims["tenant_id"].(string); ok {
		claims.TenantID = tid
	}
	if scopes, ok := mapClaims["scopes"].([]interface{}); ok {
		for _, s := range scopes {
			if sc, ok := s.(string); ok {
				claims.Scopes = append(claims.Scopes, sc)
			}
		}
	}
	if exp, err := mapClaims.GetExpirationTime(); err == nil {
		claims.Expiry = exp.Unix()
	}
	if iat, err := mapClaims.GetIssuedAt(); err == nil {
		claims.IssuedAt = iat.Unix()
	}

	return claims, nil
}

// IssueToken creates a signed JWT for a given tenant. Used by admin tooling.
func (v *JWTValidator) IssueToken(tenantID, subject string, scopes []string, ttl time.Duration) (string, error) {
	now := time.Now()
	mapClaims := jwt.MapClaims{
		"sub":       subject,
		"tenant_id": tenantID,
		"scopes":    scopes,
		"iss":       v.issuer,
		"aud":       []string{v.audience},
		"iat":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, mapClaims)
	return token.SignedString(v.secret)
}

// HasScope returns true if claims include the required scope.
func HasScope(ctx context.Context, scope string) bool {
	claims, ok := ctx.Value(ClaimsKey).(*models.Claims)
	if !ok || claims == nil {
		return false
	}
	for _, s := range claims.Scopes {
		if s == scope || s == "*" {
			return true
		}
	}
	return false
}

// ClaimsFromContext extracts validated claims from the request context.
func ClaimsFromContext(ctx context.Context) (*models.Claims, bool) {
	c, ok := ctx.Value(ClaimsKey).(*models.Claims)
	return c, ok
}

// TenantIDFromContext extracts the tenant ID from the request context.
func TenantIDFromContext(ctx context.Context) string {
	if tid, ok := ctx.Value(TenantIDKey).(string); ok {
		return tid
	}
	return ""
}

// extractBearerToken reads the Authorization header and strips the "Bearer " prefix.
func extractBearerToken(r *http.Request) (string, error) {
	header := r.Header.Get("Authorization")
	if header == "" {
		return "", errors.New("missing Authorization header")
	}
	if !strings.HasPrefix(header, "Bearer ") {
		return "", errors.New("Authorization header must use Bearer scheme")
	}
	token := strings.TrimPrefix(header, "Bearer ")
	if token == "" {
		return "", errors.New("empty bearer token")
	}
	return token, nil
}
