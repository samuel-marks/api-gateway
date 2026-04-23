package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// tokenBucketScript is a Lua script that atomically:
//  1. Reads the current bucket state (tokens + last_refill timestamp in ms).
//  2. Computes tokens earned since the last refill (elapsed_ms × rate / 1000).
//  3. Caps at bucket capacity.
//  4. Deducts the requested cost.
//  5. Writes back the new state with a 24-hour TTL.
//  6. Returns {allowed (0/1), remaining_tokens, capacity}.
//
// Using a Lua script guarantees atomicity on a single Redis node without MULTI/EXEC overhead.
// For Redis Cluster, all keys addressed by a script must hash to the same slot — callers should
// use hash tags (e.g. {tenant_id}) to ensure this.
const tokenBucketScript = `
local key        = KEYS[1]
local capacity   = tonumber(ARGV[1])   -- maximum tokens
local rate       = tonumber(ARGV[2])   -- tokens per second (refill rate)
local now_ms     = tonumber(ARGV[3])   -- current epoch in milliseconds
local cost       = tonumber(ARGV[4])   -- tokens to consume for this request

local data = redis.call('HMGET', key, 'tokens', 'last_refill')
local tokens      = tonumber(data[1])
local last_refill = tonumber(data[2])

-- First request — seed the bucket.
if not tokens then
    tokens      = capacity
    last_refill = now_ms
end

-- Refill: add tokens proportional to elapsed time.
local elapsed_ms  = math.max(0, now_ms - last_refill)
local new_tokens  = math.floor(elapsed_ms * rate / 1000)
tokens = math.min(capacity, tokens + new_tokens)

-- Advance last_refill only when we actually added tokens.
if new_tokens > 0 then
    last_refill = now_ms
end

local allowed = 0
if tokens >= cost then
    tokens  = tokens - cost
    allowed = 1
end

redis.call('HMSET', key, 'tokens', tokens, 'last_refill', last_refill)
redis.call('PEXPIRE', key, 86400000)   -- 24 h TTL to prevent unbounded growth

return {allowed, tokens, capacity}
`

// TokenBucket implements a per-key token bucket backed by Redis.
type TokenBucket struct {
	rdb    *redis.Client
	script *redis.Script
}

// NewTokenBucket creates a TokenBucket that uses rdb for state.
func NewTokenBucket(rdb *redis.Client) *TokenBucket {
	return &TokenBucket{
		rdb:    rdb,
		script: redis.NewScript(tokenBucketScript),
	}
}

// Allow checks whether the key (typically "tenant:{id}" or "ip:{addr}") may
// make a request with the given cost.
//
// Parameters:
//   - key      – Redis hash key, use a hash tag like "{tenantID}" for cluster.
//   - capacity – Maximum token capacity (burst size).
//   - rateRPS  – Steady-state tokens added per second.
//   - cost     – Tokens consumed by this request (usually 1).
func (tb *TokenBucket) Allow(
	ctx context.Context,
	key string,
	capacity int64,
	rateRPS float64,
	cost int64,
) (models.RateLimitResult, error) {
	nowMs := time.Now().UnixMilli()

	res, err := tb.script.Run(ctx, tb.rdb,
		[]string{key},
		capacity, rateRPS, nowMs, cost,
	).Int64Slice()
	if err != nil {
		return models.RateLimitResult{}, fmt.Errorf("token bucket lua: %w", err)
	}

	allowed := res[0] == 1
	remaining := res[1]
	cap := res[2]

	// Calculate when the bucket will have 1 token again (for Retry-After).
	var retryAfter int64
	if !allowed && rateRPS > 0 {
		retryAfter = int64(float64(cost-remaining)/rateRPS) + 1
	}

	return models.RateLimitResult{
		Allowed:        allowed,
		Remaining:      remaining,
		Limit:          cap,
		ResetAt:        time.Now().Add(time.Duration(float64(cap)/rateRPS) * time.Second),
		RetryAfterSecs: retryAfter,
	}, nil
}

// AllowTenant is a convenience wrapper that constructs the Redis key from a tenant ID.
func (tb *TokenBucket) AllowTenant(
	ctx context.Context,
	tenantID string,
	capacity int64,
	rateRPS float64,
) (models.RateLimitResult, error) {
	// Hash tag "{tenantID}" ensures all keys for a tenant land in the same cluster slot.
	key := fmt.Sprintf("rl:tb:{%s}", tenantID)
	return tb.Allow(ctx, key, capacity, rateRPS, 1)
}

// AllowIP applies a lightweight rate limit per IP address.
func (tb *TokenBucket) AllowIP(
	ctx context.Context,
	ip string,
	capacity int64,
	rateRPS float64,
) (models.RateLimitResult, error) {
	key := fmt.Sprintf("rl:ip:{%s}", ip)
	return tb.Allow(ctx, key, capacity, rateRPS, 1)
}
