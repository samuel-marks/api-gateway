package ratelimit

// LeakyBucket models a bucket that drains at a constant rate (requests/sec).
//
// Token bucket vs leaky bucket summary
// ─────────────────────────────────────
// Token bucket: burst-friendly. Up to `capacity` requests can be served
//   instantaneously when the bucket is full, making it good for APIs that
//   want to allow occasional bursts while enforcing a long-run average.
//
// Leaky bucket: smoothing-friendly. Requests queue in the bucket and drain
//   at a fixed rate regardless of arrival pattern. Upstream services see a
//   constant flow, which is ideal for protecting fragile backends from
//   bursty traffic. The downside is that legitimate bursty clients may be
//   queued or rejected even when the system is not under load.
//
// Implementation here uses a Redis sorted set: each request stores its
// arrival timestamp (unix-ms) as both the member and the score.
// To check allowance:
//  1. Remove members older than (now - window_ms) — those have "drained".
//  2. Count remaining members.  If count < capacity, add the new request.
//  3. Return allowed if the add succeeded.
//
// This gives an "approximate leaky bucket" (actually a sliding-window
// counter), which is simpler than a true queue-based implementation and
// sufficient for HTTP rate limiting.

import (
	"context"
	"fmt"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

const leakyBucketScript = `
local key        = KEYS[1]
local capacity   = tonumber(ARGV[1])   -- max requests per window
local window_ms  = tonumber(ARGV[2])   -- sliding window in milliseconds
local now_ms     = tonumber(ARGV[3])   -- current epoch in milliseconds
local req_id     = ARGV[4]             -- unique member to add (e.g. request UUID or now_ms string)

-- Step 1: remove entries that have "leaked out" of the window.
local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)

-- Step 2: count remaining entries.
local count = redis.call('ZCARD', key)

local allowed = 0
if count < capacity then
    -- Step 3: admit the request.
    redis.call('ZADD', key, now_ms, req_id)
    allowed = 1
    count = count + 1
end

redis.call('PEXPIRE', key, window_ms * 2)

return {allowed, capacity - count, capacity}
`

// LeakyBucket is a sliding-window rate limiter backed by a Redis sorted set.
type LeakyBucket struct {
	rdb    *redis.Client
	script *redis.Script
}

// NewLeakyBucket creates a LeakyBucket using rdb for persistence.
func NewLeakyBucket(rdb *redis.Client) *LeakyBucket {
	return &LeakyBucket{
		rdb:    rdb,
		script: redis.NewScript(leakyBucketScript),
	}
}

// Allow checks if a request is within the allowed sliding-window rate.
//
//   - key       – Redis sorted-set key.
//   - capacity  – Max requests allowed within windowDuration.
//   - windowDuration – Sliding window size.
func (lb *LeakyBucket) Allow(
	ctx context.Context,
	key string,
	capacity int64,
	windowDuration time.Duration,
) (models.RateLimitResult, error) {
	nowMs := time.Now().UnixMilli()
	windowMs := windowDuration.Milliseconds()

	// Unique member: nano-timestamp avoids collisions under high concurrency.
	reqID := fmt.Sprintf("%d-%d", nowMs, time.Now().UnixNano())

	res, err := lb.script.Run(ctx, lb.rdb,
		[]string{key},
		capacity, windowMs, nowMs, reqID,
	).Int64Slice()
	if err != nil {
		return models.RateLimitResult{}, fmt.Errorf("leaky bucket lua: %w", err)
	}

	allowed := res[0] == 1
	remaining := res[1]
	cap := res[2]

	var retryAfter int64
	if !allowed && capacity > 0 {
		// Suggest waiting for 1 full window slot to drain.
		retryAfter = windowDuration.Milliseconds()/1000/capacity + 1
	}

	return models.RateLimitResult{
		Allowed:        allowed,
		Remaining:      remaining,
		Limit:          cap,
		ResetAt:        time.Now().Add(windowDuration),
		RetryAfterSecs: retryAfter,
	}, nil
}

// AllowTenant is a convenience wrapper for per-tenant leaky-bucket limiting.
// rateRPS is converted to a sliding window: window = capacity / rateRPS seconds.
func (lb *LeakyBucket) AllowTenant(
	ctx context.Context,
	tenantID string,
	capacity int64,
	rateRPS float64,
) (models.RateLimitResult, error) {
	window := time.Second
	if rateRPS > 0 {
		window = time.Duration(float64(capacity)/rateRPS*float64(time.Second))
	}
	key := fmt.Sprintf("rl:lb:{%s}", tenantID)
	return lb.Allow(ctx, key, capacity, window)
}
