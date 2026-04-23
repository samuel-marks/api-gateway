package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// RedisClient wraps go-redis with domain-specific helpers.
type RedisClient struct {
	rdb *redis.Client
}

// NewRedisClient builds a connection-pooled Redis client and pings it.
func NewRedisClient(cfg config.RedisConfig) (*RedisClient, error) {
	rdb := redis.NewClient(&redis.Options{
		Addr:         cfg.Addr,
		Password:     cfg.Password,
		DB:           cfg.DB,
		PoolSize:     cfg.PoolSize,
		MinIdleConns: cfg.MinIdleConns,
		DialTimeout:  cfg.DialTimeout,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("redis ping: %w", err)
	}

	return &RedisClient{rdb: rdb}, nil
}

// Raw returns the underlying go-redis client (needed by token bucket Lua eval).
func (r *RedisClient) Raw() *redis.Client { return r.rdb }

// Close releases all idle connections.
func (r *RedisClient) Close() error { return r.rdb.Close() }

// ─────────────────────────────────────────────
// Blocklist helpers
// ─────────────────────────────────────────────

const blocklistKeyPrefix = "blocklist:"

// BlockIP writes an IP into the blocklist with a TTL.
func (r *RedisClient) BlockIP(ctx context.Context, entry models.BlocklistEntry, ttl time.Duration) error {
	key := blocklistKeyPrefix + entry.IP
	payload, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal blocklist entry: %w", err)
	}
	return r.rdb.Set(ctx, key, payload, ttl).Err()
}

// IsBlocked returns true when the IP is present in Redis.
func (r *RedisClient) IsBlocked(ctx context.Context, ip string) (bool, *models.BlocklistEntry, error) {
	key := blocklistKeyPrefix + ip
	val, err := r.rdb.Get(ctx, key).Bytes()
	if err == redis.Nil {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, fmt.Errorf("redis get blocklist: %w", err)
	}

	var entry models.BlocklistEntry
	if err := json.Unmarshal(val, &entry); err != nil {
		return true, nil, fmt.Errorf("unmarshal blocklist entry: %w", err)
	}
	return true, &entry, nil
}

// UnblockIP removes an IP from the blocklist.
func (r *RedisClient) UnblockIP(ctx context.Context, ip string) error {
	return r.rdb.Del(ctx, blocklistKeyPrefix+ip).Err()
}

// ─────────────────────────────────────────────
// Per-IP sliding window counter helpers
// ─────────────────────────────────────────────

const (
	ipCounterPrefix     = "ipcnt:"
	ipAuthFailPrefix    = "authfail:"
	ipRateWindowPrefix  = "iprate:"
)

// IncrIPCounter atomically increments and expires a per-IP request counter
// inside a sliding window. Returns the new count.
func (r *RedisClient) IncrIPCounter(ctx context.Context, ip string, window time.Duration) (int64, error) {
	key := ipCounterPrefix + ip
	pipe := r.rdb.Pipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, fmt.Errorf("incr ip counter: %w", err)
	}
	return incr.Val(), nil
}

// IncrAuthFailure increments the auth-failure counter for an IP.
func (r *RedisClient) IncrAuthFailure(ctx context.Context, ip string, window time.Duration) (int64, error) {
	key := ipAuthFailPrefix + ip
	pipe := r.rdb.Pipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, fmt.Errorf("incr auth failure: %w", err)
	}
	return incr.Val(), nil
}

// GetIPCounters returns (total, authFailures) for an IP in the current window.
func (r *RedisClient) GetIPCounters(ctx context.Context, ip string) (total int64, authFails int64, err error) {
	pipe := r.rdb.Pipeline()
	totalCmd := pipe.Get(ctx, ipCounterPrefix+ip)
	authCmd := pipe.Get(ctx, ipAuthFailPrefix+ip)

	if _, err = pipe.Exec(ctx); err != nil && err != redis.Nil {
		return 0, 0, fmt.Errorf("get ip counters: %w", err)
	}

	if v, e := totalCmd.Int64(); e == nil {
		total = v
	}
	if v, e := authCmd.Int64(); e == nil {
		authFails = v
	}
	return total, authFails, nil
}

// ─────────────────────────────────────────────
// EWMA baseline storage
// ─────────────────────────────────────────────

const ewmaKeyPrefix = "ewma:"

// SetEWMA stores the EWMA value for a key with a rolling TTL.
func (r *RedisClient) SetEWMA(ctx context.Context, key string, value float64) error {
	return r.rdb.Set(ctx, ewmaKeyPrefix+key, value, 10*time.Minute).Err()
}

// GetEWMA retrieves the EWMA value. Returns 0 if not found.
func (r *RedisClient) GetEWMA(ctx context.Context, key string) (float64, error) {
	val, err := r.rdb.Get(ctx, ewmaKeyPrefix+key).Float64()
	if err == redis.Nil {
		return 0, nil
	}
	return val, err
}

// ─────────────────────────────────────────────
// Route cache
// ─────────────────────────────────────────────

const routeCacheKey = "routes:all"

// CacheRoutes serialises route list into Redis.
func (r *RedisClient) CacheRoutes(ctx context.Context, routes []models.Route, ttl time.Duration) error {
	data, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	return r.rdb.Set(ctx, routeCacheKey, data, ttl).Err()
}

// GetCachedRoutes retrieves the route list from Redis.
func (r *RedisClient) GetCachedRoutes(ctx context.Context) ([]models.Route, error) {
	data, err := r.rdb.Get(ctx, routeCacheKey).Bytes()
	if err == redis.Nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var routes []models.Route
	return routes, json.Unmarshal(data, &routes)
}
