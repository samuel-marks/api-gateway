package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// PostgresDB wraps pgxpool with domain-level methods.
type PostgresDB struct {
	pool *pgxpool.Pool
}

// NewPostgresDB creates and validates a pgxpool connection.
func NewPostgresDB(ctx context.Context, cfg config.PostgresConfig) (*PostgresDB, error) {
	poolCfg, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}

	poolCfg.MaxConns = cfg.MaxConns
	poolCfg.MinConns = cfg.MinConns
	poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create pgxpool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("postgres ping: %w", err)
	}

	return &PostgresDB{pool: pool}, nil
}

// Close shuts down the connection pool.
func (db *PostgresDB) Close() { db.pool.Close() }

// ─────────────────────────────────────────────
// Tenant CRUD
// ─────────────────────────────────────────────

// GetTenantByAPIKey looks up a tenant by its (hashed) API key.
func (db *PostgresDB) GetTenantByAPIKey(ctx context.Context, hashedKey string) (*models.Tenant, error) {
	const q = `
		SELECT id, name, api_key, rate_limit, burst_capacity, active, created_at, updated_at
		FROM tenants
		WHERE api_key = $1 AND active = true`

	row := db.pool.QueryRow(ctx, q, hashedKey)
	return scanTenant(row)
}

// GetTenantByID fetches a single tenant.
func (db *PostgresDB) GetTenantByID(ctx context.Context, id string) (*models.Tenant, error) {
	const q = `
		SELECT id, name, api_key, rate_limit, burst_capacity, active, created_at, updated_at
		FROM tenants WHERE id = $1`

	row := db.pool.QueryRow(ctx, q, id)
	return scanTenant(row)
}

// UpsertTenant inserts or updates a tenant record.
func (db *PostgresDB) UpsertTenant(ctx context.Context, t models.Tenant) error {
	const q = `
		INSERT INTO tenants (id, name, api_key, rate_limit, burst_capacity, active, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (id) DO UPDATE
		  SET name=$2, rate_limit=$4, burst_capacity=$5, active=$6, updated_at=$8`

	_, err := db.pool.Exec(ctx, q,
		t.ID, t.Name, t.APIKey, t.RateLimit, t.BurstCapacity, t.Active, t.CreatedAt, t.UpdatedAt)
	return err
}

func scanTenant(row pgx.Row) (*models.Tenant, error) {
	var t models.Tenant
	err := row.Scan(
		&t.ID, &t.Name, &t.APIKey, &t.RateLimit, &t.BurstCapacity,
		&t.Active, &t.CreatedAt, &t.UpdatedAt,
	)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scan tenant: %w", err)
	}
	return &t, nil
}

// ─────────────────────────────────────────────
// Request log
// ─────────────────────────────────────────────

// InsertRequestLog writes a request audit record (non-blocking batch insert is fine in practice;
// here we use a direct insert for clarity).
func (db *PostgresDB) InsertRequestLog(ctx context.Context, log models.RequestLog) error {
	const q = `
		INSERT INTO request_logs
		  (id, tenant_id, ip, method, path, status_code, latency_ns,
		   user_agent, content_type, body_size, threat_score, blocked, timestamp)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`

	_, err := db.pool.Exec(ctx, q,
		log.ID, log.TenantID, log.IP, log.Method, log.Path,
		log.StatusCode, log.Latency.Nanoseconds(),
		log.UserAgent, log.ContentType, log.BodySize,
		log.ThreatScore, log.Blocked, log.Timestamp,
	)
	return err
}

// BulkInsertRequestLogs uses a pgx COPY for high-throughput ingestion.
func (db *PostgresDB) BulkInsertRequestLogs(ctx context.Context, logs []models.RequestLog) error {
	rows := make([][]interface{}, len(logs))
	for i, l := range logs {
		rows[i] = []interface{}{
			l.ID, l.TenantID, l.IP, l.Method, l.Path,
			l.StatusCode, l.Latency.Nanoseconds(),
			l.UserAgent, l.ContentType, l.BodySize,
			l.ThreatScore, l.Blocked, l.Timestamp,
		}
	}

	cols := []string{
		"id", "tenant_id", "ip", "method", "path", "status_code", "latency_ns",
		"user_agent", "content_type", "body_size", "threat_score", "blocked", "timestamp",
	}

	_, err := db.pool.CopyFrom(
		ctx,
		pgx.Identifier{"request_logs"},
		cols,
		pgx.CopyFromRows(rows),
	)
	return err
}

// ─────────────────────────────────────────────
// Anomaly events
// ─────────────────────────────────────────────

// InsertAnomalyEvent persists a detected threat.
func (db *PostgresDB) InsertAnomalyEvent(ctx context.Context, e models.AnomalyEvent) error {
	const q = `
		INSERT INTO anomaly_events (id, tenant_id, ip, threat_type, score, details, resolved, timestamp)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`

	_, err := db.pool.Exec(ctx, q,
		e.ID, e.TenantID, e.IP, string(e.ThreatType), e.Score, e.Details, e.Resolved, e.Timestamp,
	)
	return err
}

// ListAnomalyEvents returns paginated anomaly events for a tenant.
func (db *PostgresDB) ListAnomalyEvents(ctx context.Context, tenantID string, since time.Time, limit int) ([]models.AnomalyEvent, error) {
	const q = `
		SELECT id, tenant_id, ip, threat_type, score, resolved, timestamp
		FROM anomaly_events
		WHERE tenant_id = $1 AND timestamp >= $2
		ORDER BY timestamp DESC
		LIMIT $3`

	rows, err := db.pool.Query(ctx, q, tenantID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []models.AnomalyEvent
	for rows.Next() {
		var e models.AnomalyEvent
		var ttStr string
		if err := rows.Scan(&e.ID, &e.TenantID, &e.IP, &ttStr, &e.Score, &e.Resolved, &e.Timestamp); err != nil {
			return nil, err
		}
		e.ThreatType = models.ThreatType(ttStr)
		events = append(events, e)
	}
	return events, rows.Err()
}

// ─────────────────────────────────────────────
// Routes
// ─────────────────────────────────────────────

// ListActiveRoutes returns all active upstream route definitions.
func (db *PostgresDB) ListActiveRoutes(ctx context.Context) ([]models.Route, error) {
	const q = `SELECT id, path_prefix, backend, strip_prefix, active FROM routes WHERE active=true ORDER BY length(path_prefix) DESC`

	rows, err := db.pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var routes []models.Route
	for rows.Next() {
		var r models.Route
		if err := rows.Scan(&r.ID, &r.PathPrefix, &r.Backend, &r.StripPrefix, &r.Active); err != nil {
			return nil, err
		}
		routes = append(routes, r)
	}
	return routes, rows.Err()
}
