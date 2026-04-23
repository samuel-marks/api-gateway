-- ─────────────────────────────────────────────
-- 001_init.sql  —  API Gateway schema
-- ─────────────────────────────────────────────
-- Run with: psql $DSN -f migrations/001_init.sql

BEGIN;

-- ─────────────────────────────────────────────
-- Extensions
-- ─────────────────────────────────────────────
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";     -- for LIKE-based path searches
CREATE EXTENSION IF NOT EXISTS "btree_gin";   -- multi-column GIN index support

-- ─────────────────────────────────────────────
-- Tenants
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS tenants (
    id              UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    name            TEXT        NOT NULL,
    api_key         TEXT        NOT NULL UNIQUE,  -- bcrypt hash of the raw key
    rate_limit      INTEGER     NOT NULL DEFAULT 100,   -- requests/sec
    burst_capacity  INTEGER     NOT NULL DEFAULT 200,   -- token bucket burst
    active          BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenants_api_key ON tenants (api_key);

-- ─────────────────────────────────────────────
-- Routes  (upstream routing table)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS routes (
    id           UUID        PRIMARY KEY DEFAULT uuid_generate_v4(),
    path_prefix  TEXT        NOT NULL UNIQUE,  -- e.g. /api/v1/users
    backend      TEXT        NOT NULL,         -- http://user-service:8080
    strip_prefix BOOLEAN     NOT NULL DEFAULT FALSE,
    active       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ─────────────────────────────────────────────
-- Request logs
-- ─────────────────────────────────────────────
-- High write volume — partition by month using declarative partitioning.
CREATE TABLE IF NOT EXISTS request_logs (
    id           TEXT        NOT NULL,
    tenant_id    UUID,
    ip           INET        NOT NULL,
    method       TEXT        NOT NULL,
    path         TEXT        NOT NULL,
    status_code  SMALLINT    NOT NULL,
    latency_ns   BIGINT      NOT NULL,
    user_agent   TEXT,
    content_type TEXT,
    body_size    BIGINT      DEFAULT 0,
    threat_score REAL        DEFAULT 0,
    blocked      BOOLEAN     DEFAULT FALSE,
    timestamp    TIMESTAMPTZ NOT NULL DEFAULT NOW()
) PARTITION BY RANGE (timestamp);

-- Current month partition (add future partitions via cron job or pg_partman).
CREATE TABLE IF NOT EXISTS request_logs_default
    PARTITION OF request_logs DEFAULT;

-- Indexes — separate per partition in production via pg_partman.
CREATE INDEX IF NOT EXISTS idx_rl_timestamp    ON request_logs (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_rl_tenant       ON request_logs (tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_rl_ip           ON request_logs USING GIST (ip inet_ops);
CREATE INDEX IF NOT EXISTS idx_rl_threat_score ON request_logs (threat_score DESC) WHERE threat_score > 0;

-- ─────────────────────────────────────────────
-- Anomaly events
-- ─────────────────────────────────────────────
CREATE TYPE threat_type AS ENUM (
    'credential_stuffing',
    'ddos_precursor',
    'payload_anomaly',
    'bot_activity',
    'rate_limit_abuse',
    'unusual_geo',
    'statistical_anomaly'
);

CREATE TABLE IF NOT EXISTS anomaly_events (
    id          TEXT            PRIMARY KEY,
    tenant_id   UUID,
    ip          INET            NOT NULL,
    threat_type threat_type     NOT NULL,
    score       REAL            NOT NULL,
    details     JSONB           DEFAULT '{}',
    resolved    BOOLEAN         DEFAULT FALSE,
    timestamp   TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ae_timestamp ON anomaly_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_ae_tenant    ON anomaly_events (tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_ae_ip        ON anomaly_events USING GIST (ip inet_ops);
CREATE INDEX IF NOT EXISTS idx_ae_score     ON anomaly_events (score DESC) WHERE score > 50;

-- ─────────────────────────────────────────────
-- Seed data (dev / test only)
-- ─────────────────────────────────────────────
INSERT INTO tenants (id, name, api_key, rate_limit, burst_capacity)
VALUES
    ('00000000-0000-0000-0000-000000000001', 'demo-tenant',
     -- bcrypt of "dev-secret-key"
     '$2a$12$placeholder_hash_replace_in_prod', 200, 400)
ON CONFLICT DO NOTHING;

INSERT INTO routes (path_prefix, backend, strip_prefix)
VALUES
    ('/api/v1/users',   'http://user-service:8080',    false),
    ('/api/v1/orders',  'http://order-service:8081',   false),
    ('/api/v1/products','http://product-service:8082', false)
ON CONFLICT DO NOTHING;

COMMIT;
