# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a production-grade **AI-augmented API Gateway** written in Go 1.22. It acts as a reverse proxy with integrated JWT/OAuth2 authentication, per-tenant rate limiting, real-time anomaly detection, Kafka-based event streaming, and Prometheus/Grafana observability. The full stack runs as a single Docker Compose deployment.

## Commands

```bash
# Dependencies
go mod tidy

# Build
go build ./...

# Run gateway locally (requires external services)
go run ./cmd/gateway

# Full stack (recommended for development)
docker compose up -d

# Rebuild gateway after code changes
docker compose build gateway && docker compose up -d --no-deps gateway

# View logs
docker compose logs -f gateway

# Check service health
docker compose ps
```

No test files exist yet (`*_test.go`).

## Architecture

**Request pipeline** (middleware applied in this order):

```
Request → RequestID → BlocklistCheck (Redis) → Auth (JWT/OAuth2) → RateLimit (Redis token bucket) → ReverseProxy → Observe (async)
```

**Async threat pipeline:**

```
Request → Kafka "gateway.requests" → Anomaly Detector Consumer (EWMA + Z-score)
       → Kafka "gateway.threats" (score ≥ threshold) → Threat Responder → Redis blocklist update
```

**Internal packages** (`internal/`):

| Package | Purpose |
|---------|---------|
| `config/` | YAML + env-var config loading (`CONFIG_PATH` env var, default `configs/config.yaml`) |
| `auth/` | JWT HS256 validation (`jwt.go`), OAuth2 introspection (`oauth2.go`) |
| `gateway/` | Reverse proxy (`proxy.go`), middleware chain (`middleware.go`), chi router (`router.go`) |
| `ratelimit/` | Redis-backed token bucket and leaky bucket algorithms |
| `anomaly/` | Per-IP EWMA baseline + Welford variance + Z-score composite isolation score; actions at score thresholds 30/60/85 |
| `kafka/` | Async event producer and consumer group management |
| `storage/` | Redis client (`redis.go`), PostgreSQL pgx pool (`postgres.go`) |
| `metrics/` | Prometheus instruments |

`pkg/models/models.go` defines all shared data types: `Tenant`, `RequestLog`, `AnomalyEvent`, `RateLimitResult`, `KafkaRequestEvent`, `Claims`.

## Configuration

`configs/config.yaml` is the primary config file. Environment variables override YAML values (e.g., `JWT_SECRET`, `POSTGRES_DSN`). Copy `.env.example` to `.env` for local secrets.

Key tunable parameters:
- **Anomaly thresholds:** `score_log` (30), `score_throttle` (60), `score_block` (85); EWMA alpha (0.3), Z-score window (3.0)
- **Rate limits:** default 100 RPS / 200-token burst; configurable per tenant in PostgreSQL `tenants` table
- **Auth mode:** switch between JWT (`auth.mode: jwt`) and OAuth2 introspection (`auth.mode: oauth2`)

## Database

Migrations live in `migrations/`. The schema includes:
- `tenants` — API consumers with bcrypt API keys and per-tenant rate limits
- `routes` — upstream routing table (path_prefix → backend)
- `request_logs` — high-volume, range-partitioned by `timestamp`
- `anomaly_events` — threat records with JSONB `details`

## Service URLs (Docker Compose)

| Service | URL |
|---------|-----|
| API Gateway | `localhost:8080` |
| Prometheus | `localhost:9090` |
| Grafana | `localhost:3000` (admin/admin) |
| PostgreSQL | `localhost:5432` (gateway/gateway_pass) |
| Redis | `localhost:6379` |
| Kafka | `localhost:9092` |

## Key Documentation

- [STARTUP.md](STARTUP.md) — Step-by-step local setup, JWT token generation, test flows, troubleshooting
- [DOCUMENTATION.md](DOCUMENTATION.md) — Full architecture reference, API endpoints, operational runbook, Kafka topic schemas, Prometheus metrics, performance benchmarks
