# API Gateway

A production-grade reverse proxy written in Go with integrated JWT/OAuth2 authentication, per-tenant rate limiting, real-time anomaly detection, Kafka-based event streaming, and Prometheus/Grafana observability — all deployable as a single Docker Compose stack.

## Features

- **Authentication** — JWT (HS256) or OAuth2 introspection; per-request claims extraction
- **Rate limiting** — Token bucket and leaky bucket algorithms, enforced in Redis, per tenant
- **Anomaly detection** — EWMA + Z-score statistical scoring with rule-based overrides (credential stuffing, DDoS precursor, bot activity); extensible via the `anomaly.Analyzer` interface
- **Threat pipeline** — Kafka-driven async flow: every request is published, scored, and high-threat IPs are written to a shared Redis blocklist
- **Observability** — Prometheus metrics, pre-built Grafana dashboard, structured JSON logging (zap)

## Quick start

### Prerequisites

- Go 1.22+
- Docker 24+ with Compose

### 1. Configure

```bash
cp .env.example .env          # set JWT_SECRET
# edit configs/config.yaml for upstream backends, rate limits, etc.
```

### 2. Start the full stack

```bash
docker compose up -d
```

Services started:

| Service    | URL                    |
|------------|------------------------|
| API Gateway | http://localhost:8080  |
| Grafana    | http://localhost:3000 (admin/admin) |
| Prometheus | http://localhost:9090  |
| PostgreSQL | localhost:5432         |
| Redis      | localhost:6379         |
| Kafka      | localhost:9092         |

### 3. Get a token and make a request

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/auth/token \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"test","scopes":["read"]}' | jq -r .token)

curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/hello
```

### 4. Rebuild after code changes

```bash
docker compose build gateway && docker compose up -d --no-deps gateway
```

## Architecture

Request pipeline (middleware applied in order):

```
Request
  → RequestID          attach/echo X-Request-ID
  → BlocklistCheck     reject blocked IPs (Redis)
  → Auth               validate Bearer token (JWT or OAuth2)
  → RateLimit          per-tenant token bucket (Redis)
  → ReverseProxy       forward to upstream
  → Observe (async)    Prometheus, Kafka, anomaly detection
```

Async threat pipeline:

```
Observe → Kafka "gateway.requests"
        → Anomaly Detector consumer  (EWMA + Z-score scoring)
        → Kafka "gateway.threats"    (score ≥ threshold)
        → Threat Responder consumer  (write IP to Redis blocklist)
```

## Configuration

Primary config: `configs/config.yaml`. Sensitive values can be overridden with environment variables (`JWT_SECRET`, `POSTGRES_DSN`, `REDIS_ADDR`, `REDIS_PASSWORD`).

Key parameters:

| Parameter | Default | Description |
|-----------|---------|-------------|
| `anomaly.score_block` | 85 | Score threshold to block an IP |
| `anomaly.score_throttle` | 60 | Score threshold to throttle |
| `anomaly.ewma_alpha` | 0.3 | EWMA smoothing factor |
| `rate_limit.default_rps` | 100 | Default requests per second per tenant |
| `rate_limit.algorithm` | `token_bucket` | `token_bucket` or `leaky_bucket` |
| `auth.jwt_secret` | — | Required; set via `JWT_SECRET` env var |

## ML plugin (feature branch)

An optional ML-based anomaly detector lives on the `feature/ml-plugin` branch. It implements the `anomaly.Analyzer` interface and can be enabled without changing any other code:

```yaml
# configs/config.yaml
ml_plugin:
  enabled: true
  forest_enabled: true      # in-process Isolation Forest (pure Go)
  external_url: ""          # optional: delegate to an HTTP ML service
```

Merge when ready:

```bash
git merge feature/ml-plugin
```

## API reference

See [DOCUMENTATION.md](DOCUMENTATION.md) for the full API reference, Kafka topic schemas, Prometheus metrics list, Grafana dashboard details, and the operational runbook.

## Development

```bash
go mod tidy
go build ./...
```

No test suite exists yet — contributions welcome.
