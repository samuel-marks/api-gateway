# Startup Guide — AI-Augmented API Gateway

From zero to a fully running, tested stack on a single machine.

---

## Prerequisites

Make sure these are installed before you begin.

| Tool | Required Version | Check |
|------|-----------------|-------|
| Go | ≥ 1.22 | `go version` |
| Docker Desktop | ≥ 24 | `docker --version` |
| Docker Compose | ≥ v2 | `docker compose version` |
| Git | any | `git --version` |

> **Windows note:** Use Git Bash, WSL, or PowerShell. All commands below use Unix syntax.

---

## Step 1 — Open the Project

```bash
cd "C:/Users/HP/OneDrive/Documents/Projects/Systems/api-gateway"
```

Your directory should look like this:

```
api-gateway/
├── cmd/gateway/main.go
├── internal/
├── pkg/
├── configs/config.yaml
├── migrations/001_init.sql
├── deploy/
│   ├── docker/Dockerfile
│   ├── kafka-init.sh
│   └── monitoring/
├── docker-compose.yml
├── .env.example
├── go.mod
├── go.sum
├── DOCUMENTATION.md
├── QUESTIONS.md
└── STARTUP.md          ← this file
```

---

## Step 2 — Configure Secrets

Copy the example env file. The defaults work for local development.

```bash
cp .env.example .env
```

`.env` contains:
```
JWT_SECRET=dev-secret-change-in-prod
GRAFANA_PASSWORD=admin
```

> For production use, replace `JWT_SECRET` with a random 256-bit string:
> ```bash
> openssl rand -hex 32
> ```

---

## Step 3 — Download Go Dependencies

```bash
go mod tidy
```

This downloads all Go modules into your local cache. Only needed once (or after `go.mod` changes).

Expected output: a list of downloaded packages ending with no errors.

---

## Step 4 — Verify the Code Compiles

```bash
go build ./...
```

No output means success. If you see errors, check that your Go version is ≥ 1.22.

---

## Step 5 — Start the Full Stack

```bash
docker compose up -d
```

This pulls images and starts 6 services in the background:

| Service | Image | Port |
|---------|-------|------|
| `gateway` | built locally | 8080 |
| `redis` | redis:7.2-alpine | 6379 |
| `postgres` | postgres:16-alpine | 5432 |
| `kafka` | apache/kafka:3.7.0 | 9092 |
| `prometheus` | prom/prometheus:v2.50.1 | 9090 |
| `grafana` | grafana/grafana:10.3.1 | 3000 |

**First run takes longer** — Docker is pulling ~1 GB of images. Subsequent starts are instant.

Wait until all services are healthy:

```bash
docker compose ps
```

Expected output (all services `Up` or `Up (healthy)`):

```
NAME                    STATUS
api-gateway-gateway-1   Up
api-gateway-redis-1     Up (healthy)
api-gateway-postgres-1  Up (healthy)
api-gateway-kafka-1     Up (healthy)
api-gateway-prometheus-1 Up
api-gateway-grafana-1   Up
```

> If `kafka` takes longer than 60 seconds to become healthy, that is normal on the first run — KRaft initialization takes time.

---

## Step 6 — Create Kafka Topics

This is a one-time setup step. Run it after Kafka is healthy:

```bash
docker compose run --rm kafka-init
```

Expected output:

```
Created topic gateway.requests.
Created topic gateway.threats.
Created topic gateway.metrics.
Created topic gateway.dlq.
All Kafka topics created.
__consumer_offsets
gateway.dlq
gateway.metrics
gateway.requests
gateway.threats
```

---

## Step 7 — Verify All Services Are Up

```bash
docker compose ps
```

Check for any services not in `Up` or `Up (healthy)` state. If something is down:

```bash
# View logs for a specific service
docker compose logs gateway
docker compose logs kafka
docker compose logs postgres
```

---

## Step 8 — Test the Gateway

### 8.1 Health checks

```bash
curl http://localhost:8080/health
# {"status":"ok"}

curl http://localhost:8080/ready
# {"status":"ready"}
```

Both must return 200 before proceeding.

---

### 8.2 Issue a JWT token

The gateway includes a token endpoint for local testing:

```bash
curl -s -X POST http://localhost:8080/auth/token \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"demo","subject":"test-user","scopes":["read","write"]}'
```

Expected response:

```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "expires_in": 86400
}
```

Save the token:

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/auth/token \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"demo","subject":"test-user","scopes":["read","write"]}' \
  | grep -o '"token":"[^"]*"' | cut -d'"' -f4)

echo $TOKEN
```

---

### 8.3 Test authentication enforcement

**Without a token — expect 401:**

```bash
curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/api/v1/test
# 401
```

**With a valid token — expect 502** (no upstream configured yet, but auth and rate limiting passed):

```bash
curl -s -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $TOKEN" \
  http://localhost:8080/api/v1/test
# 502
```

---

### 8.4 Verify rate limit headers

```bash
curl -s -I \
  -H "Authorization: Bearer $TOKEN" \
  http://localhost:8080/api/v1/test
```

Look for these headers in the response:

```
X-RateLimit-Limit:     200
X-RateLimit-Remaining: 199
X-RateLimit-Reset:     <unix timestamp>
X-Request-ID:          <uuid>
```

---

### 8.5 Test rate limiting (trigger a 429)

Send 210 rapid requests to exhaust the burst capacity of 200:

```bash
for i in $(seq 1 210); do
  curl -s -o /dev/null -w "%{http_code} " \
    -H "Authorization: Bearer $TOKEN" \
    http://localhost:8080/api/v1/test
done
echo ""
```

You will see `502` responses for the first ~200 requests (auth passed, no upstream), then `429` responses once the token bucket is empty:

```
502 502 502 ... 429 429 429
```

When a 429 arrives, the response body and headers will be:

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/test
# {"error":"rate limit exceeded","retry_after_secs":1}
```

---

### 8.6 Test blocklist

Block an IP manually via the admin API. First get an admin-scoped token:

```bash
ADMIN_TOKEN=$(curl -s -X POST http://localhost:8080/auth/token \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"admin","subject":"ops","scopes":["admin"]}' \
  | grep -o '"token":"[^"]*"' | cut -d'"' -f4)
```

Add an IP to the blocklist directly in Redis:

```bash
docker exec api-gateway-redis-1 redis-cli SET "blocklist:1.2.3.4" '{"ip":"1.2.3.4","threat_type":"manual","score":100,"created_at":"2026-04-05T00:00:00Z"}' EX 600
```

Verify the blocklist check is working (from the gateway's perspective, your real IP is not 1.2.3.4 so this tests the Redis key exists):

```bash
docker exec api-gateway-redis-1 redis-cli GET "blocklist:1.2.3.4"
```

Remove a blocked IP via the admin API:

```bash
curl -s -X POST \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/admin/v1/blocklist/1.2.3.4/remove
# {"unblocked":"1.2.3.4"}
```

---

### 8.7 Check anomaly events

After making several requests, check what was logged in PostgreSQL:

```bash
docker exec api-gateway-postgres-1 psql -U gateway -d gateway -c \
  "SELECT id, ip, threat_type, score, timestamp FROM anomaly_events ORDER BY timestamp DESC LIMIT 10;"
```

Check request logs:

```bash
docker exec api-gateway-postgres-1 psql -U gateway -d gateway -c \
  "SELECT method, path, status_code, threat_score, blocked, timestamp FROM request_logs ORDER BY timestamp DESC LIMIT 10;"
```

---

### 8.8 Check Kafka topics have messages

```bash
docker exec api-gateway-kafka-1 /opt/kafka/bin/kafka-console-consumer.sh \
  --bootstrap-server localhost:9092 \
  --topic gateway.requests \
  --from-beginning \
  --max-messages 3
```

You should see JSON request event payloads.

---

## Step 9 — Open the Observability Dashboards

### Grafana — live dashboard

Open: **http://localhost:3000**

- Login: `admin` / `admin` (or whatever you set in `.env`)
- The **API Gateway** dashboard is pre-provisioned under **Dashboards → API Gateway**
- Panels: Request Rate, Error Rate, p50/p99 Latency, Anomaly Scores, Rate-Limited Requests, Blocked Requests, Upstream Latency, Threats by Type

### Prometheus — raw metrics

Open: **http://localhost:9090**

Try these queries in the Explore tab:

```promql
# Request rate per second
sum(rate(gateway_requests_total[1m]))

# p99 latency
histogram_quantile(0.99, sum(rate(gateway_request_duration_seconds_bucket[5m])) by (le))

# Rate-limited requests
sum(rate(gateway_rate_limited_requests_total[1m])) by (tenant_id)

# Anomaly score p95
histogram_quantile(0.95, sum(rate(gateway_anomaly_score_bucket[5m])) by (le))
```

To confirm the gateway is being scraped:

**Status → Targets** — `api-gateway` should show `UP`.

---

## Step 10 — Register an Upstream Route

To proxy real traffic, insert a route into PostgreSQL. This example uses `httpbin.org` as a test backend:

```bash
docker exec api-gateway-postgres-1 psql -U gateway -d gateway -c \
  "INSERT INTO routes (path_prefix, backend, strip_prefix, active)
   VALUES ('/api/v1/test', 'https://httpbin.org', true, true)
   ON CONFLICT (path_prefix) DO NOTHING;"
```

Wait up to 30 seconds for the route refresh loop, then:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8080/api/v1/test/get"
```

You should receive a real JSON response from httpbin proxied through your gateway.

---

## Day-to-Day Commands

```bash
# Start everything
docker compose up -d

# Stop everything (data preserved in volumes)
docker compose down

# Stop and wipe all data
docker compose down -v

# Rebuild gateway after code changes
docker compose build gateway && docker compose up -d --no-deps gateway

# Tail gateway logs
docker compose logs -f gateway

# Tail all logs
docker compose logs -f

# Check service status
docker compose ps
```

---

## Troubleshooting

### Gateway exits immediately on startup

```bash
docker compose logs gateway
```

Common causes:
- `POSTGRES_DSN` unreachable — make sure `postgres` is healthy first
- `REDIS_ADDR` unreachable — make sure `redis` is healthy first
- Bad `config.yaml` syntax

### Kafka never becomes healthy

```bash
docker compose logs kafka
```

If you see `Configured KRaft voters ... but no voters were found` — wipe the volume and restart:

```bash
docker compose down -v
docker compose up -d
```

### 401 on every request

The token may have expired (24h TTL) or the `JWT_SECRET` in `.env` changed after the token was issued. Re-issue a token:

```bash
TOKEN=$(curl -s -X POST http://localhost:8080/auth/token \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"demo","subject":"test-user","scopes":["read","write"]}' \
  | grep -o '"token":"[^"]*"' | cut -d'"' -f4)
```

### Grafana shows "No data"

Prometheus needs at least one scrape cycle (15s) and at least one request sent to the gateway to populate metrics. Send a few requests, then refresh the dashboard.

### Port already in use

```bash
# Find what is using port 8080
netstat -ano | findstr :8080   # Windows
lsof -i :8080                  # Linux/Mac
```

Change the conflicting port in `docker-compose.yml`:
```yaml
ports:
  - "8181:8080"   # host:container
```

---

## Service URLs — Quick Reference

| Service | URL | Credentials |
|---------|-----|-------------|
| API Gateway | http://localhost:8080 | Bearer JWT |
| Grafana | http://localhost:3000 | admin / admin |
| Prometheus | http://localhost:9090 | none |
| PostgreSQL | localhost:5432 | gateway / gateway_pass |
| Redis | localhost:6379 | none |
| Kafka | localhost:9092 | none |
