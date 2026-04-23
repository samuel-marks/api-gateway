# Interview Q&A — AI-Augmented API Gateway

Every "why" behind every concept, technology, data structure, and algorithm used in this project. Structured for system-design and engineering interviews.

---

## Table of Contents
1. [System Design — Why Build an API Gateway?](#1-system-design)
2. [Language Choice — Why Go?](#2-language-choice--why-go)
3. [Redis — Why & How?](#3-redis)
4. [Token Bucket Algorithm](#4-token-bucket-algorithm)
5. [Leaky Bucket — Tradeoffs vs Token Bucket](#5-leaky-bucket-tradeoffs)
6. [Distributed Rate Limiting Strategies](#6-distributed-rate-limiting-strategies)
7. [Kafka — Why & Design Decisions](#7-kafka)
8. [Kafka Consumer Group Design](#8-kafka-consumer-group-design)
9. [PostgreSQL — Why & Schema Decisions](#9-postgresql)
10. [JWT Authentication](#10-jwt-authentication)
11. [OAuth2 — Token Introspection](#11-oauth2-token-introspection)
12. [ML-Based Anomaly Detection](#12-ml-based-anomaly-detection)
13. [EWMA (Exponentially Weighted Moving Average)](#13-ewma)
14. [Welford's Online Algorithm](#14-welfords-online-algorithm)
15. [False Positive Handling](#15-false-positive-handling)
16. [Kubernetes — Deployment Decisions](#16-kubernetes)
17. [Prometheus & Grafana](#17-prometheus--grafana)
18. [Reverse Proxy Design](#18-reverse-proxy-design)
19. [Concurrency & Go Goroutines](#19-concurrency--go-goroutines)
20. [Security Considerations](#20-security-considerations)

---

## 1. System Design

**Q: Why build an API gateway at all instead of hitting microservices directly?**

A: An API gateway provides a single entry point that consolidates cross-cutting concerns — authentication, rate limiting, observability, and routing — so individual microservices don't need to implement them. Without it, every service duplicates auth middleware, every team builds its own rate limiter, and you get no unified visibility. The gateway pays for itself in reduced surface area and operational consistency.

**Q: What are the core responsibilities of this gateway?**

A: (1) Routing — match path prefixes to upstream backends. (2) Auth — validate JWT/OAuth2 tokens before forwarding. (3) Rate limiting — enforce per-tenant token bucket limits backed by Redis. (4) Threat detection — score requests using statistical anomaly models and ML-style feature extraction. (5) Observability — emit Prometheus metrics, structured logs, and Kafka events for every request.

**Q: How does the gateway achieve zero-downtime deploys?**

A: Kubernetes rolling updates with `maxUnavailable: 0` ensure at least N-1 pods serve traffic during rollout. The HTTP server uses `server.Shutdown(ctx)` with a grace period to drain in-flight requests before the pod terminates. The PodDisruptionBudget ensures at least 2 replicas survive voluntary disruptions (node drains, upgrades).

**Q: How is state shared across multiple gateway replicas?**

A: All mutable per-request state lives in Redis (token bucket counts, blocklist entries, IP counters). Kafka acts as the event bus so threat events detected by one replica are consumed by all replicas' `threat-responder` consumers, which then update the shared Redis blocklist. PostgreSQL stores the durable audit log and route table. The gateway process itself is stateless — any replica can handle any request.

---

## 2. Language Choice — Why Go?

**Q: Why Go instead of Java, Python, or Rust?**

A: Go's goroutine model handles tens of thousands of concurrent connections with a fraction of the memory overhead of Java threads. Its standard library `net/http` is production-grade. Compilation produces a single static binary (no JVM, no runtime dependencies) that fits in a distroless container. Compared to Python, Go is orders of magnitude faster for I/O-bound HTTP workloads. Compared to Rust, Go's compile times are shorter and the onboarding curve is gentler, making it the pragmatic choice for a team-maintained gateway.

**Q: How does Go's runtime scheduler work?**

A: Go uses an M:N scheduler. M operating system threads are managed by the runtime, and N goroutines are multiplexed onto them. The scheduler uses work-stealing: idle threads steal goroutines from busy threads' run queues. Goroutines are parked (not blocking a thread) during I/O waits, which is why a Go program can sustain millions of concurrent goroutines while only using O(CPU count) OS threads.

**Q: What is the overhead of a goroutine vs an OS thread?**

A: A goroutine starts with a 2–8 KB stack that grows dynamically (vs. ~1 MB default for a Linux thread). Goroutine context switches are user-space (microsecond-range) vs kernel-space thread switches (microsecond to millisecond range under contention). This is why Go can handle 100K+ concurrent HTTP connections on a single machine.

---

## 3. Redis

**Q: Why Redis for rate limiting and blocklist?**

A: Rate limiting requires atomic increment-and-check operations that must be consistent across all gateway replicas. Redis provides sub-millisecond latency, atomic commands (INCR, EXPIRE), and Lua scripting for compound atomic operations. The data is ephemeral (rate limit windows reset, blocklist entries expire via TTL), making Redis's in-memory model ideal — durability is not critical.

**Q: Why use a Lua script for the token bucket instead of MULTI/EXEC?**

A: `MULTI/EXEC` in Redis is optimistic: it watches keys and aborts the transaction if another client modifies them, requiring client-side retry logic. A Lua script executes atomically on the server in a single round trip — no watch/retry overhead. The script can also perform conditional logic (if tokens >= cost) without an extra network round trip for the check.

**Q: What happens if Redis goes down?**

A: The gateway fails open (allows requests) when the rate limiter returns an error. This is a deliberate tradeoff: failing closed (denying all requests) during a Redis outage would take down all tenants, which is worse than the temporary loss of rate limiting. A Redis Sentinel or Cluster setup reduces this risk. For security-critical operations (blocklist check), the gateway logs a warning and allows the request — with metrics alerting on blocklist check failures.

**Q: Why `allkeys-lru` eviction policy?**

A: Rate limit counters and blocklist entries have natural TTLs, so LRU eviction correctly removes the least-recently-used keys when memory fills up. This is preferable to `noeviction` (which would start returning errors) or `volatile-lru` (which only evicts keys with TTLs — fine here, but `allkeys-lru` is safer if any key accidentally lacks a TTL).

---

## 4. Token Bucket Algorithm

**Q: How does the token bucket work?**

A: The bucket holds up to `capacity` tokens. Tokens are added at `rate` tokens/second. Each request consumes `cost` tokens (usually 1). If enough tokens are available, the request is allowed and tokens are deducted. If not, the request is rejected with a 429. Because tokens accumulate when traffic is below the rate, clients can burst up to `capacity` requests instantaneously, then fall back to the steady-state `rate`.

**Q: How is the token bucket implemented atomically in Redis?**

A: The Lua script reads the `{tokens, last_refill}` hash in one atomic operation, computes `new_tokens = floor(elapsed_ms × rate / 1000)`, caps at capacity, deducts cost, writes back, and returns the result. Because Redis executes Lua atomically (no other commands run between lines of the script), there is no race condition.

**Q: Why store `last_refill` as milliseconds rather than seconds?**

A: Second-granularity causes tokens to arrive in large discrete chunks (e.g., 100 tokens at the start of each second for a 100 RPS limit). Millisecond granularity smooths the refill curve, preventing bursty arrivals at the start of each second from overwhelming backends.

**Q: What is the time complexity of the token bucket check?**

A: O(1) — constant-time hash map read + arithmetic in Lua + hash map write. The Redis round trip is the dominant cost (~0.1–1 ms within a datacenter).

**Q: What happens in a Redis Cluster with the token bucket?**

A: Lua scripts can only touch keys that hash to the same slot. We use hash tags `{tenantID}` in the key name, which forces all per-tenant keys to the same hash slot, allowing the Lua script to work correctly even in a cluster.

---

## 5. Leaky Bucket Tradeoffs

**Q: What is the core difference between token bucket and leaky bucket?**

A: Token bucket: requests are served as soon as tokens are available; the bucket fills when traffic is below rate, enabling bursts. Leaky bucket: requests are queued and drained at a fixed rate regardless of arrival pattern; upstream sees a constant request rate. Token bucket is better for APIs with bursty-but-legitimate clients. Leaky bucket is better for protecting fragile backends that can't tolerate sudden load spikes.

**Q: Which algorithm did you choose and why?**

A: Token bucket is the default because most API clients (mobile apps, web frontends) have naturally bursty patterns — a user action triggers multiple API calls simultaneously. Rejecting these bursts degrades UX. The `algorithm` config field allows switching to leaky bucket for tenants with sensitive backend services.

**Q: How is the leaky bucket implemented here?**

A: A Redis sorted set where the score is the request timestamp in milliseconds. On each request: (1) remove all members older than `now - window_ms` (they have "leaked"), (2) count remaining members, (3) if count < capacity, add the new request. This implements a sliding-window rate limiter, which is functionally equivalent to a leaky bucket for HTTP rate limiting purposes.

**Q: What is the memory cost of the sorted-set leaky bucket vs the hash token bucket?**

A: The token bucket stores exactly 2 fields per tenant regardless of request rate (O(1) space). The sorted set stores one entry per request in the window — for a 100 RPS limit over a 60 s window, that's up to 6,000 members per tenant (O(rate × window) space). The token bucket is more memory-efficient for high-throughput tenants.

---

## 6. Distributed Rate Limiting Strategies

**Q: What are the strategies for rate limiting across multiple gateway replicas?**

A: (1) **Centralised Redis** (chosen here): all replicas share a single Redis instance. Accurate, simple, but Redis is a single point of failure and a network hop. (2) **Local + sync**: each replica enforces local limits and periodically syncs usage to a central store. Lower latency, slightly inaccurate (a burst can exceed the global limit by `replicas × local_limit` briefly). (3) **Gossip protocol**: replicas share counters via gossip (e.g., SWIM protocol). Eventually consistent, no single point of failure, complex. (4) **Token bucket with Redis Cluster**: shard the bucket across cluster nodes for horizontal scalability.

**Q: What is the consistency model of the Redis token bucket under network partition?**

A: Under a partition between gateway replicas and Redis, the gateway fails open (allows requests). When Redis recovers, the token count may have drifted — requests made during the partition were not counted. This means the rate limit is best-effort, not strict. For strict limits, use `WAIT` commands or Redis with synchronous replication (performance penalty).

**Q: How would you scale the rate limiter to 10M requests/second?**

A: (1) Redis Cluster with hash tags to shard per-tenant buckets. (2) Use Redis Cluster with read replicas for read-heavy operations. (3) Introduce a local caching layer (per-replica in-memory token bucket) that syncs to Redis every 100ms — trades accuracy for throughput. (4) Use a purpose-built distributed counter system (e.g., Aperture, Apache BookKeeper).

---

## 7. Kafka

**Q: Why Kafka instead of RabbitMQ, Redis Pub/Sub, or HTTP calls?**

A: Kafka provides durable, replayable event logs. Redis Pub/Sub is fire-and-forget — messages are lost if no consumer is listening. RabbitMQ is message-oriented (not log-oriented), making replay and consumer-group semantics harder to implement. Kafka's consumer groups enable exactly the "multiple independent consumers reading the same request stream" pattern needed here (anomaly detection, metrics aggregation, audit logging are independent consumers of the same events).

**Q: Why is the producer channel-buffered and async?**

A: Publishing to Kafka is a network I/O operation. If done synchronously on the request path, it adds ~1–5 ms latency per request (Kafka ack latency). An internal buffered channel decouples the HTTP handler from Kafka I/O — the handler enqueues in nanoseconds, and a background goroutine batches and flushes to Kafka. The cost is that messages can be dropped if the buffer fills (handled by logging and a 429-like back-pressure signal).

**Q: Why are threat events published synchronously while request events are async?**

A: Threat events are security-critical and relatively infrequent (a tiny fraction of total traffic). Losing a threat event silently is worse than adding a few milliseconds of latency. Request events are high-volume and loss-tolerant (the audit log in PostgreSQL is the durable record; Kafka is for real-time analysis).

**Q: What delivery semantics does this system use?**

A: At-least-once. Offsets are committed *after* successful processing. If the consumer crashes before committing, it re-reads and re-processes the message. Downstream writes are idempotent (Redis SET, Postgres `INSERT ... ON CONFLICT DO NOTHING`) to absorb duplicates. Exactly-once would require Kafka transactions + transactional producers, which add complexity and reduce throughput.

---

## 8. Kafka Consumer Group Design

**Q: How does a Kafka consumer group work?**

A: A consumer group is a set of consumers identified by a group ID. Kafka assigns each partition to exactly one consumer in the group. Messages within a partition are delivered in order to that consumer. When a consumer joins or leaves, the group coordinator triggers a **rebalance** to redistribute partitions. This gives you a fan-out-with-ordering guarantee: the same message is not processed twice by the group, and order within a partition is preserved.

**Q: Why partition `gateway.requests` by `tenant_id`?**

A: All requests from the same tenant land on the same partition, guaranteeing that the anomaly detector processes them in order. This is important for sliding-window calculations: out-of-order processing would produce incorrect window counts. Hash-based partitioning distributes tenants evenly across partitions, balancing consumer load.

**Q: Why partition `gateway.threats` by IP?**

A: An anomaly could be detected on one gateway replica but the blocklist update needs to propagate to all replicas via the `threat-responder` consumer. Partitioning by IP ensures that all events for a given IP are processed sequentially by the same consumer, avoiding concurrent blocklist write races for the same IP.

**Q: What is a rebalance and why is it expensive?**

A: A rebalance is the process by which Kafka redistributes partitions among consumers in a group. During a rebalance, all consumers pause consumption (stop-the-world). Frequent rebalances (e.g., from frequent pod restarts) cause processing gaps. Mitigation strategies: static membership (`group.instance.id`), incremental cooperative rebalancing (Kafka 2.4+), and long session timeouts.

**Q: What is a Dead Letter Queue (DLQ) and when is it used?**

A: A DLQ is a separate Kafka topic (`gateway.dlq` here) where messages that cannot be processed after N retries are sent. Instead of blocking the consumer on a bad message indefinitely, the failed message is parked in the DLQ for human inspection. This prevents a single malformed event from halting all downstream processing.

---

## 9. PostgreSQL

**Q: Why PostgreSQL over a time-series database (InfluxDB, TimescaleDB) for request logs?**

A: Request logs need more than time-series queries — tenant joins, IP lookups, anomaly event correlation, and JSONB details querying are all relational operations. PostgreSQL's PARTITION BY RANGE on the timestamp column gives time-series query performance while preserving relational capabilities. TimescaleDB is a good alternative but adds an extension dependency. For very high ingest rates (>100K RPS), TimescaleDB or ClickHouse would be preferable.

**Q: Why use `pgx/v5` instead of `database/sql`?**

A: `pgx` is a PostgreSQL-native driver that supports PG-specific features: COPY protocol for bulk inserts (orders of magnitude faster than batched INSERTs), named prepared statements with automatic re-preparation after failover, connection pool lifecycle hooks, and pgxpool for concurrency-safe pooling. `database/sql` is a generic abstraction that doesn't expose these optimizations.

**Q: Why use `COPY` for `BulkInsertRequestLogs`?**

A: PostgreSQL's COPY protocol streams rows in binary format directly into the table, bypassing per-row parsing, WAL overhead reduction, and index update batching. For high-throughput log ingestion, COPY can be 10–100× faster than `INSERT INTO ... VALUES (...)` batches.

**Q: Why partition `request_logs` by timestamp?**

A: Partitioning by month enables partition pruning — queries for a specific time range only scan the relevant partition, not the entire table. Old partitions can be dropped instantly (`DROP TABLE request_logs_202401`) instead of slow `DELETE` operations. This is critical for a table that could grow to billions of rows.

**Q: Why use `INET` type for IP columns?**

A: `INET` stores IPv4 and IPv6 addresses efficiently (4 or 16 bytes vs. variable-length strings) and supports GiST indexes for subnet containment queries (`ip << '10.0.0.0/8'`). This enables efficient "block all IPs in this subnet" queries.

---

## 10. JWT Authentication

**Q: Why JWT instead of opaque session tokens?**

A: JWTs are self-contained — the gateway validates the signature locally without a round trip to an auth server. At high request volumes (10K+ RPS), an auth server round trip for every request is a bottleneck. JWTs encode the tenant ID and scopes directly, enabling the gateway to make routing and permission decisions without a database lookup. The tradeoff is that JWTs cannot be revoked before expiry (mitigated with short expiry + refresh tokens).

**Q: What signing algorithm is used and why?**

A: HS256 (HMAC-SHA256) — the same secret is used to sign and verify. This is appropriate when the gateway is both the issuer and verifier. For multi-service environments, RS256 (RSA asymmetric) is better: only the auth service holds the private key, but any service can verify with the public key without sharing secrets.

**Q: What is the `sub`, `iss`, `aud`, `exp`, `iat` claim purpose?**

A: `sub` (subject) — who the token represents. `iss` (issuer) — who issued the token (validated to prevent tokens from one service being used at another). `aud` (audience) — intended recipient (validated to prevent token replay across services). `exp` (expiration) — Unix timestamp after which the token is invalid. `iat` (issued-at) — when the token was created (used to detect tokens with impossibly old issuance times).

**Q: How do you handle JWT expiry in long-lived connections (WebSocket, SSE)?**

A: The gateway validates the JWT at connection establishment. For long-lived connections, implement a periodic re-validation check using a goroutine that wakes up before the token expires and closes the connection, forcing the client to reconnect with a fresh token.

---

## 11. OAuth2 Token Introspection

**Q: When would you use OAuth2 introspection instead of JWT?**

A: When tokens need to be revocable in real-time (e.g., user logs out, token is compromised). Opaque tokens are random strings with no embedded claims — the only way to validate them is to ask the auth server. JWTs cannot be revoked without a blocklist (which negates the statelessness advantage).

**Q: How does the introspection cache work and why?**

A: The cache stores `{token → introspection_response}` with TTL = `token.exp - clockSkewBuffer`. On cache hit, no network call is made. This converts introspection from O(request) to O(1) for the token's lifetime. The clock skew buffer (30s) prevents serving stale responses for tokens that are about to expire.

**Q: What is RFC 7662?**

A: RFC 7662 is the OAuth2 Token Introspection standard. It defines a `POST /introspect` endpoint that accepts a token and returns a JSON response with `active: true/false` and standard claims. The caller authenticates to the introspection endpoint using its own client credentials.

---

## 12. ML-Based Anomaly Detection

**Q: What does "ML-based" mean in this context?**

A: The detector uses statistical learning techniques rather than rule engines with hand-tuned thresholds. It maintains a running baseline (EWMA + Welford variance) for each feature, computes Z-scores to measure deviation from baseline, and combines multiple feature signals using a weighted scorer. The model updates continuously from live traffic without a separate training phase — this is online learning.

**Q: What features are extracted and why?**

A: `requests_per_window` — volume signal, detects DDoS. `auth_fail_rate` — fraction of 4xx on auth paths, primary credential-stuffing signal. `body_size_bytes` — payload anomaly, unusually large bodies indicate injection attempts. `path_depth` — directory traversal attempts create deep paths. `growth_ratio` — current vs. previous window count, detects exponential request rate growth. `is_known_bot_ua` / `missing_ua` — user-agent signals for scraper/scanner detection.

**Q: What is an Isolation Forest and how does `IsolationScore` approximate it?**

A: A true Isolation Forest builds an ensemble of random trees; anomalies are isolated in fewer splits (shorter average path length). The `IsolationScore` function approximates this by treating the normalized Z-score of each feature as the "isolation distance" and combining them with weighted averaging. It lacks the tree ensemble's cross-feature correlation modelling but runs in O(1) per request with no training data required.

**Q: Why per-feature Z-scores rather than a global anomaly score directly?**

A: Z-scores are interpretable — you can see which feature drove the score. They are also scale-invariant — a payload size in bytes and a request count per minute are on completely different scales, but Z-scores normalise both to standard deviations from the mean. This avoids one feature dominating simply because it has a larger absolute range.

---

## 13. EWMA

**Q: What is EWMA and why use it for baseline tracking?**

A: EWMA (Exponentially Weighted Moving Average) applies decreasing weights to older observations: `EWMA_t = α × x_t + (1−α) × EWMA_{t−1}`. It tracks a smoothed estimate of the current traffic level without storing historical data (O(1) space). The `alpha` parameter controls reactivity: low alpha = stable baseline (slow to react), high alpha = reactive baseline (adapts quickly to new patterns).

**Q: Why not use a simple moving average?**

A: A simple moving average (SMA) requires storing the last N observations — O(N) memory. At 10K RPS, a 60-second window is 600K samples per IP. EWMA needs only the current value — O(1). EWMA also gives more weight to recent observations, making it more responsive to genuine traffic shifts.

**Q: What is the relationship between alpha and the effective window size?**

A: The effective half-life of EWMA is approximately `−1/ln(1−α)` observations. For `α=0.3`, the effective window is ~2 observations. For `α=0.1`, ~9 observations. For `α=0.01`, ~99 observations. Choose alpha based on how quickly you want the baseline to adapt to legitimate traffic changes.

---

## 14. Welford's Online Algorithm

**Q: Why use Welford's algorithm instead of the standard variance formula?**

A: The standard formula `Var = E[X²] − (E[X])²` requires summing squares, which can cause catastrophic cancellation when the mean is large and the variance is small (the two large numbers nearly cancel, losing precision). Welford's algorithm computes variance incrementally using only the current mean and the sum of squared deviations from the mean (`M2`), which avoids this numerical instability.

**Q: What is the update rule?**

A: For each new value `x`:
```
n++
delta  = x − mean
mean  += delta / n
delta2 = x − mean        // note: using updated mean
M2    += delta × delta2
variance = M2 / (n−1)   // Bessel-corrected sample variance
```

**Q: Why Bessel correction (n−1 vs n)?**

A: Dividing by `n` gives the population variance (unbiased only if you have all data). Dividing by `n−1` gives the sample variance — an unbiased estimate of the population variance when you're computing variance from a sample. Since we're estimating the variance of the true traffic distribution from observed requests, `n−1` is correct.

---

## 15. False Positive Handling

**Q: What is a false positive in anomaly detection?**

A: A false positive is a legitimate request flagged as malicious. In this context: a real user whose IP gets blocked because they temporarily generated traffic patterns that looked like a bot or DDoS.

**Q: What strategies mitigate false positives?**

A: (1) **Tiered actions**: instead of immediately blocking, use log → throttle → block stages. Most false positives are resolved at the log stage. (2) **Score thresholds**: tuned conservatively — the default block threshold (85/100) requires multiple strong signals. (3) **Warm-up period**: the `RunningStats` requires at least 2 data points before Z-scores are non-zero (guarded by `n < 2`). (4) **Admin unblock API**: `POST /admin/v1/blocklist/{ip}/remove` allows operators to immediately unblock false positives. (5) **Short block TTLs**: default 10-minute blocks expire automatically, limiting the impact of false positives. (6) **Feature weighting**: auth_fail_rate has 2.5× weight while path_depth has 0.5× weight — signals with high false-positive rates are downweighted.

**Q: How do you tune the Z-score threshold to balance precision and recall?**

A: Collect a labelled dataset of known-malicious and known-benign requests. For each threshold value, compute precision (fraction of flagged requests that are actually malicious) and recall (fraction of actual threats that are flagged). Plot a precision-recall curve. Choose the threshold that meets your operational SLO — typically minimise false positives at the cost of missing some threats (high precision, lower recall) for customer-facing gateways.

**Q: What is concept drift and how do you handle it?**

A: Concept drift is when the statistical distribution of legitimate traffic changes over time (e.g., a new mobile app version sends larger payloads). The EWMA baseline adapts automatically — with `α=0.3`, the baseline adjusts within ~10 observations of the new traffic pattern. For sudden, permanent shifts, operators can reset the feature stats for affected tenants via the admin API.

---

## 16. Kubernetes

**Q: Why use a StatefulSet for Redis and Kafka but a Deployment for the gateway?**

A: StatefulSets provide stable network identities (pod-0, pod-1) and persistent volume claims that survive pod restarts — critical for stateful services like Redis (AOF/RDB on disk) and Kafka (log segments). Deployments are for stateless workloads where pods are interchangeable and can be killed/recreated freely.

**Q: What is a PodDisruptionBudget and why is it set to minAvailable: 2?**

A: A PDB limits voluntary disruptions (node drains, cluster upgrades). `minAvailable: 2` means Kubernetes will not evict gateway pods if doing so would leave fewer than 2 healthy pods. This prevents a cluster upgrade from temporarily taking down all gateway replicas.

**Q: What is a TopologySpreadConstraint and why use it?**

A: A TopologySpreadConstraint distributes pods across failure domains (nodes, AZs). `maxSkew: 1` on `kubernetes.io/hostname` ensures pods are spread across nodes — a single node failure doesn't take out more than one pod. The AZ spread constraint ensures cross-zone availability.

**Q: How does the HPA custom metric work?**

A: The `prometheus-adapter` translates Prometheus queries into Kubernetes External Metrics API format. The HPA queries `gateway_requests_per_second` (a sum rate of the requests counter from Prometheus) and scales up when average per-pod RPS exceeds 500. This is more accurate than CPU utilisation for a gateway workload, which is I/O-bound rather than CPU-bound.

**Q: Why use a distroless base image?**

A: Distroless images contain only the application and its runtime dependencies — no shell, no package manager, no system libraries beyond what's needed. This reduces the attack surface (no shell means no RCE via shell injection), the image size (~20 MB vs ~200 MB for Ubuntu), and CVE exposure (fewer packages = fewer vulnerabilities).

---

## 17. Prometheus & Grafana

**Q: Why Prometheus over Datadog, CloudWatch, or StatsD?**

A: Prometheus is pull-based — it scrapes metrics from endpoints, which means services don't need to know where metrics are sent (no agent configuration). The query language (PromQL) is purpose-built for time-series — rate(), histogram_quantile(), and label aggregation are first-class. The Prometheus + Grafana stack is open-source and runs entirely in-cluster with no data leaving your infrastructure.

**Q: Why use histograms instead of gauges for latency?**

A: Gauges represent a current value at a single point in time. `histogram_quantile(0.99, rate(duration_bucket[5m]))` computes the p99 latency across any time range from a histogram — this is impossible with a gauge. Histograms also survive high-cardinality label combinations because they aggregate across time, while per-request latency gauges would explode cardinality.

**Q: What is the difference between counter and gauge?**

A: A counter only goes up (and resets to 0 on restart). Use `rate()` to compute per-second rates from counters. A gauge can go up and down — use for current values (active connections, queue depth, token bucket remaining). Using a counter for something that decreases (like a queue depth) is wrong because `rate()` would compute negative rates.

**Q: Why normalise path labels in `normalisePath()`?**

A: Without normalization, every unique ID in a URL (`/users/123`, `/users/456`) creates a distinct label combination in Prometheus. With 1M users, this creates 1M time series — a "cardinality explosion" that crashes Prometheus due to memory exhaustion. Normalizing to `/users/:id` keeps cardinality bounded regardless of traffic patterns.

**Q: What are the four golden signals of observability?**

A: (1) **Latency** — time to serve a request (p50, p99, p999). (2) **Traffic** — request rate (RPS). (3) **Errors** — error rate (5xx%). (4) **Saturation** — how full the system is (CPU %, connection pool %, token bucket utilisation). This gateway exposes all four via Prometheus metrics.

---

## 18. Reverse Proxy Design

**Q: How does the path-prefix matching work and why sort longest-first?**

A: Routes are matched by iterating the sorted list and returning the first prefix match. Longer prefixes are more specific — `/api/v1/users/profile` should match `/api/v1/users/profile` before `/api/v1/users` before `/api`. Sorting longest-first ensures the most specific route wins.

**Q: Why pre-build one `httputil.ReverseProxy` per backend instead of per request?**

A: `httputil.ReverseProxy` is safe for concurrent use. Pre-building and caching one instance per backend URL reuses the underlying `http.Transport` connection pool — HTTP/1.1 keep-alive and HTTP/2 multiplexing only work if the same Transport handles multiple requests. Creating a new proxy per request would defeat keep-alive and cause a TCP connection establishment on every request.

**Q: How are upstream latency metrics recorded?**

A: The proxy's `Director` function injects the start time into the request context (`context.WithValue`). The `ModifyResponse` hook reads the start time from the context and calls `UpstreamDuration.Observe(time.Since(start))`. This measures the time from "request sent to upstream" to "response received from upstream."

**Q: What is the difference between the X-Forwarded-For and X-Real-IP headers?**

A: `X-Forwarded-For` is a comma-separated list of IPs added by each proxy hop: `client, proxy1, proxy2`. `X-Real-IP` is a single IP set by the outermost proxy to the original client IP. When the gateway is behind a load balancer, use `X-Real-IP` for the client IP. `X-Forwarded-For` can be spoofed by clients appending their own IPs at the start.

---

## 19. Concurrency & Go Goroutines

**Q: Why run anomaly detection in a goroutine rather than inline?**

A: Anomaly detection involves Redis reads (IPcounters), Welford stats updates, and potentially PostgreSQL writes. Running these inline on the request path adds 2–10 ms latency. Since anomaly detection is observational (it doesn't block the request, only logs/alerts), running it in a background goroutine keeps p99 latency unaffected by detection overhead.

**Q: What are the risks of background goroutines?**

A: (1) **Goroutine leaks**: if a goroutine blocks indefinitely (waiting on a channel that nobody writes to, or an HTTP call that never returns), it leaks memory. Mitigation: always use `context.WithTimeout` for network operations in goroutines. (2) **Data races**: goroutines reading/writing shared data without synchronisation. Mitigation: sync.RWMutex, channels, or atomic operations. (3) **Goroutine count explosion**: spinning up one goroutine per request at 10K RPS without bounding creates 10K goroutines/second. Mitigation: use a worker pool or bounded channel.

**Q: How is the `growthTrackers` map protected from concurrent access?**

A: Via `sync.RWMutex`. Reads (checking if a tracker exists, calling GrowthRatio) take a read lock (multiple readers allowed simultaneously). Writes (creating a new tracker) take a write lock (exclusive). The `ExponentialGrowthDetector` itself has its own mutex for concurrent Increment/Rotate calls.

---

## 20. Security Considerations

**Q: What OWASP Top 10 risks does the gateway mitigate?**

A: (1) **Broken Authentication** (A07): JWT validation with issuer/audience checks. (2) **Security Misconfiguration** (A05): distroless image, non-root container, read-only root filesystem, dropped capabilities. (3) **Injection** (A03): the proxy forwards requests without evaluating their content; SQL injection is prevented by using parameterised queries in pgx. (4) **Vulnerable Components** (A06): minimal dependency set, distroless base image. (5) **Identification and Authentication Failures** (A07): blocklist prevents repeated auth failures from the same IP.

**Q: How is the JWT secret protected?**

A: The secret is injected via Kubernetes Secret → environment variable, not stored in the ConfigMap or image. The container runs as a non-root user with a read-only root filesystem, so even if a process is compromised, it cannot read the secret from disk.

**Q: Why use `golang.org/x/crypto/bcrypt` for API key hashing?**

A: API keys are long-lived credentials. If the database is breached, bcrypt hashes are computationally expensive to crack (cost factor 12 = 2^12 iterations). SHA-256 without salt is trivially reversible for predictable inputs. PBKDF2 is similar to bcrypt in security but bcrypt is more widely supported in the Go ecosystem.

**Q: What is a timing attack and how does the gateway prevent it?**

A: A timing attack exploits the fact that string comparison (`==`) returns early on the first mismatched byte — an attacker can measure response times to determine how many characters of their guess are correct. The API key lookup uses `hmac.Equal` (or bcrypt comparison) which runs in constant time regardless of where the strings diverge.

**Q: Why strip the `X-API-Key` header before forwarding to upstream?**

A: Upstream services should not receive credentials intended for the gateway. If an upstream service is compromised or logs all headers, exposing the API key gives attackers access to the gateway. The proxy's Director function removes it before forwarding.
