# ─────────────────────────────────────────────
# Stage 1: Build
# ─────────────────────────────────────────────
FROM golang:1.22-alpine AS builder

# Install git (needed for go mod download with private repos) and CA certs.
RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /build

# Cache dependencies separately from source to leverage Docker layer cache.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Build a statically linked binary — no libc dependency in the final image.
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath \
    -ldflags="-s -w -X main.version=$(git describe --tags --always --dirty)" \
    -o /bin/gateway ./cmd/gateway

# ─────────────────────────────────────────────
# Stage 2: Runtime (distroless for minimal attack surface)
# ─────────────────────────────────────────────
FROM gcr.io/distroless/static-debian12:nonroot

# Copy the binary and config.
COPY --from=builder /bin/gateway /gateway
COPY --from=builder /build/configs /configs
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

# Non-root user (distroless nonroot image runs as uid 65532 by default).
USER nonroot:nonroot

EXPOSE 8080

ENTRYPOINT ["/gateway"]
CMD ["--config", "/configs/config.yaml"]
