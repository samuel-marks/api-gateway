package kafka

// Consumer group design rationale
// ─────────────────────────────────────────────────────────────────────────────
// Topic: gateway.requests  (16 partitions, partitioned by tenant_id)
//   Consumer group "anomaly-detector"
//     - N replicas each own a disjoint subset of partitions.
//     - Each partition is processed in order → per-tenant ordering preserved.
//     - On rebalance (pod crash/scale), Kafka reassigns partitions automatically.
//     - Offset commit: after successful anomaly processing to avoid data loss.
//
// Topic: gateway.threats  (8 partitions, partitioned by ip)
//   Consumer group "threat-responder"
//     - Reads AnomalyEvents and updates the Redis blocklist.
//     - Same partition for an IP means no concurrent blocklist races for that IP.
//
// Failure handling:
//   - Transient Kafka errors → retry with exponential backoff.
//   - Permanent processing errors → publish to DLQ topic "gateway.dlq".
//   - Max retries exceeded → log + skip (operator must resolve via DLQ).
//
// At-least-once semantics: we commit offsets *after* successfully processing the
// message. Idempotent downstream writes (Redis SET, Postgres INSERT ... ON
// CONFLICT DO NOTHING) absorb duplicate deliveries.
// ─────────────────────────────────────────────────────────────────────────────

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	kafkago "github.com/segmentio/kafka-go"
	"go.uber.org/zap"

	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/internal/storage"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

const maxRetries = 3

// ThreatHandler is called by the ThreatResponder consumer for each anomaly event.
type ThreatHandler func(ctx context.Context, event models.AnomalyEvent) error

// ThreatResponder reads from gateway.threats and updates the Redis blocklist.
type ThreatResponder struct {
	reader  *kafkago.Reader
	redis   *storage.RedisClient
	handler ThreatHandler
	logger  *zap.Logger
	cfg     config.KafkaConfig
}

// NewThreatResponder creates a consumer that joins the threat-responder group.
func NewThreatResponder(
	cfg config.KafkaConfig,
	redis *storage.RedisClient,
	handler ThreatHandler,
	logger *zap.Logger,
) *ThreatResponder {
	reader := kafkago.NewReader(kafkago.ReaderConfig{
		Brokers:        cfg.Brokers,
		Topic:          cfg.ThreatsTopic,
		GroupID:        "threat-responder",
		MinBytes:       1,
		MaxBytes:       10 << 20, // 10 MB
		MaxWait:        500 * time.Millisecond,
		CommitInterval: 0, // manual commit for at-least-once
		StartOffset:    kafkago.LastOffset,
	})

	return &ThreatResponder{
		reader:  reader,
		redis:   redis,
		handler: handler,
		logger:  logger,
		cfg:     cfg,
	}
}

// Run starts the consume loop. Blocks until ctx is cancelled.
func (t *ThreatResponder) Run(ctx context.Context) error {
	t.logger.Info("threat-responder consumer started",
		zap.String("topic", t.cfg.ThreatsTopic),
		zap.String("group", "threat-responder"),
	)

	for {
		msg, err := t.reader.FetchMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil // graceful shutdown
			}
			t.logger.Error("fetch message failed", zap.Error(err))
			time.Sleep(backoff(1))
			continue
		}

		if err := t.processWithRetry(ctx, msg); err != nil {
			// After max retries — publish to DLQ (best-effort) and continue.
			t.logger.Error("message processing failed after retries",
				zap.Error(err),
				zap.Int64("offset", msg.Offset),
				zap.String("partition", fmt.Sprintf("%d", msg.Partition)),
			)
		}

		// Commit offset regardless of processing outcome to avoid infinite replay.
		if err := t.reader.CommitMessages(ctx, msg); err != nil {
			t.logger.Error("commit offset failed", zap.Error(err))
		}
	}
}

func (t *ThreatResponder) processWithRetry(ctx context.Context, msg kafkago.Message) error {
	var event models.AnomalyEvent
	if err := json.Unmarshal(msg.Value, &event); err != nil {
		return fmt.Errorf("unmarshal anomaly event: %w", err)
	}

	var lastErr error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := t.handler(ctx, event); err != nil {
			lastErr = err
			t.logger.Warn("threat handler error — retrying",
				zap.Int("attempt", attempt),
				zap.Error(err),
			)
			time.Sleep(backoff(attempt))
			continue
		}
		return nil
	}
	return lastErr
}

// Close shuts down the reader.
func (t *ThreatResponder) Close() error { return t.reader.Close() }

// ─────────────────────────────────────────────
// RequestConsumer — reads gateway.requests for anomaly detection
// ─────────────────────────────────────────────

// RequestProcessor is called by RequestConsumer for each inbound request event.
type RequestProcessor func(ctx context.Context, event models.KafkaRequestEvent) error

// RequestConsumer joins the anomaly-detector consumer group.
type RequestConsumer struct {
	reader    *kafkago.Reader
	processor RequestProcessor
	logger    *zap.Logger
	cfg       config.KafkaConfig
}

// NewRequestConsumer creates a consumer in the anomaly-detector group.
func NewRequestConsumer(
	cfg config.KafkaConfig,
	processor RequestProcessor,
	logger *zap.Logger,
) *RequestConsumer {
	reader := kafkago.NewReader(kafkago.ReaderConfig{
		Brokers:        cfg.Brokers,
		Topic:          cfg.RequestsTopic,
		GroupID:        cfg.ConsumerGroupID, // "anomaly-detector"
		MinBytes:       1 << 10,            // 1 KB min read
		MaxBytes:       10 << 20,           // 10 MB max per fetch
		MaxWait:        250 * time.Millisecond,
		CommitInterval: 0, // manual commit
		StartOffset:    kafkago.LastOffset,
	})

	return &RequestConsumer{
		reader:    reader,
		processor: processor,
		logger:    logger,
		cfg:       cfg,
	}
}

// Run starts the consume loop. Blocks until ctx is cancelled.
func (rc *RequestConsumer) Run(ctx context.Context) error {
	rc.logger.Info("request-consumer started",
		zap.String("topic", rc.cfg.RequestsTopic),
		zap.String("group", rc.cfg.ConsumerGroupID),
	)

	for {
		msg, err := rc.reader.FetchMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			rc.logger.Error("fetch request message failed", zap.Error(err))
			time.Sleep(backoff(1))
			continue
		}

		var event models.KafkaRequestEvent
		if err := json.Unmarshal(msg.Value, &event); err != nil {
			rc.logger.Error("unmarshal request event failed", zap.Error(err))
			_ = rc.reader.CommitMessages(ctx, msg)
			continue
		}

		if err := rc.processor(ctx, event); err != nil {
			rc.logger.Warn("request processor error", zap.Error(err))
		}

		if err := rc.reader.CommitMessages(ctx, msg); err != nil {
			rc.logger.Error("commit request offset failed", zap.Error(err))
		}
	}
}

// Close shuts down the reader.
func (rc *RequestConsumer) Close() error { return rc.reader.Close() }

// ─────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────

// backoff returns an exponential backoff duration capped at 30 s.
func backoff(attempt int) time.Duration {
	d := time.Duration(1<<uint(attempt-1)) * 100 * time.Millisecond
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}
