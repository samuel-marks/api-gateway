package kafka

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	kafkago "github.com/segmentio/kafka-go"
	"go.uber.org/zap"

	"github.com/samuel-marks/api-gateway/internal/config"
	"github.com/samuel-marks/api-gateway/pkg/models"
)

// Producer wraps kafka-go with typed publish methods and batching.
//
// Design decisions:
//   - Async writes via an internal channel + goroutine to avoid blocking the hot
//     request path. The caller receives an error only if the channel is full
//     (back-pressure signal — shed load or increase buffer).
//   - kafka-go's Writer handles batching internally (BatchSize / BatchTimeout).
//   - RequiredAcks=RequireOne balances durability and latency; set to RequireAll
//     for strict exactly-once guarantees at the cost of throughput.
type Producer struct {
	requestsWriter *kafkago.Writer
	threatsWriter  *kafkago.Writer
	logger         *zap.Logger

	// Buffered channel decouples HTTP path from Kafka I/O.
	requestCh chan kafkago.Message
	stopCh    chan struct{}
}

// NewProducer creates a Kafka producer connected to the configured brokers.
func NewProducer(cfg config.KafkaConfig, logger *zap.Logger) (*Producer, error) {
	makeWriter := func(topic string) *kafkago.Writer {
		return &kafkago.Writer{
			Addr:         kafkago.TCP(cfg.Brokers...),
			Topic:        topic,
			Balancer:     &kafkago.Hash{}, // partition by key (tenant_id)
			BatchSize:    cfg.BatchSize,
			BatchTimeout: cfg.BatchTimeout,
			WriteTimeout: cfg.WriteTimeout,
			RequiredAcks: kafkago.RequireOne,
			Async:        false, // Writer-level sync; we do our own async above.
			Compression:  kafkago.Snappy,
		}
	}

	p := &Producer{
		requestsWriter: makeWriter(cfg.RequestsTopic),
		threatsWriter:  makeWriter(cfg.ThreatsTopic),
		logger:         logger,
		requestCh:      make(chan kafkago.Message, 8192),
		stopCh:         make(chan struct{}),
	}

	go p.writeLoop()
	return p, nil
}

// PublishRequest enqueues a KafkaRequestEvent on the requests topic.
// The call is non-blocking; returns an error if the internal buffer is full.
func (p *Producer) PublishRequest(event models.KafkaRequestEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal request event: %w", err)
	}

	msg := kafkago.Message{
		Key:   []byte(event.TenantID), // route to same partition for ordering
		Value: data,
		Time:  event.Timestamp,
	}

	select {
	case p.requestCh <- msg:
		return nil
	default:
		return fmt.Errorf("kafka producer buffer full — request event dropped")
	}
}

// PublishThreat synchronously publishes an AnomalyEvent to the threats topic.
// Threat events are infrequent and security-critical, so we use a direct
// synchronous write rather than the async channel.
func (p *Producer) PublishThreat(ctx context.Context, event models.AnomalyEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal threat event: %w", err)
	}

	err = p.threatsWriter.WriteMessages(ctx, kafkago.Message{
		Key:   []byte(event.IP),
		Value: data,
		Time:  event.Timestamp,
	})
	if err != nil {
		return fmt.Errorf("write threat event: %w", err)
	}
	return nil
}

// Close flushes pending messages and closes both writers.
func (p *Producer) Close() error {
	close(p.stopCh)
	// Drain the request channel before closing.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for {
		select {
		case msg := <-p.requestCh:
			_ = p.requestsWriter.WriteMessages(ctx, msg)
		default:
			goto done
		}
	}
done:
	if err := p.requestsWriter.Close(); err != nil {
		return fmt.Errorf("close requests writer: %w", err)
	}
	return p.threatsWriter.Close()
}

// writeLoop batches messages from the channel and sends them to Kafka.
func (p *Producer) writeLoop() {
	batch := make([]kafkago.Message, 0, 256)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := p.requestsWriter.WriteMessages(ctx, batch...); err != nil {
			p.logger.Error("kafka write failed", zap.Error(err), zap.Int("batch_size", len(batch)))
		}
		batch = batch[:0]
	}

	for {
		select {
		case msg := <-p.requestCh:
			batch = append(batch, msg)
			if len(batch) >= 256 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-p.stopCh:
			flush()
			return
		}
	}
}
