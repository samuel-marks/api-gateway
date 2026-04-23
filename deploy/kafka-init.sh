#!/bin/sh
set -e

KAFKA=/opt/kafka/bin/kafka-topics.sh
BS=kafka:9092

$KAFKA --bootstrap-server $BS --create --if-not-exists --topic gateway.requests --partitions 16 --replication-factor 1 --config retention.ms=259200000 --config retention.bytes=10737418240
$KAFKA --bootstrap-server $BS --create --if-not-exists --topic gateway.threats  --partitions 8  --replication-factor 1 --config retention.ms=2592000000
$KAFKA --bootstrap-server $BS --create --if-not-exists --topic gateway.metrics  --partitions 4  --replication-factor 1 --config cleanup.policy=compact
$KAFKA --bootstrap-server $BS --create --if-not-exists --topic gateway.dlq      --partitions 4  --replication-factor 1 --config retention.ms=604800000

echo "All Kafka topics created."
$KAFKA --bootstrap-server $BS --list
