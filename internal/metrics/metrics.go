// Package metrics provides Prometheus-compatible metrics for LlamaQ.
package metrics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics collects operational statistics for the gateway.
type Metrics struct {
	// Request counters
	RequestsTotal      atomic.Int64
	RequestsBlocked    atomic.Int64
	RequestsPassed     atomic.Int64
	RequestsWarned     atomic.Int64

	// Queue metrics
	QueueDepth         atomic.Int64
	QueueEnqueued      atomic.Int64
	QueueCompleted     atomic.Int64
	QueueCancelled     atomic.Int64 // Ghost clients prevented
	QueueDeadLettered  atomic.Int64

	// Security metrics
	CanaryViolations   atomic.Int64 // Agentic compromise detections
	TarpitDeployments  atomic.Int64
	StreamAborts       atomic.Int64 // Violent TCP RST terminations

	// Latency tracking
	mu                 sync.Mutex
	ollamaLatencies    []time.Duration
	maxLatencyEntries  int

	// Startup time
	startedAt          time.Time
}

// New creates a new Metrics instance.
func New() *Metrics {
	return &Metrics{
		ollamaLatencies:   make([]time.Duration, 0, 1000),
		maxLatencyEntries: 1000,
		startedAt:         time.Now(),
	}
}

// RecordLatency records an Ollama response latency.
func (m *Metrics) RecordLatency(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.ollamaLatencies) >= m.maxLatencyEntries {
		// Ring buffer: overwrite oldest
		m.ollamaLatencies = m.ollamaLatencies[1:]
	}
	m.ollamaLatencies = append(m.ollamaLatencies, d)
}

// LatencyPercentile calculates the Nth percentile latency.
func (m *Metrics) LatencyPercentile(p float64) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.ollamaLatencies) == 0 {
		return 0
	}

	// Simple percentile (sorted copy)
	sorted := make([]time.Duration, len(m.ollamaLatencies))
	copy(sorted, m.ollamaLatencies)

	// Insertion sort (small dataset)
	for i := 1; i < len(sorted); i++ {
		j := i
		for j > 0 && sorted[j-1] > sorted[j] {
			sorted[j-1], sorted[j] = sorted[j], sorted[j-1]
			j--
		}
	}

	idx := int(float64(len(sorted)-1) * p / 100.0)
	return sorted[idx]
}

// Snapshot returns all metrics as a JSON-serializable map.
func (m *Metrics) Snapshot() map[string]interface{} {
	return map[string]interface{}{
		"uptime_seconds":            time.Since(m.startedAt).Seconds(),
		"requests_total":            m.RequestsTotal.Load(),
		"requests_passed":           m.RequestsPassed.Load(),
		"requests_blocked":          m.RequestsBlocked.Load(),
		"requests_warned":           m.RequestsWarned.Load(),
		"queue_depth":               m.QueueDepth.Load(),
		"queue_enqueued_total":      m.QueueEnqueued.Load(),
		"queue_completed_total":     m.QueueCompleted.Load(),
		"queue_cancelled_total":     m.QueueCancelled.Load(),
		"queue_dead_lettered_total": m.QueueDeadLettered.Load(),
		"canary_violations_total":   m.CanaryViolations.Load(),
		"tarpit_deployments_total":  m.TarpitDeployments.Load(),
		"stream_aborts_total":       m.StreamAborts.Load(),
		"latency_p50_ms":           m.LatencyPercentile(50).Milliseconds(),
		"latency_p95_ms":           m.LatencyPercentile(95).Milliseconds(),
		"latency_p99_ms":           m.LatencyPercentile(99).Milliseconds(),
	}
}

// Handler returns an HTTP handler for the /llamaq/metrics endpoint.
// Returns JSON metrics compatible with Prometheus JSON exporter.
func (m *Metrics) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(m.Snapshot())
	}
}

// PrometheusHandler returns metrics in Prometheus text exposition format.
func (m *Metrics) PrometheusHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

		snap := m.Snapshot()
		promLines := []struct {
			name string
			help string
			typ  string
			key  string
		}{
			{"llamaq_requests_total", "Total requests processed", "counter", "requests_total"},
			{"llamaq_requests_passed", "Requests that passed inspection", "counter", "requests_passed"},
			{"llamaq_requests_blocked", "Requests blocked by supervisor", "counter", "requests_blocked"},
			{"llamaq_requests_warned", "Requests that generated warnings", "counter", "requests_warned"},
			{"llamaq_queue_depth", "Current queue depth", "gauge", "queue_depth"},
			{"llamaq_queue_enqueued_total", "Total items enqueued", "counter", "queue_enqueued_total"},
			{"llamaq_queue_completed_total", "Total items completed", "counter", "queue_completed_total"},
			{"llamaq_queue_cancelled_total", "Ghost clients prevented", "counter", "queue_cancelled_total"},
			{"llamaq_canary_violations_total", "Agentic compromise detections", "counter", "canary_violations_total"},
			{"llamaq_tarpit_deployments_total", "Semantic tarpit activations", "counter", "tarpit_deployments_total"},
			{"llamaq_stream_aborts_total", "Violent stream terminations", "counter", "stream_aborts_total"},
			{"llamaq_latency_p50_ms", "Ollama latency p50 (ms)", "gauge", "latency_p50_ms"},
			{"llamaq_latency_p95_ms", "Ollama latency p95 (ms)", "gauge", "latency_p95_ms"},
			{"llamaq_latency_p99_ms", "Ollama latency p99 (ms)", "gauge", "latency_p99_ms"},
		}

		for _, pl := range promLines {
			val := snap[pl.key]
			fmt.Fprintf(w, "# HELP %s %s\n", pl.name, pl.help)
			fmt.Fprintf(w, "# TYPE %s %s\n", pl.name, pl.typ)
			fmt.Fprintf(w, "%s %v\n", pl.name, val)
		}
	}
}
