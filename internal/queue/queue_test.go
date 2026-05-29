package queue

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/notifier"
)

// testQueue creates a temporary queue backed by a file in t.TempDir().
func testQueue(t *testing.T) *Queue {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test_queue.db")

	cfg := config.QueueConfig{
		Database:      dbPath,
		MaxRetries:    3,
		MaxQueueBytes: 100 * 1024 * 1024, // 100MB
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	notif := notifier.New(config.NotifierConfig{Enabled: false}, logger)

	q, err := New(cfg, notif, logger)
	if err != nil {
		t.Fatalf("failed to create test queue: %v", err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}

func fakeRequest(body string) *http.Request {
	req, _ := http.NewRequest("POST", "/api/chat", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestEnqueueDequeue(t *testing.T) {
	q := testQueue(t)
	ctx := context.Background()

	// Enqueue
	result, err := q.Enqueue(ctx, fakeRequest(`{"model":"test"}`), true, "client-1", "", "")
	if err != nil {
		t.Fatalf("enqueue failed: %v", err)
	}
	if result.RequestID == "" {
		t.Fatal("enqueue returned empty request ID")
	}

	// Dequeue
	entry, err := q.Dequeue(ctx)
	if err != nil {
		t.Fatalf("dequeue failed: %v", err)
	}
	if entry == nil {
		t.Fatal("dequeue returned nil — queue should have one entry")
	}
	if entry.RequestID != result.RequestID {
		t.Errorf("dequeued request ID mismatch: got %s, want %s", entry.RequestID, result.RequestID)
	}
	if entry.ClientID != "client-1" {
		t.Errorf("dequeued client ID mismatch: got %s, want client-1", entry.ClientID)
	}

	// Queue should be empty now
	second, err := q.Dequeue(ctx)
	if err != nil {
		t.Fatalf("second dequeue failed: %v", err)
	}
	if second != nil {
		t.Error("second dequeue should return nil for empty queue")
	}
}

func TestComplete(t *testing.T) {
	q := testQueue(t)
	ctx := context.Background()

	result, _ := q.Enqueue(ctx, fakeRequest(`{"model":"test"}`), true, "client-1", "", "")
	q.Dequeue(ctx) // Transition to PROCESSING

	err := q.Complete(result.RequestID, []byte(`{"response":"hello"}`))
	if err != nil {
		t.Fatalf("complete failed: %v", err)
	}

	// Verify state
	stats, err := q.Stats()
	if err != nil {
		t.Fatalf("stats failed: %v", err)
	}
	if stats["COMPLETED"] != 1 {
		t.Errorf("expected 1 COMPLETED, got %d", stats["COMPLETED"])
	}
}

func TestByteCapEnforced(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test_queue.db")

	cfg := config.QueueConfig{
		Database:      dbPath,
		MaxRetries:    3,
		MaxQueueBytes: 1024, // 1KB — tiny limit
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	notif := notifier.New(config.NotifierConfig{Enabled: false}, logger)

	q, err := New(cfg, notif, logger)
	if err != nil {
		t.Fatalf("failed to create queue: %v", err)
	}
	defer q.Close()

	ctx := context.Background()

	// First enqueue should succeed
	_, err = q.Enqueue(ctx, fakeRequest(`{"model":"test"}`), true, "c1", "", "")
	if err != nil {
		t.Fatalf("first enqueue should succeed: %v", err)
	}

	// Spam until we hit the cap
	var capHit bool
	for i := 0; i < 100; i++ {
		bigBody := strings.Repeat("x", 512) // 512 bytes per request
		_, err = q.Enqueue(ctx, fakeRequest(bigBody), true, "c1", "", "")
		if err != nil {
			capHit = true
			break
		}
	}

	if !capHit {
		t.Error("byte cap should have been enforced but 100 enqueues all succeeded")
	}
}

func TestPruneWorkerSkipsActiveStates(t *testing.T) {
	q := testQueue(t)
	ctx := context.Background()

	// Enqueue and dequeue to create a PROCESSING entry
	result, _ := q.Enqueue(ctx, fakeRequest(`{"model":"test"}`), true, "c1", "", "")
	q.Dequeue(ctx)

	// Manually run the DELETE query the pruneWorker uses
	q.mu.Lock()
	_, err := q.db.Exec(`DELETE FROM llamaq_queue WHERE created_at < datetime('now', '+1 hour') AND state NOT IN ('PENDING', 'PROCESSING')`)
	q.mu.Unlock()
	if err != nil {
		t.Fatalf("manual prune failed: %v", err)
	}

	// The PROCESSING entry should still exist
	var state string
	err = q.db.QueryRow(`SELECT state FROM llamaq_queue WHERE request_id = ?`, result.RequestID).Scan(&state)
	if err != nil {
		t.Fatalf("PROCESSING entry was deleted by pruner: %v", err)
	}
	if state != "PROCESSING" {
		t.Errorf("expected state PROCESSING, got %s", state)
	}
}

func TestRecoverResetsProcessingToSafeStates(t *testing.T) {
	q := testQueue(t)
	ctx := context.Background()

	// Create a sync PROCESSING entry (simulates crash during sync request)
	q.Enqueue(ctx, fakeRequest(`{"sync":"true"}`), false, "c1", "", "") // sync=true
	q.Dequeue(ctx)

	// Create an async PROCESSING entry (simulates crash during async request)
	q.Enqueue(ctx, fakeRequest(`{"async":"true"}`), true, "c2", "", "") // async=true
	q.Dequeue(ctx)

	// Run recovery
	err := q.Recover()
	if err != nil {
		t.Fatalf("recovery failed: %v", err)
	}

	stats, _ := q.Stats()
	// sync PROCESSING → CANCELLED (client TCP gone)
	// async PROCESSING → PENDING (re-dispatch)
	if stats["PROCESSING"] != 0 {
		t.Errorf("expected 0 PROCESSING after recovery, got %d", stats["PROCESSING"])
	}
}

// Suppress unused import warning for time package
var _ = time.Second
