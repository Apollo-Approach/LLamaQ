// Package queue implements a persistent FIFO queue backed by SQLite in WAL mode.
// It survives power loss and process crashes through PRAGMA synchronous = FULL.
package queue

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/notifier"
	"github.com/Apollo-Approach/LLamaQ/internal/types"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

// Queue is a crash-safe persistent message queue.
type Queue struct {
	db     *sql.DB
	mu       sync.Mutex // Serializes writes (SQLite single-writer)
	logger   *slog.Logger
	cfg      config.QueueConfig
	notifier *notifier.Notifier

	currentBytes atomic.Int64

	// Notification channels for waiting sync clients
	waiters   map[string]chan *types.QueueEntry
	waitersMu sync.RWMutex
}

// New creates and initializes a new persistent queue.
func New(cfg config.QueueConfig, notif *notifier.Notifier, logger *slog.Logger) (*Queue, error) {
	db, err := sql.Open("sqlite", cfg.Database)
	if err != nil {
		return nil, fmt.Errorf("opening queue database: %w", err)
	}

	// Single writer connection to avoid SQLITE_BUSY
	db.SetMaxOpenConns(1)

	// Set SQLite PRAGMAs for crash safety
	pragmas := []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = FULL",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA wal_autocheckpoint = 1000",
		"PRAGMA page_size = 4096",
		"PRAGMA max_page_count = 65536", // 268MB hard limit
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("setting %s: %w", p, err)
		}
	}

	if err := initSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initializing queue schema: %w", err)
	}

	q := &Queue{
		db:       db,
		logger:   logger.With("component", "queue"),
		cfg:      cfg,
		notifier: notif,
		waiters:  make(map[string]chan *types.QueueEntry),
	}

	go q.pruneWorker()

	return q, nil
}

func (q *Queue) pruneWorker() {
	ticker := time.NewTicker(10 * time.Second)
	for range ticker.C {
		q.mu.Lock()
		_, err := q.db.Exec(`DELETE FROM llamaq_queue WHERE created_at < datetime('now', '-2 minutes') AND state NOT IN ('PENDING', 'PROCESSING')`)
		q.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		q.mu.Unlock()
		if err != nil {
			q.logger.Error("prune worker failed", "error", err)
		} else {
			info, errStat := os.Stat(q.cfg.Database)
			if errStat == nil {
				// Resync with reality to prevent abstract drift
				q.currentBytes.Store(info.Size())
			}
		}
	}
}

func initSchema(db *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS llamaq_queue (
		id              INTEGER PRIMARY KEY AUTOINCREMENT,
		request_id      TEXT UNIQUE NOT NULL,
		state           TEXT NOT NULL DEFAULT 'PENDING',
		sync            BOOLEAN NOT NULL DEFAULT TRUE,
		method          TEXT NOT NULL,
		path            TEXT NOT NULL,
		headers         BLOB NOT NULL,
		body            BLOB NOT NULL,
		response        BLOB,
		client_id       TEXT,
		retry_count     INTEGER DEFAULT 0,
		created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f', 'now')),
		updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%f', 'now')),
		completed_at    TEXT,
		supervisor_verdict TEXT,
		canary_map      TEXT,
		error_detail    TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_queue_state ON llamaq_queue(state);
	CREATE INDEX IF NOT EXISTS idx_queue_request_id ON llamaq_queue(request_id);
	CREATE INDEX IF NOT EXISTS idx_queue_sync ON llamaq_queue(state, sync);
	`
	_, err := db.Exec(schema)
	return err
}

// Enqueue persists a new request to the queue.
// For sync requests, returns a channel the caller blocks on.
func (q *Queue) Enqueue(ctx context.Context, r *http.Request, isAsync bool, clientID string, canaryMap string, verdict string) (*EnqueueResult, error) {
	requestID := uuid.Must(uuid.NewV7()).String()

	// Read and compress body
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("reading request body: %w", err)
	}
	compressedBody, err := gzipCompress(bodyBytes)
	if err != nil {
		return nil, fmt.Errorf("compressing body: %w", err)
	}

	// Compress headers
	headerJSON, err := headerToJSON(r.Header)
	if err != nil {
		return nil, fmt.Errorf("serializing headers: %w", err)
	}
	compressedHeaders, err := gzipCompress(headerJSON)
	if err != nil {
		return nil, fmt.Errorf("compressing headers: %w", err)
	}

	payloadSize := int64(len(compressedBody) + len(compressedHeaders))
	if q.currentBytes.Load() + payloadSize > q.cfg.MaxQueueBytes {
		return nil, fmt.Errorf("queue disk cap exceeded")
	}
	q.currentBytes.Add(payloadSize)

	q.mu.Lock()
	_, err = q.db.ExecContext(ctx, `
		INSERT INTO llamaq_queue (request_id, sync, method, path, headers, body, client_id, canary_map, supervisor_verdict)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		requestID, !isAsync, r.Method, r.URL.Path,
		compressedHeaders, compressedBody, clientID, canaryMap, verdict,
	)
	q.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("inserting queue entry: %w", err)
	}

	result := &EnqueueResult{
		RequestID: requestID,
		IsAsync:   isAsync,
	}

	if !isAsync {
		// Create notification channel for sync callers to block on
		done := make(chan *types.QueueEntry, 1)
		q.waitersMu.Lock()
		q.waiters[requestID] = done
		q.waitersMu.Unlock()
		result.Done = done
	}

	q.logger.Info("request enqueued",
		"request_id", requestID,
		"path", r.URL.Path,
		"sync", !isAsync,
		"client_id", clientID,
	)

	return result, nil
}

// EnqueueResult is returned from Enqueue.
type EnqueueResult struct {
	RequestID string
	IsAsync   bool
	Done      chan *types.QueueEntry // Non-nil for sync requests
}

// Dequeue atomically claims the next PENDING entry for processing.
func (q *Queue) Dequeue(ctx context.Context) (*types.QueueEntry, error) {
	q.mu.Lock()
	defer q.mu.Unlock()

	row := q.db.QueryRowContext(ctx, `
		UPDATE llamaq_queue
		SET state = 'PROCESSING', updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE id = (
			SELECT id FROM llamaq_queue
			WHERE state = 'PENDING'
			ORDER BY id ASC LIMIT 1
		)
		RETURNING id, request_id, state, sync, method, path, headers, body,
		          client_id, retry_count, created_at, updated_at, canary_map, error_detail
	`)

	entry := &types.QueueEntry{}
	var createdAt, updatedAt string
	err := row.Scan(
		&entry.ID, &entry.RequestID, &entry.State, &entry.Sync,
		&entry.Method, &entry.Path, &entry.Headers, &entry.Body,
		&entry.ClientID, &entry.RetryCount, &createdAt, &updatedAt,
		&entry.CanaryMap, &entry.ErrorDetail,
	)
	if err == sql.ErrNoRows {
		return nil, nil // Queue is empty
	}
	if err != nil {
		return nil, fmt.Errorf("dequeuing entry: %w", err)
	}

	entry.CreatedAt, _ = time.Parse("2006-01-02T15:04:05.000", createdAt)
	entry.UpdatedAt, _ = time.Parse("2006-01-02T15:04:05.000", updatedAt)
	entry.State = types.StateProcessing

	return entry, nil
}

// Complete marks an entry as successfully completed and stores the response.
func (q *Queue) Complete(requestID string, response []byte) error {
	compressed, err := gzipCompress(response)
	if err != nil {
		return fmt.Errorf("compressing response: %w", err)
	}

	q.mu.Lock()
	_, err = q.db.Exec(`
		UPDATE llamaq_queue
		SET state = 'COMPLETED', response = ?, 
		    completed_at = strftime('%Y-%m-%dT%H:%M:%f', 'now'),
		    updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE request_id = ?`, compressed, requestID)
	q.mu.Unlock()
	if err != nil {
		return fmt.Errorf("completing entry %s: %w", requestID, err)
	}

	// Notify waiting sync client
	q.notifyWaiter(requestID, response)

	return nil
}

// Cancel marks an entry as cancelled (client disconnected).
func (q *Queue) Cancel(requestID string) error {
	q.mu.Lock()
	_, err := q.db.Exec(`
		UPDATE llamaq_queue
		SET state = 'CANCELLED', updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE request_id = ?`, requestID)
	q.mu.Unlock()
	if err != nil {
		return fmt.Errorf("cancelling entry %s: %w", requestID, err)
	}

	// Clean up waiter
	q.waitersMu.Lock()
	if ch, ok := q.waiters[requestID]; ok {
		close(ch)
		delete(q.waiters, requestID)
	}
	q.waitersMu.Unlock()

	q.logger.Info("request cancelled (client disconnected)", "request_id", requestID)
	return nil
}

// Fail marks an entry as failed and increments retry count.
func (q *Queue) Fail(requestID string, errDetail string) error {
	q.mu.Lock()
	result, err := q.db.Exec(`
		UPDATE llamaq_queue
		SET state = CASE WHEN retry_count + 1 >= ? THEN 'DEAD_LETTER' ELSE 'FAILED' END,
		    retry_count = retry_count + 1,
		    error_detail = ?,
		    updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE request_id = ?`, q.cfg.MaxRetries, errDetail, requestID)
	q.mu.Unlock()
	if err != nil {
		return fmt.Errorf("failing entry %s: %w", requestID, err)
	}

	// Check DLQ depth
	if q.notifier != nil {
		var state string
		if err := q.db.QueryRow(`SELECT state FROM llamaq_queue WHERE request_id = ?`, requestID).Scan(&state); err == nil {
			if state == "DEAD_LETTER" {
				var count int
				if err := q.db.QueryRow(`SELECT COUNT(*) FROM llamaq_queue WHERE state = 'DEAD_LETTER'`).Scan(&count); err == nil {
					if count >= 3 {
						q.notifier.AlertDebounced("critical", "dlq", fmt.Sprintf("💀 <b>LlamaQ Health ALERT</b>\n%d orphaned streams dumped to Dead-Letter Queue.", count), 1*time.Hour)
					}
				}
			}
		}
	}

	_ = result
	return nil
}

// SetState sets the state of a queue entry.
func (q *Queue) SetState(requestID string, state types.QueueState) error {
	q.mu.Lock()
	_, err := q.db.Exec(`
		UPDATE llamaq_queue
		SET state = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE request_id = ?`, string(state), requestID)
	q.mu.Unlock()
	return err
}

// Stats returns queue depth by state.
func (q *Queue) Stats() (map[types.QueueState]int, error) {
	rows, err := q.db.Query(`SELECT state, COUNT(*) FROM llamaq_queue GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := make(map[types.QueueState]int)
	for rows.Next() {
		var state string
		var count int
		if err := rows.Scan(&state, &count); err != nil {
			return nil, err
		}
		stats[types.QueueState(state)] = count
	}
	return stats, nil
}

// GetByRequestID fetches a single entry by request ID.
func (q *Queue) GetByRequestID(requestID string) (*types.QueueEntry, error) {
	row := q.db.QueryRow(`
		SELECT id, request_id, state, sync, method, path, response, client_id,
		       retry_count, canary_map, error_detail
		FROM llamaq_queue WHERE request_id = ?`, requestID)

	entry := &types.QueueEntry{}
	err := row.Scan(
		&entry.ID, &entry.RequestID, &entry.State, &entry.Sync,
		&entry.Method, &entry.Path, &entry.Response, &entry.ClientID,
		&entry.RetryCount, &entry.CanaryMap, &entry.ErrorDetail,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return entry, nil
}

// Close shuts down the queue database.
func (q *Queue) Close() error {
	return q.db.Close()
}

// notifyWaiter sends the completed response to a blocking sync client.
func (q *Queue) notifyWaiter(requestID string, response []byte) {
	q.waitersMu.Lock()
	ch, ok := q.waiters[requestID]
	if ok {
		delete(q.waiters, requestID)
	}
	q.waitersMu.Unlock()

	if ok {
		entry := &types.QueueEntry{
			RequestID: requestID,
			State:     types.StateCompleted,
			Response:  response, // Already gzipped
		}
		select {
		case ch <- entry:
		default:
		}
	}
}

// ─── Compression helpers ───────────────────────────────────────────────

func gzipCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GzipDecompress decompresses gzipped data.
func GzipDecompress(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func headerToJSON(h http.Header) ([]byte, error) {
	m := make(map[string][]string, len(h))
	for k, v := range h {
		m[k] = v
	}
	return json.Marshal(m)
}
