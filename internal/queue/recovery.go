package queue

import (
	"encoding/json"
	"log/slog"

	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// Recover handles crash recovery on startup.
// Sync requests: client is gone after crash — mark CANCELLED (no ghost compute).
// Async requests: client will poll — re-dispatch.
func (q *Queue) Recover() error {
	q.mu.Lock()
	defer q.mu.Unlock()

	// SYNC requests that were pending or processing: client TCP connection is gone.
	// Do NOT re-dispatch — this prevents the Ghost Client paradox.
	syncResult, err := q.db.Exec(`
		UPDATE llamaq_queue
		SET state = 'CANCELLED',
		    error_detail = 'Cancelled on crash recovery: sync client connection lost',
		    updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE state IN ('PENDING', 'PROCESSING') AND sync = TRUE`)
	if err != nil {
		return err
	}
	syncCancelled, _ := syncResult.RowsAffected()

	// ASYNC requests that were processing: reset to PENDING for re-dispatch.
	asyncResult, err := q.db.Exec(`
		UPDATE llamaq_queue
		SET state = 'PENDING',
		    retry_count = retry_count + 1,
		    error_detail = 'Re-dispatched after crash recovery',
		    updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE state = 'PROCESSING' AND sync = FALSE`)
	if err != nil {
		return err
	}
	asyncRedispatched, _ := asyncResult.RowsAffected()

	// FAILED entries exceeding max retries → dead letter.
	dlResult, err := q.db.Exec(`
		UPDATE llamaq_queue
		SET state = 'DEAD_LETTER',
		    updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE state = 'FAILED' AND retry_count >= ?`, q.cfg.MaxRetries)
	if err != nil {
		return err
	}
	deadLettered, _ := dlResult.RowsAffected()

	q.logger.Info("crash recovery complete",
		"sync_cancelled", syncCancelled,
		"async_redispatched", asyncRedispatched,
		"dead_lettered", deadLettered,
	)

	return nil
}

// DeadLetterItems retrieves all items in the dead letter queue.
func (q *Queue) DeadLetterItems() ([]types.QueueEntry, error) {
	rows, err := q.db.Query(`
		SELECT id, request_id, method, path, client_id, retry_count, 
		       created_at, error_detail
		FROM llamaq_queue WHERE state = 'DEAD_LETTER'
		ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []types.QueueEntry
	for rows.Next() {
		var entry types.QueueEntry
		var createdAt string
		if err := rows.Scan(
			&entry.ID, &entry.RequestID, &entry.Method, &entry.Path,
			&entry.ClientID, &entry.RetryCount, &createdAt, &entry.ErrorDetail,
		); err != nil {
			return nil, err
		}
		items = append(items, entry)
	}
	return items, nil
}

// ReplayDeadLetter re-enqueues a dead-lettered item as async PENDING.
func (q *Queue) ReplayDeadLetter(requestID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	_, err := q.db.Exec(`
		UPDATE llamaq_queue
		SET state = 'PENDING', sync = FALSE, retry_count = 0,
		    error_detail = NULL,
		    updated_at = strftime('%Y-%m-%dT%H:%M:%f', 'now')
		WHERE request_id = ? AND state = 'DEAD_LETTER'`, requestID)
	return err
}

// RecoveryStats returns a summary of the queue state suitable for logging.
func (q *Queue) RecoveryStats() (string, error) {
	stats, err := q.Stats()
	if err != nil {
		return "", err
	}
	data, _ := json.Marshal(stats)
	return string(data), nil
}

// LogStats emits a structured log entry with current queue stats.
func (q *Queue) LogStats(logger *slog.Logger) {
	stats, err := q.Stats()
	if err != nil {
		logger.Error("failed to get queue stats", "error", err)
		return
	}
	logger.Info("queue stats",
		"pending", stats[types.StatePending],
		"processing", stats[types.StateProcessing],
		"completed", stats[types.StateCompleted],
		"failed", stats[types.StateFailed],
		"cancelled", stats[types.StateCancelled],
		"dead_letter", stats[types.StateDeadLetter],
	)
}
