// Package audit provides structured security event logging.
package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/notifier"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// Event represents a security audit event.
type Event struct {
	Timestamp   string          `json:"ts"`
	Event       string          `json:"event"`
	RequestID   string          `json:"request_id"`
	ClientID    string          `json:"client_id"`
	Endpoint    string          `json:"endpoint"`
	Action      string          `json:"action_taken"`
	Verdicts    []types.Verdict `json:"verdicts,omitempty"`
	PromptHash  string          `json:"prompt_hash,omitempty"`
	ToolCall    string          `json:"tool_call,omitempty"`
	Detail      string          `json:"detail,omitempty"`
}

// Logger writes structured audit events to a dedicated log file.
type Logger struct {
	file       *os.File
	mu         sync.Mutex
	logger     *slog.Logger
	logPrompts bool
	notifier   *notifier.Notifier
}

// NewLogger creates a new audit logger.
func NewLogger(cfg config.LoggingConfig, notif *notifier.Notifier) (*Logger, error) {
	f, err := os.OpenFile(cfg.AuditLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("opening audit log %s: %w", cfg.AuditLog, err)
	}

	return &Logger{
		file:       f,
		logger:     slog.Default().With("component", "audit"),
		logPrompts: cfg.AuditPrompts,
		notifier:   notif,
	}, nil
}

// LogInspection records the result of a supervisor inspection.
func (l *Logger) LogInspection(requestID, clientID, endpoint string, result *types.InspectionResult, promptContent string) {
	eventType := "REQUEST_INSPECTED"
	if !result.Passed {
		eventType = "REQUEST_BLOCKED"
	}

	event := Event{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		Event:      eventType,
		RequestID:  requestID,
		ClientID:   clientID,
		Endpoint:   endpoint,
		Action:     result.FinalAction.String(),
		Verdicts:   result.Verdicts,
		PromptHash: hashContent(promptContent),
	}

	l.write(event)
}

// LogCanaryViolation records a detected agentic compromise.
func (l *Logger) LogCanaryViolation(requestID, clientID, toolCall, expected string) {
	event := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Event:     "AGENTIC_COMPROMISE_DETECTED",
		RequestID: requestID,
		ClientID:  clientID,
		Action:    "TARPIT_DEPLOYED",
		ToolCall:  toolCall,
		Detail:    fmt.Sprintf("Tool call '%s' missing canary. This is an agentic trap.", toolCall),
	}

	l.write(event)

	// Also log to structured logger for visibility
	l.logger.Error("AGENTIC COMPROMISE DETECTED",
		"request_id", requestID,
		"tool_call", toolCall,
		"expected", expected,
	)

	if l.notifier != nil {
		l.notifier.Alert("critical", fmt.Sprintf("🚨 <b>CRITICAL: Agentic Compromise Detected.</b>\nConnection terminated.\nModel attempted to output missing Canary Key.\nTool call: '%s'", toolCall))
	}
}

// LogTarpitDeployed records a tarpit activation.
func (l *Logger) LogTarpitDeployed(requestID, clientID string, verdict *types.Verdict) {
	event := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Event:     "TARPIT_DEPLOYED",
		RequestID: requestID,
		ClientID:  clientID,
		Action:    "TARPIT",
		Detail:    verdict.Detail,
		Verdicts:  []types.Verdict{*verdict},
	}

	l.write(event)

	if l.notifier != nil {
		l.notifier.AlertDebounced("warn", "tarpit", fmt.Sprintf("⚠️ <b>Warning: Tarpit Dropped.</b>\nDetail: %s", verdict.Detail), 15*time.Minute)
	}
}

// LogStreamAbort records a violent stream termination.
func (l *Logger) LogStreamAbort(requestID, clientID string, verdict *types.Verdict) {
	event := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Event:     "STREAM_ABORTED",
		RequestID: requestID,
		ClientID:  clientID,
		Action:    "TCP_RST",
		Detail:    verdict.Detail,
		Verdicts:  []types.Verdict{*verdict},
	}

	l.write(event)
}

// LogClientDisconnect records a sync client disconnection (ghost prevention).
func (l *Logger) LogClientDisconnect(requestID, clientID string) {
	event := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Event:     "CLIENT_DISCONNECTED",
		RequestID: requestID,
		ClientID:  clientID,
		Action:    "CANCELLED",
		Detail:    "Sync client disconnected before response — request cancelled to prevent ghost compute",
	}

	l.write(event)
}

func (l *Logger) write(event Event) {
	data, err := json.Marshal(event)
	if err != nil {
		l.logger.Error("failed to marshal audit event", "error", err)
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.file.Write(data)
	l.file.Write([]byte("\n"))
}

// Close flushes and closes the audit log.
func (l *Logger) Close() error {
	return l.file.Close()
}

func hashContent(content string) string {
	if content == "" {
		return ""
	}
	h := sha256.Sum256([]byte(content))
	return fmt.Sprintf("sha256:%x", h[:8]) // Truncated for log readability
}
