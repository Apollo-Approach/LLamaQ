package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
)

type alertMessage struct {
	Level string
	Text  string
}

type debounceState struct {
	lastSent        time.Time
	suppressedCount int
	level           string
	interval        time.Duration
}

// Notifier handles asynchronous Telegram alerts.
type Notifier struct {
	cfg       config.NotifierConfig
	logger    *slog.Logger
	alerts    chan alertMessage
	client    *http.Client

	// Debouncing maps
	mu       sync.Mutex
	debounce map[string]*debounceState
}

func New(cfg config.NotifierConfig, logger *slog.Logger) *Notifier {
	return &Notifier{
		cfg:      cfg,
		logger:   logger.With("component", "notifier"),
		alerts:   make(chan alertMessage, 100),
		client:   &http.Client{Timeout: 10 * time.Second},
		debounce: make(map[string]*debounceState),
	}
}

// shouldLog returns true if the given level meets or exceeds the configured severity.
func (n *Notifier) shouldLog(level string) bool {
	levels := map[string]int{
		"info":     1,
		"warn":     2,
		"critical": 3,
	}

	configLvl := n.cfg.Level
	if configLvl == "" {
		configLvl = "warn"
	}

	reqLvl, ok := levels[level]
	if !ok {
		reqLvl = 1 // default to info if unknown
	}

	cfgLvl, ok := levels[configLvl]
	if !ok {
		cfgLvl = 2 // default to warn if unknown
	}

	return reqLvl >= cfgLvl
}

func (n *Notifier) Alert(level string, msg string) {
	if !n.cfg.Enabled || !n.shouldLog(level) {
		return
	}
	select {
	case n.alerts <- alertMessage{Level: level, Text: msg}:
	default:
		n.logger.Warn("notifier channel full, dropping alert", "level", level, "msg", msg)
	}
}

func (n *Notifier) AlertDebounced(level string, id string, msg string, interval time.Duration) {
	if !n.cfg.Enabled || !n.shouldLog(level) {
		return
	}

	n.mu.Lock()
	state, exists := n.debounce[id]
	if !exists {
		state = &debounceState{
			interval: interval,
		}
		n.debounce[id] = state
	}

	if time.Since(state.lastSent) >= interval {
		state.lastSent = time.Now()
		state.suppressedCount = 0 // Reset since we are sending now
		state.level = level
		state.interval = interval
		n.mu.Unlock()
		n.Alert(level, msg)
	} else {
		state.suppressedCount++
		state.level = level // Ensure we track the level for the summary
		n.mu.Unlock()
	}
}

// Start begins processing the alert queue asynchronously.
func (n *Notifier) Start(ctx context.Context) {
	if !n.cfg.Enabled {
		return
	}

	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", n.cfg.BotToken)

	// Sweeper for batched summaries
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			n.logger.Info("shutting down Telegram notifier")
			return
		case <-ticker.C:
			n.mu.Lock()
			for id, state := range n.debounce {
				if state.suppressedCount > 0 && time.Since(state.lastSent) >= state.interval {
					// Send summary
					summaryMsg := fmt.Sprintf("⚠️ <b>Alert Summary</b>\nSuppressed %d similar alerts for [%s] over the last %s.", state.suppressedCount, id, state.interval.Round(time.Minute).String())
					state.lastSent = time.Now()
					state.suppressedCount = 0
					n.Alert(state.level, summaryMsg)
				}
			}
			n.mu.Unlock()
		case msg := <-n.alerts:
			disableNotif := (msg.Level == "info" || msg.Level == "warn")
			
			payload := map[string]interface{}{
				"chat_id":              n.cfg.ChatID,
				"text":                 msg.Text,
				"parse_mode":           "HTML",
				"disable_notification": disableNotif,
			}

			body, _ := json.Marshal(payload)
			resp, err := n.client.Post(url, "application/json", bytes.NewReader(body))
			if err != nil {
				n.logger.Error("failed to dispatch Telegram alert", "error", err)
			} else {
				resp.Body.Close()
				if resp.StatusCode != 200 {
					n.logger.Error("telegram API rejected alert", "status", resp.Status)
				}
			}
		}
	}
}
