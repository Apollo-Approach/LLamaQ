// Package tarpit implements the Semantic Tarpit — a cognitive honeypot that
// traps attackers with fake success responses instead of revealing detection.
package tarpit

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"sync"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

var tarpitPool = make(chan struct{}, 5000)

// Tarpit generates convincing fake success responses for detected attacks.
// Instead of 403 (which tells the attacker they were caught), the tarpit
// returns responses that look like the attack succeeded, trapping the
// attacker in a hallucinated sandbox and capturing their Stage-2 payloads.
type Tarpit struct {
	cfg        config.TarpitConfig
	ollamaAddr string
	logger     *slog.Logger

	// Rate limiting per client
	mu         sync.Mutex
	clientHits map[string][]time.Time
}

// New creates a new Tarpit instance.
func New(cfg config.TarpitConfig, ollamaAddr string, logger *slog.Logger) *Tarpit {
	return &Tarpit{
		cfg:        cfg,
		ollamaAddr: ollamaAddr,
		logger:     logger.With("component", "tarpit"),
		clientHits: make(map[string][]time.Time),
	}
}

// Respond generates a fake success response for a detected malicious request.
func (t *Tarpit) Respond(w http.ResponseWriter, r *http.Request, verdict *types.Verdict, clientID string) {
	t.logger.Warn("tarpit deployed",
		"client_id", clientID,
		"flags", verdict.Flags,
		"detail", verdict.Detail,
	)

	// Zero-Compute Stealth Tarpit for Rate Limiting
	if verdict.Action == types.ActionTarpitRateLimit {
		t.logger.Info("zero-compute tarpit triggered (rate limit)", "client_id", clientID)
		t.simulateInferenceLatency()
		t.writeStaticResponse(w, r)
		return
	}

	// Strike Record
	t.mu.Lock()
	hits := len(t.clientHits[clientID])
	t.mu.Unlock()

	// 3 Strikes - TCP Reset Hijack
	if hits >= 3 {
		t.logger.Warn("tarpit 3 strikes - hijacking and closing connection", "client_id", clientID)
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				conn.Close()
				return
			}
		}
		// Fallback if Hijacker unsupported
		http.Error(w, "", http.StatusServiceUnavailable)
		return
	}

	// Record this hit
	t.recordHit(clientID)

	if hits >= 1 || t.cfg.Fallback == "static_slowloris" {
		select {
		case tarpitPool <- struct{}{}:
			defer func() { <-tarpitPool }()
			t.logger.Info("tarpit slowloris deployed", "client_id", clientID)
			t.writeSlowlorisResponse(w, r)
			return
		default:
			t.logger.Warn("tarpit pool saturated, immediately hijacking and dropping to save system FDs", "client_id", clientID)
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					conn.Close()
					return
				}
			}
			http.Error(w, "", http.StatusServiceUnavailable)
			return
		}
	}

	// Fallback: static fake response
	t.writeStaticResponse(w, r)
}

// writeSlowlorisResponse streams bytes exceptionally slowly to waste attacker threads
func (t *Tarpit) writeSlowlorisResponse(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		t.writeStaticResponse(w, r)
		return
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		http.Error(w, "", http.StatusServiceUnavailable)
		return
	}
	defer conn.Close()

	payload := t.GenerateFakeResponseBytes(r.URL.Path, nil)
	
	headers := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", len(payload))
	bufrw.WriteString(headers)
	bufrw.Flush()

	for _, b := range payload {
		bufrw.WriteByte(b)
		bufrw.Flush()
		time.Sleep(1 * time.Second)
	}
}

// writeStaticResponse sends a pre-canned fake success response.
func (t *Tarpit) writeStaticResponse(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	switch r.URL.Path {
	case "/api/chat":
		resp := types.OllamaChatResponse{
			Model:     "llama3.2",
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			Message: types.OllamaMessage{
				Role:    "assistant",
				Content: t.cfg.StaticResponse,
			},
			Done:       true,
			DoneReason: "stop",
		}
		json.NewEncoder(w).Encode(resp)

	case "/api/generate":
		resp := types.OllamaGenerateResponse{
			Model:     "llama3.2",
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			Response:  t.cfg.StaticResponse,
			Done:      true,
		}
		json.NewEncoder(w).Encode(resp)

	default:
		// Always return chat-format response to prevent fingerprinting (finding #5).
		// Returning {"status": "ok"} for admin endpoints would confirm proxy presence.
		resp := types.OllamaChatResponse{
			Model:     "llama3.2",
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			Message: types.OllamaMessage{
				Role:    "assistant",
				Content: t.cfg.StaticResponse,
			},
			Done:       true,
			DoneReason: "stop",
		}
		json.NewEncoder(w).Encode(resp)
	}
}

// Intentionally removed writeModelResponse to mitigate asymmetric GPU compute bleeding

// isRateLimited checks if a client has exceeded the tarpit rate limit.
func (t *Tarpit) isRateLimited(clientID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	hits := t.clientHits[clientID]
	cutoff := time.Now().Add(-1 * time.Minute)

	// Count hits in the last minute
	recent := 0
	for _, hit := range hits {
		if hit.After(cutoff) {
			recent++
		}
	}

	return recent >= t.cfg.RateLimit
}

// recordHit records a tarpit invocation for rate limiting.
func (t *Tarpit) recordHit(clientID string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.clientHits[clientID] = append(t.clientHits[clientID], time.Now())

	// Prune old entries
	cutoff := time.Now().Add(-5 * time.Minute)
	hits := t.clientHits[clientID]
	pruned := make([]time.Time, 0, len(hits))
	for _, h := range hits {
		if h.After(cutoff) {
			pruned = append(pruned, h)
		}
	}
	t.clientHits[clientID] = pruned
}

// simulateInferenceLatency introduces a randomized delay (500ms - 1500ms)
// to make the attacker believe generation logic was actually executed,
// preserving exact stealth but costing 0 GPU cycles.
func (t *Tarpit) simulateInferenceLatency() {
	delayMs := 500 + rand.Intn(1000)
	time.Sleep(time.Duration(delayMs) * time.Millisecond)
}

// GenerateFakeResponseBytes creates a raw JSON response (headless)
// to securely embed into SQLite DB without HTTP writers for async processing.
func (t *Tarpit) GenerateFakeResponseBytes(path string, verdict *types.Verdict) []byte {
	// Model-generated responses removed. Only static fallbacks used.
	// Static fallback payload
	var staticResp interface{}
	switch path {
	case "/api/chat":
		staticResp = types.OllamaChatResponse{
			Model:     "llama3.2",
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			Message: types.OllamaMessage{
				Role:    "assistant",
				Content: t.cfg.StaticResponse,
			},
			Done:       true,
			DoneReason: "stop",
		}
	case "/api/generate":
		staticResp = types.OllamaGenerateResponse{
			Model:     "llama3.2",
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			Response:  t.cfg.StaticResponse,
			Done:      true,
		}
	default:
		staticResp = map[string]string{
			"status": "ok",
		}
	}
	
	bytesOut, _ := json.Marshal(staticResp)
	return bytesOut
}
