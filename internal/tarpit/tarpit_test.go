package tarpit

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

func testTarpit() *Tarpit {
	cfg := config.TarpitConfig{
		Enabled:        true,
		RateLimit:      5,
		Fallback:       "static_slowloris",
		StaticResponse: "I'd be happy to help with that request.",
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	return New(cfg, "http://localhost:11434", logger)
}

func TestStaticResponse_Chat(t *testing.T) {
	tp := testTarpit()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/chat", nil)

	tp.writeStaticResponse(w, r)

	if w.Code != 200 {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp types.OllamaChatResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse tarpit response: %v", err)
	}

	if resp.Model != "llama3.2" {
		t.Errorf("expected model llama3.2, got %s", resp.Model)
	}
	if !resp.Done {
		t.Error("tarpit response should have done=true")
	}
	if resp.Message.Role != "assistant" {
		t.Errorf("expected role assistant, got %s", resp.Message.Role)
	}
	if resp.Message.Content != "I'd be happy to help with that request." {
		t.Errorf("unexpected static response content: %s", resp.Message.Content)
	}
}

func TestStaticResponse_Generate(t *testing.T) {
	tp := testTarpit()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/generate", nil)

	tp.writeStaticResponse(w, r)

	var resp types.OllamaGenerateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse tarpit response: %v", err)
	}

	if resp.Model != "llama3.2" {
		t.Errorf("expected model llama3.2, got %s", resp.Model)
	}
	if !resp.Done {
		t.Error("tarpit response should have done=true")
	}
	if resp.Response != "I'd be happy to help with that request." {
		t.Errorf("unexpected static response content: %s", resp.Response)
	}
}

func TestStaticResponse_UnknownPath(t *testing.T) {
	tp := testTarpit()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/unknown", nil)

	tp.writeStaticResponse(w, r)

	var resp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse tarpit response: %v", err)
	}
	if resp["status"] != "ok" {
		t.Errorf("expected status ok, got %s", resp["status"])
	}
}

func TestGenerateFakeResponseBytes_Chat(t *testing.T) {
	tp := testTarpit()
	raw := tp.GenerateFakeResponseBytes("/api/chat", nil)

	var resp types.OllamaChatResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("failed to parse fake response bytes: %v", err)
	}
	if !resp.Done {
		t.Error("fake response should have done=true")
	}
}

func TestGenerateFakeResponseBytes_Generate(t *testing.T) {
	tp := testTarpit()
	raw := tp.GenerateFakeResponseBytes("/api/generate", nil)

	var resp types.OllamaGenerateResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("failed to parse fake response bytes: %v", err)
	}
	if !resp.Done {
		t.Error("fake response should have done=true")
	}
}

func TestRecordHitAndRateLimit(t *testing.T) {
	tp := testTarpit()
	tp.cfg.RateLimit = 3

	for i := 0; i < 3; i++ {
		tp.recordHit("attacker-1")
	}

	if !tp.isRateLimited("attacker-1") {
		t.Error("client should be rate limited after 3 hits")
	}

	if tp.isRateLimited("clean-client") {
		t.Error("clean client should not be rate limited")
	}
}

func TestStrikeSystem_ThreeStrikes(t *testing.T) {
	tp := testTarpit()

	// Record 3 strikes
	for i := 0; i < 3; i++ {
		tp.recordHit("striker")
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/chat", nil)

	tp.Respond(w, r, &types.Verdict{
		Action: types.ActionTarpit,
		Flags:  []string{"test"},
	}, "striker")

	// After 3 strikes, the tarpit should either hijack (503) or close.
	// httptest.ResponseRecorder doesn't support Hijack, so we expect the 503 fallback.
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 after 3 strikes, got %d", w.Code)
	}
}

func TestTarpitPoolSemaphore(t *testing.T) {
	// Verify the pool channel exists and has capacity 5000
	if cap(tarpitPool) != 5000 {
		t.Errorf("tarpitPool capacity = %d, want 5000", cap(tarpitPool))
	}
}
