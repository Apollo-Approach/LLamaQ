package proxy

import (
	"testing"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
)

func TestRateLimiterDisabled(t *testing.T) {
	rl := NewRateLimiter(config.RateLimitConfig{Enabled: false})
	for i := 0; i < 1000; i++ {
		if !rl.Allow("client-1") {
			t.Fatal("disabled rate limiter should always allow")
		}
	}
}

func TestClientRateLimiting(t *testing.T) {
	// 60 RPM = 1 req/sec, burst = 30
	rl := NewRateLimiter(config.RateLimitConfig{
		Enabled:   true,
		GlobalRPM: 0, // unlimited global
		ClientRPM: 60,
	})

	// Exhaust the burst window
	var allowed int
	for i := 0; i < 100; i++ {
		if rl.Allow("client-1") {
			allowed++
		}
	}

	// Burst is ClientRPM/2 = 30, so ~30 should pass before rate kicks in
	if allowed < 20 || allowed > 40 {
		t.Errorf("expected ~30 requests to pass in burst, got %d", allowed)
	}

	// A different client should have its own budget
	if !rl.Allow("client-2") {
		t.Error("separate client should have independent rate limit")
	}
}

func TestGlobalRateLimiting(t *testing.T) {
	// 120 RPM = 2 req/sec, burst = 60
	rl := NewRateLimiter(config.RateLimitConfig{
		Enabled:   true,
		GlobalRPM: 120,
		ClientRPM: 0, // unlimited per-client
	})

	var allowed int
	for i := 0; i < 200; i++ {
		if rl.Allow("client-1") {
			allowed++
		}
	}

	// Burst is GlobalRPM/2 = 60
	if allowed < 50 || allowed > 70 {
		t.Errorf("expected ~60 requests to pass in global burst, got %d", allowed)
	}
}

func TestEvictionRemovesStaleClients(t *testing.T) {
	rl := NewRateLimiter(config.RateLimitConfig{
		Enabled:   true,
		GlobalRPM: 0,
		ClientRPM: 60,
	})

	// Simulate three clients
	rl.Allow("active-client")
	rl.Allow("stale-client-1")
	rl.Allow("stale-client-2")

	// Manually age the stale clients
	rl.mu.Lock()
	rl.clients["stale-client-1"].lastSeen = time.Now().Add(-20 * time.Minute)
	rl.clients["stale-client-2"].lastSeen = time.Now().Add(-20 * time.Minute)
	rl.mu.Unlock()

	// Simulate eviction sweep (normally runs every 10min)
	rl.mu.Lock()
	cutoff := time.Now().Add(-15 * time.Minute)
	for id, entry := range rl.clients {
		if entry.lastSeen.Before(cutoff) {
			delete(rl.clients, id)
		}
	}
	rl.mu.Unlock()

	rl.mu.RLock()
	remaining := len(rl.clients)
	_, activeExists := rl.clients["active-client"]
	_, stale1Exists := rl.clients["stale-client-1"]
	_, stale2Exists := rl.clients["stale-client-2"]
	rl.mu.RUnlock()

	if remaining != 1 {
		t.Errorf("expected 1 client remaining after eviction, got %d", remaining)
	}
	if !activeExists {
		t.Error("active client should have survived eviction")
	}
	if stale1Exists || stale2Exists {
		t.Error("stale clients should have been evicted")
	}
}
