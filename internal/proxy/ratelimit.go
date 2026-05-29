package proxy

import (
	"sync"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"golang.org/x/time/rate"
)

// clientEntry wraps a rate limiter with a timestamp for TTL-based eviction.
type clientEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// RateLimiter enforces global and client-specific request limits.
// Client-specific limiters are lazily created and evicted after 15 minutes
// of inactivity to prevent unbounded memory growth from spoofed IPs.
type RateLimiter struct {
	cfg config.RateLimitConfig

	global *rate.Limiter

	mu      sync.RWMutex
	clients map[string]*clientEntry
}

// NewRateLimiter initializes the rate limiter components.
func NewRateLimiter(cfg config.RateLimitConfig) *RateLimiter {
	rl := &RateLimiter{
		cfg:     cfg,
		clients: make(map[string]*clientEntry),
	}

	if cfg.Enabled {
		if cfg.GlobalRPM > 0 {
			limit := rate.Limit(float64(cfg.GlobalRPM) / 60.0)
			rl.global = rate.NewLimiter(limit, cfg.GlobalRPM/2) // Burst = 50%
		} else {
			rl.global = rate.NewLimiter(rate.Inf, 0)
		}

		// Background eviction: drop clients unseen for 15 minutes
		go rl.evictionWorker()
	}

	return rl
}

func (rl *RateLimiter) evictionWorker() {
	ticker := time.NewTicker(10 * time.Minute)
	for range ticker.C {
		rl.mu.Lock()
		cutoff := time.Now().Add(-15 * time.Minute)
		for id, entry := range rl.clients {
			if entry.lastSeen.Before(cutoff) {
				delete(rl.clients, id)
			}
		}
		rl.mu.Unlock()
	}
}

func (rl *RateLimiter) getClientLimiter(clientID string) *rate.Limiter {
	now := time.Now()

	rl.mu.RLock()
	entry, exists := rl.clients[clientID]
	rl.mu.RUnlock()

	if exists {
		// Update lastSeen under write lock
		rl.mu.Lock()
		entry.lastSeen = now
		rl.mu.Unlock()
		return entry.limiter
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Double-check pattern
	if entry, exists := rl.clients[clientID]; exists {
		entry.lastSeen = now
		return entry.limiter
	}

	var limiter *rate.Limiter
	if rl.cfg.ClientRPM > 0 {
		limit := rate.Limit(float64(rl.cfg.ClientRPM) / 60.0)
		limiter = rate.NewLimiter(limit, rl.cfg.ClientRPM/2)
	} else {
		limiter = rate.NewLimiter(rate.Inf, 0)
	}

	rl.clients[clientID] = &clientEntry{
		limiter:  limiter,
		lastSeen: now,
	}
	return limiter
}

// Allow checks if the request is permitted by both global and client rate limits.
func (rl *RateLimiter) Allow(clientID string) bool {
	if !rl.cfg.Enabled {
		return true
	}

	// 1. Check global limit
	if rl.global != nil && !rl.global.Allow() {
		return false
	}

	// 2. Check client-specific limit (if applicable)
	if rl.cfg.ClientRPM > 0 && clientID != "" {
		clientLimit := rl.getClientLimiter(clientID)
		if !clientLimit.Allow() {
			return false
		}
	}

	return true
}
