// LlamaQ — Hardened Ollama Gateway
//
// A secure, persistent reverse proxy for Ollama that provides:
// - Front door blocking until response leaves the exit door
// - Multi-layer security supervisor with agentic trap detection
// - Ephemeral cryptographic tool canaries (zero false positives)
// - Semantic tarpitting (cognitive honeypot for attackers)
// - Power-loss persistence via SQLite WAL
// - Transparent drop-in on port 11434
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/audit"
	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/metrics"
	"github.com/Apollo-Approach/LLamaQ/internal/notifier"
	"github.com/Apollo-Approach/LLamaQ/internal/proxy"
	"github.com/Apollo-Approach/LLamaQ/internal/queue"
	"github.com/Apollo-Approach/LLamaQ/internal/supervisor"
	"github.com/Apollo-Approach/LLamaQ/internal/tarpit"
	llamaqtls "github.com/Apollo-Approach/LLamaQ/internal/tls"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

var (
	version   = "0.1.0"
	buildTime = "dev"
)

func main() {
	// Handle CLI subcommands first
	if handleCLI(os.Args) {
		return
	}

	configPath := flag.String("config", "", "Path to llamaq.yaml")
	flag.Parse()

	// ── Setup logging ──────────────────────────────────────────────
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	logger.Info("LlamaQ starting",
		"version", version,
		"build_time", buildTime,
	)

	// ── Ensure data directory ──────────────────────────────────────
	dataDir, err := config.EnsureDataDir()
	if err != nil {
		logger.Error("failed to create data directory", "error", err)
		os.Exit(1)
	}

	// ── Load configuration ─────────────────────────────────────────
	cfgPath := *configPath
	if cfgPath == "" {
		cfgPath = filepath.Join(dataDir, "llamaq.yaml")
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		logger.Error("failed to load config", "error", err, "path", cfgPath)
		os.Exit(1)
	}

	// ── Initialize metrics ─────────────────────────────────────────
	m := metrics.New()

	// ── Initialize audit logger ────────────────────────────────────
	notif := notifier.New(cfg.Notifier, logger)

	auditLog, err := audit.NewLogger(cfg.Logging, notif)
	if err != nil {
		logger.Error("failed to initialize audit log", "error", err)
		os.Exit(1)
	}
	defer auditLog.Close()

	// ── Initialize persistent queue ────────────────────────────────
	q, err := queue.New(cfg.Queue, notif, logger)
	if err != nil {
		logger.Error("failed to initialize queue", "error", err)
		os.Exit(1)
	}
	defer q.Close()

	if err := q.Recover(); err != nil {
		logger.Error("crash recovery failed", "error", err)
		os.Exit(1)
	}
	q.LogStats(logger)

	// ── Initialize rule engine ─────────────────────────────────────
	// Rules file path is absolute or relative to data dir
	rulesPath := cfg.Supervisor.RulesFile
	if !filepath.IsAbs(rulesPath) {
		rulesPath = filepath.Join(dataDir, rulesPath)
	}
	ruleEngine, err := supervisor.NewRuleEngine(rulesPath)
	if err != nil {
		logger.Error("failed to initialize rule engine", "error", err)
		os.Exit(1)
	}

	// ── Initialize supervisor ──────────────────────────────────────
	sup, err := supervisor.New(cfg.Supervisor, cfg.Canary, ruleEngine, logger)
	if err != nil {
		logger.Error("failed to initialize supervisor", "error", err)
		os.Exit(1)
	}

	// ── Initialize tarpit ──────────────────────────────────────────
	tp := tarpit.New(cfg.Tarpit, cfg.Ollama.Address, logger)

	// ── Initialize proxy ───────────────────────────────────────────
	p := proxy.New(*cfg, sup, q, tp, auditLog, logger, m, notif)

	// ── Build HTTP mux ─────────────────────────────────────────────
	mux := http.NewServeMux()
	mux.Handle("/llamaq/metrics", m.Handler())
	mux.Handle("/llamaq/metrics/prometheus", m.PrometheusHandler())
	mux.Handle("/", p) // Everything else goes through the proxy

	// ── Start Background Async Worker ──────────────────────────────
	workerCtx, workerCancel := context.WithCancel(context.Background())
	var workerWg sync.WaitGroup
	p.StartWorker(workerCtx, &workerWg)
	go notif.Start(workerCtx)

	// ── Start HTTP server ──────────────────────────────────────────
	server := &http.Server{
		Addr:         cfg.Server.Listen,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 10 * time.Minute,
		IdleTimeout:  120 * time.Second,
	}

	// ── Configure TLS if enabled ───────────────────────────────────
	rotator, err := llamaqtls.ConfigureServer(server, cfg.Server.TLS, dataDir, logger, notif)
	if err != nil {
		logger.Error("TLS configuration failed", "error", err)
		os.Exit(1)
	}
	if rotator != nil {
		logger.Info("starting dynamic TLS certificate rotator")
		go rotator.Start(workerCtx)
	}

	// ── Graceful shutdown & Hot Reload ─────────────────────────────
	done := make(chan os.Signal, 1)
	reload := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt, syscall.SIGTERM)
	signal.Notify(reload, syscall.SIGHUP)

	// Hot reload listener
	go func() {
		for {
			<-reload
			logger.Info("SIGHUP received, initiating hot reload")

			// 1. Reload dynamic rules
			if err := ruleEngine.Reload(); err != nil {
				logger.Error("dynamic rule reload failed (self-healing triggered)", "error", err)
				auditLog.LogInspection("SYSTEM", "localhost", "reload_rules", &types.InspectionResult{
					Passed:      false,
					FinalAction: types.ActionWarn,
					Verdicts: []types.Verdict{{
						Action:    types.ActionWarn,
						Inspector: "system",
						Flags:     []string{"rule_reload_failed"},
						Detail:    err.Error(),
					}},
				}, "")
			} else {
				logger.Info("dynamic supervisor rules successfully reloaded")
			}
		}
	}()

	go func() {
		logger.Info("LlamaQ gateway listening",
			"address", cfg.Server.Listen,
			"ollama_backend", cfg.Ollama.Address,
			"tls_mode", cfg.Server.TLS.Mode,
		)

		fmt.Printf("\n🦙 LlamaQ v%s — Hardened Ollama Gateway\n", version)
		fmt.Printf("   ├─ Listening:  %s (transparent drop-in)\n", cfg.Server.Listen)
		fmt.Printf("   ├─ Backend:    %s (hidden Ollama)\n", cfg.Ollama.Address)
		fmt.Printf("   ├─ TLS:        %s\n", cfg.Server.TLS.Mode)
		fmt.Printf("   ├─ Supervisor: %s\n", enabledStr(cfg.Supervisor.Enabled))
		fmt.Printf("   ├─ Canaries:   %s\n", enabledStr(cfg.Canary.Enabled))
		fmt.Printf("   ├─ Tarpit:     %s\n", enabledStr(cfg.Tarpit.Enabled))
		fmt.Printf("   ├─ Queue DB:   %s\n", cfg.Queue.Database)
		fmt.Printf("   ├─ Audit Log:  %s\n", cfg.Logging.AuditLog)
		fmt.Printf("   └─ Metrics:    /llamaq/metrics\n\n")

		var listenErr error
		if server.TLSConfig != nil {
			listenErr = server.ListenAndServeTLS("", "")
		} else {
			listenErr = server.ListenAndServe()
		}
		if listenErr != nil && listenErr != http.ErrServerClosed {
			logger.Error("server error", "error", listenErr)
			os.Exit(1)
		}
	}()

	<-done
	logger.Info("shutting down gracefully...")

	// 1. Shutdown incoming proxy connections
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		logger.Error("server shutdown error", "error", err)
	}

	// 2. Safely terminate the async pipeline
	logger.Info("waiting for async queue worker to drain currently processing queries...")
	workerCancel()
	workerWg.Wait() // Prevents SQLite corruption and handles active AI streams

	logger.Info("LlamaQ stopped")
}

func enabledStr(enabled bool) string {
	if enabled {
		return "✅ enabled"
	}
	return "❌ disabled"
}
