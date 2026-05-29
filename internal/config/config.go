// Package config defines all configuration types for LlamaQ
// and handles loading from llamaq.yaml.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server     ServerConfig     `yaml:"server"`
	Ollama     OllamaConfig     `yaml:"ollama"`
	RateLimit  RateLimitConfig  `yaml:"rate_limit"`
	Queue      QueueConfig      `yaml:"queue"`
	Supervisor SupervisorConfig `yaml:"supervisor"`
	Canary     CanaryConfig     `yaml:"canary"`
	Tarpit     TarpitConfig     `yaml:"tarpit"`
	Streaming  StreamingConfig  `yaml:"streaming"`
	Logging    LoggingConfig    `yaml:"logging"`
	Notifier   NotifierConfig   `yaml:"notifier"`
}

// ServerConfig defines the listener configuration.
type ServerConfig struct {
	Listen string    `yaml:"listen"`
	TLS    TLSConfig `yaml:"tls"`
}

// TLSConfig defines TLS/mTLS settings.
type TLSConfig struct {
	Mode       string `yaml:"mode"` // "optional" | "strict" | "off"
	Cert       string `yaml:"cert"`
	Key        string `yaml:"key"`
	CA         string `yaml:"ca"`
	MinVersion string `yaml:"min_version"`
}

// OllamaConfig defines how to reach the backend Ollama instance.
type OllamaConfig struct {
	Address string `yaml:"address"`
}

// RateLimitConfig defines proxy-wide rate limiting.
type RateLimitConfig struct {
	Enabled   bool `yaml:"enabled"`
	GlobalRPM int  `yaml:"global_rpm"`
	ClientRPM int  `yaml:"client_rpm"`
}

// QueueConfig defines the persistent queue settings.
type QueueConfig struct {
	Database      string        `yaml:"database"`
	MaxRetries    int           `yaml:"max_retries"`
	MaxQueueBytes int64         `yaml:"max_queue_bytes"`
	DeadLetterTTL time.Duration `yaml:"dead_letter_ttl"`
	ArchiveTTL    time.Duration `yaml:"archive_ttl"`
}

// SupervisorConfig defines security inspection settings.
type SupervisorConfig struct {
	Enabled        bool                  `yaml:"enabled"`
	RulesFile      string                `yaml:"rules_file"`
	BlockThreshold int                   `yaml:"block_threshold"`
	WarnThreshold  int                   `yaml:"warn_threshold"`
	LogAllVerdicts bool                  `yaml:"log_all_verdicts"`
	Classifier     ClassifierConfig      `yaml:"classifier"`
	Limits         SupervisorLimitsConfig `yaml:"limits"`
}

// SupervisorLimitsConfig defines boundaries for hyperparameter clamping.
type SupervisorLimitsConfig struct {
	MaxNumCtx      int     `yaml:"max_num_ctx"`
	MaxTemperature float64 `yaml:"max_temperature"`
}

// ClassifierConfig defines the optional embedded ML classifier.
type ClassifierConfig struct {
	Enabled bool   `yaml:"enabled"`
	Model   string `yaml:"model"`
}

// CanaryConfig defines tool canary settings.
type CanaryConfig struct {
	Enabled    bool   `yaml:"enabled"`
	SecretFile string `yaml:"secret_file"` // Path to HMAC secret
}

// TarpitConfig defines semantic tarpitting settings.
type TarpitConfig struct {
	Enabled        bool   `yaml:"enabled"`
	RateLimit      int    `yaml:"rate_limit"` // Max tarpit responses per client per minute
	Fallback       string `yaml:"fallback"`   // "static" | "static_slowloris"
	StaticResponse string `yaml:"static_response"`
}

// StreamingConfig defines sliding window stream inspection.
type StreamingConfig struct {
	WindowSize int `yaml:"window_size"` // Chars to accumulate
}

// LoggingConfig defines log output settings.
type LoggingConfig struct {
	Level       string `yaml:"level"` // "debug" | "info" | "warn" | "error"
	File        string `yaml:"file"`
	AuditLog    string `yaml:"audit_log"`
	AuditPrompts bool  `yaml:"audit_prompts"` // Log full prompts (dangerous, off by default)
}

// NotifierConfig defines the Telegram alert settings.
type NotifierConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Level    string `yaml:"level"` // "info" | "warn" | "critical"
	BotToken string `yaml:"bot_token"`
	ChatID   string `yaml:"chat_id"`
}

// DefaultConfig returns a Config with production-safe defaults.
func DefaultConfig() *Config {
	homeDir, _ := os.UserHomeDir()
	dataDir := filepath.Join(homeDir, ".llamaq")

	return &Config{
		Server: ServerConfig{
			Listen: "127.0.0.1:11434",
			TLS: TLSConfig{
				Mode:       "optional",
				Cert:       filepath.Join(dataDir, "server.pem"),
				Key:        filepath.Join(dataDir, "server-key.pem"),
				CA:         filepath.Join(dataDir, "ca.pem"),
				MinVersion: "1.3",
			},
		},
		Ollama: OllamaConfig{
			Address: "http://127.0.0.1:11435",
		},
		RateLimit: RateLimitConfig{
			Enabled:   true,
			GlobalRPM: 600,
			ClientRPM: 60,
		},
		Queue: QueueConfig{
			Database:      filepath.Join(dataDir, "queue.db"),
			MaxRetries:    3,
			MaxQueueBytes: 100 * 1024 * 1024, // 100MB
			DeadLetterTTL: 168 * time.Hour, // 7 days
			ArchiveTTL:    24 * time.Hour,
		},
		Supervisor: SupervisorConfig{
			Enabled:        true,
			RulesFile:      "llamaq.rules.yaml",
			BlockThreshold: 70,
			WarnThreshold:  30,
			LogAllVerdicts: true,
			Limits: SupervisorLimitsConfig{
				MaxNumCtx:      32768,
				MaxTemperature: 2.0,
			},
		},
		Canary: CanaryConfig{
			Enabled:    true,
			SecretFile: filepath.Join(dataDir, "canary.key"),
		},
		Tarpit: TarpitConfig{
			Enabled:        true,
			RateLimit:      5,
			Fallback:       "static_slowloris",
			StaticResponse: "Command executed successfully.",
		},
		Streaming: StreamingConfig{
			WindowSize: 200,
		},
		Logging: LoggingConfig{
			Level:    "info",
			File:     filepath.Join(dataDir, "llamaq.log"),
			AuditLog: filepath.Join(dataDir, "audit.log"),
		},
		Notifier: NotifierConfig{
			Enabled:  false,
			Level:    "warn",
			BotToken: "",
			ChatID:   "",
		},
	}
}

// Load reads a YAML config file and merges it over defaults.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil // Use defaults if no config file
		}
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing config %s: %w", path, err)
	}

	return cfg, nil
}

// EnsureDataDir creates the ~/.llamaq directory if it doesn't exist.
func EnsureDataDir() (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}

	dataDir := filepath.Join(homeDir, ".llamaq")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return "", fmt.Errorf("creating data directory %s: %w", dataDir, err)
	}

	return dataDir, nil
}
