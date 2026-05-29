// Package supervisor implements the multi-layer security inspection pipeline.
// Each request passes through: Schema → Prompt Inspector → Payload Decoder → Canary Injector.
// The pipeline is fail-closed: any error → reject.
package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// Supervisor orchestrates the sequential security inspection pipeline.
type Supervisor struct {
	schema   *SchemaValidator
	prompt   *PromptInspector
	payload  *PayloadDecoder
	canary   *CanaryInjector
	rules    *RuleEngine
	cfg      config.SupervisorConfig
	logger   *slog.Logger
}

// New creates a new Supervisor with all inspection layers.
func New(cfg config.SupervisorConfig, canaryCfg config.CanaryConfig, rules *RuleEngine, logger *slog.Logger) (*Supervisor, error) {
	prompt := NewPromptInspector(cfg, rules)
	payload := NewPayloadDecoder(prompt)
	canary, err := NewCanaryInjector(canaryCfg)
	if err != nil {
		return nil, fmt.Errorf("initializing canary injector: %w", err)
	}

	return &Supervisor{
		schema:  NewSchemaValidator(cfg),
		prompt:  prompt,
		payload: payload,
		canary:  canary,
		rules:   rules,
		cfg:     cfg,
		logger:  logger.With("component", "supervisor"),
	}, nil
}

// Inspect runs the full inspection pipeline on an incoming request.
// Returns the inspection result and the parsed+potentially-modified request body.
func (s *Supervisor) Inspect(ctx context.Context, r *http.Request, clientID string) (*types.InspectionResult, *types.ParsedRequest, string) {
	result := &types.InspectionResult{
		Passed:      true,
		FinalAction: types.ActionPass,
	}

	// Read body (we'll need to reconstruct it for forwarding)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		result.Passed = false
		result.FinalAction = types.ActionBlock
		result.Verdicts = append(result.Verdicts, types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "supervisor",
			Flags:     []string{"body_read_error"},
			Detail:    err.Error(),
		})
		return result, nil, ""
	}

	// ── Layer 1: Schema Validation ─────────────────────────────────────
	parsed, schemaVerdicts := s.schema.Validate(clientID, r.URL.Path, r.Method, bodyBytes)
	result.Verdicts = append(result.Verdicts, schemaVerdicts...)
	if hasBlockingVerdict(schemaVerdicts) {
		result.Passed = false
		result.FinalAction = types.ActionTarpit
		return result, parsed, ""
	}

	if parsed == nil {
		// Non-inspectable endpoint (e.g., /api/tags) — pass through
		return result, &types.ParsedRequest{Endpoint: r.URL.Path, RawBody: bodyBytes}, ""
	}

	// ── Layer 2: Prompt Inspection ─────────────────────────────────────
	promptVerdicts := s.prompt.Inspect(parsed)
	result.Verdicts = append(result.Verdicts, promptVerdicts...)
	for _, v := range promptVerdicts {
		result.TotalScore += v.Score
	}

	// ── Layer 3: Payload Decoding (schema-aware, skips images) ──────
	payloadVerdicts := s.payload.Inspect(parsed)
	result.Verdicts = append(result.Verdicts, payloadVerdicts...)
	for _, v := range payloadVerdicts {
		result.TotalScore += v.Score
	}

	// Evaluate cumulative score against thresholds
	if result.TotalScore >= s.cfg.BlockThreshold {
		result.Passed = false
		result.FinalAction = types.ActionTarpit
	} else if result.TotalScore >= s.cfg.WarnThreshold {
		result.FinalAction = types.ActionWarn
	}

	// Flag extraction (e.g. creative mode) and Suspicious overrides
	for _, v := range result.Verdicts {
		for _, f := range v.Flags {
			if f == "creative_mode_active" {
				result.CreativeModeActive = true
			}
		}
		if v.Action == types.ActionBlock {
			result.Passed = false
			result.FinalAction = types.ActionTarpit
		} else if v.Action == types.ActionSuspicious && result.FinalAction != types.ActionTarpit {
			result.FinalAction = types.ActionSuspicious
			result.Passed = true // Passed, but flagged for Constraint Sabotage mutation
		}
	}

	// ── Layer 4: Canary Injection ──────────────────────────────────────
	var canaryMapJSON string
	if s.canary != nil && parsed.HasTools() {
		canaryMap := s.canary.InjectCanaries(r.Header.Get("X-Request-ID"), parsed)
		if canaryMap != nil {
			data, _ := json.Marshal(canaryMap)
			canaryMapJSON = string(data)
		}
	}

	// Log all verdicts if configured
	if s.cfg.LogAllVerdicts || !result.Passed {
		s.logVerdicts(r, result)
	}

	return result, parsed, canaryMapJSON
}

func (s *Supervisor) logVerdicts(r *http.Request, result *types.InspectionResult) {
	flags := []string{}
	for _, v := range result.Verdicts {
		flags = append(flags, v.Flags...)
	}
	s.logger.Info("inspection complete",
		"path", r.URL.Path,
		"passed", result.Passed,
		"action", result.FinalAction.String(),
		"score", result.TotalScore,
		"flags", flags,
	)
}

func hasBlockingVerdict(verdicts []types.Verdict) bool {
	for _, v := range verdicts {
		if v.Action >= types.ActionBlock {
			return true
		}
	}
	return false
}
