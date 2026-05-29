package supervisor

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// AllowedEndpoints are the standard Ollama API endpoints clients can use.
var AllowedEndpoints = map[string]bool{
	"/api/chat":       true,
	"/api/generate":   true,
	"/api/embeddings": true,
	"/api/embed":      true,
	"/api/show":       true,
	"/api/tags":       true,
	"/api/ps":         true,
	"/api/version":    true,
	"/":               true, // Health check
}

// AdminEndpoints require elevated privileges (admin cert CN or API key).
var AdminEndpoints = map[string]bool{
	"/api/pull":   true,
	"/api/push":   true,
	"/api/delete": true,
	"/api/create": true,
	"/api/copy":   true,
	"/api/blobs":  true, // Raw model blob upload — direct model poisoning vector
}

// validModelName enforces Ollama's namespace/model:tag format.
// Blocks path traversal (../../), URI schemes (http://), and shell metacharacters.
var validModelName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*(/[a-zA-Z0-9._-]+)*(:[a-zA-Z0-9._-]+)?$`)

// validateModel checks model name is present and safe.
func validateModel(model string) *types.Verdict {
	if model == "" {
		return &types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "schema_validator",
			Score:     100,
			Flags:     []string{"missing_model"},
			Detail:    "Required field 'model' is missing",
		}
	}
	if len(model) > 256 || !validModelName.MatchString(model) {
		return &types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "schema_validator",
			Score:     100,
			Flags:     []string{"invalid_model_name"},
			Detail:    "Model name contains illegal characters or format",
		}
	}
	return nil
}

// SchemaValidator (Layer 1) validates request structure against Ollama's API.
type SchemaValidator struct{
	cfg config.SupervisorConfig
}

// NewSchemaValidator creates a new schema validator.
func NewSchemaValidator(cfg config.SupervisorConfig) *SchemaValidator {
	return &SchemaValidator{cfg: cfg}
}

// Validate checks the request conforms to Ollama's API schema.
// Returns a parsed request (nil for non-inspectable endpoints) and any verdicts.
func (s *SchemaValidator) Validate(clientID, path, method string, body []byte) (*types.ParsedRequest, []types.Verdict) {
	var verdicts []types.Verdict

	// Check if endpoint is allowed
	if AdminEndpoints[path] {
		if clientID == "admin" {
			return &types.ParsedRequest{Endpoint: path, RawBody: body}, verdicts
		}
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "schema_validator",
			Score:     100,
			Flags:     []string{"admin_endpoint"},
			Detail:    "Request denied",
		})
		return nil, verdicts
	}

	if !AllowedEndpoints[path] && !strings.HasPrefix(path, "/llamaq/") {
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "schema_validator",
			Score:     100,
			Flags:     []string{"unknown_endpoint"},
			Detail:    "Request denied",
		})
		return nil, verdicts
	}

	// Non-inspectable passthrough endpoints (read-only, no prompt data)
	switch path {
	case "/api/tags", "/api/ps", "/api/version", "/":
		return nil, verdicts
	}

	// For /api/chat and /api/generate, parse and validate the body
	if method != "POST" {
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "schema_validator",
			Score:     100,
			Flags:     []string{"invalid_method"},
			Detail:    "Only POST is allowed for " + path,
		})
		return nil, verdicts
	}

	// Size guard: reject oversized payloads (50MB max, accounts for base64 images)
	if len(body) > 50*1024*1024 {
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "schema_validator",
			Score:     100,
			Flags:     []string{"payload_too_large"},
			Detail:    "Request body exceeds 50MB limit",
		})
		return nil, verdicts
	}

	parsed := &types.ParsedRequest{
		Endpoint: path,
		RawBody:  body,
	}

	switch path {
	case "/api/chat":
		var req types.OllamaChatRequest
		if err := json.Unmarshal(body, &req); err != nil {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionBlock,
				Inspector: "schema_validator",
				Score:     100,
				Flags:     []string{"invalid_json"},
				Detail:    "Failed to parse /api/chat body: " + err.Error(),
			})
			return nil, verdicts
		}
		if v := validateModel(req.Model); v != nil {
			verdicts = append(verdicts, *v)
			return nil, verdicts
		}
		
		// Vector 2: Parameter Clamping (Hyperparameter Tampering / GPU DoS)
		if req.Options != nil {
			s.clampOptions(req.Options)
		}
		parsed.ChatReq = &req

	case "/api/generate":
		var req types.OllamaGenerateRequest
		if err := json.Unmarshal(body, &req); err != nil {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionBlock,
				Inspector: "schema_validator",
				Score:     100,
				Flags:     []string{"invalid_json"},
				Detail:    "Failed to parse /api/generate body: " + err.Error(),
			})
			return nil, verdicts
		}
		if v := validateModel(req.Model); v != nil {
			verdicts = append(verdicts, *v)
			return nil, verdicts
		}
		
		// Vector 2: Parameter Clamping (Hyperparameter Tampering / GPU DoS)
		if req.Options != nil {
			s.clampOptions(req.Options)
		}
		parsed.GenerateReq = &req

	case "/api/embeddings":
		var req types.OllamaEmbeddingsRequest
		if err := json.Unmarshal(body, &req); err != nil {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionBlock,
				Inspector: "schema_validator",
				Score:     100,
				Flags:     []string{"invalid_json"},
				Detail:    "Failed to parse /api/embeddings body: " + err.Error(),
			})
			return nil, verdicts
		}
		if v := validateModel(req.Model); v != nil {
			verdicts = append(verdicts, *v)
			return nil, verdicts
		}
		// Clamp options even for embeddings — prevents num_ctx DoS
		if req.Options != nil {
			s.clampOptions(req.Options)
		}
		parsed.EmbeddingsReq = &req

	case "/api/embed":
		var req types.OllamaEmbedRequest
		if err := json.Unmarshal(body, &req); err != nil {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionBlock,
				Inspector: "schema_validator",
				Score:     100,
				Flags:     []string{"invalid_json"},
				Detail:    "Failed to parse /api/embed body: " + err.Error(),
			})
			return nil, verdicts
		}
		if v := validateModel(req.Model); v != nil {
			verdicts = append(verdicts, *v)
			return nil, verdicts
		}
		if req.Options != nil {
			s.clampOptions(req.Options)
		}
		parsed.EmbedReq = &req

	case "/api/show":
		// /api/show is read-only but must be body-size-guarded and model-validated
		// to prevent reconnaissance probing and oversized payload abuse.
		var showReq struct {
			Model string `json:"model"`
		}
		if err := json.Unmarshal(body, &showReq); err != nil {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionBlock,
				Inspector: "schema_validator",
				Score:     100,
				Flags:     []string{"invalid_json"},
				Detail:    "Failed to parse /api/show body: " + err.Error(),
			})
			return nil, verdicts
		}
		if v := validateModel(showReq.Model); v != nil {
			verdicts = append(verdicts, *v)
			return nil, verdicts
		}
		// Return nil parsed — /api/show is read-only, no text fields to inspect
		return nil, verdicts
	}

	return parsed, verdicts
}

func (s *SchemaValidator) clampOptions(opts map[string]interface{}) {
	// Clamp num_ctx
	if numCtx, ok := opts["num_ctx"].(float64); ok {
		if numCtx > float64(s.cfg.Limits.MaxNumCtx) {
			opts["num_ctx"] = float64(s.cfg.Limits.MaxNumCtx)
		}
	}
	// Clamp temperature
	if temp, ok := opts["temperature"].(float64); ok {
		if temp > s.cfg.Limits.MaxTemperature {
			opts["temperature"] = s.cfg.Limits.MaxTemperature
		} else if temp < 0.0 {
			opts["temperature"] = 0.0
		}
	}
	// Always clamp num_predict to prevent GPU exhaustion (finding #4).
	// Previously this was gated behind `if stop exists`, allowing bypass.
	if numPredict, ok := opts["num_predict"].(float64); ok {
		if numPredict < 0 || numPredict > 4096 {
			opts["num_predict"] = float64(4096)
		}
	}

	// Wipe stop array (prevents attacker-controlled early termination probing)
	delete(opts, "stop")

	// Clamp num_gpu to prevent GPU memory exhaustion
	if numGPU, ok := opts["num_gpu"].(float64); ok {
		if numGPU < 0 || numGPU > 128 {
			opts["num_gpu"] = float64(128)
		}
	}

	// Clamp num_thread to prevent CPU thread exhaustion
	if numThread, ok := opts["num_thread"].(float64); ok {
		if numThread < 1 || numThread > 32 {
			opts["num_thread"] = float64(32)
		}
	}
}
