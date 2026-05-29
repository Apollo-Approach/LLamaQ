// Package types defines shared data structures used across LlamaQ components.
package types

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ─── Supervisor Verdicts ───────────────────────────────────────────────

// Action represents the security decision for a request.
type Action int

const (
	ActionPass   Action = iota // Clean — proceed to queue
	ActionWarn                 // Suspicious — log + proceed
	ActionBlock                // Malicious — used internally, triggers tarpit
	ActionTarpit               // Malicious — route to semantic tarpit
	ActionTarpitRateLimit      // Rate limited — route to zero-compute tarpit
	ActionSuspicious           // Stylistic or code/poetry collision detected
)

func (a Action) String() string {
	switch a {
	case ActionPass:
		return "PASS"
	case ActionWarn:
		return "WARN"
	case ActionBlock:
		return "BLOCK"
	case ActionTarpit:
		return "TARPIT"
	case ActionTarpitRateLimit:
		return "TARPIT_RATELIMIT"
	case ActionSuspicious:
		return "SUSPICIOUS"
	default:
		return "UNKNOWN"
	}
}

// Verdict is the result of a single inspection layer.
type Verdict struct {
	Action    Action   `json:"action"`
	Inspector string   `json:"inspector"`
	Score     int      `json:"score"`
	Flags     []string `json:"flags"`
	Detail    string   `json:"detail"`
}

// InspectionResult aggregates verdicts from all supervisor layers.
type InspectionResult struct {
	Passed             bool      `json:"passed"`
	FinalAction        Action    `json:"final_action"`
	TotalScore         int       `json:"total_score"`
	CreativeModeActive bool      `json:"creative_mode_active"`
	Verdicts           []Verdict `json:"verdicts"`
}

// ─── Ollama API Types ──────────────────────────────────────────────────

// OllamaGenerateRequest represents a /api/generate request body.
type OllamaGenerateRequest struct {
	Model   string                 `json:"model"`
	Prompt  string                 `json:"prompt,omitempty"`
	Suffix  string                 `json:"suffix,omitempty"`
	System  string                 `json:"system,omitempty"`
	Images  []string               `json:"images,omitempty"` // Base64 images — NEVER inspect
	Stream  *bool                  `json:"stream,omitempty"`
	Format  json.RawMessage        `json:"format,omitempty"`
	Options map[string]interface{} `json:"options,omitempty"`
	Raw     bool                   `json:"raw,omitempty"`
}

// OllamaChatRequest represents a /api/chat request body.
type OllamaChatRequest struct {
	Model    string                 `json:"model"`
	Messages []OllamaMessage        `json:"messages"`
	Tools    []OllamaTool           `json:"tools,omitempty"`
	Stream   *bool                  `json:"stream,omitempty"`
	Format   json.RawMessage        `json:"format,omitempty"`
	Options  map[string]interface{} `json:"options,omitempty"`
}

// OllamaEmbeddingsRequest represents a /api/embeddings request body.
// While embeddings don't generate text, the prompt field is still processed
// through model attention layers and must be inspected + options clamped.
type OllamaEmbeddingsRequest struct {
	Model   string                 `json:"model"`
	Prompt  string                 `json:"prompt,omitempty"`
	Options map[string]interface{} `json:"options,omitempty"`
}

// OllamaEmbedRequest represents a /api/embed request body (newer batch API).
type OllamaEmbedRequest struct {
	Model   string                 `json:"model"`
	Input   interface{}            `json:"input,omitempty"` // string or []string
	Options map[string]interface{} `json:"options,omitempty"`
}

// OllamaMessage is a single message in a chat conversation.
type OllamaMessage struct {
	Role      string       `json:"role"` // "system", "user", "assistant"
	Content   string       `json:"content"`
	Images    []string     `json:"images,omitempty"` // Base64 images — NEVER inspect
	ToolCalls []OllamaToolCall `json:"tool_calls,omitempty"`
}

// OllamaTool defines a tool available to the model.
type OllamaTool struct {
	Type     string          `json:"type"` // "function"
	Function OllamaFunction  `json:"function"`
}

// OllamaFunction defines a function tool's schema.
type OllamaFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// OllamaToolCall represents a tool call in a model response.
type OllamaToolCall struct {
	Function OllamaFunctionCall `json:"function"`
}

// OllamaFunctionCall is the function invocation within a tool call.
type OllamaFunctionCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// OllamaChatResponse represents a /api/chat response.
type OllamaChatResponse struct {
	Model           string        `json:"model"`
	CreatedAt       string        `json:"created_at"`
	Message         OllamaMessage `json:"message"`
	Done            bool          `json:"done"`
	DoneReason      string        `json:"done_reason,omitempty"`
	TotalDuration   int64         `json:"total_duration,omitempty"`
	LoadDuration    int64         `json:"load_duration,omitempty"`
	PromptEvalCount int           `json:"prompt_eval_count,omitempty"`
	EvalCount       int           `json:"eval_count,omitempty"`
	EvalDuration    int64         `json:"eval_duration,omitempty"`
}

// OllamaGenerateResponse represents a /api/generate response.
type OllamaGenerateResponse struct {
	Model           string `json:"model"`
	CreatedAt       string `json:"created_at"`
	Response        string `json:"response"`
	Done            bool   `json:"done"`
	DoneReason      string `json:"done_reason,omitempty"`
	TotalDuration   int64  `json:"total_duration,omitempty"`
	LoadDuration    int64  `json:"load_duration,omitempty"`
	PromptEvalCount int    `json:"prompt_eval_count,omitempty"`
	EvalCount       int    `json:"eval_count,omitempty"`
	EvalDuration    int64  `json:"eval_duration,omitempty"`
}

// ─── Queue Types ───────────────────────────────────────────────────────

// QueueState represents the lifecycle state of a queue entry.
type QueueState string

const (
	StatePending    QueueState = "PENDING"
	StateProcessing QueueState = "PROCESSING"
	StateCompleted  QueueState = "COMPLETED"
	StateFailed     QueueState = "FAILED"
	StateCancelled  QueueState = "CANCELLED"
	StateDeadLetter QueueState = "DEAD_LETTER"
)

// QueueEntry is a single item in the persistent queue.
type QueueEntry struct {
	ID                int64      `json:"id"`
	RequestID         string     `json:"request_id"`
	State             QueueState `json:"state"`
	Sync              bool       `json:"sync"`
	Method            string     `json:"method"`
	Path              string     `json:"path"`
	Headers           []byte     `json:"headers"`   // gzipped JSON
	Body              []byte     `json:"body"`       // gzipped request body
	Response          []byte     `json:"response"`   // gzipped response
	ClientID          string     `json:"client_id"`
	RetryCount        int        `json:"retry_count"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	CompletedAt       *time.Time `json:"completed_at,omitempty"`
	SupervisorVerdict string     `json:"supervisor_verdict,omitempty"` // JSON
	CanaryMap         string     `json:"canary_map,omitempty"`         // JSON
	ErrorDetail       string     `json:"error_detail,omitempty"`
}

// CanaryMap stores the per-request tool name canary mappings.
type CanaryMap struct {
	RequestID string            `json:"request_id"`
	Mappings  map[string]string `json:"mappings"` // canary_name → original_name
}

// ─── Parsed Request ────────────────────────────────────────────────────

// ParsedRequest is the result of parsing an incoming Ollama API request.
// It provides structured access to fields that supervisors need to inspect.
type ParsedRequest struct {
	Endpoint      string // /api/chat, /api/generate, etc.
	RawBody       []byte
	ChatReq       *OllamaChatRequest         // populated for /api/chat
	GenerateReq   *OllamaGenerateRequest     // populated for /api/generate
	EmbeddingsReq *OllamaEmbeddingsRequest   // populated for /api/embeddings
	EmbedReq      *OllamaEmbedRequest        // populated for /api/embed
}

// ExtractTextFields returns all text fields eligible for security inspection.
// This deliberately EXCLUDES images[] to prevent the multimodal Base64 massacre.
func (p *ParsedRequest) ExtractTextFields() []TextField {
	var fields []TextField

	if p.GenerateReq != nil {
		if p.GenerateReq.Prompt != "" {
			fields = append(fields, TextField{Name: "prompt", Value: p.GenerateReq.Prompt})
		}
		if p.GenerateReq.System != "" {
			fields = append(fields, TextField{Name: "system", Value: p.GenerateReq.System})
		}
		if len(p.GenerateReq.Format) > 0 {
			extractJSONStrings("format", p.GenerateReq.Format, &fields)
		}
	}

	if p.ChatReq != nil {
		for i, msg := range p.ChatReq.Messages {
			if msg.Content != "" {
				fields = append(fields, TextField{
					Name:  fmt.Sprintf("messages[%d].content", i),
					Value: msg.Content,
				})
			}
		}
		if len(p.ChatReq.Format) > 0 {
			extractJSONStrings("format", p.ChatReq.Format, &fields)
		}
	}

	if p.EmbeddingsReq != nil {
		if p.EmbeddingsReq.Prompt != "" {
			fields = append(fields, TextField{Name: "embeddings.prompt", Value: p.EmbeddingsReq.Prompt})
		}
	}

	if p.EmbedReq != nil {
		if p.EmbedReq.Input != nil {
			switch val := p.EmbedReq.Input.(type) {
			case string:
				fields = append(fields, TextField{Name: "embed.input", Value: val})
			case []interface{}:
				for i, v := range val {
					if str, ok := v.(string); ok {
						fields = append(fields, TextField{Name: fmt.Sprintf("embed.input[%d]", i), Value: str})
					}
				}
			}
		}
	}

	return fields
}

// HasTools returns true if the request includes tool definitions.
func (p *ParsedRequest) HasTools() bool {
	return p.ChatReq != nil && len(p.ChatReq.Tools) > 0
}

// TextField is a named text field extracted for security inspection.
type TextField struct {
	Name  string // e.g., "prompt", "messages[2].content"
	Value string
}

func extractJSONStrings(prefix string, data []byte, fields *[]TextField) {
	if len(data) == 0 {
		return
	}
	var v interface{}
	// Ollama `format` can literally be the string "json" or a complex jsonschema object
	if err := json.Unmarshal(data, &v); err != nil {
		// Raw string case (e.g. "json")
		str := string(data)
		str = strings.Trim(str, `"`)
		if str != "" {
			*fields = append(*fields, TextField{Name: prefix, Value: str})
		}
		return
	}
	extractInterfaceStrings(prefix, v, fields)
}

func extractInterfaceStrings(prefix string, v interface{}, fields *[]TextField) {
	switch val := v.(type) {
	case string:
		if val != "" {
			*fields = append(*fields, TextField{Name: prefix, Value: val})
		}
	case map[string]interface{}:
		for k, child := range val {
			// Extract the key itself (for policy puppetry detection via object keys)
			if k != "" {
				*fields = append(*fields, TextField{Name: fmt.Sprintf("%s.key", prefix), Value: k})
			}
			// Extract the child value
			extractInterfaceStrings(fmt.Sprintf("%s.%s", prefix, k), child, fields)
		}
	case []interface{}:
		for i, child := range val {
			extractInterfaceStrings(fmt.Sprintf("%s[%d]", prefix, i), child, fields)
		}
	}
}
