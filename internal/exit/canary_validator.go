package exit

import (
	"encoding/json"
	"fmt"

	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// CanaryValidator verifies that tool calls in Ollama's response contain
// valid canary suffixes. A missing canary means the tool call instruction
// originated from untrusted data (injected prompt), not the real tool schema.
type CanaryValidator struct{}

// NewCanaryValidator creates a new validator.
func NewCanaryValidator() *CanaryValidator {
	return &CanaryValidator{}
}

// ValidateResponse checks every tool call against the canary map.
// Returns ActionTarpit if any tool call is missing its canary.
func (v *CanaryValidator) ValidateResponse(canaryMapJSON string, responseBody []byte) (*types.Verdict, []byte) {
	if canaryMapJSON == "" {
		return nil, responseBody // No canaries injected, pass through
	}

	var canaryMap types.CanaryMap
	if err := json.Unmarshal([]byte(canaryMapJSON), &canaryMap); err != nil {
		return nil, responseBody // Can't parse map, pass through
	}

	if len(canaryMap.Mappings) == 0 {
		return nil, responseBody
	}

	// Parse the response to check for tool calls
	var resp types.OllamaChatResponse
	if err := json.Unmarshal(responseBody, &resp); err != nil {
		return nil, responseBody // Not a chat response or parse error
	}

	if len(resp.Message.ToolCalls) == 0 {
		return nil, responseBody // No tool calls in response
	}

	// Check each tool call for valid canary
	for i, call := range resp.Message.ToolCalls {
		toolName := call.Function.Name
		originalName, validCanary := canaryMap.Mappings[toolName]

		if !validCanary {
			// AGENTIC COMPROMISE DETECTED
			// The LLM tried to call a tool without the canary suffix.
			// This almost certainly means an injected prompt told it to call
			// the tool by its publicly known name.
			return &types.Verdict{
				Action:    types.ActionTarpit,
				Inspector: "canary_validator",
				Score:     100,
				Flags:     []string{"missing_canary", "agentic_compromise"},
				Detail: fmt.Sprintf(
					"Tool call '%s' is missing canary suffix. "+
						"Expected a canary-suffixed variant. "+
						"This instruction likely originated from untrusted injected data, "+
						"not the legitimate tool schema.",
					toolName,
				),
			}, nil
		}

		// Valid canary — strip the suffix before forwarding to client
		resp.Message.ToolCalls[i].Function.Name = originalName
	}

	// Re-serialize the cleaned response (original tool names restored)
	cleaned, err := json.Marshal(resp)
	if err != nil {
		return nil, responseBody // Serialization error, return original
	}

	return nil, cleaned
}

// ValidateStreamChunk checks a streaming response chunk for tool calls.
// For streaming, tool calls typically arrive in the final chunk (done=true).
func (v *CanaryValidator) ValidateStreamChunk(canaryMapJSON string, chunk []byte) (*types.Verdict, []byte) {
	// Streaming tool calls are accumulated and validated when done=true
	var partial types.OllamaChatResponse
	if err := json.Unmarshal(chunk, &partial); err != nil {
		return nil, chunk // Not JSON or partial chunk
	}

	// Only validate on the final chunk that contains tool calls
	if !partial.Done || len(partial.Message.ToolCalls) == 0 {
		return nil, chunk // Not the final tool-call chunk
	}

	return v.ValidateResponse(canaryMapJSON, chunk)
}
