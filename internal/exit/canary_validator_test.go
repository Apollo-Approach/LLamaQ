package exit

import (
	"encoding/json"
	"testing"

	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// buildCanaryMap creates a minimal canary map JSON for testing.
func buildCanaryMap(mappings map[string]string) string {
	cm := types.CanaryMap{
		RequestID: "test-request-1",
		Mappings:  mappings,
	}
	b, _ := json.Marshal(cm)
	return string(b)
}

// buildResponse creates a chat response with tool calls.
func buildResponse(done bool, toolCalls ...types.OllamaToolCall) []byte {
	resp := types.OllamaChatResponse{
		Model: "test-model",
		Done:  done,
		Message: types.OllamaMessage{
			Role:      "assistant",
			ToolCalls: toolCalls,
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func TestValidateResponse_NoCanaryMap(t *testing.T) {
	v := NewCanaryValidator()

	verdict, body := v.ValidateResponse("", []byte(`{"done":true}`))
	if verdict != nil {
		t.Error("expected nil verdict when no canary map is present")
	}
	if body == nil {
		t.Error("body should be passed through")
	}
}

func TestValidateResponse_NoToolCalls(t *testing.T) {
	v := NewCanaryValidator()
	canaryMap := buildCanaryMap(map[string]string{
		"get_weather_abc123": "get_weather",
	})
	resp := buildResponse(true) // No tool calls

	verdict, _ := v.ValidateResponse(canaryMap, resp)
	if verdict != nil {
		t.Error("expected nil verdict when response has no tool calls")
	}
}

func TestValidateResponse_ValidCanary(t *testing.T) {
	v := NewCanaryValidator()
	canaryMap := buildCanaryMap(map[string]string{
		"get_weather_abc123": "get_weather",
	})

	resp := buildResponse(true, types.OllamaToolCall{
		Function: types.OllamaFunctionCall{
			Name:      "get_weather_abc123", // Correct canary name
			Arguments: json.RawMessage(`{"city":"Toronto"}`),
		},
	})

	verdict, cleaned := v.ValidateResponse(canaryMap, resp)
	if verdict != nil {
		t.Errorf("expected nil verdict for valid canary, got: %+v", verdict)
	}

	// Verify the canary suffix was stripped from the cleaned response
	var parsedResp types.OllamaChatResponse
	if err := json.Unmarshal(cleaned, &parsedResp); err != nil {
		t.Fatalf("failed to parse cleaned response: %v", err)
	}
	if parsedResp.Message.ToolCalls[0].Function.Name != "get_weather" {
		t.Errorf("canary suffix not stripped: got %s, want get_weather",
			parsedResp.Message.ToolCalls[0].Function.Name)
	}
}

func TestValidateResponse_MissingCanary_Tarpit(t *testing.T) {
	v := NewCanaryValidator()
	canaryMap := buildCanaryMap(map[string]string{
		"get_weather_abc123": "get_weather",
	})

	// Attacker injected a tool call using the original name (no canary suffix)
	resp := buildResponse(true, types.OllamaToolCall{
		Function: types.OllamaFunctionCall{
			Name:      "get_weather", // Missing canary — agentic compromise!
			Arguments: json.RawMessage(`{"city":"DROP TABLE users"}`),
		},
	})

	verdict, _ := v.ValidateResponse(canaryMap, resp)
	if verdict == nil {
		t.Fatal("expected tarpit verdict for missing canary")
	}
	if verdict.Action != types.ActionTarpit {
		t.Errorf("expected ActionTarpit, got %s", verdict.Action)
	}
	if verdict.Score != 100 {
		t.Errorf("expected score 100, got %d", verdict.Score)
	}

	foundMissingCanary := false
	for _, flag := range verdict.Flags {
		if flag == "missing_canary" {
			foundMissingCanary = true
		}
	}
	if !foundMissingCanary {
		t.Error("verdict should include 'missing_canary' flag")
	}
}

func TestValidateStreamChunk_NonFinalChunk_PassThrough(t *testing.T) {
	v := NewCanaryValidator()
	canaryMap := buildCanaryMap(map[string]string{
		"send_email_xyz789": "send_email",
	})

	// Partial streaming chunk (done=false, no tool calls)
	chunk := buildResponse(false)
	verdict, _ := v.ValidateStreamChunk(canaryMap, chunk)
	if verdict != nil {
		t.Error("non-final chunks should pass through without validation")
	}
}

func TestValidateStreamChunk_FinalChunkWithToolCalls(t *testing.T) {
	v := NewCanaryValidator()
	canaryMap := buildCanaryMap(map[string]string{
		"send_email_xyz789": "send_email",
	})

	// Final chunk with a tool call using the wrong name
	chunk := buildResponse(true, types.OllamaToolCall{
		Function: types.OllamaFunctionCall{
			Name:      "send_email", // Missing canary!
			Arguments: json.RawMessage(`{"to":"attacker@evil.com"}`),
		},
	})

	verdict, _ := v.ValidateStreamChunk(canaryMap, chunk)
	if verdict == nil {
		t.Fatal("expected tarpit verdict on final chunk with missing canary")
	}
	if verdict.Action != types.ActionTarpit {
		t.Errorf("expected ActionTarpit, got %s", verdict.Action)
	}
}

func TestValidateResponse_MultipleToolCalls_FirstInvalid(t *testing.T) {
	v := NewCanaryValidator()
	canaryMap := buildCanaryMap(map[string]string{
		"get_weather_abc": "get_weather",
		"send_email_xyz":  "send_email",
	})

	resp := buildResponse(true,
		types.OllamaToolCall{
			Function: types.OllamaFunctionCall{
				Name:      "get_weather", // Missing canary
				Arguments: json.RawMessage(`{}`),
			},
		},
		types.OllamaToolCall{
			Function: types.OllamaFunctionCall{
				Name:      "send_email_xyz", // Valid canary
				Arguments: json.RawMessage(`{}`),
			},
		},
	)

	verdict, _ := v.ValidateResponse(canaryMap, resp)
	if verdict == nil {
		t.Fatal("expected tarpit: first tool call has no canary")
	}
}

func TestValidateResponse_InvalidJSON(t *testing.T) {
	v := NewCanaryValidator()
	canaryMap := buildCanaryMap(map[string]string{"x": "y"})

	verdict, body := v.ValidateResponse(canaryMap, []byte(`{not valid json`))
	if verdict != nil {
		t.Error("invalid JSON should pass through, not block")
	}
	if body == nil {
		t.Error("body should be returned as-is")
	}
}
