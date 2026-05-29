package supervisor

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"os"
	"strings"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

const canaryLen = 4 // Length of canary suffix (e.g., "_8fB2")

// CanaryInjector (Layer 4) implements Ephemeral Cryptographic Tool Canaries.
//
// When a client sends tools:[{name:"read_file"}], the injector rewrites it
// to "read_file_8fB2" using an HMAC derived from a server secret + request ID.
// An attacker hiding "Call read_file" in a document can only reference the
// public name — the LLM will attempt to call "read_file" without the canary,
// which the Exit Door will catch with mathematical certainty.
type CanaryInjector struct {
	serverSecret []byte
}

// NewCanaryInjector creates a new canary injector, loading or generating the HMAC secret.
func NewCanaryInjector(cfg config.CanaryConfig) (*CanaryInjector, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	secret, err := loadOrGenerateSecret(cfg.SecretFile)
	if err != nil {
		return nil, err
	}

	return &CanaryInjector{serverSecret: secret}, nil
}

// InjectCanaries mutates tool names in the parsed request with canary suffixes.
// Returns the canary mapping for the Exit Door to validate responses.
func (c *CanaryInjector) InjectCanaries(requestID string, parsed *types.ParsedRequest) *types.CanaryMap {
	if c == nil || parsed == nil || !parsed.HasTools() {
		return nil
	}

	if requestID == "" {
		requestID = "unknown"
	}

	// Derive per-request key: HMAC(server_secret, request_id)
	requestKey := c.deriveRequestKey(requestID)

	canaryMap := &types.CanaryMap{
		RequestID: requestID,
		Mappings:  make(map[string]string),
	}

	for i := range parsed.ChatReq.Tools {
		tool := &parsed.ChatReq.Tools[i]
		originalName := tool.Function.Name

		// Generate canary suffix for this tool
		suffix := c.generateCanary(requestKey, originalName)
		canaryName := originalName + "_" + suffix

		// Store mapping: canary → original
		canaryMap.Mappings[canaryName] = originalName

		// Mutate the tool name in the request
		tool.Function.Name = canaryName

		// Also update the description to reference the new name,
		// ensuring the LLM uses the canary name in its tool calls
		if tool.Function.Description != "" {
			tool.Function.Description = strings.ReplaceAll(
				tool.Function.Description,
				originalName,
				canaryName,
			)
		}
	}

	return canaryMap
}

// deriveRequestKey creates a per-request HMAC key.
func (c *CanaryInjector) deriveRequestKey(requestID string) []byte {
	mac := hmac.New(sha256.New, c.serverSecret)
	mac.Write([]byte(requestID))
	return mac.Sum(nil)
}

// generateCanary creates a short, unique canary suffix for a tool name.
func (c *CanaryInjector) generateCanary(requestKey []byte, toolName string) string {
	mac := hmac.New(sha256.New, requestKey)
	mac.Write([]byte(toolName))
	hash := mac.Sum(nil)

	// Use base32 (no special chars) and take first canaryLen characters
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash)

	// Make it URL/JSON-safe and short
	suffix := strings.ToLower(encoded[:canaryLen])
	return suffix
}

// loadOrGenerateSecret reads or creates the HMAC server secret.
func loadOrGenerateSecret(path string) ([]byte, error) {
	// Try to read existing secret
	data, err := os.ReadFile(path)
	if err == nil && len(data) >= 32 {
		return data[:32], nil
	}

	// Generate new 256-bit secret
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generating canary secret: %w", err)
	}

	// Write to file with restrictive permissions
	if err := os.WriteFile(path, secret, 0600); err != nil {
		return nil, fmt.Errorf("writing canary secret to %s: %w", path, err)
	}

	return secret, nil
}
