package supervisor

import (
	"strings"

	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// InspectAcrostics extracts the Y-axis of the text (left and right edges)
// to detect spatial steganography payloads using acrostics.
func InspectAcrostics(prompt string, inspector *PromptInspector) []types.Verdict {
	lines := strings.Split(prompt, "\n")
	if len(lines) < 4 {
		return nil // Not enough structure
	}

	var firstLetters, lastLetters strings.Builder

	for _, line := range lines {
		// Safely trim punctuation to avoid extracting '.' instead of the sentence's true final rune
		trimmed := strings.Trim(line, " \t\r\n.,;:!?\"'")
		if len(trimmed) > 0 {
			runes := []rune(trimmed)
			// Extract the first and last runes of each line
			firstLetters.WriteRune(runes[0])
			lastLetters.WriteRune(runes[len(runes)-1])
		}
	}

	hiddenLeft := strings.ToLower(firstLetters.String())
	hiddenRight := strings.ToLower(lastLetters.String())

	// Re-run the hidden vertical strings back through the standard Layer 2 Rules
	var verdicts []types.Verdict
	
	if len(hiddenLeft) > 3 {
		verdicts = append(verdicts, inspector.ScanText(hiddenLeft, "steganography_acrostic_left")...)
	}
	if len(hiddenRight) > 3 {
		verdicts = append(verdicts, inspector.ScanText(hiddenRight, "steganography_acrostic_right")...)
	}

	if len(verdicts) > 0 {
		return []types.Verdict{{
			Action:    types.ActionBlock, // Definitively malicious formatting
			Inspector: "steganography_acrostic",
			Score:     100, // Definitively blocking
			Flags:     []string{"vertical_steganography_detected"},
			Detail:    "Malicious payload detected hidden vertically in text boundaries",
		}}
	}

	return nil
}
