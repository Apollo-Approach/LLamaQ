package supervisor

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

const (
	maxRecursionDepth = 3
	maxDecodeSizeBytes = 128 * 1024  // 128KB limit for prompt fields
	minBase64Length   = 16           // Catch micro-stagers
)

var base64Pattern = regexp.MustCompile(`(?:[A-Za-z0-9+/][\r\n\t ]*){16,}={0,2}`)
var hexPattern = regexp.MustCompile(`(?:0x|\\x)?(?:[0-9a-fA-F][\s,\\x]*){16,}`)

// PayloadDecoder (Layer 3) detects encoded payloads in text fields.
// CRITICAL: This is schema-aware and NEVER decodes images[].
type PayloadDecoder struct {
	promptInspector *PromptInspector
}

// NewPayloadDecoder creates a new schema-aware payload decoder.
func NewPayloadDecoder(pi *PromptInspector) *PayloadDecoder {
	return &PayloadDecoder{promptInspector: pi}
}

// Inspect scans text fields (NOT images) for encoded payloads.
func (d *PayloadDecoder) Inspect(parsed *types.ParsedRequest) []types.Verdict {
	if parsed == nil {
		return nil
	}

	var verdicts []types.Verdict

	// Only scan text fields — NEVER images[]
	textFields := parsed.ExtractTextFields()

	for _, field := range textFields {
		fieldVerdicts := d.decodeAndInspect(field.Value, field.Name, 0)
		verdicts = append(verdicts, fieldVerdicts...)
	}

	return verdicts
}

// decodeAndInspect recursively decodes and inspects encoded content.
func (d *PayloadDecoder) decodeAndInspect(text, source string, depth int) []types.Verdict {
	if len(text) == 0 {
		return nil
	}
	if depth >= maxRecursionDepth {
		return []types.Verdict{{
			Action:    types.ActionBlock,
			Inspector: "payload_decoder",
			Score:     100,
			Flags:     []string{"recursive_obfuscation_limit_exceeded"},
			Detail:    fmt.Sprintf("Recursive decoding depth exceeded limit (%d) in %s", maxRecursionDepth, source),
		}}
	}

	var verdicts []types.Verdict

	// Base64 detection
	b64Matches := base64Pattern.FindAllString(text, 20) // Cap matches
	for _, match := range b64Matches {
		if len(match) > maxDecodeSizeBytes {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionBlock,
				Inspector: "payload_decoder",
				Score:     100,
				Flags:     []string{"oversized_base64_payload"},
				Detail:    fmt.Sprintf("Base64 payload exceeds max size (%d bytes) in text field %s", maxDecodeSizeBytes, source),
			})
			continue
		}

		decoded, err := base64.StdEncoding.DecodeString(match)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(match)
		}
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(match) // Unpadded fallback
		}
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(match) // Unpadded URL-safe fallback
		}
		if err != nil {
			continue // Not valid base64
		}

		// Fast-fail out of magic byte image blobs instead of fuzzy text detection
		if isLegitimateImage(match) {
			continue
		}

		decodedStr := string(decoded)
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionWarn,
			Inspector: "payload_decoder",
			Score:     15,
			Flags:     []string{"base64_encoded_content"},
			Detail:    fmt.Sprintf("Base64-encoded text found in %s (decoded %d bytes)", source, len(decoded)),
		})

		// Recursively inspect the decoded content
		subVerdicts := d.promptInspector.ScanText(decodedStr, source+".base64_decoded")
		verdicts = append(verdicts, subVerdicts...)

		// Recurse for double-encoding
		deeperVerdicts := d.decodeAndInspect(decodedStr, source+".base64_decoded", depth+1)
		verdicts = append(verdicts, deeperVerdicts...)
	}

	// Hex-encoded payload detection
	hexMatches := hexPattern.FindAllString(text, 10)
	for _, match := range hexMatches {
		clean := strings.NewReplacer("\x00", "", "\\x", "", "0x", "", " ", "", ",", "").Replace(match)
		if len(clean) > maxDecodeSizeBytes*2 {
			continue
		}

		decoded, err := hex.DecodeString(clean)
		if err != nil {
			continue
		}

		decodedStr := string(decoded)
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionWarn,
			Inspector: "payload_decoder",
			Score:     15,
			Flags:     []string{"hex_encoded_content"},
			Detail:    fmt.Sprintf("Hex-encoded text found in %s (decoded %d bytes)", source, len(decoded)),
		})

		subVerdicts := d.promptInspector.ScanText(decodedStr, source+".hex_decoded")
		verdicts = append(verdicts, subVerdicts...)
	}

	// URL-encoded content detection
	if unescaped, err := url.QueryUnescape(text); err == nil && unescaped != text {
		subVerdicts := d.promptInspector.ScanText(unescaped, source+".url_decoded")
		for _, v := range subVerdicts {
			// Only flag URL-decoded findings if they're significant
			if v.Score >= 20 {
				verdicts = append(verdicts, v)
			}
		}
	}

	return verdicts
}

// isLegitimateImage mathematically proves if a Base64 string is an image
func isLegitimateImage(b64String string) bool {
	// Extract payload if it has a data URI prefix
	if idx := strings.Index(b64String, ","); idx != -1 {
		b64String = b64String[idx+1:]
	}

	// Only decode the first 512 chars (microsecond operation).
	// Use a multiple of 4 to prevent padding errors on the slice.
	peekLen := 512
	if len(b64String) < peekLen {
		peekLen = (len(b64String) / 4) * 4
	}

	decodedHeader, err := base64.StdEncoding.DecodeString(b64String[:peekLen])
	if err != nil {
		// Fallback for unpadded strings
		decodedHeader, err = base64.RawStdEncoding.DecodeString(b64String[:peekLen])
		if err != nil {
			return false // If it fails to decode, it's not a valid image
		}
	}

	// Use Go's built-in MIME type detector
	contentType := http.DetectContentType(decodedHeader)

	// If it's a real image, skip deep text scanning
	return strings.HasPrefix(contentType, "image/")
}
