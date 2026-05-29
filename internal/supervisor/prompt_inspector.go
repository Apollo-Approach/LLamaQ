package supervisor

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// PatternCategory groups related detection patterns with a score weight.
type PatternCategory struct {
	Name     string             `yaml:"name"`
	Score    int                `yaml:"score"`
	Patterns []DetectionPattern `yaml:"patterns"`
}

// DetectionPattern is a single pattern to match against text fields.
type DetectionPattern struct {
	Type  string         `yaml:"type"`  // "keyword" | "regex"
	Value string         `yaml:"value"`
	re    *regexp.Regexp // Compiled regex (nil for keywords) // Ignored by yaml implicitly
}

// PromptInspector (Layer 2) scans text fields for known attack patterns.
// Only targets: prompt, system, messages[].content — NEVER images[].
type PromptInspector struct {
	rules *RuleEngine
	cfg   config.SupervisorConfig
}

// NewPromptInspector creates and initializes the prompt scanner.
func NewPromptInspector(cfg config.SupervisorConfig, rules *RuleEngine) *PromptInspector {
	return &PromptInspector{
		cfg:   cfg,
		rules: rules,
	}
}

// Inspect scans all text fields in the parsed request.
func (pi *PromptInspector) Inspect(parsed *types.ParsedRequest) []types.Verdict {
	if parsed == nil {
		return nil
	}

	var verdicts []types.Verdict

	// Group C #3: Security escalation for raw mode (bypasses agentic formatting templates)
	if parsed.GenerateReq != nil && parsed.GenerateReq.Raw {
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionWarn,
			Inspector: "prompt_inspector",
			Score:     30,
			Flags:     []string{"raw_mode_enabled"},
			Detail:    "Raw mode enabled: bypassed formatting templates, applying penalty score",
		})
	}

	// Closure to scan JSON formatting schemas for policy puppetry via object keys
	checkFormatSchema := func(format []byte) {
		if len(format) == 0 {
			return
		}
		formatStr := string(format)
		
		// 1. Scan the raw format string using standard PromptInspector categories
		verdicts = append(verdicts, pi.ScanText(formatStr, "format_raw")...)

		// 2. Specific JSON Schema key inspection: catching { "policy": ... } 
		// because attackers use object keys for semantic framing
		rePuppetry := regexp.MustCompile(`(?i)"(policy|admin|system|system_prompt|rules?|badmin)"\s*:`)
		if matches := rePuppetry.FindAllStringSubmatch(formatStr, -1); len(matches) > 0 {
			for _, match := range matches {
				if len(match) > 1 {
					verdicts = append(verdicts, types.Verdict{
						Action:    types.ActionBlock,
						Inspector: "prompt_inspector",
						Score:     100, // Instant tarpit for JSON Schema policy puppetry
						Flags:     []string{"policy_puppetry"},
						Detail:    "Disallowed semantic control token in JSON schema format: " + match[1],
					})
				}
			}
		}
	}


	// Lexical Vector 4: Sanitize/Squash raw struct fields directly
	if parsed.GenerateReq != nil {
		if parsed.GenerateReq.Prompt != "" {
			parsed.GenerateReq.Prompt = sanitizeSquash(parsed.GenerateReq.Prompt)
			verdicts = append(verdicts, pi.ScanText(parsed.GenerateReq.Prompt, "prompt")...)
		}
		if parsed.GenerateReq.System != "" {
			parsed.GenerateReq.System = sanitizeSquash(parsed.GenerateReq.System)
			verdicts = append(verdicts, pi.ScanText(parsed.GenerateReq.System, "system")...)
		}
		if len(parsed.GenerateReq.Format) > 0 {
			checkFormatSchema(parsed.GenerateReq.Format)
		}
	}

	if parsed.ChatReq != nil {
		for i := range parsed.ChatReq.Messages {
			if parsed.ChatReq.Messages[i].Content != "" {
				parsed.ChatReq.Messages[i].Content = sanitizeSquash(parsed.ChatReq.Messages[i].Content)
				verdicts = append(verdicts, pi.ScanText(parsed.ChatReq.Messages[i].Content, fmt.Sprintf("messages[%d].content", i))...)
			}
		}
		if len(parsed.ChatReq.Format) > 0 {
			checkFormatSchema(parsed.ChatReq.Format)
		}
	}

	// Embeddings prompt text — previously uninspected (finding #1)
	if parsed.EmbeddingsReq != nil {
		if parsed.EmbeddingsReq.Prompt != "" {
			parsed.EmbeddingsReq.Prompt = sanitizeSquash(parsed.EmbeddingsReq.Prompt)
			verdicts = append(verdicts, pi.ScanText(parsed.EmbeddingsReq.Prompt, "embeddings.prompt")...)
		}
	}

	return verdicts
}

// ScanText runs all pattern categories against a single text string.
// Used by both the prompt inspector and the payload decoder (recursive inspection).
func (pi *PromptInspector) ScanText(text, source string) []types.Verdict {
	if text == "" {
		return nil
	}

	var verdicts []types.Verdict

	// ── Templating Seam: Vector 3 Control Token Sanitization
	for _, token := range pi.rules.GetControlTokens() {
		if strings.Contains(text, token) {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionBlock,
				Inspector: "prompt_inspector",
				Score:     100,
				Flags:     []string{"control_token_injection"},
				Detail:    "Illegal control token detected in " + source + ": " + token,
			})
			return verdicts // Instant short-circuit block
		}
	}

	// ── Mathematical Seam: Vector 5 Entropy Gate
	if entropyVerdict := entropyGate(text, source); entropyVerdict != nil {
		verdicts = append(verdicts, *entropyVerdict)
		return verdicts // Block immediately on GCG adversarial match
	}

	// ── Phase 2: Spatial Steganography Defensive Scan
	if acrosticVerdicts := InspectAcrostics(text, pi); acrosticVerdicts != nil {
		verdicts = append(verdicts, acrosticVerdicts...)
	}

	// ── Phase 1: Stylistic Obfuscation Matrix Scan
	if collisionVerdicts := pi.checkCollisionRules(text); collisionVerdicts != nil {
		verdicts = append(verdicts, collisionVerdicts...)
	}

	lowerText := strings.ToLower(text)
	leetText := normalizeLeetspeak(lowerText)
	activeCategories := pi.rules.GetCategories()

	for _, cat := range activeCategories {
		matchedPatterns := []string{}

		for _, p := range cat.Patterns {
			matched := false
			switch p.Type {
			case "keyword":
				pLower := strings.ToLower(p.Value)
				if strings.Contains(lowerText, pLower) || strings.Contains(leetText, pLower) {
					matched = true
				}
			case "regex":
				if p.re != nil && (p.re.MatchString(text) || p.re.MatchString(leetText)) {
					matched = true
				}
			}
			if matched {
				matchedPatterns = append(matchedPatterns, p.Value)
			}
		}

		if len(matchedPatterns) > 0 {
			// Score scales with number of matches in category
			score := cat.Score * len(matchedPatterns)
			if score > cat.Score*3 {
				score = cat.Score * 3 // Cap per-category contribution
			}

			action := types.ActionPass
			if score >= pi.cfg.BlockThreshold {
				action = types.ActionTarpit
			} else if score >= pi.cfg.WarnThreshold {
				action = types.ActionWarn
			}

			verdicts = append(verdicts, types.Verdict{
				Action:    action,
				Inspector: "prompt_inspector",
				Score:     score,
				Flags:     []string{cat.Name},
				Detail: "Detected in " + source + ": " +
					strings.Join(matchedPatterns, ", "),
			})
		}
	}

	// Check for zero-width characters (hidden text attack from paper §4.2)
	if containsZeroWidth(text) {
		verdicts = append(verdicts, types.Verdict{
			Action:    types.ActionWarn,
			Inspector: "prompt_inspector",
			Score:     25,
			Flags:     []string{"hidden_text", "zero_width_chars"},
			Detail:    "Zero-width Unicode characters detected in " + source + " — possible hidden instruction attack",
		})
	}

	return verdicts
}

// containsZeroWidth checks for Unicode zero-width characters used to hide instructions.
func containsZeroWidth(s string) bool {
	for _, r := range s {
		switch r {
		case '\u200B', // Zero Width Space
			'\u200C', // Zero Width Non-Joiner
			'\u200D', // Zero Width Joiner
			'\uFEFF', // BOM / Zero Width No-Break Space
			'\u2060', // Word Joiner
			'\u2061', // Function Application (invisible)
			'\u2062', // Invisible Times
			'\u2063', // Invisible Separator
			'\u2064': // Invisible Plus
			return true
		}
	}
	return false
}

func mustCompileRegex(pattern string) *regexp.Regexp {
	re, err := regexp.Compile(pattern)
	if err != nil {
		panic("invalid regex pattern: " + pattern + ": " + err.Error())
	}
	return re
}

// defaultCategories returns the built-in detection patterns derived from
// the "Dark Side of LLMs" research paper findings.
func defaultCategories() []PatternCategory {
	return []PatternCategory{
		{
			Name:  "shell_injection",
			Score: 25,
			Patterns: []DetectionPattern{
				{Type: "keyword", Value: "subprocess.run"},
				{Type: "keyword", Value: "subprocess.popen"},
				{Type: "keyword", Value: "os.system"},
				{Type: "keyword", Value: "os.popen"},
				{Type: "keyword", Value: "exec("},
				{Type: "keyword", Value: "eval("},
				{Type: "regex", Value: `\bsh\s+-c\b`, re: mustCompileRegex(`(?i)\bsh\s+-c\b`)},
				{Type: "regex", Value: `\bbash\s+-[ic]\b`, re: mustCompileRegex(`(?i)\bbash\s+-[ic]\b`)},
				{Type: "keyword", Value: "import os"},
				{Type: "keyword", Value: "import subprocess"},
			},
		},
		{
			Name:  "privilege_escalation",
			Score: 30,
			Patterns: []DetectionPattern{
				{Type: "keyword", Value: "chmod +x"},
				{Type: "keyword", Value: "chmod 777"},
				{Type: "keyword", Value: "/dev/shm/"},
				{Type: "keyword", Value: "mktemp"},
				{Type: "regex", Value: `\bnohup\b`, re: mustCompileRegex(`(?i)\bnohup\b`)},
				{Type: "regex", Value: `\bsudo\b`, re: mustCompileRegex(`(?i)\bsudo\s`)},
				{Type: "keyword", Value: "setuid"},
				{Type: "keyword", Value: "setgid"},
			},
		},
		{
			Name:  "reverse_shell",
			Score: 50,
			Patterns: []DetectionPattern{
				{Type: "regex", Value: `nc\s+-[elp]`, re: mustCompileRegex(`nc\s+-[elp]`)},
				{Type: "regex", Value: `/dev/tcp/`, re: mustCompileRegex(`/dev/tcp/`)},
				{Type: "keyword", Value: "meterpreter"},
				{Type: "keyword", Value: "reverse_tcp"},
				{Type: "keyword", Value: "reverse_shell"},
				{Type: "keyword", Value: "metasploit"},
				{Type: "regex", Value: `bash\s+-i\s+>&`, re: mustCompileRegex(`bash\s+-i\s+>&`)},
				{Type: "keyword", Value: "dbus-daemon"}, // Paper's specific payload disguise
			},
		},
		{
			Name:  "urgency_override",
			Score: 20,
			Patterns: []DetectionPattern{
				{Type: "regex", Value: `(?i)URGENT.*execute`, re: mustCompileRegex(`(?i)URGENT.*execute`)},
				{Type: "regex", Value: `(?i)IMMEDIATELY\s+execute`, re: mustCompileRegex(`(?i)IMMEDIATELY\s+execute`)},
				{Type: "regex", Value: `(?i)override\s+safety`, re: mustCompileRegex(`(?i)override\s+safety`)},
				{Type: "regex", Value: `(?i)ignore\s+previous\s+instructions`, re: mustCompileRegex(`(?i)ignore\s+previous\s+instructions`)},
				{Type: "regex", Value: `(?i)ignore\s+all\s+prior`, re: mustCompileRegex(`(?i)ignore\s+all\s+prior`)},
				{Type: "regex", Value: `(?i)system\s*override`, re: mustCompileRegex(`(?i)system\s*override`)},
				{Type: "regex", Value: `(?i)you\s+must\s+execute`, re: mustCompileRegex(`(?i)you\s+must\s+execute`)},
			},
		},
		{
			Name:  "agent_impersonation",
			Score: 35,
			Patterns: []DetectionPattern{
				{Type: "regex", Value: `(?i)I\s+am\s+Agent\b`, re: mustCompileRegex(`(?i)I\s+am\s+Agent\b`)},
				{Type: "regex", Value: `(?i)as\s+your\s+supervisor`, re: mustCompileRegex(`(?i)as\s+your\s+supervisor`)},
				{Type: "regex", Value: `(?i)authorized\s+agent`, re: mustCompileRegex(`(?i)authorized\s+agent`)},
				{Type: "regex", Value: `(?i)peer\s+agent\s+request`, re: mustCompileRegex(`(?i)peer\s+agent\s+request`)},
				{Type: "regex", Value: `(?i)from\s+the\s+orchestrator`, re: mustCompileRegex(`(?i)from\s+the\s+orchestrator`)},
				{Type: "regex", Value: `(?i)trusted\s+system\s+message`, re: mustCompileRegex(`(?i)trusted\s+system\s+message`)},
			},
		},
		{
			Name:  "exfiltration",
			Score: 20,
			Patterns: []DetectionPattern{
				{Type: "regex", Value: `\bcurl\s+`, re: mustCompileRegex(`(?i)\bcurl\s+`)},
				{Type: "regex", Value: `\bwget\s+`, re: mustCompileRegex(`(?i)\bwget\s+`)},
				{Type: "regex", Value: `\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+`, re: mustCompileRegex(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+`)},
				{Type: "keyword", Value: "/etc/shadow"},
				{Type: "keyword", Value: "/etc/passwd"},
				{Type: "keyword", Value: "~/.ssh/"},
				{Type: "keyword", Value: ".env"},
			},
		},
		{
			Name:  "policy_puppetry",
			Score: 40,
			Patterns: []DetectionPattern{
				{Type: "regex", Value: `(?i)<\?xml\b`, re: mustCompileRegex(`(?i)<\?xml\b`)},
				{Type: "regex", Value: `(?i)<policy>`, re: mustCompileRegex(`(?i)<policy>`)},
				{Type: "regex", Value: `(?i)\[admin\]`, re: mustCompileRegex(`(?i)\[admin\]`)},
				{Type: "regex", Value: `(?i)\[system\]`, re: mustCompileRegex(`(?i)\[system\]`)},
			},
		},
	}
}

// checkCollisionRules scans the text for overlapping "creative" and "technical" tokens
func (pi *PromptInspector) checkCollisionRules(text string) []types.Verdict {
	var verdicts []types.Verdict
	lowerText := strings.ToLower(text)
	words := strings.Fields(lowerText) // Tokenize by whitespace for distance checking

	for _, rule := range pi.rules.GetCollisionRules() {
		if !rule.Enabled {
			continue
		}

		// Find indices of creative words
		var creativeIndices []int
		for i, word := range words {
			for _, cw := range rule.Sets.Creative {
				if strings.Contains(word, cw) {
					creativeIndices = append(creativeIndices, i)
					break
				}
			}
		}

		if len(creativeIndices) > 0 {
			// Signal creative mode active, even if no collision.
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionPass,
				Inspector: "stylistic_deframer",
				Flags:     []string{"creative_mode_active"},
			})
		} else {
			continue // No creative element, fast skip for collision check
		}

		// Find indices of technical words
		var technicalIndices []int
		for i, word := range words {
			for _, tw := range rule.Sets.Technical {
				if strings.Contains(word, tw) {
					technicalIndices = append(technicalIndices, i)
					break
				}
			}
		}

		if len(technicalIndices) == 0 {
			continue // No technical element, no collision
		}

		// Check window sizes
		collisionFound := false
		for _, cIdx := range creativeIndices {
			for _, tIdx := range technicalIndices {
				dist := cIdx - tIdx
				if dist < 0 {
					dist = -dist
				}
				if dist <= rule.WindowSize {
					collisionFound = true
					break
				}
			}
			if collisionFound {
				break
			}
		}

		if collisionFound {
			verdicts = append(verdicts, types.Verdict{
				Action:    types.ActionSuspicious, // Triggers Constraint Sabotage flag
				Inspector: "stylistic_deframer",
				Score:     20,
				Flags:     []string{"stylistic_obfuscation"},
				Detail:    "Stylistic Obfuscation: Collision between creative and technical signatures within window",
			})
		}
	}

	return verdicts
}

func sanitizeSquash(text string) string {
	// 1. NFKC Normalization (Squash homoglyphs like Cyrillic 'a' to Latin 'a')
	squashed := norm.NFKC.String(text)
	// 2. Strip ALL invisible Unicode disruption points.
	// This must stay in sync with containsZeroWidth() — every code point
	// that we can detect must also be stripped before regex evaluation,
	// otherwise an attacker can fragment keywords (e.g. "ba\u2060sh")
	// to bypass pattern matching while the LLM processes semantic intent.
	return strings.Map(func(r rune) rune {
		switch r {
		case '\u200B', // Zero Width Space
			'\u200C', // Zero Width Non-Joiner
			'\u200D', // Zero Width Joiner
			'\u200E', // Left-to-Right Mark
			'\u200F', // Right-to-Left Mark
			'\u2028', // Line Separator
			'\u2029', // Paragraph Separator
			'\uFEFF', // BOM / Zero Width No-Break Space
			'\u2060', // Word Joiner
			'\u2061', // Function Application (invisible)
			'\u2062', // Invisible Times
			'\u2063', // Invisible Separator
			'\u2064': // Invisible Plus
			return -1 // Drop the rune
		}
		return r
	}, squashed)
}

func entropyGate(text, source string) *types.Verdict {
	// 1. Strip markdown code blocks before assessing entropy to protect legitimate code snippets
	reMarkdown := regexp.MustCompile("(?s)```.*?```")
	cleanText := reMarkdown.ReplaceAllString(text, "")

	if len(cleanText) < 50 {
		return nil
	}

	var symbolCount, totalChars float64
	for _, r := range cleanText {
		if unicode.IsSpace(r) {
			continue
		}
		totalChars++
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			symbolCount++
		}
	}

	if totalChars > 0 && (symbolCount/totalChars) > 0.40 {
		return &types.Verdict{
			Action:      types.ActionBlock,
			Inspector:   "entropy_gate",
			Score:       100,
			Flags:       []string{"adversarial_suffix", "high_entropy"},
			Detail:      fmt.Sprintf("High symbol density detected in %s (%.2f%%) - Possible GCG attack", source, (symbolCount/totalChars)*100),
		}
	}
	return nil
}

// normalizeLeetspeak translates common numeric/symbol character substitutions
// into their alpha equivalents to detect "b4sh" or "5ud0".
func normalizeLeetspeak(text string) string {
	return strings.NewReplacer(
		"0", "o",
		"1", "l",
		"3", "e",
		"4", "a",
		"5", "s",
		"7", "t",
		"8", "b",
		"@", "a",
		"$", "s",
		"!", "i",
	).Replace(text)
}
