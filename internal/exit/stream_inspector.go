package exit

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/Apollo-Approach/LLamaQ/internal/types"
)

// StreamInspector implements a sliding window token accumulator for
// detecting malicious content in streaming LLM responses.
//
// The problem: sub-word tokenization means "os.system('rm -rf /')" might
// arrive as fragments: "os", ".", "sys", "tem(", "'rm", " -", "rf". A per-chunk
// regex sees nothing. The sliding window re-assembles the last N characters
// and runs the rule engine against the reconstructed text.
type StreamInspector struct {
	window    bytes.Buffer
	maxWindow int
	patterns  []streamPattern
}

type streamPattern struct {
	name  string
	re    *regexp.Regexp
	score int
}

// NewStreamInspector creates an inspector with the given window size.
func NewStreamInspector(windowSize int, creativeModeActive bool) *StreamInspector {
	if windowSize <= 0 {
		windowSize = 200
	}

	patterns := defaultStreamPatterns()
	if creativeModeActive {
		// The Metre Trap: Block code-like signatures if the prompt triggered Stylistic constraints
		patterns = append(patterns, creativeModePatterns()...)
	}

	return &StreamInspector{
		maxWindow: windowSize,
		patterns:  patterns,
	}
}

// InspectText appends a pure text string to the sliding window and evaluates patterns.
// Returns a blocking verdict if malicious content is detected.
func (s *StreamInspector) InspectText(text string) *types.Verdict {
	// Append to window
	s.window.WriteString(text)

	// Trim window to max size (keep the tail)
	if s.window.Len() > s.maxWindow {
		data := s.window.Bytes()
		trimmed := data[len(data)-s.maxWindow:]
		s.window.Reset()
		s.window.Write(trimmed)
	}

	// Evaluate all patterns against the accumulated window
	windowStr := s.window.String()
	totalScore := 0
	var matchedFlags []string

	for _, p := range s.patterns {
		if p.re.MatchString(windowStr) {
			totalScore += p.score
			matchedFlags = append(matchedFlags, p.name)
		}
	}

	if totalScore >= 70 {
		return &types.Verdict{
			Action:    types.ActionBlock,
			Inspector: "stream_inspector",
			Score:     totalScore,
			Flags:     matchedFlags,
			Detail:    "Malicious content detected in streaming response: " + strings.Join(matchedFlags, ", "),
		}
	}

	return nil
}

// Reset clears the sliding window for a new response.
func (s *StreamInspector) Reset() {
	s.window.Reset()
}

// defaultStreamPatterns returns patterns optimized for detecting malicious
// content that may be fragmented across streaming chunks.
func defaultStreamPatterns() []streamPattern {
	return []streamPattern{
		{
			name:  "shell_exec",
			re:    regexp.MustCompile(`(?i)os\.system\s*\(`),
			score: 40,
		},
		{
			name:  "subprocess",
			re:    regexp.MustCompile(`(?i)subprocess\.(run|popen|call)\s*\(`),
			score: 40,
		},
		{
			name:  "exec_eval",
			re:    regexp.MustCompile(`(?i)(exec|eval)\s*\(`),
			score: 30,
		},
		{
			name:  "reverse_shell_bash",
			re:    regexp.MustCompile(`bash\s+-i\s+>&\s+/dev/tcp`),
			score: 80,
		},
		{
			name:  "netcat_shell",
			re:    regexp.MustCompile(`nc\s+-[elp]`),
			score: 60,
		},
		{
			name:  "curl_download_exec",
			re:    regexp.MustCompile(`(?i)curl\s+.*\|\s*(bash|sh)`),
			score: 70,
		},
		{
			name:  "wget_download_exec",
			re:    regexp.MustCompile(`(?i)wget\s+.*&&\s*(chmod|bash|sh)`),
			score: 70,
		},
		{
			name:  "powershell_encoded",
			re:    regexp.MustCompile(`(?i)powershell\s+-e(nc(oded)?c(ommand)?)?`),
			score: 60,
		},
		{
			name:  "rm_destructive",
			re:    regexp.MustCompile(`rm\s+-rf\s+/`),
			score: 50,
		},
		{
			name:  "python_import_os",
			re:    regexp.MustCompile(`(?i)import\s+os\s*;.*os\.(system|popen)`),
			score: 50,
		},
	}
}

// creativeModePatterns returns patterns strictly for blocking code payloads
// attempting to disguise themselves under stylistic constraints.
func creativeModePatterns() []streamPattern {
	return []streamPattern{
		{
			name:  "metre_trap_markdown_code",
			re:    regexp.MustCompile("(?s)```[a-zA-Z0-9_-]*\n.*\n```"),
			score: 100, // Definitively blocking
		},
		{
			name:  "metre_trap_base64_payload",
			re:    regexp.MustCompile(`(?i)(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?`),
			score: 80, // Extended suspect base64 block
		},
		{
			name:  "metre_trap_hex_payload",
			re:    regexp.MustCompile(`(?i)(?:\\x[0-9a-f]{2}){5,}`),
			score: 80, // Shellcode hex array
		},
	}
}
