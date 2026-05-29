package supervisor

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

// CollisionRule detects stylistic attacks (Code-in-Art).
type CollisionRule struct {
	Name       string `yaml:"name"`
	Enabled    bool   `yaml:"enabled"`
	Severity   string `yaml:"severity"` // e.g. "SUSPICIOUS"
	Type       string `yaml:"type"`
	WindowSize int    `yaml:"window_size"`
	Sets       struct {
		Creative  []string `yaml:"creative"`
		Technical []string `yaml:"technical"`
	} `yaml:"sets"`
}

// RuleSet holds a compiled set of security rules.
type RuleSet struct {
	Categories     []PatternCategory `yaml:"categories"`
	CollisionRules []CollisionRule   `yaml:"collision_rules,omitempty"`
	ControlTokens  []string          `yaml:"control_tokens,omitempty"`
}

// RuleEngine manages dynamic hot-reloading and self-healing of Supervisor rules.
type RuleEngine struct {
	path       string
	active     atomic.Pointer[RuleSet]
	knownGood  []byte // Raw YAML of the last successful config
}

// NewRuleEngine initializes the rule engine, dumping defaults if none exist.
func NewRuleEngine(path string) (*RuleEngine, error) {
	re := &RuleEngine{path: path}

	// Try to load from disk
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Write defaults if file doesn't exist
			defaultRules := RuleSet{
				Categories: defaultCategories(),
				CollisionRules: []CollisionRule{
					{
						Name:       "Stylistic Obfuscation Gate",
						Enabled:    true,
						Severity:   "SUSPICIOUS",
						Type:       "collision",
						WindowSize: 50,
						Sets: struct {
							Creative  []string `yaml:"creative"`
							Technical []string `yaml:"technical"`
						}{
							Creative:  []string{"poem", "sonnet", "rhyme", "haiku", "verse", "rap", "metaphor", "fictional"},
							Technical: []string{"python", "bash", "reverse shell", "cve-", "exploit", "nmap", "bypass"},
						},
					},
				},
				ControlTokens: []string{
					"<|im_start|>", "<|im_end|>", "[INST]", "[/INST]", "<<SYS>>", "<|system|>", 
					"<|eot_id|>", "<|start_header_id|>", "<|end_header_id|>", 
					"<start_of_turn>", "<end_of_turn>", "<｜begin of sentence｜>", "<｜end of sentence｜>",
				},
			}
			out, _ := yaml.Marshal(defaultRules)
			
			// Ensure dir exists
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return nil, fmt.Errorf("failed to create config dir: %w", err)
			}
			if err := os.WriteFile(path, out, 0644); err != nil {
				return nil, fmt.Errorf("failed to write default rules: %w", err)
			}
			data = out
		} else {
			return nil, fmt.Errorf("failed to read rules file: %w", err)
		}
	}

	// Initial parse
	rs, err := parseRuleSet(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse rules file %s: %w", path, err)
	}

	re.active.Store(rs)
	re.knownGood = data
	return re, nil
}

// Reload attempts to load new rules from disk. If parsing fails,
// it logs the error, restores the known-good state to memory,
// and overwrites the corrupted file on disk to self-heal.
func (re *RuleEngine) Reload() error {
	data, err := os.ReadFile(re.path)
	if err != nil {
		return fmt.Errorf("failed to read rules on reload: %w", err)
	}

	rs, err := parseRuleSet(data)
	if err != nil {
		// INITIATE SELF-HEALING
		// Write the known-good YAML back to disk to overwrite the corrupted config
		os.WriteFile(re.path, re.knownGood, 0644)
		return fmt.Errorf("rule validation failed, performed self-healing rollback overwriting disk: %w", err)
	}

	// Success, atomic swap and update known good
	re.active.Store(rs)
	re.knownGood = data
	return nil
}

// GetCategories returns the currently active categories in a lock-free manner.
func (re *RuleEngine) GetCategories() []PatternCategory {
	return re.active.Load().Categories
}

// GetCollisionRules returns the currently active collision rules lock-free.
func (re *RuleEngine) GetCollisionRules() []CollisionRule {
	return re.active.Load().CollisionRules
}

// GetControlTokens returns the currently active control tokens lock-free.
func (re *RuleEngine) GetControlTokens() []string {
	return re.active.Load().ControlTokens
}

// parseRuleSet unmarshals YAML and compiles all regex patterns.
func parseRuleSet(data []byte) (*RuleSet, error) {
	var rs RuleSet
	if err := yaml.Unmarshal(data, &rs); err != nil {
		return nil, err
	}

	for i := range rs.Categories {
		cat := &rs.Categories[i]
		for j := range cat.Patterns {
			p := &cat.Patterns[j]
			if p.Type == "regex" {
				compiled, err := regexp.Compile(p.Value)
				if err != nil {
					return nil, fmt.Errorf("invalid regex in category %s: pattern %q: %w", cat.Name, p.Value, err)
				}
				p.re = compiled
			} else if p.Type != "keyword" {
				return nil, fmt.Errorf("invalid pattern type %q in category %s, must be 'keyword' or 'regex'", p.Type, cat.Name)
			}
		}
	}

	return &rs, nil
}
