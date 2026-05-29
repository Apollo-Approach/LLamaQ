package main

import (
	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/supervisor"
)

// newTestInspector creates a standalone prompt inspector for CLI testing.
func newTestInspector(cfg config.SupervisorConfig) *supervisor.PromptInspector {
	rules, err := supervisor.NewRuleEngine(cfg.RulesFile)
	if err != nil {
		panic(err)
	}
	return supervisor.NewPromptInspector(cfg, rules)
}
