package config

import (
	"strings"
	"testing"
)

const v036Base = `version: 1
inner_llm:
  default_pool: "worker"
  pools:
    worker:
      kind: "anthropic_messages"
      endpoint: "http://127.0.0.1:9/v1/messages"
      model: "inner-model"
      max_tokens: 8192
`

func TestThinkingAndCustomPatternsParseFromYAML(t *testing.T) {
	cfg, err := ParseBytes([]byte(v036Base + `      thinking:
        type: "enabled"
        budget_tokens: 2048
      reasoning_effort: "low"
sidecar:
  custom_redaction_patterns:
    INTERNAL_TOOL: '\bexample_internal_[a-z_]+\b'
    codename: '(?i)project[ _-]?example'
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	pool := cfg.InnerLLM.Pools["worker"]
	if pool.Thinking["type"] != "enabled" || pool.ThinkingBudget() != 2048 || pool.ThinkingDisabled() || pool.ReasoningEffort != "low" {
		t.Fatalf("thinking options: %+v %q", pool.Thinking, pool.ReasoningEffort)
	}
	// Single quotes keep the regexp backslashes literal.
	if got := cfg.Sidecar.CustomRedactionPatterns["INTERNAL_TOOL"]; got != `\bexample_internal_[a-z_]+\b` {
		t.Fatalf("custom pattern decoded as %q", got)
	}

	legacy, err := ParseBytes([]byte(v036Base))
	if err != nil || legacy.InnerLLM.Pools["worker"].Thinking != nil || len(legacy.Sidecar.CustomRedactionPatterns) != 0 {
		t.Fatalf("legacy config must stay unchanged: %v", err)
	}
}

func TestThinkingAndCustomPatternsRejectInvalidValues(t *testing.T) {
	for name, tail := range map[string]string{
		"unknown thinking type":  "      thinking:\n        type: \"maybe\"\n",
		"unknown thinking key":   "      thinking:\n        type: \"disabled\"\n        effort: \"low\"\n",
		"budget without enabled": "      thinking:\n        type: \"disabled\"\n        budget_tokens: 512\n",
		"budget not below max":   "      thinking:\n        type: \"enabled\"\n        budget_tokens: 8192\n",
		"negative budget":        "      thinking:\n        type: \"enabled\"\n        budget_tokens: -1\n",
		"reasoning effort":       "      reasoning_effort: \"extreme\"\n",
		"invalid regexp":         "sidecar:\n  custom_redaction_patterns:\n    BAD: '(unclosed'\n",
		"empty-matching regexp":  "sidecar:\n  custom_redaction_patterns:\n    ANY: '.*'\n",
		"invalid rule id":        "sidecar:\n  custom_redaction_patterns:\n    \"9-bad id\": 'x+'\n",
		"blank pattern":          "sidecar:\n  custom_redaction_patterns:\n    BLANK: ' '\n",
		"over-long pattern":      "sidecar:\n  custom_redaction_patterns:\n    LONG: '" + strings.Repeat("a", 513) + "'\n",
	} {
		if _, err := ParseBytes([]byte(v036Base + tail)); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}
