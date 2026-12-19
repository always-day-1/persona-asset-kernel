package config

import (
	"strings"
	"testing"
)

func TestWP7ToolResultMaxCharsValidation(t *testing.T) {
	base := func() *Config {
		c := Default()
		c.InnerLLM.DefaultPool = "p"
		c.InnerLLM.Pools = map[string]LLMPoolConfig{
			"p": {Mode: "http", Endpoint: "http://127.0.0.1:1/v1/messages", Model: "m"},
		}
		return c
	}

	// 0 is the default and means disabled.
	c := base()
	if c.InnerLLM.Pools["p"].AgentToolResultMaxChars != 0 {
		t.Fatal("default must be 0")
	}
	if err := c.NormalizeAndValidate(); err != nil {
		t.Fatalf("default 0 must validate: %v", err)
	}

	// Exactly the floor is valid.
	c = base()
	c.InnerLLM.Pools["p"] = withBudget(c.InnerLLM.Pools["p"], 1024)
	if err := c.NormalizeAndValidate(); err != nil {
		t.Fatalf("1024 must be valid: %v", err)
	}

	// Values below the floor (including the old 256) are rejected.
	for _, bad := range []int{1, 255, 256, 1023} {
		c = base()
		c.InnerLLM.Pools["p"] = withBudget(c.InnerLLM.Pools["p"], bad)
		err := c.NormalizeAndValidate()
		if err == nil || !strings.Contains(err.Error(), "agent_tool_result_max_chars") {
			t.Fatalf("value %d must be rejected with a clear error, got %v", bad, err)
		}
	}
}

func withBudget(p LLMPoolConfig, n int) LLMPoolConfig {
	p.AgentToolResultMaxChars = n
	return p
}
