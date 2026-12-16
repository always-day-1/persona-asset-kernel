package config

import (
	"strings"
	"testing"
)

func agentPoolYAML(extra string) []byte {
	return []byte(`
version: 1
domains:
  controlled_paths: ["/srv/ws"]
inner_llm:
  default_pool: "worker"
  pools:
    worker:
      mode: "worktree_agent"
      kind: "anthropic_messages"
      endpoint: "http://127.0.0.1:8080/v1/messages"
      model: "agent-model-a"
      cli_binary: "/usr/bin/true"
      agent_timeout_seconds: 300
` + extra)
}

func TestAgentTimeoutModeDefaultsToIdleAndKeepsLegacyField(t *testing.T) {
	cfg, err := ParseBytes(agentPoolYAML(""))
	if err != nil {
		t.Fatal(err)
	}
	pool := cfg.InnerLLM.Pools["worker"]
	if pool.WallClockAgentTimeout() || pool.AgentIdleTimeout() != DefaultAgentIdleTimeoutSeconds || pool.AgentSessionCap() != DefaultAgentMaxSessionSeconds {
		t.Fatalf("default must be the idle watchdog: %+v", pool)
	}
	if pool.AgentTimeoutSeconds != 300 {
		t.Fatalf("legacy agent_timeout_seconds must still parse, got %d", pool.AgentTimeoutSeconds)
	}
	cfg, err = ParseBytes(agentPoolYAML("      agent_timeout_mode: wall\n      agent_idle_timeout_seconds: 180\n      agent_max_session_seconds: 2400\n"))
	if err != nil {
		t.Fatal(err)
	}
	pool = cfg.InnerLLM.Pools["worker"]
	if !pool.WallClockAgentTimeout() || pool.AgentIdleTimeout() != 180 || pool.AgentSessionCap() != 2400 {
		t.Fatalf("explicit timeout settings ignored: %+v", pool)
	}
}

func TestAgentTimeoutSettingsRejectInvalidValues(t *testing.T) {
	for extra, want := range map[string]string{
		"      agent_timeout_mode: soft\n":                                              "agent_timeout_mode",
		"      agent_idle_timeout_seconds: 30\n":                                        "agent_idle_timeout_seconds",
		"      agent_max_session_seconds: 9000\n":                                       "agent_max_session_seconds",
		"      agent_idle_timeout_seconds: 900\n      agent_max_session_seconds: 600\n": "below agent_max_session_seconds",
	} {
		if _, err := ParseBytes(agentPoolYAML(extra)); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: expected error naming %q, got %v", extra, want, err)
		}
	}
}
