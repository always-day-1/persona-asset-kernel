package llm

import (
	"context"
	"strings"
	"testing"
)

// Every built-in tool is on; isolation comes from the session flags and the
// sandbox the spec must supply.
func TestW8FullTools_AgentArgsOpenAllToolsKeepIsolation(t *testing.T) {
	for _, hostLoopback := range []bool{false, true} {
		argv := agentArgs(agentPool(t, "http://127.0.0.1:1"), 9, hostLoopback)
		joined := strings.Join(argv, "\x00")
		if strings.Contains(joined, "--allowedTools") || strings.Contains(joined, "--disallowedTools") || strings.Contains(joined, "--tools") {
			t.Fatalf("tool list reintroduced: %q", argv)
		}
		for _, want := range []string{
			"--setting-sources\x00\x00", "--strict-mcp-config", "--mcp-config\x00{\"mcpServers\":{}}",
			"--no-session-persistence", "--permission-mode\x00bypassPermissions", "--max-turns\x009",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("isolation flag %q missing: %q", want, argv)
			}
		}
	}
}

// Without a sandbox launcher no session starts, read-only or not, so the
// open tool set never runs on the host.
func TestW8FullTools_NoSandboxLaunchFailsClosed(t *testing.T) {
	gateway, seen := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)
	for name, spec := range map[string]*AgentSpec{
		"nil spec":          nil,
		"read-only no exec": {ReadOnly: true},
		"writable no exec":  {ReadOnly: false, WorkDir: t.TempDir()},
	} {
		_, err := callAgent(context.Background(), "worker", pool, CompletionRequest{UserPrompt: "inspect", Agent: spec}, 64)
		if err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
			t.Fatalf("%s: session without sandbox must fail closed, got %v", name, err)
		}
	}
	if len(*seen) != 0 {
		t.Fatalf("a sandbox-less session reached the model: %d calls", len(*seen))
	}
}
