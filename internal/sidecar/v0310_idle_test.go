package sidecar

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// idleResearchWorker runs research on an agent pool whose session the idle
// watchdog ended; synth answers the trajectory-synthesis and rewrite calls.
func idleResearchWorker(t *testing.T, synth string) (*Worker, *stubAgentLLM, mcp.SidecarWorkerRequest) {
	parent := t.TempDir()
	repo := filepath.Join(parent, "repo")
	initGitRepo(t, repo, map[string]string{"internal/config.go": "package internal\n"})
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parent}
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentMaxTurns: 45, AgentTimeoutSeconds: 300},
	}
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		switch {
		case req.Agent != nil:
			return llm.CompletionResponse{
				Agent:      &llm.AgentRun{Turns: 40, ModelRequests: 12, StopReason: llm.StopReasonIdle},
				AgentNotes: []string{"Traced the saved page switch through the config loader."},
			}, llm.ErrAgentIdleTimeout
		case strings.HasPrefix(req.TraceTag, "sidecar-synth-"), strings.HasPrefix(req.TraceTag, "sidecar-redaction-rewrite-"):
			return llm.CompletionResponse{Content: synth}, nil
		}
		return llm.CompletionResponse{}, errors.New("unexpected call")
	}}
	worker := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, nil)
	req := mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: repo,
		Pool: "agent_pool", TaskBrief: "trace the saved page switch",
	}
	return worker, client, req
}

func initGitRepo(t *testing.T, repo string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
}

func TestIdleStoppedResearchKeepsTimeoutRecoveryAndLabelsStop(t *testing.T) {
	worker, client, req := idleResearchWorker(t,
		`{"status":"PARTIAL","summary":"开关在配置加载处读取。","findings":[{"path":"internal/config.go","lines":"L1-L9","symbol":"Load","claim":"读取开关","verified":true}],"gaps":["会话因无进展被终止"]}`)
	res, err := worker.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("idle-stopped research lost its partial evidence: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	if ver["timed_out"] != true || ver["synthesized"] != true || ver["stop_reason"] != llm.StopReasonIdle {
		t.Fatalf("idle stop not recovered through the timeout path: %+v", ver)
	}
	if gate := res.Payload["redaction_gate"].(map[string]any); gate["passed"] != true {
		t.Fatalf("recovered result skipped the outbound gate: %+v", gate)
	}
	// In idle mode the research prompt names the idle and per-mode research
	// safety limits (600 s), not the 300 s pool wall clock.
	system := client.reqs[0].SystemPrompt
	if strings.Contains(system, "300s wall-clock") || !strings.Contains(system, "no progress for 300s") || !strings.Contains(system, "600s safety limit") {
		t.Fatalf("research prompt still paces by the wall clock or wrong cap: %s", system)
	}
	if client.reqs[0].Agent.SessionCapSeconds != config.DefaultResearchMaxSessionSeconds || client.reqs[0].Agent.MaxTurns != defaultResearchMaxTurns {
		t.Fatalf("research agent spec mismatch: cap=%d turns=%d", client.reqs[0].Agent.SessionCapSeconds, client.reqs[0].Agent.MaxTurns)
	}
}

func TestIdleStoppedResearchStillFailsClosedOnLeak(t *testing.T) {
	leak := `{"status":"PARTIAL","summary":"see /home/agent-user/private/config.yaml","findings":[],"gaps":[]}`
	worker, _, req := idleResearchWorker(t, leak)
	res, err := worker.Run(context.Background(), req)
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("leaking recovery must fail closed with %s, got %v", redaction.CodeBlocked, err)
	}
	if strings.Contains(mustJSON(t, res.Payload), "/home/") {
		t.Fatalf("blocked payload leaked: %+v", res.Payload)
	}
}
