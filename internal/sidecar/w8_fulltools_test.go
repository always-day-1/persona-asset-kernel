package sidecar

import (
	"context"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// The research worker now has Bash inside its read-only sandbox: the prompt
// offers read-only git for history and diffs, keeps the gap fallback, and
// the session still carries a sandbox launcher and the read-only flag.
func TestW8FullTools_ResearchPromptOffersReadOnlyGit(t *testing.T) {
	repo := w3GitRepo(t)
	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p1"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{"p1": {
		Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: "http://127.0.0.1:8080/v1/messages",
		Model: "m1", CLIBinary: "/usr/bin/true", AgentMaxTurns: 45, AgentTimeoutSeconds: 480,
	}}
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}
	if _, err := ex.executeResearchAgent(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: repo, Pool: "p1", TaskBrief: "audit recent commits",
	}); err != nil {
		t.Fatal(err)
	}
	req := stub.reqs[0]
	if req.Agent == nil || req.Agent.Launch == nil || !req.Agent.ReadOnly {
		t.Fatal("research must run read-only inside a sandbox launcher")
	}
	for _, must := range []string{
		"mounted read-only", "read-only shell commands such as git log, git show and git diff",
		"verify the audited range with read-only git log/show/diff", "per-commit diffs were not verified",
		"OUTBOUND REDACTION",
	} {
		if !strings.Contains(req.SystemPrompt, must) {
			t.Fatalf("research prompt missing %q", must)
		}
	}
	lower := strings.ToLower(req.SystemPrompt)
	for _, stale := range []string{"no bash", "without bash", "cannot run git", "bash is not available", "do not run git"} {
		if strings.Contains(lower, stale) {
			t.Fatalf("research prompt still assumes a restricted tool set: %q", stale)
		}
	}
}
