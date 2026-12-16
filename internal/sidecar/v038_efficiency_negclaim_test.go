package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

type agentCapableStubLLM struct {
	reqs []llm.CompletionRequest
	fn   func(req llm.CompletionRequest) (llm.CompletionResponse, error)
}

func (s *agentCapableStubLLM) AgentPool(string) bool { return true }

func (s *agentCapableStubLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	s.reqs = append(s.reqs, req)
	if s.fn != nil {
		return s.fn(req)
	}
	return llm.CompletionResponse{
		Content: `{"status":"OK","summary":"verified","findings":[],"recommendations":[],"gaps":[]}`,
		Agent:   &llm.AgentRun{Turns: 6, ModelRequests: 6, Subtype: "success"},
	}, nil
}

func TestEffectiveModeMaxTurnsHonorsModeConfigAndPoolCeiling(t *testing.T) {
	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p_high"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"p_high": {
			Mode: "worktree_agent", Kind: "anthropic_messages",
			Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m1",
			CLIBinary: "/usr/bin/true", AgentMaxTurns: 45, AgentTimeoutSeconds: 480,
		},
		"p_low": {
			Mode: "worktree_agent", Kind: "anthropic_messages",
			Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m2",
			CLIBinary: "/usr/bin/true", AgentMaxTurns: 12, AgentTimeoutSeconds: 300,
		},
	}
	ex := &defaultSessionExecutor{cfg: cfg}

	// Built-in research default is tightened to 16.
	if got := ex.effectiveModeMaxTurns("research", "p_high", defaultResearchMaxTurns); got != 16 {
		t.Fatalf("default research max turns: got %d, want 16", got)
	}
	// Pool ceiling lower than default still caps it.
	if got := ex.effectiveModeMaxTurns("research", "p_low", defaultResearchMaxTurns); got != 12 {
		t.Fatalf("pool-capped research max turns: got %d, want 12", got)
	}
	// Explicit sidecar.mode_max_turns overrides built-in default.
	cfg.Sidecar.ModeMaxTurns = map[string]int{"research": 14}
	if got := ex.effectiveModeMaxTurns("research", "p_high", defaultResearchMaxTurns); got != 14 {
		t.Fatalf("configured research max turns: got %d, want 14", got)
	}
	if got := ex.effectiveModeMaxTurns("research", "p_low", defaultResearchMaxTurns); got != 12 {
		t.Fatalf("pool-capped configured max turns: got %d, want 12", got)
	}
	// Idle-mode research defaults to a 600s safety cap while code keeps the pool cap.
	if got := ex.sessionCap(mcp.SidecarWorkerRequest{Mode: "research", Pool: "p_high"}); got != config.DefaultResearchMaxSessionSeconds {
		t.Fatalf("default research session cap: got %d, want %d", got, config.DefaultResearchMaxSessionSeconds)
	}
	if got := ex.sessionCap(mcp.SidecarWorkerRequest{Mode: "code", Pool: "p_high"}); got != 0 {
		t.Fatalf("default code session cap must delegate to pool, got %d", got)
	}
	if b := ex.sessionBudget(mcp.SidecarWorkerRequest{Mode: "research", Pool: "p_high"}, 62, 60); !strings.Contains(b.limits, "600s safety limit") {
		t.Fatalf("research idle prompt must state 600s safety limit, got %q", b.limits)
	}
	if b := ex.sessionBudget(mcp.SidecarWorkerRequest{Mode: "code", Pool: "p_high"}, 65, 90); !strings.Contains(b.limits, "1800s safety limit") {
		t.Fatalf("code idle prompt must state 1800s safety limit, got %q", b.limits)
	}
	if got := ex.effectiveSessionTimeoutSeconds(mcp.SidecarWorkerRequest{Mode: "research", Pool: "p_low"}); got != 300 {
		t.Fatalf("effective session timeout: got %d, want 300", got)
	}
}

func TestCollectTopLevelLayoutSkipsDependenciesAndSymlinks(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	for _, d := range []string{outside, filepath.Join(repo, ".git"), filepath.Join(repo, "ops"), filepath.Join(repo, "scripts"), filepath.Join(repo, "node_modules")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"README.md", "go.mod", "package-lock.json"} {
		if err := os.WriteFile(filepath.Join(repo, f), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(repo, "sym_dir")); err != nil {
		t.Fatal(err)
	}

	dirs, files := collectTopLevelLayout(repo)
	if !slices.Equal(dirs, []string{"ops", "scripts"}) {
		t.Fatalf("dirs got %v, want [ops scripts]", dirs)
	}
	if !slices.Equal(files, []string{"README.md", "go.mod"}) {
		t.Fatalf("files got %v, want [README.md go.mod]", files)
	}
}

func TestExecuteResearchAgentInjectsLayoutSoftBudgetAndNegativeClaimRule(t *testing.T) {
	repo := t.TempDir()
	for _, d := range []string{"src", "ops", "scripts", ".codebase"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("# Rules\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p1"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"p1": {
			Mode: "worktree_agent", Kind: "anthropic_messages",
			Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m1",
			CLIBinary: "/usr/bin/true", AgentMaxTurns: 45, AgentTimeoutSeconds: 480, AgentTimeoutMode: config.AgentTimeoutModeWall,
		},
	}
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{
		cfg:  cfg,
		repo: repokernel.New(cfg, stub),
		llm:  stub,
	}

	out, err := ex.executeResearchAgent(context.Background(), mcp.SidecarWorkerRequest{
		Mode:           "research",
		AssetRef:       "repo_main",
		AssetType:      "repo",
		TargetPath:     repo,
		Pool:           "p1",
		TaskBrief:      "Inspect deployment checks and verify whether scheduled runner exists.",
		FocusQuestions: []string{"Check ops and nested scripts"},
	})
	if err != nil {
		t.Fatalf("executeResearchAgent failed: %v", err)
	}
	if out.Payload["status"] != "OK" {
		t.Fatalf("unexpected payload status: %+v", out.Payload)
	}
	if len(stub.reqs) != 1 {
		t.Fatalf("expected 1 llm request, got %d", len(stub.reqs))
	}
	req := stub.reqs[0]
	if req.Agent == nil || req.Agent.MaxTurns != defaultResearchMaxTurns {
		t.Fatalf("expected Agent.MaxTurns=%d, got %+v", defaultResearchMaxTurns, req.Agent)
	}

	var userBody map[string]any
	if err := json.Unmarshal([]byte(req.UserPrompt), &userBody); err != nil {
		t.Fatalf("invalid user prompt json: %v", err)
	}
	if _, ok := userBody["top_level_dirs"]; !ok {
		t.Fatalf("expected top_level_dirs in research prompt, got %+v", userBody)
	}
	if _, ok := userBody["top_level_files"]; !ok {
		t.Fatalf("expected top_level_files in research prompt, got %+v", userBody)
	}

	for _, mustHave := range []string{
		"hard cap of 16 turns",
		"480s wall-clock timeout",
		"DO NOT re-explore them from scratch",
		"NEGATIVE-CLAIM VERIFICATION RULE",
		"negative_claim_checks",
		"non-primary",
	} {
		if !strings.Contains(req.SystemPrompt, mustHave) {
			t.Fatalf("research system prompt missing %q", mustHave)
		}
	}
}

func TestSynthesizeFromTrajectoryForbidsUnverifiedNegativeClaims(t *testing.T) {
	stub := &stubLLM{
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if !strings.Contains(req.SystemPrompt, "negative_claim_checks") || !strings.Contains(req.SystemPrompt, "repo-wide search across non-primary and nested directories") {
				t.Fatalf("synthesis prompt missing negative-claim guardrail: %s", req.SystemPrompt)
			}
			return llm.CompletionResponse{
				Content: `{"status":"PARTIAL","summary":"partial notes","findings":[],"recommendations":[],"gaps":["full-repo sweep incomplete"]}`,
			}, nil
		},
	}
	ex := &defaultSessionExecutor{cfg: config.Default(), llm: stub}
	parsed, ok := ex.synthesizeFromTrajectory(
		context.Background(),
		mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", TaskBrief: "audit"},
		llm.CompletionResponse{AgentNotes: []string{"inspected src/main.go"}},
		map[string]any{"timed_out": true},
	)
	if !ok || parsed["status"] != "PARTIAL" {
		t.Fatalf("expected PARTIAL synthesis, got ok=%v parsed=%+v", ok, parsed)
	}
}
