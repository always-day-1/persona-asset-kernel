package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func TestSelectAuthoritativeTestRunPreservesCountsAcrossTrailingVet(t *testing.T) {
	// 1) go_test passed (12 tests) followed by go_vet passed (0 counts) -> preserves go_test counts.
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", ExitCode: 0, Passed: 12, CountUnit: "tests"},
		{Category: "go_vet", Status: "passed", ExitCode: 0},
	}
	got := selectAuthoritativeTestRun(runs)
	if got.Category != "go_test" || got.Passed != 12 || got.CountUnit != "tests" {
		t.Fatalf("expected go_test counts preserved across trailing go_vet, got %+v", got)
	}

	// 2) Failing trailing go_vet is NEVER hidden by an earlier passing go_test.
	failVet := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", ExitCode: 0, Passed: 12, CountUnit: "tests"},
		{Category: "go_vet", Status: "failed", ExitCode: 1},
	}
	got = selectAuthoritativeTestRun(failVet)
	if got.Category != "go_vet" || got.Status != "failed" || got.ExitCode != 1 {
		t.Fatalf("failing go_vet must stay authoritative, got %+v", got)
	}

	// 3) Pre-edit Stale go_test is NEVER promoted past a post-edit go_vet.
	staleRuns := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", ExitCode: 0, Passed: 12, CountUnit: "tests", Stale: true},
		{Category: "go_vet", Status: "passed", ExitCode: 0},
	}
	got = selectAuthoritativeTestRun(staleRuns)
	if got.Category != "go_vet" {
		t.Fatalf("stale pre-edit go_test must not be promoted, got %+v", got)
	}

	// 4) addCodeReceipt attaches recent_test_runs (capped at maxRecentTestRuns).
	many := []llm.TestRunSummary{
		{Category: "go_build", Status: "passed"},
		{Category: "go_test", Status: "failed", ExitCode: 1, Failed: 1, CountUnit: "tests", Stale: true},
		{Category: "go_test", Status: "failed", ExitCode: 1, Failed: 2, CountUnit: "tests", Stale: true},
		{Category: "go_vet", Status: "passed"},
		{Category: "go_test", Status: "passed", Passed: 8, CountUnit: "tests"},
		{Category: "go_vet", Status: "passed"},
		{Category: "tsc", Status: "passed"},
	}
	meta := map[string]any{}
	addCodeReceipt(meta, repokernel.HarvestScopeResult{}, many)
	summary := meta["test_run_summary"].(llm.TestRunSummary)
	if summary.Category != "go_test" || summary.Passed != 8 {
		t.Fatalf("unexpected authoritative summary: %+v", summary)
	}
	recent := meta["recent_test_runs"].([]llm.TestRunSummary)
	if len(recent) != maxRecentTestRuns {
		t.Fatalf("expected %d recent_test_runs, got %d", maxRecentTestRuns, len(recent))
	}
}

func TestCodeAgentPromptIncludesLayoutBudgetWorkflowAndFrontLoadedRedaction(t *testing.T) {
	repo := t.TempDir()
	for _, d := range []string{"src", "scripts"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/demo\n"), 0o600); err != nil {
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
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}

	_, parsed, err := ex.runCodeAgentInCopy(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repo, Pool: "p1",
		TaskBrief: "Fix edge case and add regression test", AllowedPaths: []string{"src/"},
	}, repo)
	if err != nil || parsed == nil {
		t.Fatalf("runCodeAgentInCopy failed: err=%v parsed=%+v", err, parsed)
	}
	req := stub.reqs[0]
	var body map[string]any
	if err := json.Unmarshal([]byte(req.UserPrompt), &body); err != nil {
		t.Fatalf("invalid code user prompt json: %v", err)
	}
	if _, ok := body["top_level_dirs"]; !ok {
		t.Fatalf("code prompt missing top_level_dirs: %+v", body)
	}
	if _, ok := body["top_level_files"]; !ok {
		t.Fatalf("code prompt missing top_level_files: %+v", body)
	}
	for _, must := range []string{
		"FOUR-PHASE ENGINEERING WORKFLOW",
		"900s wall-clock timeout",
		"<budget-notice>",
		"STRICT FINAL JSON CONTRACT",
		"OUTBOUND REDACTION & ABSTRACTION RULES",
		"ZERO raw JSON/YAML/CSV/log/trace records",
		"ZERO labeled entity IDs",
		"ZERO versioned resource keys",
		"ALWAYS run the targeted verbose test suite covering all modified packages or modules LAST",
		"WITHOUT piping output through",
	} {
		if !strings.Contains(req.SystemPrompt, must) {
			t.Fatalf("code system prompt missing %q", must)
		}
	}
}

func TestResearchDocAndSynthPromptsFrontLoadRedactionAndBatching(t *testing.T) {
	repo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(repo, "ops"), 0o700)
	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p1"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"p1": {
			Mode: "worktree_agent", Kind: "anthropic_messages",
			Endpoint: "http://127.0.0.1:8080/v1/messages", Model: "m1",
			CLIBinary: "/usr/bin/true", AgentMaxTurns: 45, AgentTimeoutSeconds: 480,
		},
	}
	stub := &agentCapableStubLLM{}
	ex := &defaultSessionExecutor{cfg: cfg, repo: repokernel.New(cfg, stub), llm: stub}

	// Research prompt check.
	if _, err := ex.executeResearchAgent(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TargetPath: repo, Pool: "p1", TaskBrief: "inspect",
	}); err != nil {
		t.Fatalf("executeResearchAgent: %v", err)
	}
	resSys := stub.reqs[0].SystemPrompt
	for _, must := range []string{
		"NEVER waste turns calling only 1 Read/Grep/Glob per turn",
		"DEEP AUDIT & INVARIANT DISCIPLINE",
		"rewrite the baseline alongside the subject",
		"NEVER stop after 3 to 8 illustrative examples",
		"STRICT FINAL JSON CONTRACT",
		"OUTBOUND REDACTION & ABSTRACTION RULES",
		"ZERO raw JSON/YAML/CSV/log/trace records",
	} {
		if !strings.Contains(resSys, must) {
			t.Fatalf("research prompt missing %q", must)
		}
	}

	// Doc prompt check.
	if _, _, err := ex.runDocAgentInWorkspace(
		context.Background(),
		mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "target_doc", Pool: "p1", TaskBrief: "update doc"},
		repo,
		[]map[string]any{{"section_id": "s1", "heading": "H1", "protected": false}},
		[]string{"sections/s1.md"},
		nil,
		2,
		nil,
	); err != nil {
		t.Fatalf("runDocAgentInWorkspace: %v", err)
	}
	docSys := stub.reqs[1].SystemPrompt
	for _, must := range []string{
		"NEVER read or write sections one-by-one",
		"<budget-notice>",
		"STRICT FINAL JSON CONTRACT",
		"OUTBOUND REDACTION & ABSTRACTION RULES",
	} {
		if !strings.Contains(docSys, must) {
			t.Fatalf("doc prompt missing %q", must)
		}
	}

	// Synthesis prompt check.
	synthStub := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		for _, must := range []string{
			"OUTBOUND REDACTION & ABSTRACTION RULES",
			"ZERO raw JSON/YAML/CSV/log/trace records",
			"ZERO versioned resource keys",
			"starting with '{' and ending with '}'",
		} {
			if !strings.Contains(req.SystemPrompt, must) {
				t.Fatalf("synth prompt missing %q", must)
			}
		}
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"ok","findings":[]}`}, nil
	}}
	exSynth := &defaultSessionExecutor{cfg: cfg, llm: synthStub}
	if _, ok := exSynth.synthesizeFromTrajectory(
		context.Background(),
		mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", TaskBrief: "check"},
		llm.CompletionResponse{AgentNotes: []string{"note"}},
		nil,
	); !ok {
		t.Fatal("expected synthesis to succeed")
	}
}
