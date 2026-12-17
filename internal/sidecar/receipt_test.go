package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func initReceiptRepo(t *testing.T) (string, string) {
	t.Helper()
	parentDir := t.TempDir()
	repoDir := filepath.Join(parentDir, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "t")
	_ = os.WriteFile(filepath.Join(repoDir, "scripts", "app.mjs"), []byte("export const a = 1;\nexport const b = 2;\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")
	return parentDir, repoDir
}

func copyPathFromLaunch(t *testing.T, spec *llm.AgentSpec) string {
	t.Helper()
	cmd, err := spec.Launch(context.Background(), nil, []string{"/bin/true"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+2 < len(cmd.Args); i++ {
		if cmd.Args[i] == "--bind" && cmd.Args[i+2] == "/work" {
			return cmd.Args[i+1]
		}
	}
	// On macOS Seatbelt, the launcher runs directly in the isolated work copy via cmd.Dir.
	if cmd.Dir != "" && cmd.Dir != "/" {
		return cmd.Dir
	}
	t.Fatal("no work copy bind")
	return ""
}

func TestWorkerCodeReceiptCarriesDiffStatTestRunAndStripsArtifacts(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	publish := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publish
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentTimeoutSeconds: 300},
	}
	var sessionTimeout int
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil {
			return llm.CompletionResponse{}, errors.New("unexpected call")
		}
		sessionTimeout = req.Agent.SessionTimeoutSeconds
		work := copyPathFromLaunch(t, req.Agent)
		_ = os.WriteFile(filepath.Join(work, "scripts", "app.mjs"), []byte("export const a = 1;\nexport const b = 3;\nexport const c = 4;\n"), 0o644)
		_ = os.WriteFile(filepath.Join(work, "scripts", "zz_scratch_test.mjs"), []byte("probe\n"), 0o644)
		_ = os.WriteFile(filepath.Join(work, "scripts", "app_bin"), []byte("\x7fELF\x02\x01binary"), 0o755)
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"Updated scripts/app.mjs constants.","findings":[]}`,
			Agent:   &llm.AgentRun{Turns: 9, ModelRequests: 9},
			AgentTestRuns: []llm.TestRunSummary{
				{Category: "node_test", Status: "failed", ExitCode: 1, Passed: 3, Failed: 1, CountUnit: "tests"},
				{Category: "node_test", Status: "passed", Passed: 4, CountUnit: "tests"},
			},
		}, nil
	}}
	worker := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, nil)
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "agent_pool", TaskBrief: "bump b", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sessionTimeout != config.DefaultCodeSessionTimeoutSeconds {
		t.Fatalf("code session limit %d, want %d over the 300 s pool limit", sessionTimeout, config.DefaultCodeSessionTimeoutSeconds)
	}
	ver := res.Payload["verification"].(map[string]any)
	if !slices.Equal(ver["modified_files"].([]string), []string{"scripts/app.mjs"}) {
		t.Fatalf("modified_files %v", ver["modified_files"])
	}
	if !slices.Equal(ver["stripped_artifacts"].([]string), []string{"scripts/app_bin", "scripts/zz_scratch_test.mjs"}) {
		t.Fatalf("stripped_artifacts %v", ver["stripped_artifacts"])
	}
	stat := ver["diff_stat"].(*repokernel.DiffStat)
	if stat.FilesChanged != 1 || stat.Insertions != 2 || stat.Deletions != 1 {
		t.Fatalf("diff_stat %+v", stat)
	}
	run := ver["test_run_summary"].(llm.TestRunSummary)
	if run.Status != "passed" || run.Passed != 4 || ver["test_runs_observed"] != 2 {
		t.Fatalf("test_run_summary %+v observed=%v", run, ver["test_runs_observed"])
	}
	for _, rel := range []string{"scripts/app_bin", "scripts/zz_scratch_test.mjs"} {
		if _, err := os.Stat(filepath.Join(repoDir, rel)); !os.IsNotExist(err) {
			t.Fatalf("%s was published", rel)
		}
	}
	encoded, _ := json.Marshal(res.Payload)
	if strings.Contains(string(encoded), "export const") {
		t.Fatal("receipt leaked source text")
	}
}

func TestWorkerSessionTimeoutFollowsModeConfiguration(t *testing.T) {
	cfg := config.Default()
	cfg.InnerLLM.DefaultPool = "p"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{"p": {Mode: "worktree_agent", AgentTimeoutSeconds: 300}}
	cfg.Sidecar.ModeTimeoutSeconds = map[string]int{"research": 1200}
	ex := &defaultSessionExecutor{cfg: cfg}
	for mode, want := range map[string]int{"code": 900, "research": 1200, "doc": 0} {
		if got := ex.sessionTimeout(mcp.SidecarWorkerRequest{Mode: mode}); got != want {
			t.Errorf("mode %s: %d, want %d", mode, got, want)
		}
	}
}

func TestSanitizeReceiptReplacesOnlyRefusedLeaves(t *testing.T) {
	gate := redaction.New(redaction.Config{})
	clean := map[string]any{"modified_files": []string{"scripts/app.mjs"}, "reverted_count": 0}
	if got := sanitizeReceipt(gate, clean); got["modified_files"].([]string)[0] != "scripts/app.mjs" {
		t.Fatalf("clean receipt changed: %+v", got)
	}
	hexName := "testdata/" + strings.Repeat("ab", 21) + ".json"
	dirty := map[string]any{
		"modified_files": []string{"scripts/app.mjs", hexName},
		"diff_stat":      &repokernel.DiffStat{FilesChanged: 1, Files: []repokernel.FileDiffStat{{Path: hexName, Status: "added", Added: 3}}},
	}
	got := sanitizeReceipt(gate, dirty)
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), strings.Repeat("ab", 21)) || !strings.Contains(string(encoded), "scripts/app.mjs") || !strings.Contains(string(encoded), `"added":3`) {
		t.Fatalf("unexpected sanitized receipt %s", encoded)
	}
	if verdict := gate.InspectJSON(map[string]any{"verification": got}); !verdict.Passed {
		t.Fatalf("sanitized receipt still refused: %+v", verdict.Violations)
	}
}

func TestRewriterReceivesRuleCategoryBrief(t *testing.T) {
	var captured llm.CompletionRequest
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		captured = req
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"fixed"}`}, nil
	}}
	worker := NewWorker(config.Default(), nil, nil, client, nil)
	gate := redaction.New(redaction.Config{})
	draft := map[string]any{"summary": "see /srv/app/main.go and /srv/app/util.go", "findings": []any{map[string]any{"claim": "```go\nx := 1\n```"}}}
	verdict := gate.InspectJSON(draft)
	if _, err := worker.rewriteBlockedPayload(context.Background(), "p", redaction.RewriteRequest{Round: 1, MaxTokens: 8192, Draft: draft, Feedback: verdict.RewriteFeedback()}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(captured.SystemPrompt, "TARGETED RULE BRIEF") {
		t.Fatal("system prompt lacks the targeted rule brief")
	}
	var user struct {
		Brief    []redaction.CategoryBrief       `json:"rule_category_brief"`
		Feedback []redaction.RewriteFeedbackItem `json:"violations_to_fix"`
	}
	if err := json.Unmarshal([]byte(captured.UserPrompt), &user); err != nil {
		t.Fatal(err)
	}
	categories := map[string]redaction.CategoryBrief{}
	for _, b := range user.Brief {
		categories[b.Category] = b
	}
	if pb := categories["plan_a_boundary"]; !slices.Contains(pb.FieldPaths, "summary") || !slices.Contains(pb.Rules, "HOST_ABS_PATH_DENIED") || pb.Guidance == "" {
		t.Fatalf("plan_a_boundary brief %+v", pb)
	}
	if rs := categories["raw_source"]; !slices.Contains(rs.FieldPaths, "findings[0].claim") || !slices.Contains(rs.FieldNames, "claim") {
		t.Fatalf("raw_source brief %+v", rs)
	}
	briefJSON, _ := json.Marshal(user.Brief)
	if strings.Contains(string(briefJSON), "/srv/app") || strings.Contains(string(briefJSON), "x := 1") {
		t.Fatalf("brief echoed offending text: %s", briefJSON)
	}
	for _, item := range user.Feedback {
		if item.RuleID == "HOST_ABS_PATH_DENIED" && item.Occurrences != 2 {
			t.Fatalf("expected 2 path occurrences, got %+v", item)
		}
	}
}
