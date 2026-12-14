package repokernel

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/receipt"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type mockVCS struct {
	last DraftPRRequest
}

func repoTestConfig(dir string) *config.Config {
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{dir}
	cfg.Gates.Presets["go_test"] = "go test ./..."
	cfg.Gates.Presets["go_vet"] = "go vet ./..."
	return cfg
}

func (m *mockVCS) CreateDraftPR(ctx context.Context, req DraftPRRequest) (DraftPRResult, error) {
	m.last = req
	return DraftPRResult{
		URL:    "https://git.internal.example.com/team/demo/pulls/12",
		Number: "12",
		Draft:  true,
	}, nil
}

type mockRepoLLM struct {
	calls int
	fn    func(turn int, req llm.CompletionRequest) (llm.CompletionResponse, error)
}

func (m *mockRepoLLM) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	m.calls++
	return m.fn(m.calls, req)
}

func initTempGitGoRepo(t *testing.T, remoteURL string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("symbolic-ref", "HEAD", "refs/heads/main")
	runGit("config", "user.name", "test-user")
	runGit("config", "user.email", "test@example.com")
	if remoteURL != "" {
		runGit("remote", "add", "origin", remoteURL)
	}

	files := map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.23\n",
		"calc/calc.go": `package calc

func Add(a, b int) int {
	return a - b
}
`,
		"calc/calc_test.go": `package calc

import "testing"

func TestAdd(t *testing.T) {
	if got := Add(2, 3); got != 5 {
		t.Fatalf("got %d, want 5", got)
	}
}
`,
		"protected/policy.txt": "IMMUTABLE_POLICY_V1\n",
	}
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "initial commit")
	return dir
}

func TestRepoClassifyTreeSliceAndVerifyGate(t *testing.T) {
	controlledDir := initTempGitGoRepo(t, "git@example.com:team/demo.git")
	openDir := initTempGitGoRepo(t, "https://github.com/always-day-1/open-demo.git")

	cfg := repoTestConfig(controlledDir)
	cfg.Domains.ControlledHosts = []string{"example.com"}
	vcs := &mockVCS{}
	k := New(cfg, vcs, nil)

	c1, err := k.Classify(context.Background(), controlledDir)
	if err != nil || !c1.Controlled || c1.Domain != "controlled" || c1.RepoSlug != "team/demo" {
		t.Fatalf("expected controlled classification, got %+v err=%v", c1, err)
	}
	c2, err := k.Classify(context.Background(), openDir)
	if err != nil || c2.Controlled || c2.Domain != "open" {
		t.Fatalf("expected open classification, got %+v err=%v", c2, err)
	}

	tree, err := k.Tree(context.Background(), TreeRequest{Worktree: controlledDir, MaxDepth: 3})
	if err != nil || len(tree.Entries) == 0 {
		t.Fatalf("Tree failed: %+v err=%v", tree, err)
	}

	// Every spelling of "the root" is answered, not refused: a caller that
	// writes "", "." or "./" means the same tree as an omitted subpath, and
	// failing it would cost a round trip for nothing. Traversal and .git stay
	// refused.
	for _, root := range []string{"", ".", "./", " . "} {
		same, err := k.Tree(context.Background(), TreeRequest{Worktree: controlledDir, Subpath: root, MaxDepth: 3})
		if err != nil || len(same.Entries) != len(tree.Entries) {
			t.Fatalf("root spelled %q was not answered as the root: %+v err=%v", root, same, err)
		}
	}
	for _, bad := range []string{"..", "../x", ".git", "calc/../..", "/etc"} {
		if _, err := k.Tree(context.Background(), TreeRequest{Worktree: controlledDir, Subpath: bad}); err == nil {
			t.Fatalf("subpath %q was accepted", bad)
		}
	}

	// repo_slice must block the L1 tier bound by the transport and serve L2.
	if _, err := k.Slice(context.Background(), tier.L1, SliceRequest{
		Worktree: controlledDir,
		File:     "calc/calc.go",
		Symbol:   "Add",
	}); err == nil || !strings.Contains(err.Error(), "tier_method_forbidden") {
		t.Fatalf("expected repo_slice to block L1 control plane caller, got %v", err)
	}
	sl, err := k.Slice(context.Background(), tier.L2, SliceRequest{
		Worktree: controlledDir,
		File:     "calc/calc.go",
		Symbol:   "Add",
	})
	if err != nil || !strings.Contains(sl.Content, "func Add") || sl.EndLine != 5 || sl.Truncated {
		t.Fatalf("L2 repo_slice failed: %+v err=%v", sl, err)
	}

	// VerifyGate deterministically detects failing initial go test.
	gRes, err := k.VerifyGate(context.Background(), VerifyGateRequest{
		Worktree: controlledDir,
		Gate:     "go_test",
	})
	if err != nil || gRes.Passed || gRes.ExitCode == 0 {
		t.Fatalf("expected deterministic gate failure, got %+v err=%v", gRes, err)
	}

	// VerifyGate rejects shell metacharacters.
	if _, err := k.VerifyGate(context.Background(), VerifyGateRequest{
		Worktree: controlledDir,
		Gate:     "go test ./...; echo pwn",
	}); err == nil {
		t.Fatalf("expected shell metacharacter rejection")
	}

	// DraftPR via pluggable VCS provider.
	pr, err := k.DraftPR(context.Background(), DraftPRRequest{
		Worktree: controlledDir,
		Title:    "fix: add calculation",
	})
	if err != nil || !pr.Draft || pr.URL == "" || vcs.last.RepoSlug != "team/demo" {
		t.Fatalf("DraftPR failed: %+v err=%v", pr, err)
	}
}

func TestRepoExecPacketOutOfBoundsAutoRevert(t *testing.T) {
	dir := initTempGitGoRepo(t, "https://git.internal.example.com/team/demo.git")
	cfg := repoTestConfig(dir)

	oobLLM := &mockRepoLLM{
		fn: func(turn int, req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{
				Content: `{
					"edits": [
						{"path": "calc/calc.go", "content": "package calc\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n"},
						{"path": "protected/policy.txt", "content": "TAMPERED_OUT_OF_BOUNDS\n"},
						{"path": "protected/rogue.txt", "content": "UNTRACKED_OUT_OF_BOUNDS\n"}
					]
				}`,
			}, nil
		},
	}

	k := New(cfg, nil, oobLLM)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "oob-test-1",
		Intent:        "Fix Add in calc/calc.go",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/calc.go"},
		RequiredGates: []string{"go_test"},
		MaxTurns:      3,
	})
	if r.Status != receipt.StatusOutOfBoundsReverted {
		t.Fatalf("expected OUT_OF_BOUNDS_REVERTED, got %+v", r)
	}
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt failed control-plane validation: %v", err)
	}

	// Verify protected/policy.txt was reverted and protected/rogue.txt was deleted.
	policyBytes, err := os.ReadFile(filepath.Join(dir, "protected/policy.txt"))
	if err != nil || string(policyBytes) != "IMMUTABLE_POLICY_V1\n" {
		t.Fatalf("protected/policy.txt not reverted: %q err=%v", string(policyBytes), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "protected/rogue.txt")); !os.IsNotExist(err) {
		t.Fatalf("untracked out-of-bounds file was not removed")
	}
}

func TestRepoExecPacketGateFailureBlocksOK(t *testing.T) {
	dir := initTempGitGoRepo(t, "https://git.internal.example.com/team/demo.git")
	cfg := repoTestConfig(dir)

	badCodeLLM := &mockRepoLLM{
		fn: func(turn int, req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{
				Content: `{"edits":[{"path":"calc/calc.go","content":"package calc\n\nfunc Add(a, b int) int {\n\treturn a * b\n}\n"}]}`,
			}, nil
		},
	}

	k := New(cfg, nil, badCodeLLM)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "gate-fail-1",
		Intent:        "Fix Add function",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/calc.go"},
		RequiredGates: []string{"go_test"},
		MaxTurns:      2,
	})
	if r.Status == receipt.StatusOK {
		t.Fatalf("must NEVER return OK when required gate fails")
	}
	if r.Status != receipt.StatusGateFailed {
		t.Fatalf("expected GATE_FAILED, got %+v", r)
	}
	if badCodeLLM.calls != 2 || r.Metrics.Turns != 2 {
		t.Fatalf("expected 2 bounded turns, got calls=%d metrics=%+v", badCodeLLM.calls, r.Metrics)
	}
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt failed control-plane validation: %v", err)
	}
}

func TestRepoExecPacketHappyPathPassesGate(t *testing.T) {
	dir := initTempGitGoRepo(t, "https://git.internal.example.com/team/demo.git")
	cfg := repoTestConfig(dir)

	goodLLM := &mockRepoLLM{
		fn: func(turn int, req llm.CompletionRequest) (llm.CompletionResponse, error) {
			return llm.CompletionResponse{
				Content: `{"edits":[{"path":"calc/calc.go","content":"package calc\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n"}]}`,
			}, nil
		},
	}

	k := New(cfg, nil, goodLLM)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "happy-1",
		Intent:        "Fix Add to sum a and b",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/calc.go"},
		SpecRef:       "specs/calc.md#add",
		RequiredGates: []string{"go_test"},
		MaxTurns:      3,
	})
	if r.Status != receipt.StatusOK {
		t.Fatalf("expected OK, got %+v", r)
	}
	if r.GateSummary != "PASS(gates=1/1,contract=0)" || r.Metrics.DiffFilesCount != 1 {
		t.Fatalf("unexpected receipt details: %+v", r)
	}
	raw, _ := json.Marshal(r)
	if err := receipt.ValidateControlPlaneJSON(raw); err != nil {
		t.Fatalf("receipt failed control-plane validation: %v", err)
	}
	if strings.Contains(string(raw), "func Add") {
		t.Fatalf("receipt must not leak code snippets: %s", string(raw))
	}
}

func TestRepoExecPacketIncludesFileContextAndSupportsReplacements(t *testing.T) {
	dir := initTempGitGoRepo(t, "https://git.internal.example.com/team/demo.git")
	cfg := repoTestConfig(dir)

	var sawExistingContent bool
	surgicalLLM := &mockRepoLLM{
		fn: func(turn int, req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if strings.Contains(req.UserPrompt, "return a - b") {
				sawExistingContent = true
			}
			return llm.CompletionResponse{
				Content: "Here is the edit:\n```json\n{\"edits\":[{\"path\":\"calc/calc.go\",\"replacements\":[{\"old\":\"return a - b\",\"new\":\"return a + b\"}]}]}\n```",
			}, nil
		},
	}

	k := New(cfg, nil, surgicalLLM)
	r := k.ExecPacket(context.Background(), RepoExecPacketRequest{
		TaskID:        "surgical-1",
		Intent:        "Fix Add subtraction bug",
		Worktree:      dir,
		AllowedPaths:  []string{"calc/calc.go"},
		RequiredGates: []string{"go_test"},
		MaxTurns:      2,
	})
	if !sawExistingContent {
		t.Fatalf("expected allowed_paths existing file content in the in-domain prompt")
	}
	if r.Status != receipt.StatusOK {
		t.Fatalf("expected OK, got %+v", r)
	}
}
