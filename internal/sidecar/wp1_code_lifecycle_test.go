package sidecar

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func wp1InitGitRepo(t *testing.T) string {
	t.Helper()
	parent := t.TempDir()
	repoDir := filepath.Join(parent, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "t")
	if err := os.WriteFile(filepath.Join(repoDir, "scripts", "shot.mjs"), []byte("export const wait = false;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "-m", "init")
	return repoDir
}

// B3 #8 (isolated copy): a model phase longer than a very short cleanup budget
// must still harvest and publish because harvest/write contexts are created at
// phase entry; the isolated copy is removed by the unconditional cleanup.
func TestWP1CodeHarvestPublishAfterShortBudget(t *testing.T) {
	repoDir := wp1InitGitRepo(t)
	publishTrue := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{filepath.Dir(repoDir)}
	cfg.Sidecar.CodePublish = &publishTrue
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentMaxTurns: 45},
	}
	repoK := repokernel.New(cfg, nil)

	modelSleep := 700 * time.Millisecond
	cleanupBudget := 300 * time.Millisecond
	if runtime.GOOS == "darwin" {
		// macOS /usr/bin/git (Xcode CLT shim) adds ~44-63ms per subprocess, so
		// 5-7 sequential git calls during harvest/publish exceed 300ms; scale
		// both durations while preserving modelSleep > cleanupBudget.
		modelSleep = 2000 * time.Millisecond
		cleanupBudget = 1500 * time.Millisecond
	}

	var copyPath string
	agentClient := &stubAgentLLM{
		agentPool: true,
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			if req.Agent != nil {
				// Model work outlasts the short entry budget.
				time.Sleep(modelSleep)
				copyPath = copyPathFromLaunch(t, req.Agent)
				if err := os.WriteFile(filepath.Join(copyPath, "scripts", "shot.mjs"),
					[]byte("export const wait = true;\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				return llm.CompletionResponse{
					Agent:      &llm.AgentRun{Turns: 3, ModelRequests: 3},
					AgentNotes: []string{"Updated scripts/shot.mjs to wait."},
				}, context.DeadlineExceeded
			}
			if strings.HasPrefix(req.TraceTag, "sidecar-synth-code-") {
				return llm.CompletionResponse{Content: `{"status":"OK","summary":"已更新等待逻辑。","findings":[{"path":"scripts/shot.mjs","lines":"L1-L1","symbol":"wait","claim":"等待收敛","verified":true}]}`}, nil
			}
			return llm.CompletionResponse{}, errors.New("unexpected call")
		},
	}

	worker := NewWorker(cfg, nil, repoK, agentClient, nil)
	worker.cleanupBudget = cleanupBudget
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "agent_pool", TaskBrief: "fix wait", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("harvest/publish after long model + short budget failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	if !slices.Equal(ver["modified_files"].([]string), []string{"scripts/shot.mjs"}) {
		t.Fatalf("expected harvested modified file, got %+v", ver["modified_files"])
	}
	got, _ := os.ReadFile(filepath.Join(repoDir, "scripts", "shot.mjs"))
	if string(got) != "export const wait = true;\n" {
		t.Fatalf("expected published edit in target repo, got %q", string(got))
	}
	if copyPath == "" {
		t.Fatal("test did not capture isolated copy path")
	}
	if _, statErr := os.Stat(copyPath); !os.IsNotExist(statErr) {
		t.Fatalf("isolated copy must be removed by cleanup, stat err=%v", statErr)
	}
}

// B3 #8 (legacy in-place): the guarded in-place harvest uses a fresh harvest
// context even when the model/executor phase outlasts the entry budget, covering
// the git commands in harvest.go.
func TestWP1LegacyInPlaceHarvestFreshContext(t *testing.T) {
	repoDir := wp1InitGitRepo(t)
	publishTrue := true
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{filepath.Dir(repoDir)}
	cfg.Sidecar.CodePublish = &publishTrue
	repoK := repokernel.New(cfg, nil)

	modelSleep := 500 * time.Millisecond
	cleanupBudget := 200 * time.Millisecond
	if runtime.GOOS == "darwin" {
		// Scale proportionally on macOS for Xcode CLT git shim overhead while
		// preserving modelSleep > cleanupBudget.
		modelSleep = 1600 * time.Millisecond
		cleanupBudget = 1200 * time.Millisecond
	}

	exec := funcExecutor{fn: func(ctx context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		time.Sleep(modelSleep)
		if err := os.WriteFile(filepath.Join(repoDir, "scripts", "shot.mjs"),
			[]byte("export const wait = true;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return SessionOutput{
			Payload: map[string]any{
				"status":  "OK",
				"summary": "已更新等待逻辑。",
				"findings": []any{map[string]any{
					"path": "scripts/shot.mjs", "symbol": "wait", "claim": "等待收敛", "verified": true,
				}},
			},
		}, nil
	}}

	worker := NewWorker(cfg, nil, repoK, nil, exec)
	worker.cleanupBudget = cleanupBudget
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		TaskBrief: "fix wait", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("legacy in-place harvest after short budget failed: %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	files, _ := ver["modified_files"].([]string)
	if !slices.Contains(files, "scripts/shot.mjs") {
		t.Fatalf("legacy harvest must record the modified file, got %+v", files)
	}
	got, _ := os.ReadFile(filepath.Join(repoDir, "scripts", "shot.mjs"))
	if string(got) != "export const wait = true;\n" {
		t.Fatalf("in-place edit missing: %q", string(got))
	}
}
