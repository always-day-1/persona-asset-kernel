package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func wp04CodeReq(repo string, pool string) mcp.SidecarWorkerRequest {
	return mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repo,
		Pool: pool, TaskBrief: "fix app", AllowedPaths: []string{"scripts/"},
	}
}

// TestWP04CodeGateBlockedPublishesNothingAndNeverFallback is the P0 ordering
// guarantee: the agent edits the isolated copy, the outbound gate blocks the
// report, and the target tree stays byte-identical while no pool retry runs.
func TestWP04CodeGateBlockedPublishesNothingAndNeverFallback(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.MaxRedactionRetries = 1
	cfg.Sidecar.ModeFallbackPools = map[string]string{"code": "code_fallback"}
	repoK := repokernel.New(cfg, nil)

	var agentSessions int
	var rewriteCalls int
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent != nil {
			agentSessions++
			cmd, err := req.Agent.Launch(context.Background(), nil, []string{"/bin/true"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			copyPath := ""
			for i := 0; i+2 < len(cmd.Args); i++ {
				if cmd.Args[i] == "--bind" && cmd.Args[i+2] == "/work" {
					copyPath = cmd.Args[i+1]
				}
			}
			if copyPath == "" {
				t.Fatal("no copy bind")
			}
			if err := os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 99;\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"leak /home/u/private/notes.md","findings":[]}`,
				Agent:   &llm.AgentRun{Turns: 2, ModelRequests: 2},
			}, nil
		}
		rewriteCalls++
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"still leaks /home/u/private/notes.md","findings":[]}`}, nil
	}}

	worker := NewWorker(cfg, nil, repoK, client, nil)
	audit := &bytes.Buffer{}
	worker.AuditLog = audit

	_, err := worker.Run(context.Background(), wp04CodeReq(repoDir, "code_primary"))
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected %s, got %v", redaction.CodeBlocked, err)
	}
	if agentSessions != 1 {
		t.Fatalf("code security failure must not trigger whole-order rerun, agent sessions=%d rewrites=%d", agentSessions, rewriteCalls)
	}
	if audit.Len() != 0 {
		t.Fatalf("no fallback audit line expected, got %q", audit.String())
	}
	got, _ := os.ReadFile(filepath.Join(repoDir, "scripts", "app.mjs"))
	if string(got) != "export const a = 1;\nexport const b = 2;\n" {
		t.Fatalf("target tree must be untouched after gate block, got %q", string(got))
	}
}

// TestWP04CodePublishFalseMarksDiscardedAndClosesFalse verifies the truthful
// delivery receipt even when the worker reports OK with a green test receipt.
func TestWP04CodePublishFalseMarksDiscardedAndClosesFalse(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	publishFalse := false
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publishFalse
	repoK := repokernel.New(cfg, nil)

	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil {
			return llm.CompletionResponse{}, errors.New("unexpected rewrite call")
		}
		cmd, err := req.Agent.Launch(context.Background(), nil, []string{"/bin/true"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		copyPath := ""
		for i := 0; i+2 < len(cmd.Args); i++ {
			if cmd.Args[i] == "--bind" && cmd.Args[i+2] == "/work" {
				copyPath = cmd.Args[i+1]
			}
		}
		_ = os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 1;\nexport const b = 3;\n"), 0o644)
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"updated app constant and tests pass","findings":[]}`,
			Agent:   &llm.AgentRun{Turns: 4, ModelRequests: 4},
			AgentTestRuns: []llm.TestRunSummary{
				{Category: "go_test", Status: "passed", Passed: 12, CountUnit: "tests"},
			},
		}, nil
	}}

	worker := NewWorker(cfg, nil, repoK, client, nil)
	res, err := worker.Run(context.Background(), wp04CodeReq(repoDir, "code_primary"))
	if err != nil {
		t.Fatalf("clean discarded run should succeed with receipt, got %v", err)
	}
	ver := res.Payload["verification"].(map[string]any)
	if ver["delivery"] != "discarded" {
		t.Fatalf("expected delivery=discarded, got %+v", ver["delivery"])
	}
	if ver["closure_ready"] != false {
		t.Fatalf("closure_ready must be forced false when nothing is delivered, got %+v", ver["closure_ready"])
	}
	// Verification closure itself is still true: the fresh counted green test
	// is valid evidence; only delivery (publish=false) is undone. The final
	// reconcile must therefore not downgrade the top-level OK to PARTIAL.
	if ver["verification_ready"] != true {
		t.Fatalf("verification_ready must stay true for a fresh counted green run, got %+v", ver["verification_ready"])
	}
	if res.Payload["status"] != "OK" {
		t.Fatalf("green discarded-but-verified run must keep OK status, got %v", res.Payload["status"])
	}
	if ver["published"] != false {
		t.Fatalf("published flag must remain false, got %+v", ver["published"])
	}
	gaps, _ := res.Payload["gaps"].([]any)
	var joined string
	for _, g := range gaps {
		joined += fmt.Sprint(g)
	}
	if !strings.Contains(joined, "已丢弃") || !strings.Contains(joined, "未发布") {
		t.Fatalf("gaps must state the changes were discarded/undelivered: %v", res.Payload["gaps"])
	}
	got, _ := os.ReadFile(filepath.Join(repoDir, "scripts", "app.mjs"))
	if string(got) != "export const a = 1;\nexport const b = 2;\n" {
		t.Fatalf("target must remain untouched in publish=false, got %q", got)
	}
}

// TestWP04CodeThinkingExhaustedWithoutEditsKeepsAvailabilityFallback proves the
// thinking-budget pool retry survives only when no file work exists.
func TestWP04CodeThinkingExhaustedWithoutEditsKeepsFallback(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.ModeFallbackPools = map[string]string{"code": "code_fallback"}
	repoK := repokernel.New(cfg, nil)

	var pools []string
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil {
			return llm.CompletionResponse{}, errors.New("unexpected non-agent call")
		}
		pools = append(pools, req.Pool)
		if req.Pool == "code_primary" {
			return llm.CompletionResponse{}, fmt.Errorf("%s: thinking only", llm.CodeThinkingExhausted)
		}
		cmd, err := req.Agent.Launch(context.Background(), nil, []string{"/bin/true"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		copyPath := ""
		for i := 0; i+2 < len(cmd.Args); i++ {
			if cmd.Args[i] == "--bind" && cmd.Args[i+2] == "/work" {
				copyPath = cmd.Args[i+1]
			}
		}
		_ = os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 2;\n"), 0o644)
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"done","findings":[]}`,
			Agent:   &llm.AgentRun{Turns: 2, ModelRequests: 2},
		}, nil
	}}
	worker := NewWorker(cfg, nil, repoK, client, nil)
	res, err := worker.Run(context.Background(), wp04CodeReq(repoDir, "code_primary"))
	if err != nil {
		t.Fatalf("fallback recovery failed: %v", err)
	}
	if strings.Join(pools, ",") != "code_primary,code_fallback" {
		t.Fatalf("expected thinking retry once on fallback, got %v", pools)
	}
	routing := res.Payload["pool_routing"].(map[string]any)
	if routing["pool"] != "code_fallback" || routing["fallback_reason"] != llm.CodeThinkingExhausted {
		t.Fatalf("unexpected routing: %+v", routing)
	}
}

func TestWP04FallbackPolicyCodeSafetyNeverRetries(t *testing.T) {
	thinking := llm.CodeThinkingExhausted
	cases := []struct {
		name   string
		mode   string
		err    error
		reason string
		want   bool
	}{
		{"code blocked", "code", errors.New(redaction.CodeBlocked), redaction.CodeBlocked, false},
		{"code blocked wrapped", "code", &codeTerminalError{cause: errors.New(redaction.CodeBlocked), filesModified: 3}, redaction.CodeBlocked, false},
		{"code thinking no edits", "code", &codeTerminalError{cause: fmt.Errorf("%s: x", thinking), filesModified: 0}, thinking, true},
		{"code thinking with edits", "code", &codeTerminalError{cause: fmt.Errorf("%s: x", thinking), filesModified: 2}, thinking, false},
		{"doc blocked never whole-replays", "doc", errors.New(redaction.CodeBlocked), redaction.CodeBlocked, false},
		{"research blocked never whole-replays", "research", errors.New(redaction.CodeBlocked), redaction.CodeBlocked, false},
	}
	for _, tc := range cases {
		if got := fallbackPolicyAllowed(tc.mode, tc.err, tc.reason); got != tc.want {
			t.Fatalf("%s: fallbackAllowed=%v want %v", tc.name, got, tc.want)
		}
	}
}
