package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func commandMCPFixture(t *testing.T, timeoutSeconds int, script string) (*Worker, *config.Config) {
	t.Helper()
	cfg := wp1CancelConfig()
	cfg.InnerLLM.Pools["cmd"] = config.LLMPoolConfig{
		Kind: "command", Command: "/bin/sh", Args: []string{"-c", script},
		Model: "cmd-test", MaxTokens: 128, TimeoutSeconds: timeoutSeconds,
	}
	cfg.Sidecar.DocPool = "cmd"
	cfg.Sidecar.AllowedPools = []string{"cmd"}
	cfg.Sidecar.DefaultPool = "cmd"
	prov := &memoryDocProvider{
		docID: "sandbox-doc-1", title: "受控副本", revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
		},
	}
	router := llm.NewRouter(cfg.InnerLLM)
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, router, funcExecutor{
		fn: func(ctx context.Context, req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			_, err := router.Complete(ctx, llm.CompletionRequest{Pool: req.Pool, UserPrompt: "ping"})
			return SessionOutput{}, err
		},
	})
	w.AuditLog = nil
	return w, cfg
}

func invokeWorkerMCP(t *testing.T, ctx context.Context, cfg *config.Config, w *Worker, logPath string) mcpEnvelope {
	t.Helper()
	srv := mcp.NewServer(cfg, nil, nil, w)
	if logPath != "" {
		logger, err := auditlog.New(logPath)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetSecurityLogger(logger)
	}
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "l2_worker_run", "arguments": map[string]any{
			"mode": "doc", "asset_ref": "target_doc", "task_brief": "命令池取消",
		}},
	})
	type reply struct{ raw []byte }
	ch := make(chan reply, 1)
	go func() {
		resp := srv.HandleMessage(ctx, tier.L1, raw)
		b, _ := json.Marshal(resp)
		ch <- reply{raw: b}
	}()
	select {
	case got := <-ch:
		var env mcpEnvelope
		if err := json.Unmarshal(got.raw, &env); err != nil {
			t.Fatalf("bad response %s: %v", got.raw, err)
		}
		return env
	case <-time.After(15 * time.Second):
		t.Fatal("MCP response did not arrive")
	}
	return mcpEnvelope{}
}

func assertCommandBudgetFacts(t *testing.T, sc map[string]any, wantCode string) {
	t.Helper()
	if sc["code"] != wantCode || sc["error_code"] != wantCode {
		t.Fatalf("double code=%v/%v want %s", sc["code"], sc["error_code"], wantCode)
	}
	if sc["phase"] != "worker_run" {
		t.Fatalf("phase=%v want worker_run (no doc fields for model/command stop)", sc["phase"])
	}
	if sc["started"] != true || sc["budget_reserved"] != true {
		t.Fatalf("started/budget_reserved missing: %+v", sc)
	}
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget == nil || budget["scope"] != "daemon_process" {
		t.Fatalf("live budget missing: %+v", sc)
	}
	if seq, _ := budget["reservation_seq"].(float64); seq != 1 {
		t.Fatalf("reservation_seq=%v want 1: %+v", budget["reservation_seq"], budget)
	}
	for _, key := range []string{"operation_id", "changed_sections", "write_started", "partial"} {
		if _, exists := sc[key]; exists {
			t.Fatalf("non-doc command stop must not carry %q: %+v", key, sc)
		}
	}
}

func TestMCPCommandPoolCancelAndDeadlineAccounting(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		dir := t.TempDir()
		ready := filepath.Join(dir, "ready")
		script := fmt.Sprintf("printf x > '%s'; exec sleep 30", ready)
		w, cfg := commandMCPFixture(t, 60, script)
		logPath := filepath.Join(t.TempDir(), "audit.jsonl")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// invokeWorkerMCP blocks until response, so cancel from a watcher that
		// waits for the child's ready file.
		go func() {
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(ready); err == nil {
					cancel()
					return
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
		env := invokeWorkerMCP(t, ctx, cfg, w, logPath)
		if !env.Result.IsError {
			t.Fatal("cancel must be a tool error result")
		}
		assertCommandBudgetFacts(t, env.Result.StructuredContent, "REQUEST_CANCELLED")
		if reason := env.Result.StructuredContent["reason"]; reason != "cancelled" {
			t.Fatalf("reason=%v want cancelled", reason)
		}
		assertCommandAudit(t, logPath, auditlog.ResultCancelled, "REQUEST_CANCELLED")
	})

	t.Run("deadline", func(t *testing.T) {
		dir := t.TempDir()
		ready := filepath.Join(dir, "ready")
		script := fmt.Sprintf("printf x > '%s'; exec sleep 30", ready)
		w, cfg := commandMCPFixture(t, 1, script)
		logPath := filepath.Join(t.TempDir(), "audit.jsonl")
		env := invokeWorkerMCP(t, context.Background(), cfg, w, logPath)
		if !env.Result.IsError {
			t.Fatal("deadline must be a tool error result")
		}
		assertCommandBudgetFacts(t, env.Result.StructuredContent, "DEADLINE_EXCEEDED")
		if reason := env.Result.StructuredContent["reason"]; reason != "deadline_exceeded" {
			t.Fatalf("reason=%v want deadline_exceeded", reason)
		}
		assertCommandAudit(t, logPath, auditlog.ResultTimeout, "DEADLINE_EXCEEDED")
	})
}

func assertCommandAudit(t *testing.T, path, wantResult, wantCode string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) != nil || ev["event"] != auditlog.EventWorkerRun {
			continue
		}
		found = true
		if ev["result"] != wantResult || ev["error_code"] != wantCode {
			t.Fatalf("worker_run audit=%+v want %s/%s", ev, wantResult, wantCode)
		}
	}
	if !found {
		t.Fatalf("missing worker_run audit in %s", b)
	}
}
