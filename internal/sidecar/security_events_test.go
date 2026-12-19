package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

const securityCanary = "CANARYLEAKSECRET9f8e7d6c5b4a39281706"

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWorkerEmitsSanitizedRedactionVerdictAndNeverRawSecret(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	logger, err := auditlog.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: map[string]any{
				"status":  "OK",
				"summary": "token sk-proj-" + securityCanary + " must not leave the kernel",
			}}, nil
		},
	})
	w.Security = logger

	_, runErr := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "evo_repo", TaskBrief: "brief containing " + securityCanary,
	})
	if runErr == nil || runErr.Error() != redaction.CodeBlocked {
		t.Fatalf("expected block %q, got %v", redaction.CodeBlocked, runErr)
	}
	raw := readLog(t, logPath)
	if strings.Contains(raw, securityCanary) {
		t.Fatalf("raw canary secret leaked into security JSONL:\n%s", raw)
	}
	if !strings.Contains(raw, auditlog.EventRedactionVerdict) {
		t.Fatalf("missing redaction_verdict event:\n%s", raw)
	}
	if !strings.Contains(raw, `"passed":false`) {
		t.Fatalf("expected failed verdict in log:\n%s", raw)
	}
	if !strings.Contains(raw, "field_path_count") {
		t.Fatalf("expected sanitized field path count instead of raw paths:\n%s", raw)
	}
	if strings.Contains(raw, "field_paths") {
		t.Fatalf("raw field paths must not be logged:\n%s", raw)
	}
	info, _ := os.Stat(logPath)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("log perm %o", info.Mode().Perm())
	}
}

func TestWorkerEmitsStructuredPoolFallback(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	logger, _ := auditlog.New(logPath)
	cfg := config.Default()
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "pool_b"}
	agentCalls := 0
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			agentCalls++
			return SessionOutput{Payload: map[string]any{
				"summary": "sk-proj-" + securityCanary + "-first-attempt-blocked",
			}}, nil
		},
	})
	// The single fallback-pool draft repair cleans the secret; it is a plain
	// completion, not a second agent execution.
	w.llm = &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Pool == "pool_b" {
			return llm.CompletionResponse{Content: `{"patches":{"summary":"clean abstract result"}}`}, nil
		}
		return llm.CompletionResponse{Content: `{"patches":{"summary":"sk-proj-` + securityCanary + `-still-blocked"}}`}, nil
	}}
	w.Security = logger

	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "evo_repo", Pool: "pool_a", TaskBrief: "analyse",
	})
	if err != nil {
		t.Fatalf("draft repair should succeed: %v", err)
	}
	if agentCalls != 1 {
		t.Fatalf("gate block must not re-run the agent, calls=%d", agentCalls)
	}
	if !res.Fallback {
		t.Fatal("result should be marked fallback")
	}
	raw := readLog(t, logPath)
	if !strings.Contains(raw, auditlog.EventPoolFallback) || !strings.Contains(raw, `"to_pool":"pool_b"`) {
		t.Fatalf("missing structured fallback event:\n%s", raw)
	}
	if strings.Contains(raw, securityCanary) {
		t.Fatalf("canary leaked:\n%s", raw)
	}
}
