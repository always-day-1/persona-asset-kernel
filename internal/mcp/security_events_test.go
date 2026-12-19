package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func newEventServer(t *testing.T, worker SidecarWorker) (*Server, string) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "security.jsonl")
	logger, err := auditlog.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	srv.SetSecurityLogger(logger)
	return srv, logPath
}

func readEventLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestServerEmitsWorkerRunEventWithTimingAndConcurrency(t *testing.T) {
	srv, logPath := newEventServer(t, &stubSidecarWorker{})
	resp := callFresh(srv)
	if resp.Result.(map[string]any)["isError"] == true {
		t.Fatalf("expected success: %+v", resp.Result)
	}
	raw := readEventLog(t, logPath)
	if !strings.Contains(raw, `"event":"worker_run"`) {
		t.Fatalf("missing worker_run event: %s", raw)
	}
	for _, want := range []string{
		`"mode":"research"`, `"asset_ref":"repo_main"`, `"result":"ok"`,
		`"duration_ms"`, `"concurrency"`, `"concurrency_peak"`, `"started_at"`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("worker_run event missing %s:\n%s", want, raw)
		}
	}
}

func TestServerEmitsRawIdentifierDecisionWithoutEchoingPayload(t *testing.T) {
	const canary = "raw-canary-host-7f3a9c.example.invalid"
	srv, logPath := newEventServer(t, &stubSidecarWorker{})
	rawReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name": "l2_worker_run",
			"arguments": map[string]any{
				"mode": "research", "asset_ref": "repo_main",
				"task_brief": "see https://" + canary + "/path",
			},
		},
	})
	resp := srv.HandleMessage(withSession(context.Background()), tier.L1, rawReq)
	result, _ := resp.Result.(map[string]any)
	if result == nil || result["isError"] != true {
		t.Fatalf("expected recoverable raw-identifier rejection: %+v", resp)
	}
	log := readEventLog(t, logPath)
	if !strings.Contains(log, auditlog.DecisionRawIdentifierRejected) {
		t.Fatalf("missing raw_identifier decision: %s", log)
	}
	if strings.Contains(log, canary) {
		t.Fatalf("raw identifier value leaked into decision log:\n%s", log)
	}
}

func TestServerEmitsFinalLeakBlockedDecision(t *testing.T) {
	const canary = "final-leak-canary-2b8e.example.invalid"
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{Payload: map[string]any{
			"status": "OK", "summary": "aggregate result https://" + canary + "/x",
		}}, nil
	}}
	srv, logPath := newEventServer(t, worker)
	// Bypass the inner gate so the deterministic outer leaksToL1 backstop is
	// the decision point under test.
	srv.sidecarGate = nil
	resp := callFresh(srv)
	if resp.Error == nil || resp.Error.Message != CodeControlPlaneLeakBlocked {
		t.Fatalf("expected outer control-plane leak block, got %+v", resp)
	}
	log := readEventLog(t, logPath)
	if !strings.Contains(log, auditlog.DecisionFinalLeakBlocked) {
		t.Fatalf("missing final_leak_blocked decision: %s", log)
	}
	if strings.Contains(log, canary) {
		t.Fatalf("leaked payload value into event log:\n%s", log)
	}
}

func TestServerEmitsBudgetExceededDecisionOnSameSession(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv, logPath := newEventServer(t, &stubSidecarWorker{})
	ctx := withSession(context.Background())
	for i := 0; i < cfg.Sidecar.MaxWorkerCalls+1; i++ {
		raw, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": i + 1, "method": "tools/call",
			"params": map[string]any{
				"name":      "l2_worker_run",
				"arguments": map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect"},
			},
		})
		srv.HandleMessage(ctx, tier.L1, raw)
	}
	log := readEventLog(t, logPath)
	if !strings.Contains(log, auditlog.DecisionBudgetExceeded) {
		t.Fatalf("missing budget-exceeded decision:\n%s", log)
	}
	if !strings.Contains(log, `"result":"budget_exceeded"`) {
		t.Fatalf("missing budget_exceeded category:\n%s", log)
	}
}

func TestServerEmitsBudgetAndCircuitDecisions(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := blockingWorker()
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	logger, _ := auditlog.New(logPath)
	srv := NewServer(cfg, nil, nil, worker)
	srv.SetSecurityLogger(logger)
	// Exhaust the breaker threshold across fresh sessions.
	for i := 0; i < cfg.Sidecar.RedactionBreakerThreshold; i++ {
		callFresh(srv)
	}
	callFresh(srv) // open circuit
	log := readEventLog(t, logPath)
	if !strings.Contains(log, auditlog.DecisionCircuitOpen) {
		t.Fatalf("missing circuit-open decision:\n%s", log)
	}
	if !strings.Contains(log, `"result":"circuit_open"`) {
		t.Fatalf("missing circuit_open worker result category:\n%s", log)
	}
}
