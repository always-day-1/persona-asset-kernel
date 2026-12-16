package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// callFresh issues l2_worker_run on a brand-new session, as an L1 client that
// reconnects to l1.sock before every call would.
func callFresh(srv *Server) *rpcResponse {
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "l2_worker_run",
			"arguments": map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect"},
		},
	})
	return srv.HandleMessage(withSession(context.Background()), tier.L1, raw)
}

func blockingWorker() *stubSidecarWorker {
	return &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, errors.New(redaction.CodeBlocked)
	}}
}

func TestRedactionBreakerOpensAcrossReconnects(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := blockingWorker()
	srv := NewServer(cfg, nil, nil, worker)
	for i := 0; i < cfg.Sidecar.RedactionBreakerThreshold; i++ {
		assertToolErrorCode(t, callFresh(srv), redaction.CodeBlocked)
	}
	assertToolErrorCode(t, callFresh(srv), CodeRedactionCircuitOpen)
	if len(worker.calls) != cfg.Sidecar.RedactionBreakerThreshold {
		t.Fatalf("open breaker must not dispatch the worker: %d calls", len(worker.calls))
	}
}

func TestRedactionBreakerCountsGateBackstop(t *testing.T) {
	cfg := newSidecarTestConfig()
	leaking := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": "see /data00/home/dev/repo/main.go"}}, nil
	}}
	srv := NewServer(cfg, nil, nil, leaking)
	for i := 0; i < cfg.Sidecar.RedactionBreakerThreshold; i++ {
		assertToolErrorCode(t, callFresh(srv), redaction.CodeBlocked)
	}
	assertToolErrorCode(t, callFresh(srv), CodeRedactionCircuitOpen)
}

func TestRedactionBreakerResetsOnDeliveredResult(t *testing.T) {
	cfg := newSidecarTestConfig()
	block := true
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		if block {
			return SidecarWorkerResult{}, errors.New(redaction.CodeBlocked)
		}
		return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": "核实完成"}}, nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	n := cfg.Sidecar.RedactionBreakerThreshold
	for round := 0; round < 3; round++ {
		block = true
		for i := 0; i < n-1; i++ {
			assertToolErrorCode(t, callFresh(srv), redaction.CodeBlocked)
		}
		block = false
		if resp := callFresh(srv); resp.Result.(map[string]any)["isError"] == true {
			t.Fatalf("round %d: delivered result refused: %+v", round, resp.Result)
		}
	}
}

func TestRedactionBreakerIgnoresOtherErrors(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, errors.New("L2_WORKER_TIMEOUT")
	}}
	srv := NewServer(cfg, nil, nil, worker)
	for i := 0; i < 2*cfg.Sidecar.RedactionBreakerThreshold; i++ {
		assertToolErrorCode(t, callFresh(srv), "L2_WORKER_TIMEOUT")
	}
}

func TestRedactionBreakerClosesAfterCooldown(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, blockingWorker())
	now := time.Unix(1_800_000_000, 0)
	srv.breaker.now = func() time.Time { return now }
	for i := 0; i < cfg.Sidecar.RedactionBreakerThreshold; i++ {
		callFresh(srv)
	}
	assertToolErrorCode(t, callFresh(srv), CodeRedactionCircuitOpen)
	now = now.Add(time.Duration(cfg.Sidecar.RedactionBreakerCooldownSeconds)*time.Second - time.Second)
	assertToolErrorCode(t, callFresh(srv), CodeRedactionCircuitOpen)
	now = now.Add(2 * time.Second)
	assertToolErrorCode(t, callFresh(srv), redaction.CodeBlocked)
}

func TestRedactionBreakerDisabled(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.RedactionBreakerThreshold = -1
	srv := NewServer(cfg, nil, nil, blockingWorker())
	if srv.breaker != nil {
		t.Fatal("threshold -1 must disable the breaker")
	}
	for i := 0; i < 20; i++ {
		assertToolErrorCode(t, callFresh(srv), redaction.CodeBlocked)
	}
}
