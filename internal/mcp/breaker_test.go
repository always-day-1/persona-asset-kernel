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

func TestRedactionBreakerRollingWindowIgnoresSuccessAndExpiry(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, errors.New(redaction.CodeBlocked)
	}})
	now := time.Unix(1_800_000_000, 0)
	srv.breaker.now = func() time.Time { return now }
	n := cfg.Sidecar.RedactionBreakerThreshold

	// n-1 blocks inside the window, interleaved with a delivered success:
	// the success must NOT erase the blocks.
	for i := 0; i < n-1; i++ {
		assertToolErrorCode(t, callFresh(srv), redaction.CodeBlocked)
	}
	// A successful probe-free call is recorded but changes nothing.
	srv.breaker.record(breakerPermit{generation: srv.breaker.generation}, breakerOutcomeSuccess)
	// One more block still reaches the threshold and opens.
	assertToolErrorCode(t, callFresh(srv), redaction.CodeBlocked)
	assertToolErrorCode(t, callFresh(srv), CodeRedactionCircuitOpen)

	// A fresh breaker: blocks older than the rolling window expire and do not
	// accumulate toward opening.
	b := newRedactionBreaker(n, time.Minute, time.Minute)
	clock := time.Unix(1_700_000_000, 0)
	b.now = func() time.Time { return clock }
	p, ok := b.allow()
	if !ok {
		t.Fatal("closed breaker must accept")
	}
	for range n - 1 {
		b.record(p, breakerOutcomeBlocked)
	}
	clock = clock.Add(2 * time.Minute) // beyond the 1-minute window
	p, ok = b.allow()
	if !ok {
		t.Fatal("closed breaker after window must accept")
	}
	b.record(p, breakerOutcomeBlocked)
	if b.state != breakerClosed {
		t.Fatalf("expired blocks must not open the breaker, state %v", b.state)
	}
}

func TestRedactionBreakerGenerationDropsStaleRecords(t *testing.T) {
	b := newRedactionBreaker(2, time.Minute, time.Hour)
	clock := time.Unix(1_800_000_000, 0)
	b.now = func() time.Time { return clock }

	p1, ok := b.allow()
	if !ok {
		t.Fatal("first accept")
	}
	b.record(p1, breakerOutcomeBlocked) // 1/2
	p2, ok := b.allow()
	if !ok {
		t.Fatal("second accept")
	}
	b.record(p2, breakerOutcomeBlocked) // opens -> generation bumps
	if b.state != breakerOpen {
		t.Fatalf("want open, got %v", b.state)
	}
	// A late success from the old generation must not close/reset the breaker.
	b.record(p1, breakerOutcomeSuccess)
	if b.state != breakerOpen {
		t.Fatalf("stale success must be ignored, state %v", b.state)
	}
	// A late block from the old generation must not extend openUntil.
	openUntil := b.openUntil
	b.record(p2, breakerOutcomeBlocked)
	if !b.openUntil.Equal(openUntil) {
		t.Fatal("stale record moved openUntil")
	}
}

func TestRedactionBreakerHalfOpenSingleProbeSuccessCloses(t *testing.T) {
	b := newRedactionBreaker(1, time.Minute, time.Hour)
	clock := time.Unix(1_800_000_000, 0)
	b.now = func() time.Time { return clock }

	p, _ := b.allow()
	b.record(p, breakerOutcomeBlocked) // threshold 1 -> open
	if _, ok := b.allow(); ok {
		t.Fatal("must stay open during cooldown")
	}
	clock = clock.Add(time.Minute + time.Second)
	probe, ok := b.allow()
	if !ok || !probe.probe {
		t.Fatalf("cooldown end must accept exactly one probe, ok=%v probe=%v", ok, probe.probe)
	}
	// A second caller while the probe is in flight is denied.
	if _, ok := b.allow(); ok {
		t.Fatal("half-open must allow only one probe")
	}
	b.record(probe, breakerOutcomeSuccess)
	if b.state != breakerClosed {
		t.Fatalf("successful probe must close, state %v", b.state)
	}
	// New epoch accepts normally again.
	if _, ok := b.allow(); !ok {
		t.Fatal("closed after probe success must accept")
	}
}

func TestRedactionBreakerHalfOpenProbeBlockReopens(t *testing.T) {
	b := newRedactionBreaker(1, time.Minute, time.Hour)
	clock := time.Unix(1_800_000_000, 0)
	b.now = func() time.Time { return clock }
	p, _ := b.allow()
	b.record(p, breakerOutcomeBlocked)
	clock = clock.Add(time.Minute + time.Second)
	probe, _ := b.allow()
	b.record(probe, breakerOutcomeBlocked)
	if b.state != breakerOpen {
		t.Fatalf("failed probe must reopen, state %v", b.state)
	}
	want := clock.Add(time.Minute)
	if !b.openUntil.Equal(want) {
		t.Fatalf("reopen openUntil %v want %v", b.openUntil, want)
	}
}

func TestRedactionBreakerHalfOpenInconclusiveRearmsProbe(t *testing.T) {
	b := newRedactionBreaker(1, time.Minute, time.Hour)
	clock := time.Unix(1_800_000_000, 0)
	b.now = func() time.Time { return clock }
	p, _ := b.allow()
	b.record(p, breakerOutcomeBlocked)
	clock = clock.Add(time.Minute + time.Second)
	probe, _ := b.allow()
	b.record(probe, breakerOutcomeInconclusive) // 429/timeout: not a block
	if b.state != breakerHalfOpen {
		t.Fatalf("inconclusive probe stays half-open, state %v", b.state)
	}
	// The probe slot is re-armed: the next caller becomes the probe.
	probe2, ok := b.allow()
	if !ok || !probe2.probe {
		t.Fatalf("next call must re-arm probe, ok=%v", ok)
	}
	b.record(probe2, breakerOutcomeSuccess)
	if b.state != breakerClosed {
		t.Fatal("a later successful probe must close")
	}
}

func TestRedactionBreakerDoesNotCountUpstreamErrors(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, errors.New("UPSTREAM_RATE_LIMITED: status 429")
	}}
	srv := NewServer(cfg, nil, nil, worker)
	for i := 0; i < 3*cfg.Sidecar.RedactionBreakerThreshold; i++ {
		resp := callFresh(srv)
		assertToolErrorCode(t, resp, "UPSTREAM_RATE_LIMITED")
	}
	if srv.breaker != nil && srv.breaker.state != breakerClosed {
		t.Fatalf("429/upstream errors must not open the breaker: %v", srv.breaker.state)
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
