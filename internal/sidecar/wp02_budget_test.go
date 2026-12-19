package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func cleanResearchOutput() SessionOutput {
	return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "核实完成"}}
}

func researchReq(pool string) mcp.SidecarWorkerRequest {
	return mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "a", TaskBrief: "x", Pool: pool}
}

func TestWP02GlobalWorkerSemaphoreQueueTimeout(t *testing.T) {
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return cleanResearchOutput(), nil
	}})
	w.workerSlots = make(chan struct{}, 1)
	w.queueTimeout = 80 * time.Millisecond

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	w.executor = funcExecutor{fn: func(ctx context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		once.Do(func() { close(started) })
		<-release
		return cleanResearchOutput(), nil
	}}

	run1 := make(chan error, 1)
	go func() {
		_, err := w.Run(context.Background(), researchReq("p"))
		run1 <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first worker did not start")
	}

	start := time.Now()
	_, err := w.Run(context.Background(), researchReq("p"))
	if err == nil || err.Error() != mcp.CodeServerBusy {
		t.Fatalf("second run err=%v, want %s", err, mcp.CodeServerBusy)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("queue wait %v not bounded", d)
	}
	close(release)
	select {
	case err := <-run1:
		if err != nil {
			t.Fatalf("first run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first run did not finish")
	}
}

func TestWP02FallbackBlockedWhenBudgetRemainingInsufficient(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fb_pool"}
	var runs atomic.Int32
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{fn: func(_ context.Context, req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		runs.Add(1)
		if req.Pool == "primary" {
			return SessionOutput{}, errors.New(redaction.CodeBlocked)
		}
		return cleanResearchOutput(), nil
	}})
	w.modelBudget = 60 * time.Second
	base := time.Now()
	// The shared deadline is ~base+60s; lie about the clock so only ~1s of
	// budget remains, below the fallback floor of 30s.
	w.now = func() time.Time { return base.Add(59 * time.Second) }

	_, err := w.Run(context.Background(), researchReq("primary"))
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("want original blocked error, got %v", err)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("fallback must not start with insufficient budget, runs=%d", got)
	}
}

func TestWP02FallbackBlockedWhenModelBudgetExpired(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fb_pool"}
	var runs atomic.Int32
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{fn: func(ctx context.Context, req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		runs.Add(1)
		if req.Pool == "primary" {
			<-ctx.Done() // consume the whole shared model budget
			return SessionOutput{}, errors.New(redaction.CodeBlocked)
		}
		return cleanResearchOutput(), nil
	}})
	w.modelBudget = 120 * time.Millisecond

	start := time.Now()
	_, err := w.Run(context.Background(), researchReq("primary"))
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("want blocked error after budget expiry, got %v", err)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("expired budget must prevent fallback replay, runs=%d", got)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("budget expiry took too long")
	}
}

func TestWP02FallbackAllowedPureClock(t *testing.T) {
	deadline := time.Unix(1_800_000_100, 0)
	now := time.Unix(1_800_000_000, 0)
	if !fallbackBudgetAllowed(now, deadline, 30*time.Second) {
		t.Fatal("100s remaining should allow fallback")
	}
	if fallbackBudgetAllowed(now.Add(80*time.Second), deadline, 30*time.Second) {
		t.Fatal("20s remaining must block fallback")
	}
	if !fallbackBudgetAllowed(now, time.Time{}, 30*time.Second) {
		t.Fatal("no deadline means unlimited budget")
	}
}

func TestWP02EarlyTransientMarkerGating(t *testing.T) {
	transient429 := fmt.Errorf("inner agent early upstream transient: %w", &llm.UpstreamHTTPError{Status: 429, RetryAfter: time.Second})
	// Zero turns and zero modifications -> eligible marker.
	if got := markEarlyTransient(transient429, 0, 0); !isEarlyTransientPoolSwitch(got) {
		t.Fatal("zero-turn zero-mod transient must be marked")
	}
	// Any turn or modification disqualifies the whole-session replay.
	if got := markEarlyTransient(transient429, 1, 0); isEarlyTransientPoolSwitch(got) {
		t.Fatal("one turn must disqualify pool switch")
	}
	if got := markEarlyTransient(transient429, 0, 3); isEarlyTransientPoolSwitch(got) {
		t.Fatal("modifications must disqualify pool switch")
	}
	// Non-transient / policy errors are never marked.
	policy := errors.New("POLICY_DENIED: outside whitelist")
	if got := markEarlyTransient(policy, 0, 0); isEarlyTransientPoolSwitch(got) {
		t.Fatal("policy denial must not be marked")
	}
	// The marker carries the fallback reason used by Run.
	if reason := fallbackReason(markEarlyTransient(transient429, 0, 0)); reason != CodeUpstreamTransientEarly {
		t.Fatalf("fallback reason %q", reason)
	}
}
