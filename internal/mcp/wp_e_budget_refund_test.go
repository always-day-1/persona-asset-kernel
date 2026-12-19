package mcp

import (
	"context"
	"errors"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func TestWPECodeBudgetRefundOnceOnlyForInternalHarvest(t *testing.T) {
	internalErr := repokernel.WrapHarvestError(
		"code_plan_copy_harvest", "internal/worker.go",
		errors.New("PATH_TRAVERSAL_DENIED"),
	)
	cases := []struct {
		name string
		mode string
		err  error
		want bool
	}{
		{name: "internal_path_code", mode: "code", err: internalErr, want: true},
		{name: "outbound_never", mode: "code", err: errors.New("OUTBOUND_REDACTION_BLOCKED")},
		{name: "policy_never", mode: "code", err: errors.New("MODE_DENIED")},
		{name: "budget_never", mode: "code", err: errors.New("WORKER_CALL_BUDGET_EXCEEDED")},
		{name: "research_never", mode: "research", err: internalErr},
		{name: "doc_never", mode: "doc", err: internalErr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := withSession(context.Background())
			if _, ok := reserveWorkerCall(ctx, 3); !ok {
				t.Fatal("reserve failed")
			}
			used, refunded := refundWorkerCall(ctx, tc.mode, tc.err)
			if refunded != tc.want {
				t.Fatalf("refund=%v want %v (used=%d)", refunded, tc.want, used)
			}
			wantUsed := 1
			if tc.want {
				wantUsed = 0
			}
			if got := currentWorkerCalls(ctx); got != wantUsed {
				t.Fatalf("used=%d want %d", got, wantUsed)
			}
			_, again := refundWorkerCall(ctx, "code", internalErr)
			if tc.want && again {
				t.Fatal("a second refund must never be granted after the quota was used")
			}
			if !tc.want && !again {
				t.Fatal("non-refundable errors must not consume the one-time internal-error refund")
			}
		})
	}
}

func TestWPECodeBudgetRefundOnceAcrossSharedBridgeBudget(t *testing.T) {
	budget := &workerBudget{}
	first := &session{budget: budget}
	second := &session{budget: budget}
	ctxFirst := context.WithValue(context.Background(), sessionKey{}, first)
	ctxSecond := context.WithValue(context.Background(), sessionKey{}, second)
	if _, ok := reserveWorkerCall(ctxFirst, 3); !ok {
		t.Fatal("reserve first failed")
	}
	if _, ok := reserveWorkerCall(ctxSecond, 3); !ok {
		t.Fatal("reserve second failed")
	}
	internalErr := repokernel.WrapHarvestError("code_publish", "a/b.go", errors.New("REPO_BASE_CHANGED"))
	if used, ok := refundWorkerCall(ctxFirst, "code", internalErr); !ok || used != 1 {
		t.Fatalf("first refund used=%d ok=%v", used, ok)
	}
	if _, ok := refundWorkerCall(ctxSecond, "code", internalErr); ok {
		t.Fatal("shared bridge budget must allow only one refund across reconnects")
	}
	if got := currentWorkerCalls(ctxSecond); got != 1 {
		t.Fatalf("shared used=%d want 1", got)
	}
}
