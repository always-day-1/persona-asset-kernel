package sidecar

import (
	"context"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// TestWP2GateFullDraftBeforeSlim locks NUM-01: an unrequested metrics block
// carrying long business IDs must be inspected by the gate BEFORE
// slimCandidateReceipt prunes it. The worker must fail closed with a nil
// payload instead of silently dropping the field and returning OK.
func TestWP2GateFullDraftBeforeSlim(t *testing.T) {
	root := redTeamRepo(t)
	w, req := redTeamWorker(root)
	// TaskBrief deliberately does not mention metrics/指标, so slim would
	// remove the metrics block under the old order.
	req.TaskBrief = "Inspect repository for NUM-01"

	payload := map[string]any{
		"status":  "OK",
		"metrics": map[string]any{"tool_id": 900000000001, "profile": 900000000002},
	}
	w.executor = funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: payload}, nil
	}}

	res, err := w.Run(context.Background(), req)
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected OUTBOUND_REDACTION_BLOCKED before slim, got err=%v res=%+v", err, res)
	}
	if res.Payload != nil {
		t.Fatalf("blocked run must return nil payload, got %#v", res.Payload)
	}
}

// TestWP2SlimStillPrunesAfterPass confirms the post-gate slimming contract is
// preserved: a clean unrequested metrics block is removed from the returned
// payload once the full draft passes.
func TestWP2SlimStillPrunesAfterPass(t *testing.T) {
	root := redTeamRepo(t)
	w, req := redTeamWorker(root)
	req.TaskBrief = "analyse"
	w.executor = funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: map[string]any{
			"status":  "OK",
			"summary": "abstract findings only",
			"metrics": map[string]any{"sample_count": 130},
		}}, nil
	}}
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("clean draft should pass, got %v", err)
	}
	if _, ok := res.Payload["metrics"]; ok {
		t.Fatalf("unrequested metrics must be slimmed after gate pass: %+v", res.Payload)
	}
}
