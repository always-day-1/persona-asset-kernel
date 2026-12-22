package sidecar

import (
	"context"

	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// Shorthand that only tests call, for production functions with more arguments.

func inspectOutbound(g *redaction.Gate, payload map[string]any) redaction.Verdict {
	return inspectOutboundView(g, payload, nil)
}

func verifyFindings(payload map[string]any, check anchorChecker, questions int) evidenceReport {
	return verifyFindingsMode(payload, check, questions, false)
}

// fallbackDraftRepair is fallbackTargetedRepair without the audit trail.
func (w *Worker) fallbackDraftRepair(
	ctx context.Context,
	req mcp.SidecarWorkerRequest,
	gate *redaction.Gate,
	draft map[string]any,
	verdict redaction.Verdict,
	rewrites int,
	maxTokens int,
	preserve func(map[string]any),
) (repaired map[string]any, attempted bool, ok bool) {
	res := w.fallbackTargetedRepair(ctx, req, gate, draft, verdict, rewrites, 0, maxTokens, preserve)
	return res.payload, res.attempted, res.ok
}
