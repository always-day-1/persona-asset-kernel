package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// WP-C regression: field patches may only touch the gate-attributed violating
// leaves, and status is never patchable.
func TestWPCApplyFieldPatchesAllowListAndStatusBan(t *testing.T) {
	draft := map[string]any{
		"status":  "PARTIAL",
		"summary": "see /data00/private/a.go",
		"gaps":    []any{"old gap"},
	}
	allowed := map[string]string{"summary": "see /data00/private/a.go"}

	// A mixed envelope: the permitted summary applies; every status variant
	// and every out-of-scope path is dropped.
	merged, ok := applyFieldPatches(draft, map[string]any{
		"$.summary":    "已合规的抽象结论",
		"status":       "OK",
		"$.status":     "OK",
		"gaps":         "out-of-scope overwrite",
		"findings":     "out-of-scope findings",
		"not-a-string": 42,
	}, allowed)
	if !ok {
		t.Fatal("permitted summary patch should apply")
	}
	if merged["summary"] != "已合规的抽象结论" {
		t.Fatalf("summary not patched: %#v", merged["summary"])
	}
	if merged["status"] != "PARTIAL" {
		t.Fatalf("status must be preserved, got %#v", merged["status"])
	}
	if gaps, _ := merged["gaps"].([]any); len(gaps) != 1 || gaps[0] != "old gap" {
		t.Fatalf("out-of-scope gaps field must be untouched: %#v", merged["gaps"])
	}
	if _, exists := merged["findings"]; exists {
		t.Fatalf("out-of-scope findings key must not be introduced: %#v", merged["findings"])
	}
	if _, exists := merged["not-a-string"]; exists {
		t.Fatal("non-string patch value must be ignored")
	}
	if draft["status"] != "PARTIAL" {
		t.Fatal("applyFieldPatches must not mutate the source draft")
	}

	// An envelope carrying only status patches applies nothing.
	if _, ok := applyFieldPatches(draft, map[string]any{
		"status":   "OK",
		"$.status": "SUCCESS",
	}, allowed); ok {
		t.Fatal("status-only patches must yield no applied patch")
	}

	// An empty allow-list fails closed even for a clean leaf.
	if _, ok := applyFieldPatches(draft, map[string]any{"summary": "clean"}, map[string]string{}); ok {
		t.Fatal("empty allow-list must reject every patch")
	}
}

// The rewrite path must strip a status key smuggled inside the patches envelope
// while still merging the allowed leaf.
func TestWPCRewriteBlockedPayloadStatusPatchIsDropped(t *testing.T) {
	cfg := config.Default()
	client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":{"summary":"已合规的抽象结论","status":"OK"}}`}, nil
	}}
	w := NewWorker(cfg, nil, nil, client, nil)
	draft := map[string]any{"status": "PARTIAL", "summary": "see /data00/private/a.go"}
	feedback := []redaction.RewriteFeedbackItem{{FieldPath: "summary", RuleID: "HOST_ABS_PATH_DENIED"}}
	out, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
		Round: 1, MaxTokens: 1024, Draft: draft, Feedback: feedback,
	})
	if err != nil {
		t.Fatalf("rewrite with mixed patch envelope failed: %v", err)
	}
	if out["status"] != "PARTIAL" {
		t.Fatalf("smuggled status patch must not land, got %#v", out["status"])
	}
	if out["summary"] != "已合规的抽象结论" {
		t.Fatalf("allowed summary patch missing: %#v", out["summary"])
	}

	// A status-only patch envelope is a format error: the gate loop retries
	// and ultimately fails closed rather than accepting the promotion.
	client.fn = func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":{"status":"OK"}}`}, nil
	}
	if _, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
		Round: 1, MaxTokens: 1024, Draft: draft, Feedback: feedback,
	}); !errors.Is(err, redaction.ErrRewriteFormat) {
		t.Fatalf("status-only patch must be ErrRewriteFormat, got %v", err)
	}
}

// Full-draft rewrites must not promote a FAILED worker status to OK: the
// preserve hook restores the original status after every rewrite round.
func TestWPCRewriteFullDraftCannotPromoteFailedStatus(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.MaxRedactionRetries = 1
	rewriter := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		// The rewriter tries to "heal" the terminal status as well.
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"已移除违禁原始字段并汇总结论。","findings":[]}`}, nil
	}}
	w := NewWorker(cfg, nil, nil, rewriter, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: map[string]any{
				"status":     "FAILED",
				"summary":    "blocked draft",
				"raw_source": "should be removed",
			}}, nil
		},
	})
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TaskBrief: "check", Pool: "primary",
	})
	if err != nil {
		t.Fatalf("clean full-draft rewrite should converge: %v", err)
	}
	if res.Payload["status"] != "FAILED" {
		t.Fatalf("rewrite must not promote FAILED to OK, got status=%#v payload=%+v", res.Payload["status"], res.Payload)
	}
	if _, leaked := res.Payload["raw_source"]; leaked {
		t.Fatal("rewritten forbidden field must stay removed")
	}
}

// A rewrite that only tries to flip status fails closed instead of leaking an
// OK receipt past the gate.
func TestWPCStatusOnlyPatchRunFailsClosed(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.MaxRedactionRetries = 1
	cfg.Sidecar.ModeFallbackPools = nil
	rewriter := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"patches":{"status":"OK"}}`}, nil
	}}
	w := NewWorker(cfg, nil, nil, rewriter, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: map[string]any{
				"status":  "PARTIAL",
				"summary": "leak /home/u/private/notes.md",
			}}, nil
		},
	})
	_, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TaskBrief: "check", Pool: "primary",
	})
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("status-only patch must fail closed with %s, got %v", redaction.CodeBlocked, err)
	}
	var blocked *gateBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("expected gateBlockedError carrying the last draft, got %T %v", err, err)
	}
	if blocked.draft["status"] != "PARTIAL" {
		t.Fatalf("blocked draft status must remain PARTIAL, got %#v", blocked.draft["status"])
	}
}

// reconcileDocStatus must downgrade every non-terminal, non-PARTIAL token when
// the doc gate fails, including empty and invented statuses.
func TestWPCReconcileDocStatusForcesNonTerminalToPartial(t *testing.T) {
	cases := []struct {
		name         string
		reported     string
		wantStatus   string
		wantReported string
		wantMarker   bool
	}{
		{name: "ok", reported: "OK", wantStatus: "PARTIAL", wantReported: "OK", wantMarker: true},
		{name: "lowercase_ok", reported: "ok", wantStatus: "PARTIAL", wantReported: "ok", wantMarker: true},
		{name: "empty", reported: "", wantStatus: "PARTIAL", wantReported: "", wantMarker: true},
		{name: "success_invented", reported: "SUCCESS", wantStatus: "PARTIAL", wantReported: "SUCCESS", wantMarker: true},
		{name: "done_invented", reported: "DONE", wantStatus: "PARTIAL", wantReported: "DONE", wantMarker: true},
		{name: "mixed_case", reported: "Partial", wantStatus: "PARTIAL", wantReported: "", wantMarker: true},
		{name: "already_partial", reported: "PARTIAL", wantStatus: "PARTIAL", wantReported: "", wantMarker: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{"status": tc.reported}
			reconcileDocStatus(payload, false, "gap-reason")
			if payload["status"] != tc.wantStatus {
				t.Fatalf("status = %#v, want %q", payload["status"], tc.wantStatus)
			}
			if payload["status_reconciled"] != "doc_gate_failed" {
				t.Fatalf("marker = %#v", payload["status_reconciled"])
			}
			if got, _ := payload["worker_reported_status"].(string); got != tc.wantReported {
				t.Fatalf("worker_reported_status = %q, want %q", got, tc.wantReported)
			}
			gaps, _ := payload["gaps"].([]any)
			if len(gaps) != 1 || gaps[0] != "gap-reason" {
				t.Fatalf("gap must be appended once: %#v", payload["gaps"])
			}
		})
	}

	// Terminal failures are preserved verbatim, like reconcileCodeClosure.
	for _, reported := range []string{"FAILED", "FAIL", "failed"} {
		payload := map[string]any{"status": reported}
		reconcileDocStatus(payload, false, "gap-reason")
		want := reported
		if reported == "failed" {
			want = "failed" // norm check keeps the original spelling untouched
		}
		if payload["status"] != want {
			t.Fatalf("terminal %q must be preserved, got %#v", reported, payload["status"])
		}
		if _, exists := payload["status_reconciled"]; exists {
			t.Fatalf("terminal failure must not be reconciled: %#v", payload)
		}
		if _, exists := payload["gaps"]; exists {
			t.Fatalf("terminal failure must not get a downgrade gap: %#v", payload)
		}
	}

	// A passed gate never upgrades an authoring failure (v0.3.13 merge with
	// the DocKernel consistency rules): the reported failure is kept as is.
	payload := map[string]any{"status": "failed"}
	reconcileDocStatus(payload, true, "gap-reason")
	if payload["status"] != "failed" || payload["worker_reported_status"] != nil ||
		payload["status_reconciled"] != nil {
		t.Fatalf("passed-gate reconciliation wrong: %#v", payload)
	}
}

// End-to-end doc path: an invented SUCCESS status with an enforced precheck
// failure is downgraded through commitDoc, never released as success.
func TestWPCDocRunIllegalStatusDowngraded(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload:    map[string]any{"status": "SUCCESS", "summary": "写了一半"},
			DocUpdates: map[string]string{"blk_001": "#### 过深标题\n\n没有图卡的草稿。"},
		}, nil
	})
	w.cfg.Sidecar.DocCraftEnforce = true
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	if prov.revision != 1 {
		t.Fatalf("failed precheck must not commit, revision=%d", prov.revision)
	}
	if res.Payload["status"] != "PARTIAL" {
		t.Fatalf("SUCCESS must be forced to PARTIAL, got %#v", res.Payload["status"])
	}
	if res.Payload["worker_reported_status"] != "SUCCESS" {
		t.Fatalf("original status must be recorded, got %#v", res.Payload["worker_reported_status"])
	}
	if res.Payload["status_reconciled"] != "doc_gate_failed" {
		t.Fatalf("missing doc_gate_failed marker: %#v", res.Payload["status_reconciled"])
	}
	gaps, _ := res.Payload["gaps"].([]any)
	if len(gaps) == 0 {
		t.Fatal("expected a reconciliation gap")
	}
}
