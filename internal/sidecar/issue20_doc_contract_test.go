package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type issue20PatchHookProvider struct {
	*memoryDocProvider
	onPatch func(req dockernel.PatchRequest) (dockernel.PatchResult, error, bool)
}

func (p *issue20PatchHookProvider) Patch(ctx context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	if p.onPatch != nil {
		if res, err, handled := p.onPatch(req); handled {
			return res, err
		}
	}
	return p.memoryDocProvider.Patch(ctx, req)
}

// TestIssue20WriteDisabledReachesL1WithoutReconcile verifies that
// DOC_WRITE_DISABLED flows end-to-end from provider -> dockernel -> sidecar ->
// mcp L1 envelope as a bare code with zero-write, no reconciliation, and no
// fallback/retry.
func TestIssue20WriteDisabledReachesL1WithoutReconcile(t *testing.T) {
	runs := 0
	w, base := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		runs++
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "尝试更新"},
			DocUpdates: map[string]string{"blk_001": goodDocBody},
		}, nil
	})
	prov := &issue20PatchHookProvider{
		memoryDocProvider: base,
		onPatch: func(req dockernel.PatchRequest) (dockernel.PatchResult, error, bool) {
			return dockernel.PatchResult{
				DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
				Applied: false, Uncertain: false, ErrorCode: dockernel.CodeWriteDisabled,
			}, nil, true
		},
	}
	w.docs = dockernel.New(w.cfg, prov, nil)

	srv := mcp.NewServer(w.cfg, w.docs, nil, w)
	reqBytes, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name": "l2_worker_run",
			"arguments": map[string]any{
				"mode": "doc", "asset_ref": "target_doc", "task_brief": "更新决策章节",
			},
		},
	})
	resp := srv.HandleMessage(context.Background(), tier.L1, reqBytes)
	raw, _ := json.Marshal(resp.Result)
	var body struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if !body.IsError || len(body.Content) != 1 || body.Content[0].Text != dockernel.CodeWriteDisabled {
		t.Fatalf("expected bare L1 code DOC_WRITE_DISABLED, got %s", raw)
	}
	if body.Structured["code"] != dockernel.CodeWriteDisabled || body.Structured["provider_code"] != dockernel.CodeWriteDisabled || body.Structured["recoverable"] != false {
		t.Fatalf("DOC_WRITE_DISABLED structured details drifted: %+v", body.Structured)
	}
	if body.Structured["uncertain"] != nil || body.Structured["partial"] != nil {
		t.Fatalf("zero-write DOC_WRITE_DISABLED must not set uncertain/partial: %+v", body.Structured)
	}
	if runs != 1 || base.revision != 1 {
		t.Fatalf("must run once and leave document untouched: runs=%d rev=%d", runs, base.revision)
	}
}

// TestIssue20OperationConflictBlocksReplayAndFallback verifies that
// DOC_OPERATION_CONFLICT (even with uncertain=false from the provider) sets
// DocReconcileRequired=true, write_unknown=true, retryable=false, and stops
// automatic replay or pool fallback.
func TestIssue20OperationConflictBlocksReplayAndFallback(t *testing.T) {
	runs := 0
	w, base := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		runs++
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "更新两个章节"},
			DocUpdates: map[string]string{"blk_001": goodDocBody, "blk_002": "新的附注"},
		}, nil
	})
	prov := &issue20PatchHookProvider{
		memoryDocProvider: base,
		onPatch: func(req dockernel.PatchRequest) (dockernel.PatchResult, error, bool) {
			if req.SectionID == "blk_002" {
				return dockernel.PatchResult{
					DocID: req.DocID, SectionID: req.SectionID, OperationID: req.OperationID,
					Applied: false, Uncertain: false, ErrorCode: dockernel.CodeOperationConflict,
				}, nil, true
			}
			return dockernel.PatchResult{}, nil, false
		},
	}
	w.docs = dockernel.New(w.cfg, prov, nil)

	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatalf("reconcile receipt should return in payload, got err=%v", err)
	}
	if runs != 1 || !res.DocReconcileRequired {
		t.Fatalf("expected single run with DocReconcileRequired=true, got runs=%d reconcile=%v", runs, res.DocReconcileRequired)
	}
	g := docGate(t, res.Payload)
	if res.Payload["status"] != "PARTIAL" || g["reconcile_required"] != true || g["write_unknown"] != true ||
		g["retryable"] != false || g["applied_count"] != 1 || g["commit_code"] != dockernel.CodeWriteUncertain ||
		g["provider_code"] != dockernel.CodeOperationConflict {
		t.Fatalf("unexpected doc_gate receipt for DOC_OPERATION_CONFLICT: %+v", res.Payload)
	}
}

// TestIssue20ConfiguredProtectedSectionsEndToEnd verifies that kernel-configured
// domains.doc_protected_sections fail closed in sidecar mode=doc when missing.
func TestIssue20ConfiguredProtectedSectionsEndToEnd(t *testing.T) {
	w, base := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "更新"},
			DocUpdates: map[string]string{"blk_001": goodDocBody},
		}, nil
	})
	w.cfg.Sidecar.ModeFallbackPools = nil
	w.cfg.Domains.DocProtectedSections = map[string][]string{
		base.docID: {"missing_sec_id"},
	}
	if err := w.cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	w.docs = dockernel.New(w.cfg, base, nil)
	_, err := w.Run(context.Background(), docRequest(primaryPool))
	if err == nil || !strings.Contains(err.Error(), dockernel.CodeProtectedSectionMissing) {
		t.Fatalf("expected %s fail-closed error, got %v", dockernel.CodeProtectedSectionMissing, err)
	}
	if base.revision != 1 {
		t.Fatalf("document must not be modified when configured protected ID is missing: rev=%d", base.revision)
	}
}
