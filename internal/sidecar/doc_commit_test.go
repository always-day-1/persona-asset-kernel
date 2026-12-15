package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

const goodDocBody = "# 结论与待决策项\n\n结论：建议推进下一步。\n\n" +
	`<svg viewBox="0 0 600 200"><text x="10" y="20">Card 1</text></svg>` + "\n" +
	`<svg viewBox="0 0 600 200"><text x="10" y="20">Card 2</text></svg>`

func docFixture(t *testing.T, fn func(req mcp.SidecarWorkerRequest, snap *dockernel.WorkspaceSnapshot) (SessionOutput, error)) (*Worker, *memoryDocProvider) {
	t.Helper()
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}
	cfg.Sidecar.ModeFallbackPools = map[string]string{"doc": fallbackPool}
	prov := &memoryDocProvider{
		docID: "sandbox-doc-1", title: "受控副本", revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
			{SectionID: "blk_002", Heading: "附注", Level: 1, Content: "旁注"},
			{SectionID: "audit_anchor", Heading: "归档保护区", Level: 1, Protected: true, Content: "审计锚点，禁止更新。"},
		},
	}
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, nil, funcExecutor{
		fn: func(_ context.Context, req mcp.SidecarWorkerRequest, snap *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return fn(req, snap)
		},
	})
	w.MinDocCards = 2
	w.AuditLog = nil
	return w, prov
}

func docGate(t *testing.T, payload map[string]any) map[string]any {
	t.Helper()
	return payload["verification"].(map[string]any)["doc_gate"].(map[string]any)
}

// A run the OutboundRedactionGate blocks must not touch the document.
func TestDocBlockedRunWritesNothing(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "leak /home/u/private/notes.md"},
			DocUpdates: map[string]string{"blk_001": goodDocBody},
		}, nil
	})
	w.cfg.Sidecar.ModeFallbackPools = nil
	if _, err := w.Run(context.Background(), docRequest(primaryPool)); err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("expected %s, got %v", redaction.CodeBlocked, err)
	}
	if prov.revision != 1 || prov.sections[0].Content != "待撰写" {
		t.Fatalf("blocked run wrote the document: revision %d content %q", prov.revision, prov.sections[0].Content)
	}
}

// A blocked primary run followed by a fallback run writes once: 1 -> 2, not 3.
func TestDocFallbackWritesOnlyTheAcceptedRun(t *testing.T) {
	w, prov := docFixture(t, func(req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		summary, body := "已完成非保护章节撰写。", goodDocBody
		if req.Pool == primaryPool {
			summary, body = "leak /home/u/private/notes.md", goodDocBody+"\n\n主池草稿"
		}
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": summary}, DocUpdates: map[string]string{"blk_001": body}}, nil
	})
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	gate := docGate(t, res.Payload)
	if prov.revision != 2 || gate["revision"] != "2" || gate["committed"] != true || gate["passed"] != true {
		t.Fatalf("want a single write to revision 2, provider at %d, doc_gate %+v", prov.revision, gate)
	}
	if strings.Contains(prov.sections[0].Content, "主池草稿") {
		t.Fatal("the blocked primary draft reached the document")
	}
	if res.Payload["pool_routing"].(map[string]any)["fallback_reason"] != redaction.CodeBlocked {
		t.Fatalf("routing: %+v", res.Payload["pool_routing"])
	}
}

// Updates that would fail doc_gate are never written.
func TestDocPrecheckFailureSkipsCommit(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "写了一半"},
			DocUpdates: map[string]string{"blk_001": "#### 过深标题\n\n没有图卡的草稿。"},
		}, nil
	})
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	gate := docGate(t, res.Payload)
	failures, _ := gate["precheck_failures"].([]string)
	if prov.revision != 1 || gate["committed"] != false || gate["passed"] != false ||
		strings.Join(failures, ",") != "doc_craft,visual_cards" {
		t.Fatalf("precheck must refuse the write: revision %d doc_gate %+v", prov.revision, gate)
	}
	if res.Payload["status"] != "PARTIAL" || res.Payload["status_reconciled"] != "doc_gate_failed" {
		t.Fatalf("status must be downgraded: %+v", res.Payload)
	}
	gaps, _ := res.Payload["gaps"].([]any)
	if len(gaps) == 0 || !strings.Contains(gaps[len(gaps)-1].(string), "did not write") {
		t.Fatalf("gap must say nothing was written: %+v", res.Payload["gaps"])
	}
}

// Single-turn doc mode: a worker that reported failure only because it could
// not write the document itself agrees with the passed doc_gate afterwards.
func TestDocSingleTurnStatusAgreesWithDocGate(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload: map[string]any{
				"status": "failed", "summary": "正文已写入 doc_updates。",
				"gaps": []any{"本次调用无可用写入与回读通道"},
			},
			DocUpdates: map[string]string{"blk_001": goodDocBody},
		}, nil
	})
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	gate := docGate(t, res.Payload)
	if gate["passed"] != true || gate["committed"] != true || gate["readback_ok"] != true || prov.revision != 2 {
		t.Fatalf("doc_gate: %+v revision %d", gate, prov.revision)
	}
	if res.Payload["status"] != "OK" || res.Payload["worker_reported_status"] != "failed" || res.Payload["status_reconciled"] != "doc_gate_passed" {
		t.Fatalf("status must agree with doc_gate: %+v", res.Payload)
	}
}

// A revision moved by an unrelated edit while the worker ran is refreshed
// and the write retried; a concurrent edit of the target section is refused
// without writing.
func TestDocCommitRefreshesMovedRevision(t *testing.T) {
	var prov *memoryDocProvider
	w, p := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		prov.sections[1].Content = "他人更新的旁注"
		prov.revision = 5
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "完成"}, DocUpdates: map[string]string{"blk_001": goodDocBody}}, nil
	})
	prov = p
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatalf("moved revision must be rebased: %v", err)
	}
	gate := docGate(t, res.Payload)
	if gate["revision"] != "6" || gate["revision_refreshes"] != 1 || prov.sections[0].Content != goodDocBody {
		t.Fatalf("refresh: %+v", gate)
	}

	w, p = docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		prov.sections[0].Content = "他人同时改了目标节"
		prov.revision = 5
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "完成"}, DocUpdates: map[string]string{"blk_001": goodDocBody}}, nil
	})
	prov = p
	if _, err := w.Run(context.Background(), docRequest(primaryPool)); err == nil || err.Error() != "DOC_BASE_CHANGED" {
		t.Fatalf("concurrent target edit must be refused, got %v", err)
	}
	if prov.revision != 5 || prov.sections[0].Content != "他人同时改了目标节" {
		t.Fatal("a refused commit must not write")
	}
}

// conflictOnceDoc rejects the first patch with a revision conflict after an
// unrelated edit, as an optimistic lock does when the revision moves between
// the pre-write refresh and the write.
type conflictOnceDoc struct {
	*memoryDocProvider
	fired bool
}

func (c *conflictOnceDoc) Patch(ctx context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	if !c.fired {
		c.fired = true
		c.revision++
		return dockernel.PatchResult{OperationID: req.OperationID, ErrorCode: "DOC_REVISION_CONFLICT"}, nil
	}
	return c.memoryDocProvider.Patch(ctx, req)
}

func TestDocCommitRetriesAfterPatchConflict(t *testing.T) {
	base := &memoryDocProvider{
		docID: "d", revision: 3,
		sections: []dockernel.WorkspaceSection{{SectionID: "s1", Heading: "结论", Level: 1, Content: "待撰写"}},
	}
	prov := &conflictOnceDoc{memoryDocProvider: base}
	cfg := config.Default()
	k := dockernel.New(cfg, prov, nil)
	snap, err := k.ExportWorkspace(context.Background(), "d")
	if err != nil {
		t.Fatal(err)
	}
	res, err := k.CommitWorkspaceUpdates(context.Background(), "d", snap, map[string]string{"s1": goodDocBody}, 2)
	if err != nil || !res.Passed || res.Revision != "5" || res.RevisionRefreshes != 1 {
		t.Fatalf("conflict must refresh and retry once: %+v %v", res, err)
	}
}

// A reasoning pool that spends its budget thinking falls back like a blocked run.
func TestThinkingExhaustionFallsBack(t *testing.T) {
	w, prov := docFixture(t, func(req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		if req.Pool == primaryPool {
			return SessionOutput{}, errors.New(llm.CodeThinkingExhausted + ": model returned thinking output but no answer text")
		}
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "完成"}, DocUpdates: map[string]string{"blk_001": goodDocBody}}, nil
	})
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	routing := res.Payload["pool_routing"].(map[string]any)
	if routing["pool"] != fallbackPool || routing["fallback_reason"] != llm.CodeThinkingExhausted || prov.revision != 2 {
		t.Fatalf("routing %+v revision %d", routing, prov.revision)
	}
}

// The single-turn doc prompt tells the worker the host writes and verifies.
func TestHTTPDocPromptDelegatesWritesToHost(t *testing.T) {
	stub := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"完成","doc_updates":{"blk_001":"x"}}`}, nil
	}}
	ex := &defaultSessionExecutor{cfg: config.Default(), llm: stub}
	out, err := ex.Execute(context.Background(), mcp.SidecarWorkerRequest{Mode: "doc", AssetRef: "target_doc"}, &dockernel.WorkspaceSnapshot{})
	if err != nil || out.DocUpdates["blk_001"] != "x" {
		t.Fatalf("execute: %+v %v", out, err)
	}
	if prompt := stub.reqs[0].SystemPrompt; !strings.Contains(prompt, "the host, not you, writes doc_updates") ||
		!strings.Contains(prompt, "never report the missing write") {
		t.Fatalf("prompt lacks host-commit contract: %s", prompt)
	}
}
