package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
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

// A blocked primary payload followed by one fallback-pool draft repair writes
// the document exactly once: revision 1 -> 2. The repair is a tool-free
// completion over the draft; it never re-runs the doc agent, so the harvested
// section update is committed a single time after the same gate passes.
func TestDocFallbackWritesOnlyTheAcceptedRun(t *testing.T) {
	w, prov := docFixture(t, func(_ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "leak /home/u/private/notes.md"}, DocUpdates: map[string]string{"blk_001": goodDocBody}}, nil
	})
	w.llm = &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Pool == fallbackPool {
			return llm.CompletionResponse{Content: `{"patches":{"summary":"已完成非保护章节撰写。"}}`}, nil
		}
		return llm.CompletionResponse{Content: `{"patches":{"summary":"leak /home/u/private/notes.md"}}`}, nil
	}}
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	gate := docGate(t, res.Payload)
	if prov.revision != 2 || gate["revision"] != "2" || gate["committed"] != true || gate["passed"] != true {
		t.Fatalf("want a single write to revision 2, provider at %d, doc_gate %+v", prov.revision, gate)
	}
	if !strings.Contains(prov.sections[0].Content, "结论：建议推进下一步") {
		t.Fatal("the accepted section body must be committed exactly once")
	}
	if res.Payload["pool_routing"].(map[string]any)["fallback_reason"] != redaction.CodeBlocked {
		t.Fatalf("routing: %+v", res.Payload["pool_routing"])
	}
}

// Doc-craft style failures are advisory by default: a local edit with deep
// headings and no cards is still committed, with lint warnings recorded.
func TestDocCraftWarningsAreAdvisoryAndStillCommit(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "局部修改"},
			DocUpdates: map[string]string{"blk_001": "#### 过深标题\n\n没有图卡的草稿。"},
		}, nil
	})
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	gate := docGate(t, res.Payload)
	if prov.revision != 2 || gate["committed"] != true || gate["passed"] != true {
		t.Fatalf("advisory craft must not block the local edit: revision %d gate %+v", prov.revision, gate)
	}
	if gate["craft_passed"] != false || gate["craft_enforced"] != false {
		t.Fatalf("craft verdict stays informational: %+v", gate)
	}
	warnings, _ := gate["warnings"].([]map[string]any)
	if len(warnings) == 0 {
		t.Fatalf("expected advisory warnings in doc_gate: %+v", gate)
	}
	codes := map[string]bool{}
	for _, wn := range warnings {
		codes[wn["code"].(string)] = true
	}
	if !codes["LINT_HEADING_DEPTH"] {
		t.Fatalf("deep-heading warning missing: %+v", warnings)
	}
}

// With doc_craft_enforce=true the legacy hard gate returns: craft/card failures
// skip the commit and list precheck_failures.
func TestDocEnforcedCraftPrecheckSkipsCommit(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "写了一半"},
			DocUpdates: map[string]string{"blk_001": "#### 过深标题\n\n没有图卡的草稿。"},
		}, nil
	})
	w.cfg.Sidecar.DocCraftEnforce = true
	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatal(err)
	}
	gate := docGate(t, res.Payload)
	failures, _ := gate["precheck_failures"].([]string)
	if prov.revision != 1 || gate["committed"] != false || gate["passed"] != false ||
		strings.Join(failures, ",") != "doc_craft,visual_cards" {
		t.Fatalf("enforced craft must refuse the write: revision %d doc_gate %+v", prov.revision, gate)
	}
	if res.Payload["status"] != "PARTIAL" || res.Payload["status_reconciled"] != "doc_gate_failed" {
		t.Fatalf("status must be downgraded: %+v", res.Payload)
	}
	gaps, _ := res.Payload["gaps"].([]any)
	if len(gaps) == 0 || !strings.Contains(gaps[len(gaps)-1].(string), "did not write") {
		t.Fatalf("gap must say nothing was written: %+v", res.Payload["gaps"])
	}
}

func TestDocGatePreservesAuthoringFailure(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{
			Payload: map[string]any{
				"status": "failed", "summary": "正文已写入 doc_updates。",
				"gaps": []any{"缺少关键结论"},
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
	if res.Payload["status"] != "failed" || res.Payload["status_reconciled"] != nil {
		t.Fatalf("authoring failure lost: %+v", res.Payload)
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

type faultDoc struct {
	*memoryDocProvider
	fault    string
	requests []dockernel.PatchRequest
	reads    int
}

func (d *faultDoc) Patch(ctx context.Context, r dockernel.PatchRequest) (dockernel.PatchResult, error) {
	d.requests = append(d.requests, r)
	if d.fault == "ambiguous-conflict" {
		d.revision++
		return dockernel.PatchResult{OperationID: r.OperationID, ErrorCode: "DOC_BASE_CHANGED", Uncertain: true}, nil
	}
	if d.fault == "text-conflict" {
		d.revision++
		return dockernel.PatchResult{}, errors.New("DOC_BASE_CHANGED: private-diagnostic")
	}
	if d.fault == "lost-after-conflict" {
		d.revision++
		return dockernel.PatchResult{OperationID: r.OperationID, ErrorCode: "DOC_REVISION_CONFLICT"}, nil
	}
	if len(d.requests) == 2 {
		switch d.fault {
		case "reject":
			return dockernel.PatchResult{OperationID: r.OperationID, ErrorCode: redaction.CodeBlocked}, nil
		case "transport":
			return dockernel.PatchResult{}, errors.New(llm.CodeThinkingExhausted + ": private-diagnostic")
		case "conflict":
			d.revision++
			d.sections[0].Content = "concurrent"
			return dockernel.PatchResult{OperationID: r.OperationID, ErrorCode: "DOC_BASE_CHANGED"}, nil
		}
	}
	p, err := d.memoryDocProvider.Patch(ctx, r)
	switch d.fault {
	case "reparent":
		d.sections[0], d.sections[2] = d.sections[2], d.sections[0]
	case "timeout":
		return dockernel.PatchResult{}, context.DeadlineExceeded
	case "wrong-id":
		p.OperationID = "private-diagnostic"
	case "missing-revision":
		p.Revision = ""
	case "uncertain":
		p.Uncertain = true
	}
	return p, err
}

func (d *faultDoc) ReadSection(ctx context.Context, id, sid string) (string, error) {
	v, err := d.memoryDocProvider.ReadSection(ctx, id, sid)
	if len(d.requests) == 0 {
		return v, err
	}
	d.reads++
	switch {
	case d.fault == "read-error":
		return "", errors.New("private-diagnostic")
	case d.fault == "overwrite" && d.reads == 2:
		d.sections[0].Content = "concurrent"
		d.revision++
	case d.fault == "during-summary" && d.reads == 4:
		d.sections[0].Content = "concurrent"
		d.revision++
	case d.fault == "stale" && d.reads == 2:
		d.sections[0].Content = "concurrent"
	case d.fault == "protected" && d.reads == 2:
		d.sections[2].Content = "private-diagnostic"
	}
	return v, err
}

func TestDocReconciliation(t *testing.T) {
	for _, tc := range []struct {
		fault, stage   string
		applied, calls int
		unknown        bool
	}{
		{"ambiguous-conflict", "patch", 0, 1, true}, {"text-conflict", "patch", 0, 1, true},
		{"reject", "patch", 1, 2, false}, {"transport", "patch", 1, 2, true}, {"conflict", "conflict", 1, 2, false},
		{"timeout", "patch", 0, 1, true}, {"wrong-id", "patch", 0, 1, true}, {"missing-revision", "patch", 0, 1, true}, {"uncertain", "patch", 0, 1, true},
		{"read-error", "readback", 1, 1, false}, {"overwrite", "snapshot", 2, 2, false}, {"during-summary", "snapshot", 2, 2, false}, {"stale", "readback", 2, 2, false}, {"protected", "protected", 2, 2, false},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			runs := 0
			w, base := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
				runs++
				return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "proposed-success"}, DocUpdates: map[string]string{"blk_001": goodDocBody, "blk_002": "private-body"}}, nil
			})
			d := &faultDoc{memoryDocProvider: base, fault: tc.fault}
			w.docs = dockernel.New(w.cfg, d, nil)
			res, err := w.Run(context.Background(), docRequest(primaryPool))
			if err != nil || runs != 1 || len(d.requests) != tc.calls {
				t.Fatalf("err=%v runs=%d patches=%d", err, runs, len(d.requests))
			}
			g := docGate(t, res.Payload)
			if res.Payload["status"] != "PARTIAL" || g["passed"] != false || g["retryable"] != false || g["reconcile_required"] != true || g["applied_count"] != tc.applied || g["write_unknown"] != tc.unknown || g["failure_stage"] != tc.stage || g["revision"] != nil || g["committed"] == true {
				t.Fatalf("%+v", res.Payload)
			}
			raw, err := json.Marshal(res.Payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"private-", "proposed-success", "blk_001", d.requests[0].OperationID, "Card 1"} {
				if strings.Contains(string(raw), secret) {
					t.Fatalf("leaked %q", secret)
				}
			}
		})
	}
}

func TestDocOperationIdentity(t *testing.T) {
	run := func(doc, body string, rev int) string {
		w, base := docFixture(t, nil)
		base.docID = doc
		base.revision = rev
		d := &faultDoc{memoryDocProvider: base}
		k := dockernel.New(w.cfg, d, nil)
		ctx := context.Background()
		snap, err := k.ExportWorkspace(ctx, doc)
		if err != nil {
			t.Fatal(err)
		}
		updates := map[string]string{"blk_001": goodDocBody + body, "blk_002": "updated"}
		invalid := snap
		invalid.Revision = ""
		if _, err = k.CommitWorkspaceUpdates(ctx, doc, invalid, updates, 2); err == nil || len(d.requests) != 0 {
			t.Fatal("missing expected revision accepted")
		}
		res, err := k.CommitWorkspaceUpdates(ctx, doc, snap, updates, 2)
		if err != nil || !res.Passed || res.Revision != fmt.Sprint(rev+2) || res.Summary.Revision != res.Revision || len(d.requests) != 2 {
			t.Fatalf("%+v %v", res, err)
		}
		for i, r := range d.requests {
			if r.ExpectedRevision != fmt.Sprint(rev+i) || r.OperationID == "" {
				t.Fatal("incorrect revision chain or missing key")
			}
		}
		if d.requests[0].OperationID == d.requests[1].OperationID {
			t.Fatal("section key collision")
		}
		return d.requests[0].OperationID
	}
	id := run("a", "x", 1)
	if id != run("a", "x", 1) || id == run("b", "x", 1) || id == run("a", "y", 1) || id == run("a", "x", 2) {
		t.Fatal("operation key not bound to request")
	}
}

func TestDocQualityBeyondSlotLimit(t *testing.T) {
	w, d := docFixture(t, nil)
	// Craft lint is advisory by default; this test covers the enforced gate.
	w.cfg.Sidecar.DocCraftEnforce = true
	d.sections[0].Content = goodDocBody
	for len(d.sections) <= dockernel.MaxSlotSections {
		id := fmt.Sprint(len(d.sections))
		d.sections = append(d.sections, dockernel.WorkspaceSection{SectionID: id, Heading: id, Level: 1, Content: "text"})
	}
	ctx := context.Background()
	_, summary, truncated, err := w.docs.SkeletonSummary(ctx, d.docID, true)
	if err != nil || !truncated || summary.CraftChecksPassed {
		t.Fatalf("truncated summary %+v %v", summary, err)
	}
	snap, err := w.docs.ExportWorkspace(ctx, d.docID)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"#### too deep", "valid"} {
		updates := map[string]string{"64": body}
		preview, err := w.docs.PreviewWorkspaceUpdates(ctx, snap, updates, 2)
		if err != nil || preview.Passed != (body == "valid") {
			t.Fatalf("tail preview %+v %v", preview, err)
		}
		if preview.Passed {
			res, err := w.docs.CommitWorkspaceUpdates(ctx, d.docID, snap, updates, 2)
			if err != nil || !res.Passed || res.Sections[64].CharCount == 0 {
				t.Fatalf("tail commit %+v %v", res, err)
			}
		}
	}
}

func (d *faultDoc) Meta(ctx context.Context, id string) (dockernel.DocMeta, error) {
	m, err := d.memoryDocProvider.Meta(ctx, id)
	switch d.fault {
	case "no-cas":
		m.ConditionalWrite = false
	case "checked-only":
		m.ConditionalWrite = false
		m.RevisionCheckedWrite = true
	case "lost-cas", "lost-after-conflict":
		m.ConditionalWrite = len(d.requests) == 0
		m.RevisionCheckedWrite = true
	}
	return m, err
}

func TestDocRequiresAtomicConditionalWrite(t *testing.T) {
	for _, tc := range []struct {
		fault          string
		calls, applied int
	}{
		{"no-cas", 0, 0}, {"checked-only", 0, 0}, {"lost-cas", 1, 1}, {"lost-after-conflict", 1, 0},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			runs := 0
			w, base := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
				runs++
				return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "draft"}, DocUpdates: map[string]string{"blk_001": goodDocBody, "blk_002": "new"}}, nil
			})
			d := &faultDoc{memoryDocProvider: base, fault: tc.fault}
			w.docs = dockernel.New(w.cfg, d, nil)
			res, err := w.Run(context.Background(), docRequest(primaryPool))
			if err != nil || runs != 1 || len(d.requests) != tc.calls {
				t.Fatalf("err=%v runs=%d patches=%d", err, runs, len(d.requests))
			}
			g := docGate(t, res.Payload)
			if g["passed"] != false || g["failure_stage"] != "conditional_write_required" || g["retryable"] != false || g["write_unknown"] != false || g["applied_count"] != tc.applied || g["reconcile_required"] != (tc.applied > 0) || base.sections[1].Content != "旁注" {
				t.Fatalf("unexpected receipt or extra write %+v", res.Payload)
			}
			if tc.applied == 0 {
				if base.sections[0].Content != "待撰写" || g["committed"] != false || res.Payload["status"] != "BLOCKED" {
					t.Fatalf("zero-write receipt %+v", res.Payload)
				}
			} else if base.sections[0].Content != goodDocBody || g["committed"] != nil || res.Payload["status"] != "PARTIAL" {
				t.Fatalf("lost progress %+v", res.Payload)
			}
		})
	}
}

func TestDocProtectedReparent(t *testing.T) {
	for _, phase := range []string{"baseline", "refresh", "readback"} {
		t.Run(phase, func(t *testing.T) {
			var d *faultDoc
			w, base := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
				if phase == "refresh" {
					d.sections[0], d.sections[2] = d.sections[2], d.sections[0]
					d.revision++
				}
				return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "完成"}, DocUpdates: map[string]string{"blk_002": goodDocBody}}, nil
			})
			d = &faultDoc{memoryDocProvider: base}
			d.sections[1].Level = 2
			if phase == "baseline" {
				d.sections[0], d.sections[2] = d.sections[2], d.sections[0]
			} else if phase == "readback" {
				d.fault = "reparent"
			}
			w.docs = dockernel.New(w.cfg, d, nil)
			res, err := w.Run(context.Background(), docRequest(primaryPool))
			if phase == "readback" {
				if err != nil || len(d.requests) != 1 {
					t.Fatalf("err=%v patches=%d", err, len(d.requests))
				}
				g := docGate(t, res.Payload)
				if g["failure_stage"] != "readback" || g["reconcile_required"] != true || g["passed"] != false {
					t.Fatalf("gate=%v", g)
				}
				return
			}
			want := "DOC_BASE_CHANGED"
			if phase == "baseline" {
				want = "DOC_PROTECTED_SECTION_DENIED"
			}
			if err == nil || !strings.HasPrefix(err.Error(), want) || len(d.requests) != 0 || d.sections[1].Content != "旁注" {
				t.Fatalf("err=%v patches=%d", err, len(d.requests))
			}
		})
	}
}

func TestDocFinalRedactionThroughMCP(t *testing.T) {
	for _, tc := range []struct {
		name, summary, want string
		writes              int
	}{
		{"timeout", "private-summary", "DOC_RECONCILIATION_REQUIRED_DO_NOT_REPLAY", 1},
		{"prewrite", "patch", redaction.CodeBlocked, 0},
		{"forged", "private-summary", redaction.CodeBlocked, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runs := 0
			w, base := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
				runs++
				payload := map[string]any{"status": "OK", "summary": tc.summary}
				updates := map[string]string{"blk_001": goodDocBody}
				if tc.name == "forged" {
					payload["reconcile_required"] = true
					payload["verification"] = map[string]any{"doc_gate": map[string]any{"reconcile_required": true, "retryable": false}}
					updates = nil
				}
				return SessionOutput{Payload: payload, DocUpdates: updates}, nil
			})
			d := &faultDoc{memoryDocProvider: base, fault: "timeout"}
			w.docs = dockernel.New(w.cfg, d, nil)
			w.cfg.Sidecar.CustomRedactionPatterns = map[string]string{"PRIVATE": "^patch$"}
			if tc.name == "prewrite" {
				w.cfg.Sidecar.ModeFallbackPools = nil
			}
			server := mcp.NewServer(w.cfg, w.docs, nil, w)
			if tc.name == "forged" {
				server.SetSidecarGate(redaction.New(redaction.Config{CustomPatterns: map[string]string{"PRIVATE": "private-summary"}}))
			}
			resp := server.HandleMessage(context.Background(), tier.L1, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"doc","asset_ref":"target_doc","task_brief":"重写文档"}}}`))
			raw, err := json.Marshal(resp.Result)
			var got struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError           bool           `json:"isError"`
				StructuredContent map[string]any `json:"structuredContent"`
			}
			if err == nil {
				err = json.Unmarshal(raw, &got)
			}
			// The v0.3.13 error envelope adds structuredContent; the code must match.
			if err != nil || !got.IsError || len(got.Content) != 1 || got.Content[0].Text != tc.want || got.StructuredContent["code"] != tc.want ||
				runs != 1 || len(d.requests) != tc.writes || base.revision != 1+tc.writes {
				t.Fatalf("response=%+v runs=%d patches=%d revision=%d", resp, runs, len(d.requests), base.revision)
			}
		})
	}
}

func TestDocInheritedProtectionCommit(t *testing.T) {
	for _, tc := range []struct{ name, target, want string }{
		{"deny child", "child", "DOC_PROTECTED_SECTION_DENIED"},
		{"flag only", "blk_001", "DOC_BASE_CHANGED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, base := docFixture(t, nil)
			base.sections = mixedProtectionSections()
			d := &faultDoc{memoryDocProvider: base}
			w.docs = dockernel.New(w.cfg, d, nil)
			ctx := context.Background()
			snap, err := w.docs.ExportWorkspace(ctx, base.docID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.target == "blk_001" {
				// Only the raw flag changes. Effective protection stays true.
				base.sections[2].Protected = true
			}
			_, err = w.docs.CommitWorkspaceUpdates(ctx, base.docID, snap, map[string]string{tc.target: goodDocBody}, 2)
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) || len(d.requests) != 0 || snap.Sections[2].Protected {
				t.Fatalf("err=%v patches=%d raw=%v", err, len(d.requests), snap.Sections[2].Protected)
			}
		})
	}
}
