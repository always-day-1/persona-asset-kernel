package sidecar

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// ---- H3: cross-field rewrite de-collision, gate unchanged ----

func TestW7_CrossFieldRewriteGuidance_Detection(t *testing.T) {
	item := func(path, rule, cat string, boundary ...string) redaction.RewriteFeedbackItem {
		return redaction.RewriteFeedbackItem{FieldPath: path, RuleID: rule, Category: cat, BoundaryFields: boundary}
	}
	cases := []struct {
		name string
		fb   []redaction.RewriteFeedbackItem
		want bool
	}{
		{"boundary attribution", []redaction.RewriteFeedbackItem{item("findings[0].claim", "RAW_SOURCE_SUBSTRING_MATCH", "raw_source", "summary", "findings[0].claim")}, true},
		{"findings container", []redaction.RewriteFeedbackItem{item("findings", "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source")}, true},
		{"finding object", []redaction.RewriteFeedbackItem{item("findings[2]", "RAW_SOURCE_SUBSTRING_MATCH", "raw_source")}, true},
		{"root source span", []redaction.RewriteFeedbackItem{item("$", "RAW_SOURCE_SUBSTRING_MATCH", "raw_source")}, true},
		{"leaf token smuggle", []redaction.RewriteFeedbackItem{item("summary", "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source")}, true},
		{"leaf anchor sequence", []redaction.RewriteFeedbackItem{item("findings[1].claim", "CODE_ANCHOR_SEQUENCE_DENIED", "raw_source")}, true},
		{"leaf path boundary", []redaction.RewriteFeedbackItem{item("findings[0].claim", "PLAN_A_ABS_PATH_DENIED", "plan_a_boundary")}, false},
		{"leaf fence", []redaction.RewriteFeedbackItem{item("summary", "FENCED_CODE_BLOCK_DENIED", "raw_source")}, false},
		{"root format", []redaction.RewriteFeedbackItem{item("$", "CANONICALIZATION_BUDGET_EXCEEDED", "format")}, false},
		{"credential container", []redaction.RewriteFeedbackItem{item("findings", "BEARER_TOKEN", "credential", "findings[0].claim")}, false},
		{"doc section body", []redaction.RewriteFeedbackItem{item("doc_updates.blk_001", "DOC_BODY_TOKEN_SMUGGLE", "doc_body")}, false},
		{"empty", nil, false},
	}
	for _, tc := range cases {
		if got := hasCrossFieldOrTokenSmuggleFeedback(tc.fb); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func w7RewriteSystemPrompts(t *testing.T, fb []redaction.RewriteFeedbackItem) []string {
	t.Helper()
	draft := map[string]any{
		"status":  "OK",
		"summary": "配额合并存在两处缺陷",
		"findings": []any{
			map[string]any{"path": "internal/quota/resolve.go", "lines": "4", "symbol": "mergeWindow", "claim": "合并窗口读取多类输入"},
			map[string]any{"path": "internal/quota/resolve.go", "lines": "4", "claim": "多类状态共同决定配额上限"},
		},
	}
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		raw, _ := json.Marshal(draft)
		return llm.CompletionResponse{Content: string(raw)}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	w.AuditLog = nil
	var out []string
	for round := 1; round <= 2; round++ {
		cloned, _ := cloneJSONMap(draft)
		if _, err := w.rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: round, MaxTokens: 2048, Draft: cloned, Feedback: fb}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if len(client.reqs) == 0 {
			t.Fatalf("round %d made no model call", round)
		}
		out = append(out, client.reqs[len(client.reqs)-1].SystemPrompt)
	}
	return out
}

func TestW7_CrossFieldRewriteGuidance_SystemPrompt(t *testing.T) {
	cross := w7RewriteSystemPrompts(t, []redaction.RewriteFeedbackItem{{
		FieldPath: "findings", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Category: "raw_source", Hint: "split",
	}})
	for i, sys := range cross {
		if !strings.Contains(sys, "CROSS-FIELD DE-COLLISION RULE") || !strings.Contains(sys, rewriteCrossFieldDeCollisionRule) {
			t.Errorf("round %d: de-collision rule missing", i+1)
		}
		// The keep-symbol-names boundary contradicted the gate on this path.
		for _, banned := range []string{"repo-relative paths, symbol names, metrics", "because none of them is protected content", "which module or symbol does what, call order"} {
			if strings.Contains(sys, banned) {
				t.Errorf("round %d: cross-field prompt still says %q", i+1, banned)
			}
		}
	}
	if strings.Contains(cross[0], "CROSS-FIELD ESCALATION") || strings.Contains(cross[0], "RETRY ESCALATION") {
		t.Error("round 1 must not escalate")
	}
	if !strings.Contains(cross[1], "RETRY ESCALATION") || !strings.Contains(cross[1], rewriteCrossFieldEscalation) {
		t.Error("round 2 must carry the cross-field escalation")
	}

	plain := w7RewriteSystemPrompts(t, []redaction.RewriteFeedbackItem{{
		FieldPath: "findings[0].claim", RuleID: "FENCED_CODE_BLOCK_DENIED", Category: "raw_source", Hint: "fence",
	}})
	for i, sys := range plain {
		if strings.Contains(sys, "CROSS-FIELD") {
			t.Errorf("round %d: plain leaf path got the cross-field rule", i+1)
		}
		if !strings.Contains(sys, "repo-relative paths, symbol names, metrics, counts, rates and verification results, because none of them is protected content") {
			t.Errorf("round %d: plain leaf path lost its original boundary", i+1)
		}
	}
	if !strings.Contains(plain[1], "RETRY ESCALATION") {
		t.Error("plain round 2 must keep the original escalation")
	}
}

func TestW7_CrossFieldRewriteGuidance_FirstDraftRules(t *testing.T) {
	for _, must := range []string{
		"CROSS-FIELD DISCIPLINE",
		"keep summary to at most 3 sentences of conclusions and counts",
		"never repeat the same group of source field names or the same call sequence across summary and several findings",
		"at most one core anchor symbol, only in its symbol field",
		"claim describes the mechanism in natural language",
	} {
		if !strings.Contains(l2OutboundRedactionGuidance, must) {
			t.Errorf("first-draft guidance missing %q", must)
		}
	}
}

// End to end through the real, frozen outbound gate: the same call sequence
// split across two finding claims is a cross-field source match. A natural
// language rewrite passes; a rewrite that keeps the identifiers still fails
// closed with no payload.
const w7QuotaSource = "package quota\n\nfunc resolve() int {\n\treturn mergeWindow(alphaLedger, bravoCursor, charlieBudget, deltaReplica, echoShard, foxtrotLease, golfTicket, hotelMarker)\n}\n"

func w7CrossFieldDraft() map[string]any {
	return map[string]any{
		"status":  "OK",
		"summary": "配额合并存在两处缺陷",
		"findings": []any{
			map[string]any{"claim": "合并窗口依次读取 mergeWindow alphaLedger bravoCursor charlieBudget"},
			map[string]any{"claim": "deltaReplica echoShard foxtrotLease golfTicket hotelMarker 共同决定配额上限"},
		},
	}
}

func w7CrossFieldWorker(t *testing.T, rewrite func() map[string]any) (*Worker, *stubLLM, mcp.SidecarWorkerRequest) {
	t.Helper()
	target := t.TempDir()
	rtWrite(t, filepath.Join(target, "internal", "quota", "resolve.go"), []byte(w7QuotaSource))
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		raw, _ := json.Marshal(rewrite())
		return llm.CompletionResponse{Content: string(raw)}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: w7CrossFieldDraft()}, nil
	}})
	w.AuditLog = nil
	return w, client, mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: target, TaskBrief: "inspect"}
}

func TestW7_CrossFieldRewriteGuidance_EndToEndFrozenGate(t *testing.T) {
	// Precondition: the frozen gate itself blocks the draft as cross-field.
	verdict := redaction.New(redaction.Config{SourceContents: map[string]string{"internal/quota/resolve.go": w7QuotaSource}}).InspectJSON(w7CrossFieldDraft())
	if verdict.Passed || gateDenyTier(verdict) == denyTierLeaf {
		t.Fatalf("precondition: draft must be a cross-field block: %+v", verdict.Violations)
	}
	if !hasCrossFieldOrTokenSmuggleFeedback(verdict.RewriteFeedback()) {
		t.Fatal("precondition: feedback must be classified cross-field")
	}

	clean := func() map[string]any {
		return map[string]any{
			"status":  "OK",
			"summary": "配额合并存在两处缺陷",
			"findings": []any{
				map[string]any{"claim": "合并窗口按顺序读取账本、游标与预算三类输入"},
				map[string]any{"claim": "副本、分片、租约与票据四类状态共同决定配额上限"},
			},
		}
	}
	w, client, req := w7CrossFieldWorker(t, clean)
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("natural-language rewrite must pass the frozen gate: %v", err)
	}
	rewrites := 0
	for _, r := range client.reqs {
		if strings.HasPrefix(r.TraceTag, "sidecar-redaction-rewrite-") {
			rewrites++
			if !strings.Contains(r.SystemPrompt, "CROSS-FIELD DE-COLLISION RULE") {
				t.Fatal("rewrite call missing the de-collision rule")
			}
		}
	}
	if rewrites == 0 {
		t.Fatal("expected a model rewrite")
	}
	raw, _ := json.Marshal(res.Payload)
	if strings.Contains(strings.ToLower(string(raw)), "alphaledger") {
		t.Fatalf("identifier run survived: %s", raw)
	}
	if rg, _ := res.Payload["redaction_gate"].(map[string]any); rg == nil || rg["fail_closed"] == true {
		t.Fatalf("redaction receipt wrong: %+v", rg)
	}

	// A rewrite that keeps the identifier run still fails closed: no payload,
	// no quarantine salvage.
	w, _, req = w7CrossFieldWorker(t, w7CrossFieldDraft)
	res, err = w.Run(context.Background(), req)
	if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
		t.Fatalf("identifier-keeping rewrite must fail closed, got err=%v payload=%v", err, res.Payload)
	}
	diag := gateDiagOf(t, err)
	if diag["outcome"] != "fail_closed" || diag["quarantine"] != "QUARANTINE_NOT_ALLOWED" {
		t.Fatalf("cross-field must never be quarantined: %+v", diag)
	}
}
