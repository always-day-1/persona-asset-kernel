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
)

const w2aQuarantineCanary = "W2AQCANARY"

func w2aResearchWorker(t *testing.T, client llm.Client, payload map[string]any) (*Worker, mcp.SidecarWorkerRequest) {
	t.Helper()
	w := NewWorker(config.Default(), nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		cloned, err := cloneJSONMap(payload)
		if err != nil {
			t.Fatal(err)
		}
		return SessionOutput{Payload: cloned}, nil
	}})
	req := mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: t.TempDir(), TaskBrief: "inspect"}
	return w, req
}

func w2aFindings(n int, bad map[int]string) []any {
	out := make([]any, 0, n)
	for i := 0; i < n; i++ {
		claim := fmt.Sprintf("模块%c 负责调度与重试的边界收敛", 'A'+i)
		if v, ok := bad[i]; ok {
			claim = v
		}
		out = append(out, map[string]any{"claim": claim, "verified": false})
	}
	return out
}

func gateDiagOf(t *testing.T, err error) map[string]any {
	t.Helper()
	var blocked *gateBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("want gateBlockedError, got %v", err)
	}
	return mcp.SanitizeGateDiagnostic(blocked.L1GateDiagnostic())
}

// WP2 forward heal: a value the frozen gate passes but the outer L1 backstop
// rejects is repaired inside the worker with one targeted rewrite.
func TestW2AWorkerHealsUnsafeMetadataTheGatePasses(t *testing.T) {
	unsafe := "状态机由 class Widget { 承载"
	if !redaction.New(redaction.Config{}).InspectJSON(map[string]any{"summary": unsafe}).Passed {
		t.Fatal("precondition: the frozen gate must pass this value (inner pass, outer kill)")
	}
	if !mcp.UnsafeMetadataHit(unsafe) {
		t.Fatal("precondition: the L1 backstop must reject this value")
	}
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if strings.HasPrefix(req.TraceTag, "sidecar-redaction-rewrite-") {
			return llm.CompletionResponse{Content: `{"status":"OK","summary":"状态机由组件类承载","findings":[],"gaps":[]}`}, nil
		}
		return llm.CompletionResponse{}, errors.New("unexpected call")
	}}
	w, req := w2aResearchWorker(t, client, map[string]any{"status": "OK", "summary": unsafe, "findings": []any{}})
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("forward heal must rescue the run, got %v", err)
	}
	if got := unsafeMetadataViolations(res.Payload); len(got) != 0 {
		t.Fatalf("delivered payload still trips the L1 predicate: %+v", got)
	}
	if rg := res.Payload["redaction_gate"].(map[string]any); rg["rewrites"] != 1 {
		t.Fatalf("want exactly one heal rewrite, got %+v", rg)
	}
}

// A heal that cannot clear a root/summary hit without salvageable findings
// fails closed with a diagnostic; root-level values are never quarantined.
func TestW2AUnsafeSummaryFailsClosedNeverQuarantined(t *testing.T) {
	unsafe := "入口 class Widget { 的说明 " + w2aQuarantineCanary
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"` + unsafe + `","findings":[]}`}, nil
	}}
	w, req := w2aResearchWorker(t, client, map[string]any{"status": "OK", "summary": unsafe, "findings": []any{}})
	res, err := w.Run(context.Background(), req)
	if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
		t.Fatalf("want fail-closed zero payload, got err=%v payload=%v", err, res.Payload)
	}
	d := gateDiagOf(t, err)
	if d["reason"] != mcp.GateDiagReasonQuarantineDenied || d["quarantine"] != mcp.GateDiagNotAllowed {
		t.Fatalf("summary must be refused for quarantine: %+v", d)
	}
}

// Original r3 5-finding input: when summary stays unsafe after field-patch
// repair (which preserves the 5 untouched clean findings), summary-only
// quarantine delivers a PARTIAL payload with the placeholder summary, fixed
// gap, all 5 clean findings intact, and summary_quarantined=true.
func TestW2AUnsafeSummaryWithCleanFindingsQuarantinesSummaryToPartial(t *testing.T) {
	unsafe := "入口 class Widget { 的说明 " + w2aQuarantineCanary
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"status":"OK","summary":"` + unsafe + `","findings":[]}`}, nil
	}}
	w, req := w2aResearchWorker(t, client, map[string]any{"status": "OK", "summary": unsafe, "findings": w2aFindings(5, nil)})
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("summary-only violation with 5 clean findings must deliver PARTIAL, got err=%v", err)
	}
	if res.Payload["status"] != "PARTIAL" {
		t.Fatalf("want PARTIAL status, got %v", res.Payload["status"])
	}
	if res.Payload["summary"] != summaryQuarantinePlaceholder {
		t.Fatalf("want placeholder summary %q, got %v", summaryQuarantinePlaceholder, res.Payload["summary"])
	}
	findings, ok := res.Payload["findings"].([]any)
	if !ok || len(findings) != 5 {
		t.Fatalf("want 5 preserved clean findings, got %v", res.Payload["findings"])
	}
	rg, _ := res.Payload["redaction_gate"].(map[string]any)
	if rg == nil || rg["summary_quarantined"] != true {
		t.Fatalf("want summary_quarantined=true in redaction_gate receipt, got %+v", rg)
	}
	raw, _ := json.Marshal(res.Payload)
	if !strings.Contains(string(raw), summaryQuarantineGap) {
		t.Fatalf("fixed summary quarantine gap missing: %s", raw)
	}
	if strings.Contains(string(raw), w2aQuarantineCanary) || strings.Contains(string(raw), "class Widget {") {
		t.Fatalf("unsafe summary leaked into delivered payload: %s", raw)
	}
	if v := redaction.New(redaction.Config{}).InspectJSON(res.Payload); !v.Passed {
		t.Fatalf("delivered PARTIAL payload must pass frozen gate: %+v", v.AuditSummary())
	}
	if hits := unsafeMetadataViolations(res.Payload); len(hits) != 0 {
		t.Fatalf("delivered PARTIAL payload must pass L1 predicate: %+v", hits)
	}
}

// Restricted monotonic quarantine: one of four findings (25%) carries a
// non-credential violation; it is dropped whole, status becomes PARTIAL, the
// coverage reference is renumbered/downgraded and the result passes the
// complete gate plus the L1 predicate.
func TestW2AQuarantineDropsWholeFindingAndForcesPartial(t *testing.T) {
	bad := "示例 ```go 片段 " + w2aQuarantineCanary
	payload := map[string]any{
		"status":   "OK",
		"summary":  "调度模块的重试边界已核实",
		"findings": w2aFindings(4, map[int]string{2: bad}),
		"coverage": []any{
			map[string]any{"q": 1, "status": "answered", "finding": 3},
			map[string]any{"q": 2, "status": "answered", "finding": 4},
		},
	}
	w, req := w2aResearchWorker(t, nil, payload)
	req.FocusQuestions = []string{"q1", "q2"}
	res, err := w.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("quarantine should deliver a PARTIAL payload, got %v", err)
	}
	if res.Payload["status"] != "PARTIAL" {
		t.Fatalf("quarantine must force PARTIAL, got %v", res.Payload["status"])
	}
	findings := res.Payload["findings"].([]any)
	raw, _ := json.Marshal(res.Payload)
	if len(findings) != 3 || strings.Contains(string(raw), w2aQuarantineCanary) || strings.Contains(string(raw), "```") {
		t.Fatalf("violating finding must be removed whole: %s", raw)
	}
	if rg := res.Payload["redaction_gate"].(map[string]any); rg["quarantined_findings"] != 1 {
		t.Fatalf("receipt must count the quarantined finding: %+v", rg)
	}
	cov := res.Payload["coverage"].([]any)
	first, second := cov[0].(map[string]any), cov[1].(map[string]any)
	if _, has := first["finding"]; has || first["status"] != "unverified" {
		t.Fatalf("reference to a dropped finding must be removed and downgraded: %+v", first)
	}
	if coerceEvidenceInt(second["finding"]) != 3 {
		t.Fatalf("surviving reference must be renumbered 4->3: %+v", second)
	}
	if !strings.Contains(string(raw), quarantineGap) {
		t.Fatalf("content-free quarantine gap missing: %s", raw)
	}
	if v := redaction.New(redaction.Config{}).InspectJSON(res.Payload); !v.Passed {
		t.Fatalf("delivered payload must pass the frozen gate: %+v", v.AuditSummary())
	}
	if hits := unsafeMetadataViolations(res.Payload); len(hits) != 0 {
		t.Fatalf("delivered payload must pass the L1 predicate: %+v", hits)
	}
}

// Red lines at the admission layer, one per deny code.
func TestW2AQuarantineAdmissionRedLines(t *testing.T) {
	draft := map[string]any{"summary": "s", "findings": w2aFindings(10, nil), "gaps": []any{"g"}}
	leaf := func(i int) string { return fmt.Sprintf("findings[%d].claim", i) }
	viol := func(path, cat string) redaction.Violation {
		return redaction.Violation{RuleID: "RAW_SOURCE_SUBSTRING_MATCH", Category: cat, FieldPath: path}
	}
	cases := []struct {
		name string
		mode string
		vs   []redaction.Violation
		want string
	}{
		{"credential leaf", "research", []redaction.Violation{viol(leaf(1), "credential")}, mcp.GateDiagDenyCredential},
		{"credential mixed with eligible", "research", []redaction.Violation{viol(leaf(1), "raw_source"), viol(leaf(2), "credential")}, mcp.GateDiagDenyCredential},
		{"root", "research", []redaction.Violation{viol("$", "raw_source")}, mcp.GateDiagDenyRootOrSummary},
		{"summary", "research", []redaction.Violation{viol("summary", "raw_source")}, mcp.GateDiagDenyRootOrSummary},
		{"cross-field boundary", "research", []redaction.Violation{{RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Category: "raw_source", FieldPath: leaf(1), BoundaryFields: []string{leaf(1), leaf(2)}}}, mcp.GateDiagDenyCrossField},
		{"findings container", "research", []redaction.Violation{viol("findings", "raw_source")}, mcp.GateDiagDenyCrossField},
		{"finding object container", "research", []redaction.Violation{viol("findings[3]", "raw_source")}, mcp.GateDiagDenyCrossField},
		{"outside findings", "research", []redaction.Violation{viol("gaps[0]", "raw_source")}, mcp.GateDiagDenyOutsideFinding},
		{"verification receipt", "research", []redaction.Violation{viol("verification.source_index", "raw_source")}, mcp.GateDiagDenyOutsideFinding},
		{"ratio 40%", "research", []redaction.Violation{viol(leaf(0), "raw_source"), viol(leaf(1), "raw_source"), viol(leaf(2), "raw_source"), viol(leaf(3), "raw_source")}, mcp.GateDiagDenyRatio},
		{"doc mode", "doc", []redaction.Violation{viol(leaf(1), "raw_source")}, mcp.GateDiagDenyMode},
		{"code mode", "code", []redaction.Violation{viol(leaf(1), "raw_source")}, mcp.GateDiagDenyMode},
		{"ratio 30% accepted", "research", []redaction.Violation{viol(leaf(0), "raw_source"), viol(leaf(4), "raw_source"), viol(leaf(9), "raw_source")}, ""},
	}
	for _, tc := range cases {
		_, _, deny := quarantineAdmission(tc.mode, draft, redaction.Verdict{Violations: tc.vs})
		if deny != tc.want {
			t.Errorf("%s: deny=%q want %q", tc.name, deny, tc.want)
		}
	}
	one := map[string]any{"findings": w2aFindings(1, nil)}
	if _, _, deny := quarantineAdmission("research", one, redaction.Verdict{Violations: []redaction.Violation{viol(leaf(0), "raw_source")}}); deny == "" {
		t.Fatal("a single finding can never be quarantined (no survivor)")
	}
}

// End to end: a credential in one finding is never quarantined, and the
// diagnostic is identical whichever finding holds it (no location oracle).
func TestW2ACredentialFindingNeverQuarantinedNoOracle(t *testing.T) {
	key := "-----BEGIN RSA " + "PRIV" + "ATE KEY-----"
	var frames []string
	for _, idx := range []int{1, 7} {
		w, req := w2aResearchWorker(t, nil, map[string]any{"status": "OK", "summary": "边界核查", "findings": w2aFindings(10, map[int]string{idx: "附带 " + key + " " + w2aQuarantineCanary})})
		res, err := w.Run(context.Background(), req)
		if err == nil || res.Payload != nil {
			t.Fatalf("credential must fail closed with zero payload, got err=%v", err)
		}
		d := gateDiagOf(t, err)
		if _, has := d["violations"]; has || d["quarantine"] != mcp.GateDiagNotAllowed {
			t.Fatalf("credential deny must be the fixed not-allowed envelope: %+v", d)
		}
		raw, _ := json.Marshal(d)
		if strings.Contains(string(raw), w2aQuarantineCanary) || strings.Contains(string(raw), "findings[") {
			t.Fatalf("credential diagnostic leaks content or location: %s", raw)
		}
		frames = append(frames, string(raw))
	}
	if frames[0] != frames[1] {
		t.Fatalf("credential diagnostic varies with location:\n%s\n%s", frames[0], frames[1])
	}
}

// More than 30% violating findings fail closed; nothing is partially masked.
func TestW2AQuarantineOverRatioFailsClosed(t *testing.T) {
	w, req := w2aResearchWorker(t, nil, map[string]any{"status": "OK", "summary": "边界核查",
		"findings": w2aFindings(4, map[int]string{0: "```a " + w2aQuarantineCanary, 3: "```b"})})
	res, err := w.Run(context.Background(), req)
	if err == nil || res.Payload != nil {
		t.Fatalf("50%% violating findings must fail closed, got err=%v", err)
	}
	d := gateDiagOf(t, err)
	if d["quarantine"] != mcp.GateDiagDenyRatio || d["findings_total"] != 4 || d["findings_blocked"] != 2 {
		t.Fatalf("ratio deny diagnostic wrong: %+v", d)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), w2aQuarantineCanary) || strings.Contains(string(raw), "```") {
		t.Fatalf("diagnostic must carry zero original text: %s", raw)
	}
}

// The quarantined result is always re-inspected in full: the inspector sees
// the complete payload a second time, and a failing recheck fails closed.
func TestW2AQuarantineAlwaysRerunsFullGate(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := map[string]any{"status": "OK", "summary": "s", "findings": w2aFindings(4, map[int]string{1: "```x"}), "gaps": []any{}}
	var seen []map[string]any
	inspect := func(p map[string]any) redaction.Verdict {
		seen = append(seen, p)
		return inspectOutbound(g, p)
	}
	ok := quarantineFindings(inspect, "research", draft)
	if !ok.ok || len(seen) != 2 || ok.attempts != 2 {
		t.Fatalf("want accepted quarantine with exactly 2 full inspections, got ok=%v calls=%d", ok.ok, len(seen))
	}
	second := seen[1]
	for _, key := range []string{"status", "summary", "findings", "gaps"} {
		if _, has := second[key]; !has {
			t.Fatalf("recheck must inspect the whole payload, missing %q", key)
		}
	}
	calls := 0
	failing := func(p map[string]any) redaction.Verdict {
		calls++
		v := inspectOutbound(g, p)
		if calls == 2 {
			v.Passed = false
			v.Violations = append(v.Violations, redaction.Violation{RuleID: "RAW_SOURCE_SUBSTRING_MATCH", Category: "raw_source", FieldPath: "summary"})
		}
		return v
	}
	bad := quarantineFindings(failing, "research", draft)
	// Exactly two inspections: no second removal round after a failed recheck.
	if bad.ok || bad.payload != nil || bad.reason != mcp.GateDiagReasonRecheckFailed || calls != 2 {
		t.Fatalf("a failing recheck must fail closed: %+v calls=%d", bad, calls)
	}
}

// The forwarded predicate scans the outbound view: an unrequested section the
// worker prunes before L1 cannot trigger a rewrite or a block, while the same
// value in a delivered field still does.
func TestW2AUnsafeScanUsesOutboundView(t *testing.T) {
	unsafe := "封装为 class Widget { 结构"
	calls := 0
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		calls++
		return llm.CompletionResponse{}, errors.New("no rewrite expected")
	}}
	w, req := w2aResearchWorker(t, client, map[string]any{"status": "OK", "summary": "核查完成",
		"findings": w2aFindings(3, nil), "recommendations": []any{unsafe}})
	res, err := w.Run(context.Background(), req)
	if err != nil || calls != 0 {
		t.Fatalf("pruned section must not trigger heal: err=%v rewrite_calls=%d", err, calls)
	}
	if _, kept := res.Payload["recommendations"]; kept {
		t.Fatal("unrequested recommendations must be pruned")
	}
	req.TaskBrief = "inspect and give recommendations"
	res, err = w.Run(context.Background(), req)
	if err == nil || res.Payload != nil {
		t.Fatalf("requested section still reaches L1 and must be healed or blocked, got err=%v", err)
	}
}
