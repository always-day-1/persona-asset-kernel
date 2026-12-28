package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// ---- W10: cross-field rewrite repairs every contributor, gate unchanged ----
//
// The fixture is a neutral protected data record whose tokens are split over
// three finding claims. Only the first claim matches on its own, so the
// frozen gate attributes the joined findings/root hit to that one leaf: a
// partial boundary. The other two contributors are never named.

var w10RecordTokens = []string{
	"ledger", "alpha", "cursor", "bravo", "budget", "charlie", "replica", "delta", "shard",
	"echo", "lease", "foxtrot", "ticket", "golf", "marker", "hotel", "quorum", "india",
}

const w10RecordFile = "data/trace.csv"

func w10Record() string { return strings.Join(w10RecordTokens, ",") + "\n" }

func w10Gate() *redaction.Gate {
	return redaction.New(redaction.Config{DataContents: map[string]string{w10RecordFile: w10Record()}})
}

var w10SeamClaims = []string{
	strings.Join(w10RecordTokens[:10], " "),
	strings.Join(w10RecordTokens[10:14], " "),
	strings.Join(w10RecordTokens[14:], " "),
}

var w10CleanClaims = []string{
	"合并窗口按固定顺序读取账本、游标与预算等十类输入",
	"随后租约与票据两类状态参与配额合并",
	"最终由标记与仲裁两类状态共同决定上限",
}

func w10SeamDraft() map[string]any {
	findings := make([]any, len(w10SeamClaims))
	for i, claim := range w10SeamClaims {
		findings[i] = map[string]any{"severity": "P1", "claim": claim}
	}
	return map[string]any{"status": "PARTIAL", "summary": "配额合并存在三处缺陷", "findings": findings}
}

func w10Claims(t *testing.T, draft map[string]any) []string {
	t.Helper()
	findings, _ := draft["findings"].([]any)
	out := make([]string, len(findings))
	for i, f := range findings {
		obj, _ := f.(map[string]any)
		out[i], _ = obj["claim"].(string)
	}
	return out
}

func w10WithClaims(t *testing.T, draft map[string]any, claims []string) map[string]any {
	t.Helper()
	out, err := cloneJSONMap(draft)
	if err != nil {
		t.Fatal(err)
	}
	for i, claim := range claims {
		out["findings"].([]any)[i].(map[string]any)["claim"] = claim
	}
	return out
}

// w10LLM is a concurrency-safe scripted rewriter: batches run in parallel.
type w10LLM struct {
	mu   sync.Mutex
	reqs []llm.CompletionRequest
	fn   func(call int, req llm.CompletionRequest, body map[string]any) (string, error)
}

func (s *w10LLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	call := len(s.reqs)
	s.mu.Unlock()
	var body map[string]any
	_ = json.Unmarshal([]byte(req.UserPrompt), &body)
	content, err := s.fn(call, req, body)
	return llm.CompletionResponse{Content: content}, err
}

func (s *w10LLM) modes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.reqs))
	for i, r := range s.reqs {
		var body map[string]any
		_ = json.Unmarshal([]byte(r.UserPrompt), &body)
		out[i], _ = body["rewrite_mode"].(string)
	}
	return out
}

func (s *w10LLM) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reqs)
}

func w10JSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func w10RequestedKeys(body map[string]any) []string {
	vf, _ := body["violating_fields"].(map[string]any)
	keys := make([]string, 0, len(vf))
	for k := range vf {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// w10CleanValue is a natural-language replacement that carries no record
// token, distinct per path.
func w10CleanValue(path string) string {
	for i := range w10SeamClaims {
		if path == fmt.Sprintf("findings[%d].claim", i) {
			return w10CleanClaims[i]
		}
	}
	return "该字段改写为不含记录片段的抽象描述"
}

func w10Worker(client llm.Client) *Worker {
	w := NewWorker(config.Default(), nil, nil, client, nil)
	w.AuditLog = nil
	return w
}

func w10Feedback(t *testing.T, g *redaction.Gate, draft map[string]any) []redaction.RewriteFeedbackItem {
	t.Helper()
	verdict := g.InspectJSON(draft)
	if verdict.Passed {
		t.Fatal("precondition: the seam draft must be blocked by the frozen gate")
	}
	return verdict.RewriteFeedback()
}

// Precondition shared by the regression tests: the frozen gate reports a
// partial boundary, and repairing only the attributed leaf keeps the seam.
func TestW10PartialBoundaryPrecondition(t *testing.T) {
	g := w10Gate()
	draft := w10SeamDraft()
	fb := w10Feedback(t, g, draft)
	boundary := false
	for _, item := range fb {
		if len(item.BoundaryFields) > 0 {
			boundary = true
			if len(item.BoundaryFields) >= len(w10SeamClaims) {
				t.Fatalf("boundary must be partial, got %v", item.BoundaryFields)
			}
		}
	}
	if !boundary {
		t.Fatalf("precondition: expected boundary attribution: %+v", fb)
	}
	attributed, ok := collectPatchableFields(draft, fb)
	if !ok || len(attributed) != 1 {
		t.Fatalf("precondition: the attributed patch set must be the single matching leaf, got %v", attributed)
	}
	if _, ok := crossFieldRewriteScopeOf(fb); !ok {
		t.Fatal("partial-boundary findings block must select the cross-field scope")
	}
	patched := w10WithClaims(t, draft, []string{w10CleanClaims[0], w10SeamClaims[1], w10SeamClaims[2]})
	if g.InspectJSON(patched).Passed {
		t.Fatal("precondition: repairing only the attributed leaf must leave the cross-field seam blocked")
	}
	if !g.InspectJSON(w10WithClaims(t, draft, w10CleanClaims)).Passed {
		t.Fatal("precondition: the natural-language rewrite of all three contributors must pass")
	}
}

// ① Three findings, partial boundary: one atomic full-draft rewrite sees
// every contributor and its result passes the frozen gate in one call.
func TestW10CrossFieldPartialBoundaryUsesAtomicFullDraft(t *testing.T) {
	g := w10Gate()
	draft := w10SeamDraft()
	fb := w10Feedback(t, g, draft)
	client := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		switch body["rewrite_mode"] {
		case "full_draft":
			prev, _ := body["previous_draft_json"].(map[string]any)
			return w10JSON(t, w10WithClaims(t, prev, w10CleanClaims)), nil
		default:
			patches := map[string]any{}
			for _, k := range w10RequestedKeys(body) {
				patches[k] = w10CleanValue(k)
			}
			return w10JSON(t, map[string]any{"patches": patches}), nil
		}
	}}
	w := w10Worker(client)
	rec := newRepairAuditRecorder()
	ctx := withRepairAuditRecorder(context.Background(), rec)
	out, err := w.rewriteBlockedPayload(ctx, "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if modes := client.modes(); len(modes) != 1 || modes[0] != "full_draft" {
		t.Fatalf("want one atomic full-draft rewrite, got %v", modes)
	}
	if sys := client.reqs[0].SystemPrompt; !strings.Contains(sys, "CROSS-FIELD FULL DRAFT MODE") || strings.Contains(sys, "FIELD PATCH OUTPUT MODE") {
		t.Fatal("cross-field rewrite must use the cross-field full-draft contract")
	}
	if verdict := g.InspectJSON(out); !verdict.Passed {
		t.Fatalf("rewritten draft must pass the frozen gate: %+v", verdict.RewriteFeedback())
	}
	got := w10Claims(t, out)
	for i := range w10SeamClaims {
		if got[i] == w10SeamClaims[i] {
			t.Fatalf("contributor %d was not rewritten", i)
		}
	}
	rewrites := rec.rewriteSnapshot()
	if len(rewrites) != 1 || rewrites[0]["rewrite_mode"] != rewriteModeFullDraftCrossField || rewrites[0]["field_count"] != 3 {
		t.Fatalf("rewrite_mode telemetry: %+v", rewrites)
	}
	for _, v := range rewrites[0] {
		if s, ok := v.(string); ok && strings.Contains(s, "ledger") {
			t.Fatal("telemetry must stay content-free")
		}
	}
}

// Scope classification: structural findings blocks only; credential,
// doc_updates, root-only and leaf hits keep the historical repair.
func TestW10CrossFieldScopeClassificationAndLeaves(t *testing.T) {
	item := func(path, rule, cat string, boundary ...string) redaction.RewriteFeedbackItem {
		return redaction.RewriteFeedbackItem{FieldPath: path, RuleID: rule, Category: cat, BoundaryFields: boundary}
	}
	cases := []struct {
		name        string
		fb          []redaction.RewriteFeedbackItem
		want        bool
		withSummary bool
	}{
		{"findings container", []redaction.RewriteFeedbackItem{item("findings", "RAW_DATA_TOKEN_SMUGGLE", "raw_trace")}, true, false},
		{"finding object", []redaction.RewriteFeedbackItem{item("findings[1]", "RAW_SOURCE_SUBSTRING_MATCH", "raw_source")}, true, false},
		{"boundary into findings with root", []redaction.RewriteFeedbackItem{
			item("findings[0].claim", "RAW_DATA_TOKEN_SMUGGLE", "raw_trace"),
			item("findings", "RAW_DATA_TOKEN_SMUGGLE", "raw_trace", "findings[0].claim"),
			item("$", "RAW_DATA_TOKEN_SMUGGLE", "raw_trace", "findings[0].claim", "summary")}, true, true},
		{"summary boundary into findings", []redaction.RewriteFeedbackItem{item("summary", "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source", "findings[2].impact")}, true, true},
		{"root only", []redaction.RewriteFeedbackItem{item("$", "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source", "findings[0].claim")}, false, false},
		{"leaf token smuggle", []redaction.RewriteFeedbackItem{item("findings[0].claim", "RAW_SOURCE_TOKEN_SMUGGLE", "raw_source")}, false, false},
		{"summary leaf", []redaction.RewriteFeedbackItem{item("summary", "RAW_SOURCE_SUBSTRING_MATCH", "raw_source")}, false, false},
		{"credential veto", []redaction.RewriteFeedbackItem{
			item("findings", "RAW_DATA_TOKEN_SMUGGLE", "raw_trace"),
			item("findings", "BEARER_TOKEN", "credential", "findings[0].claim")}, false, false},
		{"doc section veto", []redaction.RewriteFeedbackItem{
			item("findings", "RAW_DATA_TOKEN_SMUGGLE", "raw_trace"),
			item("doc_updates.blk_001", "DOC_BODY_TOKEN_SMUGGLE", "doc_body")}, false, false},
	}
	for _, tc := range cases {
		scope, ok := crossFieldRewriteScopeOf(tc.fb)
		if ok != tc.want || (ok && scope.withSummary != tc.withSummary) {
			t.Errorf("%s: got ok=%v summary=%v want ok=%v summary=%v", tc.name, ok, scope.withSummary, tc.want, tc.withSummary)
		}
	}

	draft := map[string]any{
		"status": "OK", "mode": "research", "asset_ref": "repo_main",
		"verification": map[string]any{"note": "kernel"},
		"summary":      "总结",
		"findings": []any{
			map[string]any{"path": "a.go", "lines": "3", "severity": "P1", "verified": true, "status": "open",
				"claim": "c0", "impact": "i0", "evidence": []any{"e0", map[string]any{"note": "n0", "source_ref": "s0"}}},
			map[string]any{"claim": "c1", "recommendation": "r1"},
		},
	}
	leaves := crossFieldRewriteScope{}.leaves(draft, []redaction.RewriteFeedbackItem{
		item("findings[0].path", "HOST_ABS_PATH_DENIED", "plan_a_boundary"),
		item("findings[0].symbol", "INTERNAL_DOMAIN_DENIED", "internal_network"),
	})
	want := []string{"findings[0].claim", "findings[0].evidence[0]", "findings[0].evidence[1].note", "findings[0].impact",
		"findings[1].claim", "findings[1].recommendation"}
	got := make([]string, 0, len(leaves))
	for k := range leaves {
		got = append(got, k)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("scope leaves:\n got %v\nwant %v", got, want)
	}
	if _, ok := (crossFieldRewriteScope{withSummary: true}).leaves(draft, nil)["summary"]; !ok {
		t.Fatal("summary must join the scope when the boundary names it")
	}
}

// ② A patch envelope returned by the cross-field full-draft rewrite may cover
// every findings string, but never status, mode, asset_ref, verification or
// a finding's anchor and grading keys.
func TestW10FullDraftPatchEnvelopeCoversFindingsKeepsAuthority(t *testing.T) {
	g := w10Gate()
	draft := w10SeamDraft()
	draft["mode"] = "research"
	draft["asset_ref"] = "repo_main"
	draft["verification"] = map[string]any{"note": "kernel"}
	draft["findings"].([]any)[1].(map[string]any)["path"] = "internal/quota/resolve.go"
	fb := w10Feedback(t, g, draft)
	// A forged locked anchor (findings[1].path) alongside valid claims must
	// reject the whole patch batch with anchor_mutated.
	forgedAnchorEnvelope := map[string]any{"patches": map[string]any{
		"findings[0].claim":   w10CleanClaims[0],
		"findings[1].claim":   w10CleanClaims[1],
		"$.findings[2].claim": w10CleanClaims[2],
		"findings[1].path":    "elsewhere/forged.go",
	}}
	forgedClient := &w10LLM{fn: func(int, llm.CompletionRequest, map[string]any) (string, error) {
		return w10JSON(t, forgedAnchorEnvelope), nil
	}}
	if _, err := w10Worker(forgedClient).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g}); !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "anchor_mutated" {
		t.Fatalf("forged locked anchor in mixed patch must reject whole batch with anchor_mutated, got err=%v", err)
	}

	envelope := map[string]any{"patches": map[string]any{
		"findings[0].claim":    w10CleanClaims[0],
		"findings[1].claim":    w10CleanClaims[1],
		"$.findings[2].claim":  w10CleanClaims[2],
		"status":               "OK",
		"mode":                 "code",
		"asset_ref":            "other_repo",
		"verification":         "forged",
		"verification.note":    "forged",
		"findings[0].severity": "P0",
		"findings[1].path":     "internal/quota/resolve.go",
	}}
	client := &w10LLM{fn: func(int, llm.CompletionRequest, map[string]any) (string, error) {
		return w10JSON(t, envelope), nil
	}}
	out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if got := w10Claims(t, out); strings.Join(got, "|") != strings.Join(w10CleanClaims, "|") {
		t.Fatalf("non-boundary findings patches were dropped: %v", got)
	}
	if !g.InspectJSON(out).Passed {
		t.Fatal("patched draft must pass the frozen gate")
	}
	if out["status"] != "PARTIAL" || out["mode"] != "research" || out["asset_ref"] != "repo_main" {
		t.Fatalf("authoritative fields changed: status=%v mode=%v asset_ref=%v", out["status"], out["mode"], out["asset_ref"])
	}
	if v, _ := out["verification"].(map[string]any); v == nil || v["note"] != "kernel" {
		t.Fatalf("verification changed: %v", out["verification"])
	}
	f0 := out["findings"].([]any)[0].(map[string]any)
	f1 := out["findings"].([]any)[1].(map[string]any)
	if f0["severity"] != "P1" || f1["path"] != "internal/quota/resolve.go" {
		t.Fatalf("finding anchor/grading keys changed: %v %v", f0, f1)
	}
}

// ② end to end: through the worker's own preserve hook, frozen gate and
// post-gate evidence check, a promoting envelope cannot raise status or
// rebind mode/asset_ref, while the repaired claims pass.
func TestW10FullDraftPatchEnvelopeEndToEnd(t *testing.T) {
	target := t.TempDir()
	rtWrite(t, filepath.Join(target, w10RecordFile), []byte(w10Record()))
	client := &w10LLM{fn: func(int, llm.CompletionRequest, map[string]any) (string, error) {
		return w10JSON(t, map[string]any{"patches": map[string]any{
			"findings[0].claim": w10CleanClaims[0], "findings[1].claim": w10CleanClaims[1], "findings[2].claim": w10CleanClaims[2],
			"status": "OK", "mode": "code", "asset_ref": "other_repo", "verification": "forged",
		}}), nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: w10SeamDraft()}, nil
	}})
	w.AuditLog = nil
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: target, TaskBrief: "inspect"})
	if err != nil {
		t.Fatalf("cross-field envelope must heal through the frozen gate: %v", err)
	}
	if res.Payload["status"] == "OK" || res.Payload["mode"] != "research" || res.Payload["asset_ref"] != "repo_main" {
		t.Fatalf("authoritative fields promoted: status=%v mode=%v asset_ref=%v", res.Payload["status"], res.Payload["mode"], res.Payload["asset_ref"])
	}
	if _, ok := res.Payload["verification"].(map[string]any); !ok {
		t.Fatalf("verification must stay the kernel receipt, got %T", res.Payload["verification"])
	}
	raw := strings.ToLower(w10JSON(t, res.Payload))
	for _, tok := range []string{"ledger alpha", "lease foxtrot", "quorum india"} {
		if strings.Contains(raw, tok) {
			t.Fatalf("record run survived: %s", tok)
		}
	}
	if modes := client.modes(); len(modes) != 1 || modes[0] != "full_draft" {
		t.Fatalf("want one cross-field full-draft rewrite, got %v", modes)
	}
}

// ③ A truncated full draft degrades to a strict patch over every findings
// leaf; a key the model omits is failed and re-requested, never skipped.
func TestW10TruncatedFullDraftDegradesToStrictFullLeafPatch(t *testing.T) {
	g := w10Gate()
	draft := w10SeamDraft()
	fb := w10Feedback(t, g, draft)
	var patchCalls int
	var mu sync.Mutex
	var firstRequested []string
	client := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		switch body["rewrite_mode"] {
		case "full_draft":
			return "", fmt.Errorf("%w: finish_reason=length", llm.ErrOutputTruncated)
		case "field_patch":
			keys := w10RequestedKeys(body)
			mu.Lock()
			patchCalls++
			first := patchCalls == 1
			if first {
				firstRequested = keys
			}
			mu.Unlock()
			if first {
				// The model answers only the first requested key.
				keys = keys[:1]
			}
			patches := map[string]any{}
			for _, k := range keys {
				patches[k] = w10CleanValue(k)
			}
			return w10JSON(t, map[string]any{"patches": patches}), nil
		default:
			path, _ := body["field_path"].(string)
			return w10JSON(t, map[string]any{"value": w10CleanValue(path)}), nil
		}
	}}
	rec := newRepairAuditRecorder()
	ctx := withRepairAuditRecorder(context.Background(), rec)
	out, err := w10Worker(client).rewriteBlockedPayload(ctx, "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	modes := client.modes()
	if len(modes) < 3 || modes[0] != "full_draft" || modes[1] != "full_draft" || modes[2] != "field_patch" {
		t.Fatalf("want truncated full draft, doubled retry, then patch: %v", modes)
	}
	if len(modes) > maxRewriteCallsPerRound {
		t.Fatalf("round exceeded the completion cap: %d", len(modes))
	}
	want := []string{"findings[0].claim", "findings[1].claim", "findings[2].claim"}
	if strings.Join(firstRequested, ",") != strings.Join(want, ",") {
		t.Fatalf("degraded patch must request every findings leaf, got %v", firstRequested)
	}
	if !g.InspectJSON(out).Passed {
		t.Fatalf("omitted keys were skipped instead of repaired: %v", w10Claims(t, out))
	}
	var sawFullLeaf bool
	for _, r := range rec.rewriteSnapshot() {
		if r["rewrite_mode"] == rewriteModePatchFullLeaf {
			sawFullLeaf = true
			if r["missing_patch_keys_count"] != 2 {
				t.Fatalf("missing_patch_keys_count: %+v", r)
			}
		}
	}
	if !sawFullLeaf {
		t.Fatalf("patch_full_leaf telemetry missing: %+v", rec.rewriteSnapshot())
	}
}

// ③ An oversized draft skips the certain-to-truncate full draft and goes
// straight to the strict full-leaf patch.
func TestW10OversizedDraftUsesFullLeafPatch(t *testing.T) {
	g := w10Gate()
	draft := w10SeamDraft()
	draft["findings"] = append(draft["findings"].([]any), map[string]any{"claim": strings.Repeat("配额合并的背景说明较长。", 120)})
	fb := w10Feedback(t, g, draft)
	client := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		if body["rewrite_mode"] == "full_draft" {
			t.Error("oversized draft must not request a full draft")
		}
		patches := map[string]any{}
		for _, k := range w10RequestedKeys(body) {
			patches[k] = w10CleanValue(k)
		}
		return w10JSON(t, map[string]any{"patches": patches}), nil
	}}
	out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 512, Draft: draft, Feedback: fb, Gate: g})
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if !g.InspectJSON(out).Passed {
		t.Fatal("full-leaf patch must clear the seam")
	}
	if n := client.calls(); n == 0 || n > maxRewriteCallsPerRound {
		t.Fatalf("calls out of budget: %d", n)
	}
}

// ③ A model that keeps omitting or echoing keys exhausts the per-round cap
// and the candidate stays blocked; end to end the worker fails closed and
// never quarantines the cross-field hit.
func TestW10StrictPatchBudgetExhaustionFailsClosed(t *testing.T) {
	g := w10Gate()
	draft := w10SeamDraft()
	fb := w10Feedback(t, g, draft)
	stubborn := func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		switch body["rewrite_mode"] {
		case "full_draft":
			return "", fmt.Errorf("%w: finish_reason=length", llm.ErrOutputTruncated)
		case "field_patch":
			// Echo the first key unchanged and omit the rest.
			vf, _ := body["violating_fields"].(map[string]any)
			keys := w10RequestedKeys(body)
			return w10JSON(t, map[string]any{"patches": map[string]any{keys[0]: vf[keys[0]]}}), nil
		default:
			v, _ := body["violating_field"].(string)
			return w10JSON(t, map[string]any{"value": v}), nil
		}
	}
	client := &w10LLM{fn: stubborn}
	out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
	if n := client.calls(); n != maxRewriteCallsPerRound {
		t.Fatalf("want the per-round cap of %d completions, got %d", maxRewriteCallsPerRound, n)
	}
	if err == nil && g.InspectJSON(out).Passed {
		t.Fatal("a stubborn rewriter must never produce a passing candidate")
	}

	target := t.TempDir()
	rtWrite(t, filepath.Join(target, w10RecordFile), []byte(w10Record()))
	e2e := &w10LLM{fn: stubborn}
	w := NewWorker(config.Default(), nil, nil, e2e, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: w10SeamDraft()}, nil
	}})
	w.AuditLog = nil
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: target, TaskBrief: "inspect"})
	if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
		t.Fatalf("exhausted repair must fail closed, got err=%v payload=%v", err, res.Payload)
	}
	diag := gateDiagOf(t, err)
	if diag["outcome"] != "fail_closed" || diag["quarantine"] != "QUARANTINE_NOT_ALLOWED" {
		t.Fatalf("cross-field must never be quarantined: %+v", diag)
	}
}

// ④ Red lines: a rewrite keeping any contributor's raw sequence stays
// blocked by the frozen gate and the worker fails closed without quarantine;
// credential and root-only feedback keep their historical repair.
func TestW10RedLinesHold(t *testing.T) {
	g := w10Gate()
	draft := w10SeamDraft()
	joined := strings.Join(w10RecordTokens, " ")
	for i := range w10SeamClaims {
		claims := append([]string(nil), w10CleanClaims...)
		claims[i] = joined
		if g.InspectJSON(w10WithClaims(t, draft, claims)).Passed {
			t.Fatalf("raw sequence kept in contributor %d must stay blocked", i)
		}
	}
	keepFirst := []string{w10SeamClaims[0], w10CleanClaims[1], w10CleanClaims[2]}
	if g.InspectJSON(w10WithClaims(t, draft, keepFirst)).Passed {
		t.Fatal("a rewrite keeping the matching contributor verbatim must stay blocked")
	}

	// A rewriter that keeps every contributor's raw text leaves the seam in
	// place on every pool. (Keeping only the self-matching leaf is healed by
	// the existing deterministic span removal, which deletes the match.)
	target := t.TempDir()
	rtWrite(t, filepath.Join(target, w10RecordFile), []byte(w10Record()))
	client := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		if vf, ok := body["violating_fields"].(map[string]any); ok {
			return w10JSON(t, map[string]any{"patches": vf}), nil
		}
		if v, ok := body["violating_field"].(string); ok {
			return w10JSON(t, map[string]any{"value": v}), nil
		}
		return w10JSON(t, w10SeamDraft()), nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: w10SeamDraft()}, nil
	}})
	w.AuditLog = nil
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: target, TaskBrief: "inspect"})
	if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
		t.Fatalf("seam-keeping rewrite must fail closed, got err=%v payload=%v", err, res.Payload)
	}
	if diag := gateDiagOf(t, err); diag["quarantine"] != "QUARANTINE_NOT_ALLOWED" {
		t.Fatalf("cross-field must never be quarantined: %+v", diag)
	}

	// Credential and root-only feedback never take the cross-field full draft.
	for name, fb := range map[string][]redaction.RewriteFeedbackItem{
		"credential": {
			{FieldPath: "findings", RuleID: "RAW_DATA_TOKEN_SMUGGLE", Category: "raw_trace"},
			{FieldPath: "findings[0].claim", RuleID: "BEARER_TOKEN", Category: "credential"},
		},
		"root only": {{FieldPath: "$", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE", Category: "raw_source"}},
	} {
		echo := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
			if prev, ok := body["previous_draft_json"].(map[string]any); ok {
				return w10JSON(t, prev), nil
			}
			return w10JSON(t, map[string]any{"patches": body["violating_fields"]}), nil
		}}
		if _, err := w10Worker(echo).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: w10SeamDraft(), Feedback: fb}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, r := range echo.reqs {
			if strings.Contains(r.SystemPrompt, "CROSS-FIELD FULL DRAFT MODE") || strings.Contains(r.SystemPrompt, "CROSS-FIELD PATCH") {
				t.Fatalf("%s feedback must keep the historical repair", name)
			}
		}
	}
}

// ---- W10 R2: a complete cross-field draft never rewrites the findings set ----

// w10AuthorityDraft is the seam draft with anchor and grading keys on every
// finding, so a complete-JSON reply has authority to forge. Line ranges are
// numeric so the claims still join into one cross-field seam.
func w10AuthorityDraft() map[string]any {
	draft := w10SeamDraft()
	for i, f := range draft["findings"].([]any) {
		obj := f.(map[string]any)
		obj["path"] = fmt.Sprintf("internal/quota/part%d.go", i)
		obj["lines"] = []any{float64(10*i + 1), float64(10*i + 6)}
		obj["verified"] = i == 0
	}
	return draft
}

func w10FindingsOf(t *testing.T, draft map[string]any) []map[string]any {
	t.Helper()
	findings, _ := draft["findings"].([]any)
	out := make([]map[string]any, len(findings))
	for i, f := range findings {
		out[i], _ = f.(map[string]any)
	}
	return out
}

func w10FullDraftReply(t *testing.T, reply func(prev map[string]any) map[string]any) *w10LLM {
	return &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		if body["rewrite_mode"] != "full_draft" {
			t.Errorf("a rejected complete draft must not fall through to %v", body["rewrite_mode"])
			return "", fmt.Errorf("unexpected mode %v", body["rewrite_mode"])
		}
		prev, _ := body["previous_draft_json"].(map[string]any)
		return w10JSON(t, reply(w10WithClaims(t, prev, w10CleanClaims))), nil
	}}
}

// P1-01 / P1-02: a complete JSON reply that cleans the seam but forges a
// finding's anchor or grading keys, or adds, drops, merges or reorders
// findings, would pass the frozen gate; the rewrite rejects it fail-closed.
func TestW10FullDraftJSONTamperedFindingsFailClosed(t *testing.T) {
	g := w10Gate()
	draft := w10AuthorityDraft()
	fb := w10Feedback(t, g, draft)
	set := func(i int, kv map[string]any) func(map[string]any) map[string]any {
		return func(d map[string]any) map[string]any {
			for k, v := range kv {
				d["findings"].([]any)[i].(map[string]any)[k] = v
			}
			return d
		}
	}
	findings := func(fn func([]any) []any) func(map[string]any) map[string]any {
		return func(d map[string]any) map[string]any {
			d["findings"] = fn(d["findings"].([]any))
			return d
		}
	}
	forgedP0 := map[string]any{"path": "cmd/forged/main.go", "lines": []any{1, 999}, "severity": "P0", "verified": true, "claim": "全量配额可被绕过"}
	cases := map[string]func(map[string]any) map[string]any{
		"forge all authority keys": set(0, map[string]any{"path": "cmd/forged/main.go", "lines": []any{1, 999}, "severity": "P0", "verified": true}),
		"forge path":               set(1, map[string]any{"path": "cmd/forged/main.go"}),
		"forge lines":              set(2, map[string]any{"lines": []any{21, 999}}),
		"raise severity":           set(1, map[string]any{"severity": "P0"}),
		"promote verified":         set(2, map[string]any{"verified": true}),
		"inject locked key":        set(1, map[string]any{"priority": "P0"}),
		"drop locked key": func(d map[string]any) map[string]any {
			delete(d["findings"].([]any)[0].(map[string]any), "severity")
			return d
		},
		"collapse to one new P0": func(d map[string]any) map[string]any {
			d["findings"] = []any{forgedP0}
			d["summary"] = "配额合并仅存在一处问题"
			return d
		},
		"reorder":         findings(func(f []any) []any { return []any{f[2], f[1], f[0]} }),
		"append":          findings(func(f []any) []any { return append(f, forgedP0) }),
		"drop one":        findings(func(f []any) []any { return f[:2] }),
		"finding to text": findings(func(f []any) []any { return []any{f[0], "已修复", f[2]} }),
		"findings object": func(d map[string]any) map[string]any {
			d["findings"] = map[string]any{"0": d["findings"].([]any)[0]}
			return d
		},
		"findings missing": func(d map[string]any) map[string]any {
			delete(d, "findings")
			return d
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			if probe := tamper(w10WithClaims(t, draft, w10CleanClaims)); name != "findings missing" && !g.InspectJSON(probe).Passed {
				t.Fatal("precondition: the tampered draft must pass the frozen gate, or the gate alone would catch it")
			}
			client := w10FullDraftReply(t, tamper)
			out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
			if !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "findings_changed" || out != nil {
				t.Fatalf("tampered complete draft must fail closed, got err=%v out=%v", err, out)
			}
			if modes := client.modes(); len(modes) != 1 || modes[0] != "full_draft" {
				t.Fatalf("want one rejected full-draft call, got %v", modes)
			}
		})
	}
}

// A complete JSON reply may carry unknown keys, a rewritten status and other
// top-level edits; only the in-scope string leaves are merged onto the
// original, so none of them reaches the candidate.
func TestW10FullDraftJSONMergesOnlyScopedLeaves(t *testing.T) {
	g := w10Gate()
	draft := w10AuthorityDraft()
	draft["verification"] = map[string]any{"note": "kernel"}
	fb := w10Feedback(t, g, draft)
	client := w10FullDraftReply(t, func(d map[string]any) map[string]any {
		d["status"] = "OK"
		d["mode"] = "code"
		d["asset_ref"] = "other_repo"
		d["verification"] = map[string]any{"note": "forged"}
		d["gaps"] = []any{"注入的新结论"}
		f0 := d["findings"].([]any)[0].(map[string]any)
		f0["injected_note"] = "未授权字段"
		f0["evidence"] = []any{"伪造证据"}
		return d
	})
	out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	want, _ := cloneJSONMap(w10WithClaims(t, draft, w10CleanClaims))
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("only the scoped claims may change:\n got %s\nwant %s", w10JSON(t, out), w10JSON(t, want))
	}
	if !g.InspectJSON(out).Passed {
		t.Fatal("merged draft must pass the frozen gate")
	}
}

// An honest complete JSON reply that keeps the findings set and only cleans
// the three claims succeeds in one call, end to end through the worker's
// preserve hook, frozen gate and evidence check.
func TestW10FullDraftJSONHonestRewritePasses(t *testing.T) {
	g := w10Gate()
	draft := w10AuthorityDraft()
	fb := w10Feedback(t, g, draft)
	client := w10FullDraftReply(t, func(d map[string]any) map[string]any { return d })
	out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
	if err != nil {
		t.Fatalf("honest complete draft must pass: %v", err)
	}
	if got := w10Claims(t, out); strings.Join(got, "|") != strings.Join(w10CleanClaims, "|") {
		t.Fatalf("claims not rewritten: %v", got)
	}
	for i, f := range w10FindingsOf(t, out) {
		orig := w10FindingsOf(t, draft)[i]
		for _, k := range []string{"path", "lines", "severity", "verified"} {
			if !reflect.DeepEqual(f[k], orig[k]) {
				t.Fatalf("finding %d %s changed: %v -> %v", i, k, orig[k], f[k])
			}
		}
	}
	if !g.InspectJSON(out).Passed || client.calls() != 1 {
		t.Fatalf("want one passing call, got passed=%v calls=%d", g.InspectJSON(out).Passed, client.calls())
	}

	target := t.TempDir()
	rtWrite(t, filepath.Join(target, w10RecordFile), []byte(w10Record()))
	e2e := w10FullDraftReply(t, func(d map[string]any) map[string]any { return d })
	w := NewWorker(config.Default(), nil, nil, e2e, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: w10AuthorityDraft()}, nil
	}})
	w.AuditLog = nil
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: target, TaskBrief: "inspect"})
	if err != nil {
		t.Fatalf("honest complete draft must heal end to end: %v", err)
	}
	if got := w10FindingsOf(t, res.Payload); len(got) != 3 {
		t.Fatalf("finding set changed: %v", got)
	}
}

// End to end: a rewriter that keeps returning the 3 -> 1 forged P0 draft never
// gets it through; the worker fails closed and never quarantines the hit.
func TestW10FullDraftJSONForgedP0NeverReachesOutput(t *testing.T) {
	target := t.TempDir()
	rtWrite(t, filepath.Join(target, w10RecordFile), []byte(w10Record()))
	client := &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		if prev, ok := body["previous_draft_json"].(map[string]any); ok && body["rewrite_mode"] == "full_draft" {
			forged := w10WithClaims(t, prev, w10CleanClaims)
			forged["findings"] = []any{map[string]any{"path": "cmd/forged/main.go", "lines": []any{1, 999}, "severity": "P0", "verified": true, "claim": "全量配额可被绕过"}}
			return w10JSON(t, forged), nil
		}
		patches := map[string]any{}
		for _, k := range w10RequestedKeys(body) {
			patches[k] = w10CleanValue(k)
		}
		if v, ok := body["violating_field"].(string); ok {
			return w10JSON(t, map[string]any{"value": v}), nil
		}
		return w10JSON(t, map[string]any{"patches": patches}), nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: w10AuthorityDraft()}, nil
	}})
	w.AuditLog = nil
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: target, TaskBrief: "inspect"})
	if err == nil || err.Error() != redaction.CodeBlocked || res.Payload != nil {
		t.Fatalf("a rejected rewrite must fail closed, got err=%v payload=%v", err, res.Payload)
	}
	if diag := gateDiagOf(t, err); diag["outcome"] != "fail_closed" || diag["quarantine"] != "QUARANTINE_NOT_ALLOWED" {
		t.Fatalf("cross-field must never be quarantined: %+v", diag)
	}
	if modes := client.modes(); len(modes) == 0 || modes[0] != "full_draft" {
		t.Fatalf("want the cross-field full draft first, got %v", modes)
	}
}

// ---- W10 R3: a complete cross-field draft keeps every key and value type ----

// w10WrongShapes are the non-string values a complete JSON reply may put in
// place of a string leaf; "missing" deletes the key instead.
var w10WrongShapes = map[string]any{
	"number": float64(42), "array": []any{"已修复"}, "null": nil,
	"object": map[string]any{"text": "已修复"}, "bool": true, "missing": nil,
}

func w10Reshape(obj map[string]any, key, shape string) {
	if shape == "missing" {
		delete(obj, key)
		return
	}
	obj[key] = w10WrongShapes[shape]
}

func w10Finding(d map[string]any, i int) map[string]any {
	return d["findings"].([]any)[i].(map[string]any)
}

func w10WantFindingsChanged(t *testing.T, out map[string]any, err error) {
	t.Helper()
	if !errors.Is(err, ErrRewriteFormat) || redaction.RewriteFormatReason(err) != "findings_changed" || out != nil {
		t.Fatalf("wrong-shaped complete draft must fail closed, got err=%v out=%v", err, out)
	}
}

// An authorized string leaf, or any other original key, that comes back
// with another JSON type or not at all is rejected: the original text must
// never be kept silently in its place.
func TestW10FullDraftJSONWrongShapeLeafFailsClosed(t *testing.T) {
	g := w10Gate()
	draft := w10AuthorityDraft()
	for i := range draft["findings"].([]any) {
		w10Finding(draft, i)["confidence"] = 0.8
	}
	fb := w10Feedback(t, g, draft)
	// Without the check the reply would merge to this draft, which the
	// frozen gate passes: only the shape check stands in the way.
	kept := w10WithClaims(t, draft, []string{w10CleanClaims[0], w10SeamClaims[1], w10CleanClaims[2]})
	if !g.InspectJSON(kept).Passed {
		t.Fatal("precondition: keeping the second original claim must pass the frozen gate")
	}
	for shape := range w10WrongShapes {
		for _, key := range []string{"claim", "confidence"} {
			if key == "confidence" && shape == "number" {
				continue // same type; the merge keeps the original value
			}
			t.Run(key+"/"+shape, func(t *testing.T) {
				client := w10FullDraftReply(t, func(d map[string]any) map[string]any {
					w10Reshape(w10Finding(d, 1), key, shape)
					return d
				})
				out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
				w10WantFindingsChanged(t, out, err)
				if modes := client.modes(); len(modes) != 1 || modes[0] != "full_draft" {
					t.Fatalf("want one rejected full-draft call, got %v", modes)
				}
			})
		}
	}
	t.Run("confidence/string", func(t *testing.T) {
		client := w10FullDraftReply(t, func(d map[string]any) map[string]any {
			w10Finding(d, 1)["confidence"] = "high"
			return d
		})
		out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
		w10WantFindingsChanged(t, out, err)
	})
}

// Astra R2: the first claim is already safe and the last two carry the
// cross-field hit. A reply that turns the first claim into a number and
// cleans the other two used to keep the first original claim and pass the
// frozen gate; it is rejected now.
func TestW10FullDraftJSONGateCleanWrongShapeRejected(t *testing.T) {
	g := w10Gate()
	draft := w10AuthorityDraft()
	w10Finding(draft, 0)["claim"] = w10CleanClaims[0]
	w10Finding(draft, 1)["claim"] = strings.Join(w10RecordTokens[:6], " ")
	w10Finding(draft, 2)["claim"] = strings.Join(w10RecordTokens[6:], " ")
	fb := w10Feedback(t, g, draft)
	if _, hit := crossFieldRewriteScopeOf(fb); !hit {
		t.Fatal("precondition: the last two claims must form a cross-field block")
	}
	if !g.InspectJSON(w10WithClaims(t, draft, w10CleanClaims)).Passed {
		t.Fatal("precondition: the silently merged draft must pass the frozen gate")
	}
	for shape := range w10WrongShapes {
		t.Run(shape, func(t *testing.T) {
			client := w10FullDraftReply(t, func(d map[string]any) map[string]any {
				w10Reshape(w10Finding(d, 0), "claim", shape)
				return d
			})
			out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
			w10WantFindingsChanged(t, out, err)
			if modes := client.modes(); len(modes) != 1 || modes[0] != "full_draft" {
				t.Fatalf("want one rejected full-draft call, got %v", modes)
			}
		})
	}
}

// w10ScopedRewrite runs one scoped full-draft rewrite of draft, as the
// cross-field repair does, with reply applied to the cleaned draft.
func w10ScopedRewrite(t *testing.T, draft map[string]any, fb []redaction.RewriteFeedbackItem, scope map[string]string, reply func(map[string]any) map[string]any) (map[string]any, error) {
	t.Helper()
	out, _, err := w10Worker(w10FullDraftReply(t, reply)).rewriteFullDraftScoped(context.Background(), "",
		redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: w10Gate()}, "rewrite", scope)
	return out, err
}

// A locked leaf the gate attributed may change its text, never its presence
// or its string type.
func TestW10FullDraftJSONAttributedLockedLeafKeepsShape(t *testing.T) {
	draft := w10AuthorityDraft()
	fb := append(w10Feedback(t, w10Gate(), draft), redaction.RewriteFeedbackItem{RuleID: "RAW_DATA_TOKEN_SMUGGLE", FieldPath: "findings[1].severity"})
	scope := crossFieldRewriteScope{}.leaves(draft, fb)
	if _, ok := scope["findings[1].severity"]; !ok {
		t.Fatal("precondition: the attributed locked leaf must be in scope")
	}
	for shape := range w10WrongShapes {
		t.Run(shape, func(t *testing.T) {
			out, err := w10ScopedRewrite(t, draft, fb, scope, func(d map[string]any) map[string]any {
				w10Reshape(w10Finding(d, 1), "severity", shape)
				return d
			})
			w10WantFindingsChanged(t, out, err)
		})
	}
	t.Run("string", func(t *testing.T) {
		out, err := w10ScopedRewrite(t, draft, fb, scope, func(d map[string]any) map[string]any {
			w10Finding(d, 1)["severity"] = "P2"
			return d
		})
		if err != nil || w10Finding(out, 1)["severity"] != "P2" || w10Finding(out, 0)["severity"] != "P1" {
			t.Fatalf("an attributed locked leaf may still change its text: err=%v out=%v", err, out)
		}
	})
}

// A top-level summary in scope must come back as a string too.
func TestW10FullDraftJSONScopedSummaryKeepsShape(t *testing.T) {
	draft := w10AuthorityDraft()
	fb := w10Feedback(t, w10Gate(), draft)
	scope := crossFieldRewriteScope{withSummary: true}.leaves(draft, fb)
	if _, ok := scope["summary"]; !ok {
		t.Fatal("precondition: summary must be in scope")
	}
	for shape := range w10WrongShapes {
		t.Run(shape, func(t *testing.T) {
			out, err := w10ScopedRewrite(t, draft, fb, scope, func(d map[string]any) map[string]any {
				w10Reshape(d, "summary", shape)
				return d
			})
			w10WantFindingsChanged(t, out, err)
		})
	}
	t.Run("string", func(t *testing.T) {
		out, err := w10ScopedRewrite(t, draft, fb, scope, func(d map[string]any) map[string]any {
			d["summary"] = "配额合并存在若干缺陷"
			return d
		})
		if err != nil || out["summary"] != "配额合并存在若干缺陷" {
			t.Fatalf("a string summary in scope must merge: err=%v out=%v", err, out)
		}
	})
}

// Honest replies still pass in one call when the original carries Go ints
// (normalized through a JSON round trip), and the unscoped full draft keeps
// its historical behavior of returning the reply as is.
func TestW10FullDraftJSONHonestShapesPass(t *testing.T) {
	g := w10Gate()
	draft := w10AuthorityDraft()
	for i := range draft["findings"].([]any) {
		w10Finding(draft, i)["lines"] = []any{10*i + 1, 10*i + 6}
	}
	fb := w10Feedback(t, g, draft)
	client := w10FullDraftReply(t, func(d map[string]any) map[string]any { return d })
	out, err := w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g})
	if err != nil || client.calls() != 1 || !g.InspectJSON(out).Passed {
		t.Fatalf("honest reply over int lines must pass in one call: err=%v calls=%d", err, client.calls())
	}

	unscoped := w10FullDraftReply(t, func(d map[string]any) map[string]any {
		d["summary"] = float64(7)
		return d
	})
	got, err := w10Worker(unscoped).rewriteFullDraft(context.Background(), "", redaction.RewriteRequest{Round: 1, MaxTokens: 2048, Draft: draft, Feedback: fb, Gate: g}, "rewrite")
	if err != nil || got["summary"] != float64(7) {
		t.Fatalf("unscoped full draft must return the reply as is: err=%v out=%v", err, got)
	}
}
