package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// wpResult decodes a tool result through JSON so both map payloads and typed
// structuredContent structs are inspected uniformly.
func wpResult(t *testing.T, resp *rpcResponse) map[string]any {
	t.Helper()
	if resp == nil || resp.Result == nil {
		t.Fatalf("nil result: %+v", resp)
	}
	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode result %s: %v", string(raw), err)
	}
	return out
}

func wpCall(t *testing.T, srv *Server, ctx context.Context, name string, args map[string]any) *rpcResponse {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args},
	})
	return srv.HandleMessage(ctx, tier.L1, raw)
}

func wpErrorStruct(t *testing.T, resp *rpcResponse) (string, map[string]any, []any) {
	t.Helper()
	res := wpResult(t, resp)
	if res["isError"] != true {
		t.Fatalf("expected isError=true: %+v", res)
	}
	content, ok := res["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing content: %+v", res["content"])
	}
	first := content[0].(map[string]any)["text"].(string)
	sc, _ := res["structuredContent"].(map[string]any)
	return first, sc, content
}

func TestWP05ServerEnvelopeModeDeniedCarriesAllowedModesAndRecoveryJSON(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	ctx := withSession(context.Background())

	resp := wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
		"mode": "code", "asset_ref": "repo_ro", "task_brief": "modify",
	})
	code, sc, content := wpErrorStruct(t, resp)
	if code != "MODE_DENIED" {
		t.Fatalf("content[0] must stay the bare code, got %q", code)
	}
	if sc["code"] != "MODE_DENIED" || sc["error_code"] != "MODE_DENIED" {
		t.Fatalf("envelope code/error_code drift: %+v", sc)
	}
	if sc["field"] != "mode" || sc["reason"] != "MODE_NOT_ALLOWED_FOR_ASSET" {
		t.Fatalf("unexpected field/reason: %+v", sc)
	}
	allowed, _ := sc["allowed"].([]any)
	if len(allowed) != 1 || allowed[0] != "research" {
		t.Fatalf("MODE_DENIED must return the asset allowed_modes [research], got %v", sc["allowed"])
	}
	if sc["recoverable"] != true || sc["next_action"] != actionUseAllowedModes {
		t.Fatalf("missing recoverable/next_action: %+v", sc)
	}
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget["max"].(float64) != 5 || budget["remaining"].(float64) != 5 {
		t.Fatalf("expected live budget 0/5/5, got %+v", budget)
	}
	// The trailing content item is the compact recovery JSON for old clients.
	last := content[len(content)-1].(map[string]any)["text"].(string)
	var recovery map[string]any
	if err := json.Unmarshal([]byte(last), &recovery); err != nil {
		t.Fatalf("last content item must be recovery JSON, got %q: %v", last, err)
	}
	if recovery["code"] != "MODE_DENIED" || recovery["recoverable"] != true {
		t.Fatalf("bad recovery JSON: %s", last)
	}
	ra, _ := recovery["allowed"].([]any)
	if len(ra) != 1 || ra[0] != "research" {
		t.Fatalf("recovery JSON must carry safe allowed enum: %s", last)
	}
}

func TestWP05ServerEnvelopePoolDeniedOmitsPoolAction(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	resp := wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect", "pool": "blocked_pool",
	})
	code, sc, _ := wpErrorStruct(t, resp)
	if code != "INNER_LLM_POOL_DENIED" {
		t.Fatalf("code=%s", code)
	}
	if sc["next_action"] != actionOmitPool || sc["field"] != "pool" {
		t.Fatalf("pool denial must advise omit_pool: %+v", sc)
	}
}

func TestWP05ServerEnvelopeBudgetExhaustedRemainingZero(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.MaxWorkerCalls = 2
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	ctx := withSession(context.Background())
	args := map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": "investigate"}
	for i := 0; i < 2; i++ {
		if r := wpCall(t, srv, ctx, "l2_worker_run", args); r.Result.(map[string]any)["isError"] == true {
			t.Fatalf("call %d should pass", i+1)
		}
	}
	resp := wpCall(t, srv, ctx, "l2_worker_run", args)
	code, sc, _ := wpErrorStruct(t, resp)
	if code != "WORKER_CALL_BUDGET_EXCEEDED" {
		t.Fatalf("code=%s", code)
	}
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget["used"].(float64) != 2 || budget["max"].(float64) != 2 || budget["remaining"].(float64) != 0 {
		t.Fatalf("budget must be exhausted with remaining=0: %+v", budget)
	}
	if sc["next_action"] != actionFinishReportGaps {
		t.Fatalf("expected finish/report-gaps action, got %+v", sc)
	}
}

func TestWP05ServerEnvelopeEmptyBriefNamesTaskBrief(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	for _, brief := range []string{"", "   ", "\t\n"} {
		resp := wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
			"mode": "research", "asset_ref": "repo_main", "task_brief": brief,
		})
		_, sc, _ := wpErrorStruct(t, resp)
		if sc["field"] != "task_brief" {
			t.Fatalf("empty brief must attribute task_brief, got field=%v reason=%v", sc["field"], sc["reason"])
		}
		if sc["reason"] != "EMPTY_VALUE" || sc["recoverable"] != true {
			t.Fatalf("unexpected empty-brief envelope: %+v", sc)
		}
	}
}

func TestWP05ServerEnvelopeUnknownRefRecoverable(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	resp := wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "ghost_ref", "task_brief": "inspect",
	})
	code, sc, content := wpErrorStruct(t, resp)
	if code != "ASSET_REF_UNKNOWN" || sc["recoverable"] != true {
		t.Fatalf("unknown ref must be recoverable: code=%s sc=%+v", code, sc)
	}
	allowed, _ := sc["allowed"].([]any)
	if len(allowed) != 3 {
		t.Fatalf("allowed handles should enumerate registered refs, got %v", sc["allowed"])
	}
	last := content[len(content)-1].(map[string]any)["text"].(string)
	if !strings.Contains(last, `"recoverable":true`) || !strings.Contains(last, "repo_main") {
		t.Fatalf("recovery JSON must carry handles and recoverable flag: %s", last)
	}
}

func TestWP05ServerEnvelopeRawPathFieldAttribution(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{
			name: "brief absolute path",
			args: map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": "read /tmp/secret/plan.go please"},
			want: "task_brief",
		},
		{
			name: "focus question url index",
			args: map[string]any{
				"mode": "research", "asset_ref": "repo_main", "task_brief": "audit",
				"focus_questions": []string{"what is x", "fetch https://example.com/api/v1"},
			},
			want: "focus_questions[1]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := wpCall(t, srv, withSession(context.Background()), "l2_worker_run", tc.args)
			code, sc, _ := wpErrorStruct(t, resp)
			if code != "ASSET_RAW_IDENTIFIER_DENIED" {
				t.Fatalf("code=%s", code)
			}
			if sc["field"] != tc.want {
				t.Fatalf("want field %s, got %v (full %+v)", tc.want, sc["field"], sc)
			}
		})
	}
}

func TestWP05ServerEnvelopeInputLimits(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})

	longBrief := strings.Repeat("a", maxTaskBriefRunes+1)
	resp := wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": longBrief,
	})
	_, sc, _ := wpErrorStruct(t, resp)
	if sc["field"] != "task_brief" || sc["reason"] != "VALUE_TOO_LONG" {
		t.Fatalf("long brief not attributed: %+v", sc)
	}

	questions := make([]string, maxFocusQuestions+1)
	for i := range questions {
		questions[i] = "q"
	}
	resp = wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "audit", "focus_questions": questions,
	})
	_, sc, _ = wpErrorStruct(t, resp)
	if sc["field"] != "focus_questions" || sc["reason"] != "TOO_MANY_ITEMS" {
		t.Fatalf("too many questions not attributed: %+v", sc)
	}

	resp = wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "audit",
		"focus_questions": []string{"ok", "   "},
	})
	_, sc, _ = wpErrorStruct(t, resp)
	if sc["field"] != "focus_questions[1]" || sc["reason"] != "EMPTY_VALUE" {
		t.Fatalf("empty question not attributed by index: %+v", sc)
	}
}

func TestWP05BridgeEnvelopeMatchesServerShape(t *testing.T) {
	// Invalid mode at the bridge preflight.
	resp := PreflightL1RegisteredRefs("l2_worker_run",
		json.RawMessage(`{"mode":"deploy","asset_ref":"main","task_brief":"x"}`),
		&RegisteredRefs{AssetKnown: true, AssetRefs: map[string]struct{}{"main": {}}})
	if resp == nil {
		t.Fatal("expected bridge mode rejection")
	}
	code, sc, content := wpErrorStruct(t, resp)
	if code != "INVALID_ARGUMENTS" || sc["field"] != "mode" || sc["recoverable"] != true {
		t.Fatalf("bridge mode envelope drift: %s %+v", code, sc)
	}
	if len(content) < 2 {
		t.Fatalf("bridge content must keep codes plus recovery JSON: %+v", content)
	}
	var recovery map[string]any
	if err := json.Unmarshal([]byte(content[len(content)-1].(map[string]any)["text"].(string)), &recovery); err != nil {
		t.Fatal(err)
	}
	if recovery["code"] != "INVALID_ARGUMENTS" {
		t.Fatalf("bridge recovery JSON missing code: %s", content[len(content)-1])
	}

	// Raw-path field attribution at the bridge preflight.
	if field := PreflightL1ArgsField(json.RawMessage(`{"task_brief":"trace /tmp/a/b.go"}`), nil); field != "task_brief" {
		t.Fatalf("bridge raw field=%q want task_brief", field)
	}
	if field := PreflightL1ArgsField(json.RawMessage(`{"focus_questions":["a","see https://h.example/x"]}`), nil); field != "focus_questions[1]" {
		t.Fatalf("bridge raw field=%q want focus_questions[1]", field)
	}
	if field := PreflightL1ArgsField(json.RawMessage(`{"task_brief":"clean relative internal/x.go"}`), nil); field != "" {
		t.Fatalf("clean args should pass, got field %q", field)
	}

	// Unregistered ref bridge envelope.
	refResp := bridgeUnregisteredRef(json.RawMessage("7"), []string{"main", "extra"})
	code, sc, _ = wpErrorStruct(t, refResp)
	if code != "ASSET_REF_UNKNOWN" || sc["field"] != "asset_ref" || sc["recoverable"] != true {
		t.Fatalf("bridge ref envelope drift: %+v", sc)
	}
	allowed, _ := sc["allowed"].([]any)
	if len(allowed) != 2 {
		t.Fatalf("bridge allowed refs %v", sc["allowed"])
	}
}
