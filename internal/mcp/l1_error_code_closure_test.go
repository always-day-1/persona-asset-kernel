package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// l1ClosureFrame decodes an rpc response the way an L1 client reads it.
func l1ClosureFrame(t *testing.T, resp *rpcResponse) (bool, []string, map[string]any) {
	t.Helper()
	if resp == nil || resp.Error != nil || resp.Result == nil {
		t.Fatalf("expected a tool result, got %+v", resp)
	}
	raw, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		IsError    bool             `json:"isError"`
		Content    []map[string]any `json:"content"`
		Structured map[string]any   `json:"structuredContent"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	texts := make([]string, 0, len(body.Content))
	for _, item := range body.Content {
		text, _ := item["text"].(string)
		texts = append(texts, text)
	}
	return body.IsError, texts, body.Structured
}

// assertL1ClosedCodes is the auditor rule: every content[].text of an L1
// isError frame is a bare machine code, never JSON or prose.
func assertL1ClosedCodes(t *testing.T, isError bool, texts []string) {
	t.Helper()
	if !isError {
		t.Fatalf("expected isError=true")
	}
	if len(texts) == 0 {
		t.Fatalf("isError frame without content")
	}
	for i, text := range texts {
		if !errorCode.MatchString(text) || strings.ContainsAny(text, "{[ ") {
			t.Fatalf("content[%d] is not a bare machine code: %q", i, text)
		}
	}
}

func TestL1ErrorCodeClosureAllIsErrorExits(t *testing.T) {
	l2 := func(args map[string]any) map[string]any {
		out := map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect"}
		for k, v := range args {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		name     string
		worker   func(SidecarWorkerRequest) (SidecarWorkerResult, error)
		maxCalls int
		warmups  int
		args     map[string]any
		code     string
		// Recovery fields structuredContent must still carry.
		keep map[string]any
		has  []string
	}{
		{
			name: "raw_identifier_preflight", args: l2(map[string]any{"task_brief": "read /tmp/secret/plan.go please"}),
			code: "ASSET_RAW_IDENTIFIER_DENIED", keep: map[string]any{"field": "task_brief", "reason": "RAW_IDENTIFIER_DENIED", "recoverable": true},
			has: []string{"next_action", "worker_budget"},
		},
		{
			name: "raw_identifier_handler", args: l2(nil),
			worker: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
				return SidecarWorkerResult{}, errRawIdentifier
			},
			code: "ASSET_RAW_IDENTIFIER_DENIED", keep: map[string]any{"reason": "RAW_IDENTIFIER_DENIED", "recoverable": true},
			has: []string{"field", "next_action"},
		},
		{
			name: "leading_slash", args: l2(map[string]any{"focus_questions": []string{"cover internal/x/retry.go", "also check /internal/x/backoff.go"}}),
			code: "PLAN_A_ABS_PATH_DENIED", keep: map[string]any{"field": "focus_questions[1]", "reason": "LEADING_SLASH_PATH", "recoverable": true},
			has: []string{"next_action", "hint"},
		},
		{
			name: "validate_worker_inputs", args: l2(map[string]any{"task_brief": "   "}),
			code: "INVALID_ARGUMENTS", keep: map[string]any{"field": "task_brief", "reason": "EMPTY_VALUE", "recoverable": true},
			has: []string{"next_action", "worker_budget"},
		},
		{
			name: "invalid_arguments_schema", args: l2(map[string]any{"mode": "deploy"}),
			code: "INVALID_ARGUMENTS", keep: map[string]any{"field": "mode", "reason": "NOT_IN_ENUM", "recoverable": true},
			has: []string{"allowed"},
		},
		{
			name: "invalid_arguments_handler", args: l2(nil),
			worker: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
				return SidecarWorkerResult{}, errors.New("invalid_arguments: bad value near /tmp/x")
			},
			code: "INVALID_ARGUMENTS", keep: map[string]any{"field": "arguments", "reason": "CHECK_SCHEMA"},
			has: []string{"allowed", "worker_budget"},
		},
		{
			name: "mode_denied", args: l2(map[string]any{"mode": "code", "asset_ref": "repo_ro", "task_brief": "modify"}),
			code: "MODE_DENIED", keep: map[string]any{"field": "mode", "reason": "MODE_NOT_ALLOWED_FOR_ASSET", "recoverable": true},
			has: []string{"allowed", "next_action", "worker_budget"},
		},
		{
			name: "unregistered_ref", args: l2(map[string]any{"asset_ref": "ghost_ref"}),
			code: "ASSET_REF_UNKNOWN", keep: map[string]any{"field": "asset_ref", "reason": "UNREGISTERED_REF", "recoverable": true},
			has: []string{"allowed", "next_action"},
		},
		{
			name: "inner_llm_pool_denied", args: l2(map[string]any{"pool": "blocked_pool"}),
			code: "INNER_LLM_POOL_DENIED", keep: map[string]any{"field": "pool", "next_action": actionOmitPool},
			has: []string{"reason", "worker_budget"},
		},
		{
			name: "worker_call_budget_exceeded", maxCalls: 1, warmups: 1, args: l2(nil),
			code: "WORKER_CALL_BUDGET_EXCEEDED", keep: map[string]any{"field": "worker_budget", "reason": "BUDGET_EXHAUSTED", "next_action": actionFinishReportGaps},
			has: []string{"worker_budget"},
		},
		{
			name: "outbound_redaction_blocked", args: l2(nil),
			worker: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
				return SidecarWorkerResult{}, &diagBlockedError{diag: rawDiag("raw_source", "FENCED_CODE_BLOCK_DENIED", "findings[0].claim")}
			},
			code: "OUTBOUND_REDACTION_BLOCKED", keep: map[string]any{"error_code": "OUTBOUND_REDACTION_BLOCKED"},
			has: []string{"gate_diagnostic", "worker_budget"},
		},
		{
			name: "request_cancelled", args: l2(nil),
			worker: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
				return SidecarWorkerResult{}, context.Canceled
			},
			code: CodeRequestCancelled, keep: map[string]any{"error_code": CodeRequestCancelled, "started": true},
			has: []string{"budget_reserved", "worker_budget"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newSidecarTestConfig()
			if tc.maxCalls > 0 {
				cfg.Sidecar.MaxWorkerCalls = tc.maxCalls
				if err := cfg.NormalizeAndValidate(); err != nil {
					t.Fatal(err)
				}
			}
			srv := NewServer(cfg, nil, nil, &stubSidecarWorker{fn: tc.worker})
			ctx := withSession(context.Background())
			for i := 0; i < tc.warmups; i++ {
				if isErr, _, _ := l1ClosureFrame(t, wpCall(t, srv, ctx, "l2_worker_run", l2(nil))); isErr {
					t.Fatalf("warm-up call %d failed", i+1)
				}
			}
			isError, texts, sc := l1ClosureFrame(t, wpCall(t, srv, ctx, "l2_worker_run", tc.args))
			assertL1ClosedCodes(t, isError, texts)
			if texts[0] != tc.code || sc["code"] != tc.code {
				t.Fatalf("content[0]=%q structuredContent.code=%v, want %s", texts[0], sc["code"], tc.code)
			}
			for k, v := range tc.keep {
				if !reflect.DeepEqual(sc[k], v) {
					t.Fatalf("structuredContent.%s=%v, want %v (full %+v)", k, sc[k], v, sc)
				}
			}
			for _, k := range tc.has {
				if _, ok := sc[k]; !ok {
					t.Fatalf("structuredContent lost recovery field %s: %+v", k, sc)
				}
			}
		})
	}

	t.Run("server_busy", func(t *testing.T) {
		srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
		ctx := withSession(context.Background())
		// Same two steps as the queue-overflow branch of HandleMessage.
		busy, _ := srv.finalizeToolResponse(tier.L1, "l2_worker_run", srv.serverBusyResponse(ctx, json.RawMessage("1")), nil)
		isError, texts, sc := l1ClosureFrame(t, busy)
		assertL1ClosedCodes(t, isError, texts)
		if texts[0] != CodeServerBusy || sc["error_code"] != CodeServerBusy || sc["worker_budget"] == nil {
			t.Fatalf("busy frame drift: %v %+v", texts, sc)
		}
	})
}

func TestL1ErrorCodeClosureBridgePreflightExits(t *testing.T) {
	refs := &RegisteredRefs{AssetKnown: true, AssetRefs: map[string]struct{}{"main": {}}}
	cases := []struct {
		name, args, code, field string
	}{
		{"invalid_mode", `{"mode":"deploy","asset_ref":"main","task_brief":"x"}`, "INVALID_ARGUMENTS", "mode"},
		{"leading_slash", `{"mode":"research","asset_ref":"main","task_brief":"trace /api/v1/orders handler"}`, "PLAN_A_ABS_PATH_DENIED", "task_brief"},
		{"unregistered_ref", `{"mode":"research","asset_ref":"ghost","task_brief":"x"}`, "ASSET_REF_UNKNOWN", "asset_ref"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isError, texts, sc := l1ClosureFrame(t, PreflightL1RegisteredRefs("l2_worker_run", json.RawMessage(tc.args), refs))
			assertL1ClosedCodes(t, isError, texts)
			if texts[0] != tc.code || sc["field"] != tc.field || sc["recoverable"] != true || sc["next_action"] == nil {
				t.Fatalf("bridge frame drift: %v %+v", texts, sc)
			}
			if strings.Contains(strings.Join(texts, " "), "orders") {
				t.Fatalf("refused value echoed: %v", texts)
			}
		})
	}
}

// The terminal check itself is the last line of defence: whatever an exit
// assembled, L1 never receives a non-code content text.
func TestL1ErrorCodeClosureTerminalInvariant(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	forged := func(content []map[string]any) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: map[string]any{
			"isError": true, "content": content, "structuredContent": map[string]any{"code": "MODE_DENIED", "field": "mode"},
		}}
	}
	resp, blocked := srv.finalizeToolResponse(tier.L1, "l2_worker_run", forged([]map[string]any{
		{"type": "text", "text": "MODE_DENIED"},
		{"type": "text", "text": `{"code":"MODE_DENIED","recoverable":true}`},
		{"type": "text", "text": "invalid_arguments: field mode"},
		{"type": "text", "text": " SERVER_BUSY "},
	}), nil)
	if blocked {
		t.Fatal("benign frame must not be replaced")
	}
	isError, texts, sc := l1ClosureFrame(t, resp)
	assertL1ClosedCodes(t, isError, texts)
	if want := []string{"MODE_DENIED", "KERNEL_ERROR", "INVALID_ARGUMENTS", "SERVER_BUSY"}; !reflect.DeepEqual(texts, want) {
		t.Fatalf("normalized content %v, want %v", texts, want)
	}
	if sc["code"] != "MODE_DENIED" || sc["field"] != "mode" {
		t.Fatalf("structuredContent must stay untouched: %+v", sc)
	}

	empty, _ := srv.finalizeToolResponse(tier.L1, "l2_worker_run", forged(nil), nil)
	if isError, texts, _ := l1ClosureFrame(t, empty); !isError || !reflect.DeepEqual(texts, []string{"KERNEL_ERROR"}) {
		t.Fatalf("empty content must close to KERNEL_ERROR, got %v", texts)
	}

	// Success frames and non-L1 callers are outside the invariant.
	okResp := &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: map[string]any{
		"isError": false, "content": []map[string]any{{"type": "text", "text": `{"status":"OK"}`}},
	}}
	okResp, _ = srv.finalizeToolResponse(tier.L1, "list_assets", okResp, nil)
	if _, texts, _ := l1ClosureFrame(t, okResp); texts[0] != `{"status":"OK"}` {
		t.Fatalf("success content rewritten: %v", texts)
	}
	l2Resp, _ := srv.finalizeToolResponse(tier.L2, "l2_worker_run", forged([]map[string]any{{"type": "text", "text": "plain message"}}), nil)
	if _, texts, _ := l1ClosureFrame(t, l2Resp); texts[0] != "plain message" {
		t.Fatalf("non-L1 caller rewritten: %v", texts)
	}
}
