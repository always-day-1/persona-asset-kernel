package mcp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// w6DocDiag is the raw shape a sidecar docUpdatesBlockedError hands to the
// MCP layer: scope, outline ids, rule/category pairs and counts.
func w6DocDiag(category string, ids []any) map[string]any {
	return map[string]any{
		"blocked_scope":       GateDiagScopeDocUpdates,
		"blocked_section_ids": ids,
		"violation_count":     3,
		"self_heal_attempts":  1,
		"restricted":          category == "credential",
		"violations": []any{
			map[string]any{"rule": "HOST_ABS_PATH_DENIED", "category": category, "field_path": "doc_updates.blk_001", "hint": "x " + w2aCanary},
			map[string]any{"rule": "CUSTOM_" + w2aCanary, "category": "codename"},
			map[string]any{"rule": "HOST_ABS_PATH_DENIED", "category": category},
		},
	}
}

func TestW6_DocUpdatesBlocked_StructuredDiagnosticThroughServer(t *testing.T) {
	cfg := newSidecarTestConfig()
	ids := []any{"blk_002", "blk_001", "blk_001", "bad id " + w2aCanary, "/home/u/x", strings.Repeat("a", 80), 7}
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &diagBlockedError{diag: w6DocDiag("plan_a_boundary", ids)}
	}}
	srv := NewServer(cfg, nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "更新决策",
	})
	if !reply.isError {
		t.Fatalf("expected isError: %s", reply.raw)
	}
	for _, leak := range []string{w2aCanary, "/home/u/", "doc_updates.blk_001", "hint", "field_path"} {
		if strings.Contains(reply.raw, leak) {
			t.Fatalf("frame leaked %q: %s", leak, reply.raw)
		}
	}
	var body struct {
		Content    []struct{ Text string } `json:"content"`
		Structured struct {
			Code string         `json:"code"`
			Diag map[string]any `json:"gate_diagnostic"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Content) != 1 || body.Content[0].Text != redaction.CodeBlocked {
		t.Fatalf("content[] must stay the bare code, got %+v", body.Content)
	}
	d := body.Structured.Diag
	if d["schema"] != GateDiagnosticSchema || d["outcome"] != "fail_closed" || d["reason"] != GateDiagReasonDocUpdatesBlocked ||
		d["blocked_scope"] != "doc_updates" || d["violation_count"] != float64(3) || d["self_heal_attempts"] != float64(1) {
		t.Fatalf("closed doc diagnostic wrong: %+v", d)
	}
	if fmt.Sprint(d["blocked_section_ids"]) != "[blk_001 blk_002]" || fmt.Sprint(d["rule_ids"]) != "[HOST_ABS_PATH_DENIED OTHER]" {
		t.Fatalf("ids/rules not reduced to closed tokens: %+v", d)
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if fmt.Sprint(keys) != "[blocked_scope blocked_section_ids outcome reason rule_ids schema self_heal_attempts violation_count]" {
		t.Fatalf("open schema: %v", keys)
	}
}

func TestW6_DocUpdatesBlocked_CredentialCollapsesToNotAllowed(t *testing.T) {
	want, _ := json.Marshal(SanitizeGateDiagnostic(map[string]any{"reason": GateDiagReasonQuarantineDenied, "quarantine": GateDiagDenyCredential}))
	for _, diag := range []map[string]any{
		w6DocDiag("credential", []any{"blk_001"}),
		w6DocDiag("credential", []any{"blk_009", "blk_010"}),
		func() map[string]any {
			d := w6DocDiag("plan_a_boundary", []any{"blk_001"})
			d["restricted"] = true
			return d
		}(),
	} {
		got, _ := json.Marshal(SanitizeGateDiagnostic(diag))
		if string(got) != string(want) {
			t.Fatalf("credential doc block must be the fixed frame:\n got %s\nwant %s", got, want)
		}
	}
}

// The doc_gate card caliber (closed integers) passes the outer L1 backstop
// unchanged on a successful doc reply.
func TestW6_DocCardCaliber_PassesL1Backstop(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{Payload: map[string]any{
			"status": "OK", "summary": "已更新两节。",
			"verification": map[string]any{"doc_gate": map[string]any{
				"committed": true, "changed_sections": []string{"blk_001", "blk_002"},
				"doc_craft_metrics": map[string]any{"visual_figure_cards": 1, "standalone_svg_cards": 2},
			}},
		}}, nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "更新决策",
	})
	if reply.isError {
		t.Fatalf("card caliber receipt must pass the L1 backstop: %s", reply.raw)
	}
	for _, want := range []string{`"visual_figure_cards":1`, `"standalone_svg_cards":2`} {
		if !strings.Contains(reply.raw, want) {
			t.Fatalf("receipt field %s missing from reply: %s", want, reply.raw)
		}
	}
}
