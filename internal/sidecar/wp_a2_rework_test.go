package sidecar

import (
	"context"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func TestWPA2RewritePatchAcceptsCommonEnvelopesAndDollarPaths(t *testing.T) {
	responses := []struct {
		name    string
		content string
	}{
		{name: "wrapped_dollar_path", content: `{"patches":{"$.summary":"已改为合规的抽象结论"}}`},
		{name: "bare_field_map", content: `{"summary":"已改为合规的抽象结论"}`},
		{name: "fenced_json", content: "```json\n{\"patches\":{\"$.summary\":\"已改为合规的抽象结论\"}}\n```"},
		{name: "prose_prefix", content: "修复结果如下：\n{\"patches\":{\"$.summary\":\"已改为合规的抽象结论\"}}"},
	}
	for _, tc := range responses {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			client := &stubLLM{fn: func(llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{Content: tc.content}, nil
			}}
			w := NewWorker(cfg, nil, nil, client, nil)
			g := redaction.New(redaction.Config{})
			draft := map[string]any{
				"status":  "OK",
				"summary": "see /data00/private/host.go",
				"keep":    "untouched",
			}
			verdict := g.InspectJSON(draft)
			if verdict.Passed {
				t.Fatalf("fixture should be blocked: %+v", verdict.Violations)
			}
			candidate, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
				Round: 1, MaxTokens: 1024, Draft: draft, Feedback: verdict.RewriteFeedback(),
			})
			if err != nil {
				t.Fatalf("common patch envelope should parse: %v", err)
			}
			if candidate["keep"] != "untouched" {
				t.Fatalf("untouched field was dropped: %+v", candidate)
			}
			if !g.InspectJSON(candidate).Passed {
				t.Fatalf("merged patch still violates: %+v", g.InspectJSON(candidate).Violations)
			}
		})
	}
}

func TestWPA2PartialPatchPreservesResidualAndFailsGate(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := map[string]any{
		"status":  "OK",
		"summary": "see /data00/private/a.go",
		"findings": []any{
			map[string]any{"claim": "detail in /work/private/b.go"},
		},
	}
	verdict := g.InspectJSON(draft)
	if verdict.Passed || len(verdict.Violations) < 2 {
		t.Fatalf("expected two blocked leaves: %+v", verdict.Violations)
	}
	merged, ok := applyFieldPatches(draft, map[string]any{
		"$.summary": "已改为合规摘要",
	}, map[string]string{"summary": "see /data00/private/a.go"})
	if !ok {
		t.Fatal("partial patch should merge the valid field")
	}
	claim := merged["findings"].([]any)[0].(map[string]any)["claim"]
	if claim != "detail in /work/private/b.go" {
		t.Fatalf("unpatched claim changed: %#v", claim)
	}
	recheck := g.InspectJSON(merged)
	if recheck.Passed {
		t.Fatal("partial patch must not be released while the other leaf still violates")
	}
	found := false
	for _, item := range recheck.Violations {
		if item.FieldPath == "findings[0].claim" {
			found = true
		}
	}
	if !found {
		t.Fatalf("residual claim path missing: %+v", recheck.Violations)
	}
}

func TestWPA2BoundaryFieldsExpandContainerViolationToPatchLeaves(t *testing.T) {
	draft := map[string]any{
		"findings": []any{
			map[string]any{"claim": "first protected excerpt"},
			map[string]any{"claim": "second protected excerpt"},
		},
	}
	fields, ok := collectPatchableFields(draft, []redaction.RewriteFeedbackItem{{
		FieldPath: "$", RuleID: "DOC_BODY_TOKEN_SMUGGLE",
		BoundaryFields: []string{"findings[0].claim", "findings[1].claim"},
	}})
	if !ok || len(fields) != 2 {
		t.Fatalf("boundary leaves should enable patch mode: ok=%v fields=%+v", ok, fields)
	}
	if _, exists := fields["findings[0].claim"]; !exists {
		t.Fatalf("missing first boundary leaf: %+v", fields)
	}
	if _, ok := collectPatchableFields(draft, []redaction.RewriteFeedbackItem{{
		FieldPath: "$", RuleID: "DOC_BODY_TOKEN_SMUGGLE",
	}}); ok {
		t.Fatal("root violation without concrete attribution must stay in full-draft mode")
	}
}

func TestWPA2PrimaryFormatErrorFallsBackToNormalizedPatch(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fallback"}
	primaryCalls, fallbackCalls, agentCalls := 0, 0, 0
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Pool == "fallback" {
			fallbackCalls++
			return llm.CompletionResponse{Content: `{"patches":{"$.summary":"跨池合规摘要"}}`}, nil
		}
		primaryCalls++
		return llm.CompletionResponse{Content: `{"previous_draft_json":{"status":"OK"}}`}, nil
	}}
	w := NewWorker(cfg, nil, nil, client, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		agentCalls++
		return SessionOutput{Payload: map[string]any{
			"status": "OK", "summary": "leak /home/u/private/notes.md",
		}}, nil
	}})
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "evo_repo", Pool: "primary", TaskBrief: "check",
	})
	if err != nil {
		t.Fatalf("fallback repair should recover: %v", err)
	}
	if primaryCalls != 1 || fallbackCalls != 1 || agentCalls != 1 {
		t.Fatalf("calls primary=%d fallback=%d agent=%d", primaryCalls, fallbackCalls, agentCalls)
	}
	routing := res.Payload["pool_routing"].(map[string]any)
	if routing["pool"] != "fallback" || routing["fallback_from_pool"] != "primary" {
		t.Fatalf("missing fallback routing: %+v", routing)
	}
	if res.Payload["summary"] != "跨池合规摘要" {
		t.Fatalf("fallback patch not merged: %#v", res.Payload["summary"])
	}
}
