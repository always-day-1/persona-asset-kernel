package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

func TestExtractJSONObjectHandlesFencesAndSurroundingBraces(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "plain json",
			raw:  `{"status":"OK","summary":"clean"}`,
			want: "clean",
		},
		{
			name: "fenced json with prose mentioning braces",
			raw:  "已按要求修复 {findings[0].claim} 字段：\n```json\n{\"patches\": {\"findings[0].claim\": \"clean {safe} prose\"}}\n```\n修复完成。",
			want: "clean {safe} prose",
		},
		{
			name: "prose with stray braces before and after raw json",
			raw:  "说明：只更新 {summary} 节点。\n{\"status\": \"OK\", \"summary\": \"escaped \\\"quote\\\" and } brace\"}\n附注 {done}。",
			want: `escaped "quote" and } brace`,
		},
	}
	for _, tc := range cases {
		obj, err := extractJSONObject(tc.raw)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if patches, ok := obj["patches"].(map[string]any); ok {
			if got := patches["findings[0].claim"]; got != tc.want {
				t.Fatalf("%s: patch got %q, want %q", tc.name, got, tc.want)
			}
		} else if got := obj["summary"]; got != tc.want {
			t.Fatalf("%s: summary got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWorkerFieldPatchRewriteConvergesAndPreservesUntouchedFields(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.MaxRedactionRetries = 2
	cfg.Sidecar.RewriteMaxTokens = 4096

	var seenMode string
	var hadPreviousDraft bool
	var patchKeys []string
	rewriter := &stubLLM{
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			var body map[string]any
			if err := json.Unmarshal([]byte(req.UserPrompt), &body); err != nil {
				t.Fatalf("invalid rewrite user prompt json: %v", err)
			}
			seenMode, _ = body["rewrite_mode"].(string)
			_, hadPreviousDraft = body["previous_draft_json"]
			vf, _ := body["violating_fields"].(map[string]any)
			for k := range vf {
				patchKeys = append(patchKeys, k)
			}
			// Return ONLY the compact field patch wrapped in prose + markdown fence to test both features.
			return llm.CompletionResponse{
				Content: "修复 {findings[1].claim}：\n```json\n{\"patches\": {\"findings[1].claim\": \"脚本入口按相对路径 scripts/check.sh 校验退出码并返回状态。\"}}\n```",
			}, nil
		},
	}

	untouchedSummary := "整体架构已核验，未违规字段必须完整保持原样。"
	untouchedClaim0 := "第一条已合规结论，包含相对路径 internal/core/service.go。"
	worker := NewWorker(cfg, nil, nil, rewriter, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload: map[string]any{
					"status":  "OK",
					"summary": untouchedSummary,
					"findings": []any{
						map[string]any{"path": "internal/core/service.go", "claim": untouchedClaim0},
						map[string]any{"path": "scripts/check.sh", "claim": "查看 /srv/sandbox/scripts/check.sh 中的退出码逻辑"},
					},
					"recommendations": []any{"保留现有门禁基线"},
				},
			}, nil
		},
	})

	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TaskBrief: "check",
	})
	if err != nil {
		t.Fatalf("worker run failed: %v", err)
	}
	if seenMode != "field_patch" || hadPreviousDraft {
		t.Fatalf("expected field_patch mode without previous_draft_json, got mode=%q hadPrev=%v", seenMode, hadPreviousDraft)
	}
	if len(patchKeys) != 1 || patchKeys[0] != "findings[1].claim" {
		t.Fatalf("unexpected violating_fields keys: %v", patchKeys)
	}
	if res.Payload["summary"] != untouchedSummary {
		t.Fatalf("untouched summary mutated: %v", res.Payload["summary"])
	}
	findings := res.Payload["findings"].([]any)
	if findings[0].(map[string]any)["claim"] != untouchedClaim0 {
		t.Fatalf("untouched findings[0] mutated: %v", findings[0])
	}
	if !strings.Contains(findings[1].(map[string]any)["claim"].(string), "scripts/check.sh") {
		t.Fatalf("patched findings[1] missing expected text: %v", findings[1])
	}
	rg := res.Payload["redaction_gate"].(map[string]any)
	if rg["rewrites"] != 1 || rg["passed"] != true {
		t.Fatalf("expected 1-round convergence, got %+v", rg)
	}
}

func TestWorkerCrossFieldViolationFallsBackToFullDraftMode(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.MaxRedactionRetries = 2
	var seenMode string
	var hadPreviousDraft bool

	rewriter := &stubLLM{
		fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
			var body map[string]any
			if err := json.Unmarshal([]byte(req.UserPrompt), &body); err != nil {
				t.Fatalf("invalid json: %v", err)
			}
			seenMode, _ = body["rewrite_mode"].(string)
			_, hadPreviousDraft = body["previous_draft_json"]
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"已移除违禁原始字段并汇总结论。","findings":[]}`,
			}, nil
		},
	}

	worker := NewWorker(cfg, nil, nil, rewriter, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{
				Payload: map[string]any{
					"status":     "OK",
					"summary":    "ok",
					"raw_source": "should be removed",
				},
			}, nil
		},
	})

	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", AssetType: "repo", TaskBrief: "check",
	})
	if err != nil {
		t.Fatalf("expected full-draft fallback to heal FORBIDDEN_RAW_FIELD, got %v", err)
	}
	if seenMode != "full_draft" || !hadPreviousDraft {
		t.Fatalf("expected full_draft mode with previous_draft_json, got mode=%q hadPrev=%v", seenMode, hadPreviousDraft)
	}
	if _, leaked := res.Payload["raw_source"]; leaked {
		t.Fatal("raw_source must not remain in payload")
	}
}
