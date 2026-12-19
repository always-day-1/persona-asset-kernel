package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func wp3LeakingDraft() map[string]any {
	return map[string]any{
		"status":  "OK",
		"summary": "see /srv/a/x.go for the entry",
		"findings": []any{
			map[string]any{"path": "internal/a.go", "claim": "detail in /srv/b/y.go"},
		},
	}
}

// TestWP3ShellEchoIsFormatErrorAndNeverGated verifies the three request-shell
// keys are rejected at the format layer.
func TestWP3ShellEchoIsFormatErrorAndNeverGated(t *testing.T) {
	for _, key := range []string{"previous_draft_json", "violations_to_fix", "rule_category_brief"} {
		obj := map[string]any{key: map[string]any{"x": "y"}, "status": "OK"}
		if err := validateRewriteEnvelope(obj, true); !errors.Is(err, redaction.ErrRewriteFormat) {
			t.Fatalf("key %s: want ErrRewriteFormat, got %v", key, err)
		}
		if err := validateRewriteEnvelope(obj, false); !errors.Is(err, redaction.ErrRewriteFormat) {
			t.Fatalf("key %s full mode: want ErrRewriteFormat, got %v", key, err)
		}
	}
	if err := validateRewriteEnvelope(map[string]any{"patches": map[string]any{"a": "b"}}, true); err != nil {
		t.Fatalf("valid patch envelope rejected: %v", err)
	}
	if err := validateRewriteEnvelope(map[string]any{"status": "OK", "summary": "clean"}, false); err != nil {
		t.Fatalf("valid draft rejected: %v", err)
	}
}

// TestWP3RewriteBlockedPayloadRejectsEcho checks the LLM-facing rewrite entry
// returns the format sentinel instead of handing the shell to the gate.
func TestWP3RewriteBlockedPayloadRejectsEcho(t *testing.T) {
	cfg := config.Default()
	client := &stubLLM{fn: func(_ llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"previous_draft_json":{"status":"OK"},"violations_to_fix":[],"rule_category_brief":[]}`}, nil
	}}
	w := NewWorker(cfg, nil, nil, client, nil)
	g := redaction.New(redaction.Config{})
	draft := wp3LeakingDraft()
	v := g.InspectJSON(draft)
	_, err := w.rewriteBlockedPayload(context.Background(), "p", redaction.RewriteRequest{
		Round: 1, MaxTokens: 4096, Draft: draft, Feedback: v.RewriteFeedback(),
	})
	if !errors.Is(err, redaction.ErrRewriteFormat) {
		t.Fatalf("want ErrRewriteFormat for shell echo, got %v", err)
	}
}

// TestWP3FormatErrorNeverFeedsShellToGate drives EnforceWithRewrite with a
// format-error rewrite and asserts the verdict never contains shell paths.
func TestWP3FormatErrorNeverFeedsShellToGate(t *testing.T) {
	g := redaction.New(redaction.Config{})
	draft := wp3LeakingDraft()
	out := g.EnforceWithRewrite(draft, 1, 4096,
		func(redaction.RewriteRequest) (map[string]any, error) {
			return nil, redaction.ErrRewriteFormat
		}, nil)
	if out.Passed {
		t.Fatal("format failure must fail closed")
	}
	for _, vi := range out.LastVerdict.Violations {
		if strings.Contains(vi.FieldPath, "previous_draft_json") ||
			strings.Contains(vi.FieldPath, "violations_to_fix") ||
			strings.Contains(vi.FieldPath, "rule_category_brief") {
			t.Fatalf("request shell was scanned by the gate: %+v", vi)
		}
	}
	foundFormatAudit := false
	for _, e := range out.AuditTrail {
		if e["format_error"] == true {
			foundFormatAudit = true
		}
	}
	if !foundFormatAudit {
		t.Fatalf("audit trail should record format_error: %+v", out.AuditTrail)
	}
}

// TestWP3MultiLeafFieldPatchConverges verifies one patch request carries every
// leaf and the response patches all of them while untouched fields survive.
func TestWP3MultiLeafFieldPatchConverges(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.MaxRedactionRetries = 2
	var captured map[string]any
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		_ = json.Unmarshal([]byte(req.UserPrompt), &captured)
		return llm.CompletionResponse{Content: `{"patches":{
			"summary":"见仓库相对路径 internal/a.go 的入口说明",
			"findings[0].claim":"结论位于 internal/b.go 的处理分支"
		}}`}, nil
	}}
	untouched := "必须原样保留的中文结论与指标 42"
	w := NewWorker(cfg, nil, nil, client, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			d := wp3LeakingDraft()
			d["keep_note"] = untouched
			return SessionOutput{Payload: d}, nil
		},
	})
	res, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "repo_main", TaskBrief: "check", Pool: "p",
	})
	if err != nil {
		t.Fatalf("multi-leaf patch should converge: %v", err)
	}
	if captured["rewrite_mode"] != "field_patch" {
		t.Fatalf("want field_patch, got %v", captured["rewrite_mode"])
	}
	vf, _ := captured["violating_fields"].(map[string]any)
	if len(vf) != 2 {
		t.Fatalf("want both leaves in violating_fields, got %v", vf)
	}
	if _, ok := vf["summary"]; !ok {
		t.Fatalf("summary missing from patch fields: %v", vf)
	}
	if _, ok := vf["findings[0].claim"]; !ok {
		t.Fatalf("findings[0].claim missing from patch fields: %v", vf)
	}
	if strings.Contains(mustJSON(t, res.Payload), "/srv/") {
		t.Fatalf("leak survived patch: %+v", res.Payload)
	}
	if res.Payload["keep_note"] != untouched {
		t.Fatalf("untouched field mutated: %v", res.Payload["keep_note"])
	}
}

// TestWP3FallbackRepairIsPlainNonAgentCompletion asserts the fallback repair
// goes through Complete with Agent==nil (zero tool/agent execution) and that a
// still-violating repair fails closed without any pool relaxation.
func TestWP3FallbackRepairIsPlainNonAgentCompletion(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fb"}
	var agentSpecs []*llm.AgentSpec
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		agentSpecs = append(agentSpecs, req.Agent)
		if req.Pool == "fb" {
			return llm.CompletionResponse{Content: `{"patches":{"summary":"still /srv/leak/x"}}`}, nil
		}
		return llm.CompletionResponse{Content: `{"patches":{"summary":"still /srv/leak/primary"}}`}, nil
	}}
	w := NewWorker(cfg, nil, nil, client, funcExecutor{
		fn: func(_ context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: wp3LeakingDraft()}, nil
		},
	})
	_, err := w.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "research", AssetRef: "a", TaskBrief: "x", Pool: "primary",
	})
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("want CodeBlocked, got %v", err)
	}
	if len(agentSpecs) == 0 {
		t.Fatal("expected rewrite/repair completions")
	}
	for _, spec := range agentSpecs {
		if spec != nil {
			t.Fatalf("repair/rewrite must be a non-agent tool-free completion, got Agent=%+v", spec)
		}
	}
}

// TestWP3FallbackRepairSkippedWithInsufficientBudget is §4.2 case 5: with too
// little shared budget the single repair must not even start (no LLM call).
func TestWP3FallbackRepairSkippedWithInsufficientBudget(t *testing.T) {
	cfg := config.Default()
	cfg.Sidecar.ModeFallbackPools = map[string]string{"research": "fb"}
	calls := 0
	client := &stubLLM{fn: func(_ llm.CompletionRequest) (llm.CompletionResponse, error) {
		calls++
		return llm.CompletionResponse{Content: `{"patches":{"summary":"clean"}}`}, nil
	}}
	w := NewWorker(cfg, nil, nil, client, nil)
	g := redaction.New(redaction.Config{})
	draft := wp3LeakingDraft()
	verdict := g.InspectJSON(draft)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	w.now = time.Now
	_, attempted, ok := w.fallbackDraftRepair(ctx, mcp.SidecarWorkerRequest{
		Mode: "research", Pool: "primary",
	}, g, draft, verdict, 2, 4096, nil)
	if attempted || ok {
		t.Fatalf("budget guard must skip repair, attempted=%v ok=%v", attempted, ok)
	}
	if calls != 0 {
		t.Fatalf("repair completion must not run under insufficient budget, calls=%d", calls)
	}
}
