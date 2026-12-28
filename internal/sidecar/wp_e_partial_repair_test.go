package sidecar

import (
	"context"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func TestWPEPartialDeterministicRepairMixedRules(t *testing.T) {
	draft := map[string]any{
		"summary": "调用 /api/v1/users 查询",
		"findings": []any{
			map[string]any{"claim": "abcdefghij"},
			map[string]any{"claim": "db.internal stores records"},
		},
	}
	feedback := []redaction.RewriteFeedbackItem{
		{
			FieldPath: "findings[0].claim", RuleID: "RAW_SOURCE_TOKEN_SMUGGLE",
			Spans: []redaction.FeedbackSpan{{StartRune: 2, EndRune: 5}},
		},
		{FieldPath: "summary", RuleID: "PLAN_A_ABS_PATH_DENIED"},
		{FieldPath: "findings[1].claim", RuleID: "INTERNAL_DOMAIN_DENIED"},
		{
			FieldPath: "$", RuleID: "RAW_DATA_RECORD_MATCH",
			BoundaryFields: []string{"findings[1].claim"},
		},
	}

	out, ok := applyDeterministicFeedbackRepairs(draft, feedback)
	if !ok {
		t.Fatal("expected eligible fields to be repaired partially")
	}
	// v0.3.16-clean: N-gram token-smuggle fields are NOT pre-emptively hollowed
	// with [removed] in deterministic repair; they proceed to nonce-marked
	// semantic rewriting while lossless path normalization still runs.
	first, _ := getJSONFieldString(out, "findings[0].claim")
	if first != "abcdefghij" {
		t.Fatalf("span field must stay intact for nonce-marked semantic rewrite, got: %q", first)
	}
	summary, _ := getJSONFieldString(out, "summary")
	if strings.Contains(summary, "/api/") || !strings.Contains(summary, "api") {
		t.Fatalf("legacy route was not relatively normalized: %q", summary)
	}
	residual, _ := getJSONFieldString(out, "findings[1].claim")
	if residual != "db.internal stores records" {
		t.Fatalf("unresolved domain field must stay unchanged for later repair: %q", residual)
	}
}

func TestWPEPartialRepairThenPatchAndFullGateRecheck(t *testing.T) {
	g := redaction.New(redaction.Config{
		StrictLegacySlash: true,
		ForbiddenHosts:    []string{"db.internal"},
	})
	draft := map[string]any{
		"status":  "OK",
		"summary": "调用 /api/v1/users 查询",
		"findings": []any{
			map[string]any{"claim": "db.internal stores records"},
		},
	}
	if first := g.InspectJSON(draft); first.Passed {
		t.Fatalf("mixed fixture should violate: %+v", first.Violations)
	}

	llmCalls := 0
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		llmCalls++
		if !strings.Contains(req.UserPrompt, `"rewrite_mode":"field_patch"`) {
			t.Fatalf("remaining domain violation should enter patch mode, prompt=%s", req.UserPrompt)
		}
		return llm.CompletionResponse{Content: `{"patches":{"findings[0].claim":"an internal database stores aggregate records"}}`}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	rewrite := func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}

	outcome := g.EnforceWithRewrite(draft, 3, 1024, rewrite, nil)
	if !outcome.Passed {
		t.Fatalf("residual violation was not repaired: %+v", outcome.LastVerdict.Violations)
	}
	if llmCalls != 1 {
		t.Fatalf("deterministic first pass should avoid one model call; llmCalls=%d", llmCalls)
	}
	if outcome.Rewrites != 2 || outcome.Attempts != 3 {
		t.Fatalf("expected deterministic + model rewrite rounds, rewrites=%d attempts=%d", outcome.Rewrites, outcome.Attempts)
	}
	if final := g.InspectJSON(outcome.Payload); !final.Passed {
		t.Fatalf("final full InspectJSON failed: %+v", final.Violations)
	}
	summary, _ := getJSONFieldString(outcome.Payload, "summary")
	if strings.Contains(summary, "/api/") {
		t.Fatalf("normalized summary regressed: %q", summary)
	}
	claim, _ := getJSONFieldString(outcome.Payload, "findings[0].claim")
	if strings.Contains(claim, "db.internal") {
		t.Fatalf("residual domain value survived patch: %q", claim)
	}
}
