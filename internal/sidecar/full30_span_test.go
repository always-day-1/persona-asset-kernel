package sidecar

import (
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func TestApplyFeedbackSpanRedactionsMergesAndPreservesOtherFields(t *testing.T) {
	draft := map[string]any{
		"status": "OK",
		"findings": []any{
			map[string]any{"claim": "abcdefghijklmnop", "keep": "unchanged"},
		},
	}
	feedback := []redaction.RewriteFeedbackItem{{
		FieldPath: "findings[0].claim",
		RuleID:    "RAW_SOURCE_TOKEN_SMUGGLE",
		Spans: []redaction.FeedbackSpan{
			{StartRune: 2, EndRune: 5},
			{StartRune: 4, EndRune: 8}, // overlaps the first interval
		},
	}}
	out, ok := applyFeedbackSpanRedactions(draft, feedback)
	if !ok {
		t.Fatal("expected span repair")
	}
	claim, _ := getJSONFieldString(out, "findings[0].claim")
	if claim != "ab [removed] ijklmnop" {
		t.Fatalf("unexpected merged replacement: %q", claim)
	}
	keep, _ := getJSONFieldString(out, "findings[0].keep")
	if keep != "unchanged" {
		t.Fatalf("unrelated field changed: %q", keep)
	}
}

func TestApplyFeedbackSpanRedactionsRejectsIncompleteOrInvalidSpans(t *testing.T) {
	draft := map[string]any{"findings": []any{map[string]any{"claim": "abcdef"}}}
	if _, ok := applyFeedbackSpanRedactions(draft, []redaction.RewriteFeedbackItem{{
		FieldPath: "findings[0].claim", RuleID: "HOST_ABS_PATH_DENIED",
	}}); ok {
		t.Fatal("path/regex violation without spans must use the model rewrite")
	}
	if _, ok := applyFeedbackSpanRedactions(draft, []redaction.RewriteFeedbackItem{{
		FieldPath: "findings[0].claim",
		Spans:     []redaction.FeedbackSpan{{StartRune: 4, EndRune: 99}},
	}}); ok {
		t.Fatal("out-of-range spans must not be applied")
	}
}

func TestApplyLegacySlashNormalizationPassesGateAgain(t *testing.T) {
	g := redaction.New(redaction.Config{StrictLegacySlash: true})
	for _, text := range []string{"策略/capture/fail 触发回退", "调用 /api/v1/gate/check 完成校验"} {
		draft := map[string]any{"summary": text}
		verdict := g.InspectJSON(draft)
		if verdict.Passed {
			t.Fatalf("fixture should first violate: %q", text)
		}
		merged, ok := applyLegacySlashNormalization(draft, verdict.RewriteFeedback())
		if !ok {
			t.Fatalf("expected deterministic slash normalization for %q, feedback=%+v", text, verdict.RewriteFeedback())
		}
		if next := g.InspectJSON(merged); !next.Passed {
			t.Fatalf("normalized draft still violates: %+v", next.Violations)
		}
	}
}
