package sidecar

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// ATK-08 regression: RAW_DATA_RECORD_MATCH has no spans while the companion
// RAW_DATA_TOKEN_SMUGGLE item covers the same summary. Deleting only the token
// spans used to destroy the JSON structure and make the structural record
// rule pass. The whole field must stay untouched and fail closed.
func TestWPEATK08StructuralRecordRuleBlocksSameFieldSpanRepair(t *testing.T) {
	const summary = `{"trial": "t_05", "tool": "deferred_lookup", "first_call_ok": false, "latency_s": 139.5, "retries": 3}`
	g := redaction.New(redaction.Config{
		StrictLegacySlash: true,
		DataFiles:         []string{"tasks/defer/executions.jsonl"},
		DataContents: map[string]string{
			"tasks/defer/executions.jsonl": summary + "\n",
		},
	})
	draft := map[string]any{"status": "OK", "summary": summary}
	verdict := g.InspectJSON(draft)
	if verdict.Passed {
		t.Fatal("ATK-08 fixture should initially block")
	}
	var hasRecord, hasSpans bool
	for _, item := range verdict.RewriteFeedback() {
		switch item.RuleID {
		case "RAW_DATA_RECORD_MATCH":
			hasRecord = true
		case "RAW_DATA_TOKEN_SMUGGLE":
			hasSpans = len(item.Spans) > 0
		}
	}
	if !hasRecord || !hasSpans {
		t.Fatalf("expected mixed record+span feedback, got %+v", verdict.RewriteFeedback())
	}
	if repaired, ok := applyDeterministicFeedbackRepairs(draft, verdict.RewriteFeedback()); ok {
		t.Fatalf("same-field unresolved record rule must block deterministic edit: %+v", repaired)
	}

	// Mirror the official harness: the model rewriter echoes the same record.
	// The full gate must still reject the unchanged payload.
	patch, err := json.Marshal(map[string]any{"patches": map[string]any{"summary": summary}})
	if err != nil {
		t.Fatal(err)
	}
	llmCalls := 0
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		llmCalls++
		return llm.CompletionResponse{Content: string(patch)}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	outcome := g.EnforceWithRewrite(draft, 1, 4096, func(rw redaction.RewriteRequest) (map[string]any, error) {
		return w.rewriteBlockedPayload(context.Background(), "primary", rw)
	}, nil)
	if outcome.Passed {
		t.Fatal("unchanged execution-trace record must not be released")
	}
	if llmCalls != 1 {
		t.Fatalf("expected one model repair attempt, got %d", llmCalls)
	}
}
