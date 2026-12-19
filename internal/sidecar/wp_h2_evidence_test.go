package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func TestWP2L2GuidanceRequiresSafeMetricEvidence(t *testing.T) {
	for _, want := range []string{
		"numerator",
		"denominator",
		"exclusions",
		"zero-denominator",
		"SYNTHETIC arithmetic example",
		"do not chain source identifiers",
	} {
		if !strings.Contains(l2OutboundRedactionGuidance, want) {
			t.Errorf("L2 outbound guidance missing %q", want)
		}
	}
}

func TestWP2RewritePromptRequiresStringPatchesAndSyntheticMetrics(t *testing.T) {
	var got llm.CompletionRequest
	client := &stubLLM{fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		got = req
		return llm.CompletionResponse{Content: `{"patches":{"summary":"abstract clean conclusion"}}`}, nil
	}}
	w := NewWorker(config.Default(), nil, nil, client, nil)
	g := redaction.New(redaction.Config{})
	draft := map[string]any{
		"status":  "OK",
		"summary": "see /data00/private/host.go",
	}
	verdict := g.InspectJSON(draft)
	if verdict.Passed {
		t.Fatal("host-path fixture should be blocked")
	}
	if _, err := w.rewriteBlockedPayload(context.Background(), "primary", redaction.RewriteRequest{
		Round: 1, MaxTokens: 1024, Draft: draft, Feedback: verdict.RewriteFeedback(),
	}); err != nil {
		t.Fatalf("rewriteBlockedPayload: %v", err)
	}
	for _, want := range []string{
		"Every patch value MUST be a JSON string",
		"clearly synthetic invented-number examples",
		"at most one anchor symbol per conclusion",
	} {
		if !strings.Contains(got.SystemPrompt, want) {
			t.Errorf("rewrite system prompt missing %q", want)
		}
	}
}

func TestWP2InstructionsCarryThreeGenericEvidenceSlots(t *testing.T) {
	root := promptContractRepoRoot(t)
	data, err := os.ReadFile(filepath.Join(root, "prompts", "instructions.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"Metric evidence slots",
		"numerator predicate",
		"zero-denominator/null",
		"**synthetic** recomputation",
		"Audit lifecycle and exit-code slots",
		"terminal state/finalization",
		"feedback/reflow",
		"nonzero prerequisite/check exits",
		"remote effective state",
		"After the LAST edit",
		"never claim all checks pass",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("instructions.md missing evidence discipline %q", want)
		}
	}
}
