package sidecar

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func w11SingleDraftRewriter(t *testing.T, reply func(map[string]any) map[string]any) *w10LLM {
	t.Helper()
	return &w10LLM{fn: func(_ int, _ llm.CompletionRequest, body map[string]any) (string, error) {
		if body["rewrite_mode"] != "full_draft" {
			return "", fmt.Errorf("unexpected rewrite_mode %v", body["rewrite_mode"])
		}
		previous, _ := body["previous_draft_json"].(map[string]any)
		return w10JSON(t, reply(previous)), nil
	}}
}

func w11RewriteOnce(t *testing.T, client *w10LLM, draft map[string]any) (map[string]any, error) {
	t.Helper()
	gate := w10Gate()
	return w10Worker(client).rewriteBlockedPayload(context.Background(), "", redaction.RewriteRequest{
		Round: 1, MaxTokens: 2048, Draft: draft, Feedback: w10Feedback(t, gate, draft), Gate: gate,
	})
}

func TestW11PartialCrossFieldRewriteReturnsToFrozenGate(t *testing.T) {
	client := w11SingleDraftRewriter(t, func(map[string]any) map[string]any {
		return map[string]any{"patches": map[string]any{
			"findings[0].claim": w10CleanClaims[0],
		}}
	})

	out, err := w11RewriteOnce(t, client, w10SeamDraft())
	if err != nil {
		t.Fatalf("partial cross-field rewrite must remain a gate candidate: %v", err)
	}
	if got := w10Claims(t, out); !reflect.DeepEqual(got, []string{
		w10CleanClaims[0], w10SeamClaims[1], w10SeamClaims[2],
	}) {
		t.Fatalf("partial candidate must be returned unchanged apart from its patch: %v", got)
	}
	if w10Gate().InspectJSON(out).Passed {
		t.Fatal("partial candidate must be rejected by the frozen gate")
	}
	if client.calls() != 1 || !reflect.DeepEqual(client.modes(), []string{"full_draft"}) {
		t.Fatalf("partial rewrite must not trigger a second coverage call: calls=%d modes=%v", client.calls(), client.modes())
	}
}

func TestW11UncoveredLeavesDoNotTriggerPatchCoverage(t *testing.T) {
	client := w11SingleDraftRewriter(t, func(previous map[string]any) map[string]any {
		return w10WithClaims(t, previous, []string{
			w10CleanClaims[0], w10SeamClaims[1], w10SeamClaims[2],
		})
	})

	out, err := w11RewriteOnce(t, client, w10SeamDraft())
	if err != nil {
		t.Fatalf("complete draft with uncovered leaves must reach the gate: %v", err)
	}
	if w10Gate().InspectJSON(out).Passed {
		t.Fatal("uncovered leaves must remain blocked by the frozen gate")
	}
	if client.calls() != 1 || !reflect.DeepEqual(client.modes(), []string{"full_draft"}) {
		t.Fatalf("uncovered leaves must not amplify LLM calls: calls=%d modes=%v", client.calls(), client.modes())
	}
}

func TestW11FullCrossFieldRewriteStillPassesInOneCall(t *testing.T) {
	client := w11SingleDraftRewriter(t, func(previous map[string]any) map[string]any {
		return w10WithClaims(t, previous, w10CleanClaims)
	})

	out, err := w11RewriteOnce(t, client, w10SeamDraft())
	if err != nil || !w10Gate().InspectJSON(out).Passed {
		t.Fatalf("fully rewritten draft must pass in one call: err=%v calls=%d", err, client.calls())
	}
	if client.calls() != 1 || !reflect.DeepEqual(client.modes(), []string{"full_draft"}) {
		t.Fatalf("full cross-field rewrite must stay single-call: calls=%d modes=%v", client.calls(), client.modes())
	}
}
