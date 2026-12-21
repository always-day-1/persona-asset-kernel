package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// G2 telemetry: a rewrite call's trace line gains only the closed
// gate_deny_tier enum and the unchanged_rewrite bool; no prompt, completion,
// field path or value is written, and an open tier value is dropped.
func TestW6_SummaryOnlyQuarantine_TraceTelemetryClosed(t *testing.T) {
	const secretBody = "summary leak /home/u/private/notes.md W6CANARYTRACE"
	reply, _ := json.Marshal(map[string]any{"patches": map[string]any{"summary": secretBody}})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": string(reply)}}}})
		_, _ = w.Write(body)
	}))
	defer server.Close()
	trace := filepath.Join(t.TempDir(), "inner.jsonl")
	t.Setenv(TraceFileEnv, trace)
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{
		"worker": {Kind: "openai_compatible", Model: "test", Endpoint: server.URL},
	}})
	calls := []struct {
		tier      string
		unchanged func(string) bool
	}{
		{"summary", func(c string) bool { return strings.Contains(c, secretBody) }},
		{"cross_field", func(string) bool { return false }},
		{"summary /home/u/private", nil}, // open value: dropped, and no hook
		{"", nil},                        // ordinary call: neither field
	}
	for _, c := range calls {
		if _, err := router.Complete(context.Background(), CompletionRequest{
			SystemPrompt: "system " + secretBody, UserPrompt: "user " + secretBody,
			TraceTag: "sidecar-redaction-rewrite-1", TraceDenyTier: c.tier, TraceUnchanged: c.unchanged,
		}); err != nil {
			t.Fatal(err)
		}
	}
	lines := readTraceLines(t, trace)
	if len(lines) != len(calls) {
		t.Fatalf("want %d trace lines, got %d", len(calls), len(lines))
	}
	if lines[0]["gate_deny_tier"] != "summary" || lines[0]["unchanged_rewrite"] != true {
		t.Fatalf("line 0 telemetry: %+v", lines[0])
	}
	if lines[1]["gate_deny_tier"] != "cross_field" || lines[1]["unchanged_rewrite"] != false {
		t.Fatalf("line 1 telemetry: %+v", lines[1])
	}
	for i := 2; i < 4; i++ {
		if _, ok := lines[i]["gate_deny_tier"]; ok {
			t.Fatalf("line %d kept an open/empty tier: %+v", i, lines[i])
		}
		if _, ok := lines[i]["unchanged_rewrite"]; ok {
			t.Fatalf("line %d has unchanged_rewrite without a hook: %+v", i, lines[i])
		}
	}
	raw, _ := json.Marshal(lines)
	if regexp.MustCompile(`W6CANARYTRACE|/home/|notes\.md|summary leak|"patches"`).Match(raw) {
		t.Fatalf("trace carries plaintext or a path: %s", raw)
	}
	closedTier := regexp.MustCompile(`^(leaf|summary|cross_field|root|none)$`)
	for _, l := range lines {
		if v, ok := l["gate_deny_tier"].(string); ok && !closedTier.MatchString(v) {
			t.Fatalf("open tier %q", v)
		}
	}
}
