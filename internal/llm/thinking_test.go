package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// captureServer records each request body and answers with reply.
func captureServer(t *testing.T, contentType, reply string) (*httptest.Server, *[]map[string]any) {
	t.Helper()
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies
}

func singlePool(pool config.LLMPoolConfig) *Router {
	return NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})
}

func TestThinkingPassedThroughAnthropicAndOpenAI(t *testing.T) {
	disabled := map[string]any{"type": "disabled"}
	anth, anthBodies := captureServer(t, "application/json", `{"id":"m","content":[{"type":"text","text":"{}"}]}`)
	oai, oaiBodies := captureServer(t, "application/json", `{"choices":[{"message":{"content":"{}"}}]}`)

	for _, tc := range []struct {
		name   string
		pool   config.LLMPoolConfig
		bodies *[]map[string]any
		effort bool
	}{
		{"anthropic", config.LLMPoolConfig{Kind: "anthropic_messages", Endpoint: anth.URL, Model: "m", Thinking: disabled, ReasoningEffort: "low"}, anthBodies, false},
		{"openai", config.LLMPoolConfig{Kind: "openai_compatible", Endpoint: oai.URL, Model: "m", Thinking: disabled, ReasoningEffort: "low"}, oaiBodies, true},
	} {
		if _, err := singlePool(tc.pool).Complete(context.Background(), CompletionRequest{UserPrompt: "u"}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		body := (*tc.bodies)[len(*tc.bodies)-1]
		thinking, _ := body["thinking"].(map[string]any)
		if thinking["type"] != "disabled" {
			t.Fatalf("%s: thinking not passed through: %+v", tc.name, body)
		}
		if _, ok := body["reasoning_effort"]; ok != tc.effort {
			t.Fatalf("%s: reasoning_effort presence %v, want %v", tc.name, ok, tc.effort)
		}
	}

	// A pool without the options sends exactly the previous request body.
	if _, err := singlePool(config.LLMPoolConfig{Kind: "anthropic_messages", Endpoint: anth.URL, Model: "m"}).
		Complete(context.Background(), CompletionRequest{UserPrompt: "u"}); err != nil {
		t.Fatal(err)
	}
	last := (*anthBodies)[len(*anthBodies)-1]
	keys := make([]string, 0, len(last))
	for k := range last {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"max_tokens", "messages", "model", "stream", "system"}) {
		t.Fatalf("legacy pool body changed: %v", keys)
	}
}

func TestThinkingOnlyResponseReportsBudgetExhausted(t *testing.T) {
	anthSSE := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\"}}\n\n" +
		"data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\"}}\n\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"step one\"}}\n\n" +
		"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":8192}}\n\n"
	oaiSSE := "data: {\"id\":\"c\",\"choices\":[{\"delta\":{\"reasoning_content\":\"step one\"}}]}\n\n" +
		"data: {\"id\":\"c\",\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n"
	anth, _ := captureServer(t, "text/event-stream", anthSSE)
	anthJSON, _ := captureServer(t, "application/json", `{"id":"m","stop_reason":"max_tokens","content":[{"type":"thinking","thinking":"x"}]}`)
	oai, _ := captureServer(t, "text/event-stream", oaiSSE)
	oaiJSON, _ := captureServer(t, "application/json", `{"choices":[{"finish_reason":"length","message":{"content":"","reasoning_content":"x"}}]}`)

	for name, pool := range map[string]config.LLMPoolConfig{
		"anthropic_sse":  {Kind: "anthropic_messages", Endpoint: anth.URL, Model: "m"},
		"anthropic_json": {Kind: "anthropic_messages", Endpoint: anthJSON.URL, Model: "m"},
		"openai_sse":     {Kind: "openai_compatible", Endpoint: oai.URL, Model: "m"},
		"openai_json":    {Kind: "openai_compatible", Endpoint: oaiJSON.URL, Model: "m"},
	} {
		_, err := singlePool(pool).Complete(context.Background(), CompletionRequest{UserPrompt: "u"})
		if err == nil || !strings.HasPrefix(err.Error(), CodeThinkingExhausted+":") {
			t.Fatalf("%s: want %s, got %v", name, CodeThinkingExhausted, err)
		}
	}
}

func TestAgentEnvCarriesThinkingBudget(t *testing.T) {
	find := func(env []string) string {
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "MAX_THINKING_TOKENS="); ok {
				return v
			}
		}
		return "unset"
	}
	if got := find(agentEnv(config.LLMPoolConfig{Model: "m"}, 4096)); got != "unset" {
		t.Fatalf("pool without thinking must not set MAX_THINKING_TOKENS, got %s", got)
	}
	if got := find(agentEnv(config.LLMPoolConfig{Model: "m", Thinking: map[string]any{"type": "disabled"}}, 4096)); got != "0" {
		t.Fatalf("disabled thinking: got %s", got)
	}
	enabled := config.LLMPoolConfig{Model: "m", Thinking: map[string]any{"type": "enabled", "budget_tokens": float64(2048)}}
	if got := find(agentEnv(enabled, 4096)); got != "2048" {
		t.Fatalf("budget: got %s", got)
	}
}
