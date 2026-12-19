package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func TestHTTPFormatFeedbackLimited(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		writer.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
	}))
	defer server.Close()
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{
		"worker": {Kind: "openai_compatible", Model: "test", Endpoint: server.URL},
	}})
	resp, err := router.Complete(context.Background(), CompletionRequest{FormatFeedback: func(string) string { return "issues required" }})
	// Two repairs are allowed and then the call stops: a body that keeps
	// failing the format contract must not spend attempts without bound, and a
	// single repair was too few to recover the malformed bodies seen in use.
	if err == nil || calls.Load() != 3 || resp.FailedAttempts != 3 || resp.Content != "" {
		t.Fatalf("%+v %v", resp, err)
	}
}

func TestOutputTokenCapSkipsSameBudgetFormatRepair(t *testing.T) {
	var calls, feedbackCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		writer.Write([]byte(`{"choices":[{"message":{"content":"{\"broken\":"},"finish_reason":"length"}]}`))
	}))
	defer server.Close()
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{
		"worker": {Kind: "openai_compatible", Model: "test", Endpoint: server.URL},
	}})
	resp, err := router.Complete(context.Background(), CompletionRequest{
		FormatFeedback: func(string) string { feedbackCalls.Add(1); return "invalid JSON" },
	})
	if !errors.Is(err, ErrOutputTruncated) {
		t.Fatalf("want ErrOutputTruncated, got %v", err)
	}
	if calls.Load() != 1 || feedbackCalls.Load() != 0 || resp.Attempts != 1 {
		t.Fatalf("truncation must not replay format repair: calls=%d feedback=%d attempts=%d",
			calls.Load(), feedbackCalls.Load(), resp.Attempts)
	}
}

func TestRouterRejectsRedirectBeforeForwarding(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { hits.Add(1) }))
	defer other.Close()
	route := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer route.Close()
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{
		"worker": {Kind: "openai_compatible", Model: "inner", Endpoint: route.URL},
	}})
	if _, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "domain input"}); err == nil || hits.Load() != 0 {
		t.Fatalf("redirect reached %d unapproved targets: %v", hits.Load(), err)
	}
}

func TestRouterWhitelistAndOpenAICompatible(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": `{"ok":true}`}},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("TEST_INNER_KEY", "test-secret-ref")
	router := NewRouter(config.InnerLLMConfig{
		DefaultPool: "worker",
		Pools: map[string]config.LLMPoolConfig{
			"worker": {
				Kind:           "openai_compatible",
				Endpoint:       srv.URL,
				Model:          "inner-fast-v1",
				APIKeyEnv:      "TEST_INNER_KEY",
				MaxTokens:      512,
				TimeoutSeconds: 10,
			},
		},
	})

	resp, err := router.Complete(context.Background(), CompletionRequest{
		SystemPrompt: "sys",
		UserPrompt:   "usr",
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if resp.Content != `{"ok":true}` || resp.Pool != "worker" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if gotAuth != "Bearer test-secret-ref" {
		t.Fatalf("expected Authorization header from env, got %q", gotAuth)
	}

	if _, err := router.Complete(context.Background(), CompletionRequest{Pool: "unlisted-external"}); err == nil {
		t.Fatalf("expected POLICY_DENIED for non-whitelisted pool")
	}
}

func TestRouterAnthropicMessagesAndUsage(t *testing.T) {
	var gotKey, gotVer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		gotVer = r.Header.Get("anthropic-version")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"stop_reason": "end_turn",
			"content": []map[string]any{
				{"type": "text", "text": `{"ok":true}`},
			},
			"usage": map[string]any{
				"input_tokens":  12,
				"output_tokens": 5,
			},
		})
	}))
	defer srv.Close()

	t.Setenv("TEST_ANTHROPIC_KEY", "test-secret-ref")
	router := NewRouter(config.InnerLLMConfig{
		DefaultPool: "messages_pool",
		Pools: map[string]config.LLMPoolConfig{
			"messages_pool": {
				Kind:           "anthropic_messages",
				Endpoint:       srv.URL,
				Model:          "inner-reasoner-v1",
				APIKeyEnv:      "TEST_ANTHROPIC_KEY",
				MaxTokens:      512,
				TimeoutSeconds: 10,
			},
		},
	})

	resp, err := router.Complete(context.Background(), CompletionRequest{
		SystemPrompt: "sys",
		UserPrompt:   "usr",
	})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if resp.Content != `{"ok":true}` || resp.Usage.TotalTokens != 17 {
		t.Fatalf("unexpected anthropic response: %+v", resp)
	}
	if gotKey != "test-secret-ref" || gotVer != "2023-06-01" {
		t.Fatalf("unexpected headers: key=%q ver=%q", gotKey, gotVer)
	}
}

func TestRouterOpenAICompatibleSSEStreaming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"{\\\"ok\\\":\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"true}\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":4,\"total_tokens\":14}}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()

	router := NewRouter(config.InnerLLMConfig{
		DefaultPool: "sse_pool",
		Pools: map[string]config.LLMPoolConfig{
			"sse_pool": {
				Kind:           "openai_compatible",
				Endpoint:       srv.URL,
				Model:          "inner-stream-v1",
				MaxTokens:      512,
				TimeoutSeconds: 10,
			},
		},
	})
	resp, err := router.Complete(context.Background(), CompletionRequest{SystemPrompt: "s", UserPrompt: "u"})
	if err != nil {
		t.Fatalf("SSE Complete failed: %v", err)
	}
	if resp.Content != `{"ok":true}` || resp.Usage.TotalTokens != 14 || resp.FinishReason != "stop" {
		t.Fatalf("unexpected SSE response: %+v", resp)
	}
}

func TestRouterAnthropicMessagesSSEStreaming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":20,\"output_tokens\":0}}}\n\n"))
		_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"{\\\"ok\\\":true}\"}}\n\n"))
		_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":6}}\n\n"))
	}))
	defer srv.Close()

	router := NewRouter(config.InnerLLMConfig{
		DefaultPool: "anth_sse",
		Pools: map[string]config.LLMPoolConfig{
			"anth_sse": {
				Kind:           "anthropic_messages",
				Endpoint:       srv.URL,
				Model:          "inner-reasoner-v1",
				MaxTokens:      512,
				TimeoutSeconds: 10,
			},
		},
	})
	resp, err := router.Complete(context.Background(), CompletionRequest{SystemPrompt: "s", UserPrompt: "u"})
	if err != nil {
		t.Fatalf("Anthropic SSE Complete failed: %v", err)
	}
	if resp.Content != `{"ok":true}` || resp.Usage.TotalTokens != 26 || resp.FinishReason != "end_turn" {
		t.Fatalf("unexpected Anthropic SSE response: %+v", resp)
	}
}
