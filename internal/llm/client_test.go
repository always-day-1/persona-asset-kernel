package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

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
