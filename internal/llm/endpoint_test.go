package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func TestRouterRejectsDisallowedEndpointAndRedirects(t *testing.T) {
	// Cross-origin redirect must not be followed.
	redirectHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	router := NewRouter(config.InnerLLMConfig{
		RequirePrivateEndpoint: true,
		DefaultPool:            "redir",
		Pools: map[string]config.LLMPoolConfig{
			"redir": {
				Kind:     "openai_compatible",
				Endpoint: redirector.URL,
				Model:    "m1",
			},
			"public": {
				Kind:     "openai_compatible",
				Endpoint: "https://public.example.test/v1/chat/completions",
				Model:    "m1",
			},
		},
	})

	if _, err := router.Complete(context.Background(), CompletionRequest{Pool: "public", UserPrompt: "hi"}); err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("expected POLICY_DENIED for public endpoint, got %v", err)
	}

	if _, err := router.Complete(context.Background(), CompletionRequest{Pool: "redir", UserPrompt: "hi"}); err == nil {
		t.Fatal("expected error when upstream returns 302 redirect")
	}
	if redirectHits != 0 {
		t.Fatalf("redirect target must never be contacted, got %d hits", redirectHits)
	}
}

func TestModelRelayOptInBlockHostedTools(t *testing.T) {
	var forwarded int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded++
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	relay := &modelRelay{
		upstream:         upURL,
		models:           []string{"m1"},
		expectedToken:    "tok-c1",
		client:           upstream.Client(),
		blockHostedTools: true,
	}

	post := func(body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
		req.Header.Set("X-Api-Key", "tok-c1")
		relay.ServeHTTP(rec, req)
		return rec.Code
	}

	msg := `"messages":[{"role":"user","content":"x"}]`
	blocked := map[string]string{
		"web_search":        `{"model":"m1",` + msg + `,"tools":[{"type":"web_search_20250305","name":"web_search"}]}`,
		"web_fetch":         `{"model":"m1",` + msg + `,"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}`,
		"mcp_toolset":       `{"model":"m1",` + msg + `,"tools":[{"type":"mcp_toolset","mcp_server_name":"x"}]}`,
		"remote_mcp_server": `{"model":"m1",` + msg + `,"mcp_servers":[{"type":"url","url":"https://mcp.example.test/sse","name":"x"}]}`,
	}
	for name, body := range blocked {
		if code := post(body); code != http.StatusForbidden {
			t.Fatalf("%s: expected 403 when blockHostedTools=true, got %d", name, code)
		}
	}
	if forwarded != 0 || relay.violations != len(blocked) {
		t.Fatalf("blocked hosted payloads leaked or uncounted: forwarded=%d violations=%d", forwarded, relay.violations)
	}

	// Regular local tool declarations continue to pass.
	if code := post(`{"model":"m1",` + msg + `,"tools":[{"name":"Read","input_schema":{}}]}`); code != http.StatusOK {
		t.Fatalf("expected local tool request to pass, got %d", code)
	}
	if forwarded != 1 {
		t.Fatalf("expected 1 forwarded local request, got %d", forwarded)
	}
}
