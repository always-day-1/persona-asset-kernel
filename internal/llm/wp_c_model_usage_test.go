package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func TestWPCNormalizeModelUsageKey(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"claude-sonnet-4-5[1m]", "claude-sonnet-4-5"},
		{"claude-opus-4-8[2m]", "claude-opus-4-8"},
		{"route-a[100m]", "route-a"},
		{"route-a", "route-a"},
		{"route-a[1m] ", "route-a"},
		// A bare suffix has no authorized base model. Preserve the original key
		// so the every-model policy check rejects it instead of ignoring "".
		{"[1m]", "[1m]"},
		{"route-a[abc]", "route-a[abc]"},
		{"route-a[1M]", "route-a[1M]"},
		{"route-a[-1m]", "route-a[-1m]"},
		{"route-a[1", "route-a[1"},
		{"route-a1m", "route-a1m"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := normalizeModelUsageKey(tc.in); got != tc.want {
			t.Errorf("normalizeModelUsageKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A modelUsage stats key carrying the new [1m] context-window suffix must
// normalize to the authorized base model; unauthorized names with or without
// the suffix still fail policy. The real relay request keeps using the exact
// whitelisted model.
func TestWPCModelUsageSuffixWhitelist(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})

	run := func(t *testing.T, usageKey string) error {
		emit := `echo '{"type":"result","subtype":"success","result":"ok","num_turns":1,"modelUsage":{` +
			strconv.Quote(usageKey) + `:{}}}'`
		script := "set -- route-a\n" + callRelay + emit + "\n"
		_, err := router.Complete(context.Background(), CompletionRequest{
			UserPrompt: "model-usage-suffix",
			Agent:      scriptLauncher(t, script, nil),
		})
		return err
	}

	t.Run("authorized_with_1m_suffix_passes", func(t *testing.T) {
		if err := run(t, "route-a[1m]"); err != nil {
			t.Fatalf("whitelisted model with [1m] stats suffix must pass: %v", err)
		}
	})
	t.Run("unauthorized_plain_denied", func(t *testing.T) {
		err := run(t, "route-b")
		if err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
			t.Fatalf("unauthorized plain model must be POLICY_DENIED, got %v", err)
		}
	})
	t.Run("unauthorized_with_1m_suffix_denied", func(t *testing.T) {
		err := run(t, "route-b[1m]")
		if err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
			t.Fatalf("unauthorized suffixed model must be POLICY_DENIED, got %v", err)
		}
	})
}

// The HTTP relay exact head.Model whitelist is intentionally NOT normalized:
// any model string not exactly present in relay.models gets 403, including
// the authorized base model with a [1m] suffix.
func TestWPCRelayExactModelWhitelistRejectsSuffix(t *testing.T) {
	relay := &modelRelay{models: []string{"route-a"}}
	for _, model := range []string{"route-b", "route-b[1m]", "route-a[1m]"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages",
			strings.NewReader(`{"model":"`+model+`"}`))
		rec := httptest.NewRecorder()
		relay.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("model %q must be rejected with 403, got %d", model, rec.Code)
		}
	}
	if relay.violations != 3 {
		t.Fatalf("expected 3 relay violations, got %d", relay.violations)
	}
}
