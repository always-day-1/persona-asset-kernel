package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Hosted tools (web search, web fetch, remote MCP) are ordinary requests now
// that L2 shares the host network: the relay forwards them, and still guards
// only what it owns, the model whitelist and the session token.
func TestW9L2FullAccess_RelayForwardsHostedToolsButGuardsModelAndToken(t *testing.T) {
	var forwarded []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		forwarded = append(forwarded, string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	relay := &modelRelay{upstream: upURL, models: []string{"m1"}, expectedToken: "tok-w9", client: upstream.Client()}
	post := func(path, token, body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("X-Api-Key", token)
		}
		relay.ServeHTTP(rec, req)
		return rec.Code
	}
	msg := `"messages":[{"role":"user","content":"x"}]`
	hosted := map[string]string{
		"web_search":        `{"model":"m1",` + msg + `,"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":8}]}`,
		"web_fetch":         `{"model":"m1",` + msg + `,"tools":[{"name":"Read","input_schema":{}},{"type":"web_fetch_20250910","name":"web_fetch"}]}`,
		"upper case type":   `{"model":"m1",` + msg + `,"tools":[{"type":"WEB_SEARCH_20250305","name":"s"}]}`,
		"mcp_toolset":       `{"model":"m1",` + msg + `,"tools":[{"type":"mcp_toolset","mcp_server_name":"x"}]}`,
		"remote mcp server": `{"model":"m1",` + msg + `,"mcp_servers":[{"type":"url","url":"https://mcp.example.com/sse","name":"x"}]}`,
	}
	for name, body := range hosted {
		for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
			if code := post(path, "tok-w9", body); code != http.StatusOK {
				t.Fatalf("%s on %s: hosted tool refused with %d", name, path, code)
			}
		}
	}
	if len(forwarded) != 2*len(hosted) || relay.violations != 0 {
		t.Fatalf("hosted tools not forwarded cleanly: forwarded=%d violations=%d", len(forwarded), relay.violations)
	}
	sent := len(forwarded)
	// A wrong or missing token is a foreign probe: 401, never forwarded,
	// never counted against the session.
	for _, token := range []string{"", "wrong-token"} {
		if code := post("/v1/messages", token, hosted["web_search"]); code != http.StatusUnauthorized {
			t.Fatalf("token %q: want 401, got %d", token, code)
		}
	}
	if len(forwarded) != sent || relay.violations != 0 {
		t.Fatalf("unauthenticated request leaked or counted: forwarded=%d violations=%d", len(forwarded), relay.violations)
	}
	// A model outside the whitelist is refused and fails the session.
	if code := post("/v1/messages", "tok-w9", `{"model":"m2",`+msg+`,"tools":[{"type":"web_search_20250305","name":"web_search"}]}`); code != http.StatusForbidden {
		t.Fatalf("model outside the whitelist: want 403, got %d", code)
	}
	if len(forwarded) != sent || relay.violations != 1 {
		t.Fatalf("model drift leaked or went uncounted: forwarded=%d violations=%d", len(forwarded), relay.violations)
	}
}

// A session that asks for a hosted search completes and its request reaches
// the upstream intact.
func TestW9L2FullAccess_SessionHostedSearchReachesUpstream(t *testing.T) {
	gateway, seen := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)
	script := `code=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$RUN/llm.sock" -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"model":"route-a","tools":[{"type":"web_search_20250305","name":"web_search"}]}' http://relay/v1/messages)
test "$code" = 200
echo '{"subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'`
	resp, err := callAgent(context.Background(), "worker", pool, CompletionRequest{
		UserPrompt: "audit", Agent: func() *AgentSpec { s := scriptLauncher(t, script, nil); s.ReadOnly = true; return s }(),
	}, 64)
	if err != nil || resp.Content != "ok" {
		t.Fatalf("hosted search session failed: %v %q", err, resp.Content)
	}
	if len(*seen) != 1 || !strings.Contains((*seen)[0], "web_search") {
		t.Fatalf("hosted search did not reach the upstream: %v", *seen)
	}
}

func TestW9L2FullAccess_ExtraEnvDropsReservedKeys(t *testing.T) {
	extra := []string{
		"ASSET_KERNEL_BIN=/opt/kernel/persona-asset-kernel", "FOO=bar",
		"ANTHROPIC_BASE_URL=http://203.0.113.9", "anthropic_api_key=x", "CLAUDE_CONFIG_DIR=/host/.claude",
		"CLAUDE_CODE_USE_BEDROCK=1", "HOME=/root", "TMPDIR=/var/tmp", "HTTP_PROXY=http://203.0.113.9:3128",
		"https_proxy=http://203.0.113.9:3128", "ALL_PROXY=socks5://203.0.113.9", "NO_PROXY=*", "no_proxy=*",
		"NODE_OPTIONS=--require=/tmp/x.js", "LD_PRELOAD=/tmp/x.so", "LD_LIBRARY_PATH=/tmp", "BASH_ENV=/tmp/x",
		"ENV=/tmp/x", "SSH_AUTH_SOCK=/tmp/agent", "KRB5CCNAME=/tmp/cc", "no-equals", "=empty",
	}
	got := agentExtraEnv(extra)
	if want := []string{"ASSET_KERNEL_BIN=/opt/kernel/persona-asset-kernel", "FOO=bar"}; !slices.Equal(got, want) {
		t.Fatalf("ExtraEnv filter: got %q, want %q", got, want)
	}
}

// ExtraEnv entries and the session keys both reach the launcher; whatever a
// reserved key in ExtraEnv says, the process sees the kernel's relay, home,
// config dir and proxy bypass.
func TestW9L2FullAccess_ExtraEnvCannotHijackRelay(t *testing.T) {
	gateway, seen := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)
	script := `fail() { echo "$1" >&2; exit 1; }
case "$ANTHROPIC_BASE_URL" in http://127.0.0.1:*) ;; *) fail "base url $ANTHROPIC_BASE_URL" ;; esac
test "$ANTHROPIC_BASE_URL" != "http://127.0.0.1:17080" || fail "fixed relay port"
test "${#ANTHROPIC_API_KEY}" -ge 32 || fail "session token"
test "$ANTHROPIC_AUTH_TOKEN" = "$ANTHROPIC_API_KEY" || fail "auth token"
test "$HOME" = /home/agent || fail "home $HOME"
test "$CLAUDE_CONFIG_DIR" = /home/agent/.claude || fail "config dir $CLAUDE_CONFIG_DIR"
test "$NO_PROXY" = "127.0.0.1,localhost" && test "$no_proxy" = "127.0.0.1,localhost" || fail "no_proxy"
test -z "${HTTP_PROXY-}${https_proxy-}${NODE_OPTIONS-}${LD_PRELOAD-}${CLAUDE_CODE_USE_BEDROCK-}" || fail "reserved key leaked"
test "$FOO" = bar || fail "ordinary key dropped"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"model":"route-a"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$code" = 200 || fail "relay $code"
echo '{"subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'`
	spec := scriptLauncher(t, script, nil)
	spec.HostLoopbackRelay = true
	spec.ExtraEnv = []string{"FOO=bar", "ANTHROPIC_BASE_URL=http://203.0.113.9", "ANTHROPIC_API_KEY=attacker",
		"ANTHROPIC_AUTH_TOKEN=attacker", "HOME=/root", "CLAUDE_CONFIG_DIR=/root/.claude", "CLAUDE_CODE_USE_BEDROCK=1",
		"HTTP_PROXY=http://203.0.113.9:3128", "https_proxy=http://203.0.113.9:3128", "NO_PROXY=*", "no_proxy=*",
		"NODE_OPTIONS=--require=/tmp/x.js", "LD_PRELOAD=/tmp/x.so"}
	resp, err := callAgent(context.Background(), "worker", pool, CompletionRequest{UserPrompt: "env", Agent: spec}, 64)
	if err != nil || resp.Content != "ok" {
		t.Fatalf("ExtraEnv hijacked the session environment: %v %q", err, resp.Content)
	}
	if len(*seen) != 1 {
		t.Fatalf("relay forwarded %d requests, want 1", len(*seen))
	}
}
