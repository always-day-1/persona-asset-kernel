package llm

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// fakeGateway accepts only the configured credential and records models.
func fakeGateway(t *testing.T) (*httptest.Server, *[]string) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Api-Key") != "fixture" || r.URL.Path != "/v1/messages" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		seen = append(seen, string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message"}`))
	}))
	t.Cleanup(server.Close)
	return server, &seen
}

// scriptLauncher runs the session command directly. The script reaches the
// relay socket the kernel exposes as /run/agent and sees the sandbox env.
func scriptLauncher(t *testing.T, script string, capture *[]string) *AgentSpec {
	dir := t.TempDir()
	binary := filepath.Join(dir, "session")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nset -eu\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return &AgentSpec{Launch: func(ctx context.Context, mounts []AgentMount, argv, env []string) (*exec.Cmd, error) {
		if capture != nil {
			*capture = append(append([]string(nil), argv...), env...)
		}
		run := ""
		for _, mount := range mounts {
			if mount.Target == agentRunDir {
				run = mount.Source
			}
		}
		cmd := exec.CommandContext(ctx, binary)
		cmd.Env = append(env, "RUN="+run, "PATH=/usr/bin:/bin")
		return cmd, nil
	}}
}

func agentPool(t *testing.T, endpoint string) config.LLMPoolConfig {
	dir := t.TempDir()
	cli := filepath.Join(dir, "claude")
	if err := os.WriteFile(cli, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return config.LLMPoolConfig{Mode: "worktree_agent", Kind: "anthropic_messages", Endpoint: endpoint + "/v1/messages",
		Model: "route-a", CLIBinary: cli, TimeoutSeconds: 30, AgentTimeoutSeconds: 30, AgentMaxTurns: 7, MaxTokens: 4096}
}

const callRelay = `curl -sf --unix-socket "$RUN/llm.sock" -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d "{\"model\":\"$1\"}" http://relay/v1/messages >/dev/null || true
`

func TestAgentSessionIsolationAndWhitelist(t *testing.T) {
	gateway, seen := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	t.Setenv("HOST_ONLY", "private")
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv(TraceFileEnv, trace)
	pool := agentPool(t, gateway.URL)
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})
	script := `test -z "${ASSET_KERNEL_INNER_API_KEY-}${HOST_ONLY-}"
test "$ANTHROPIC_API_KEY" = sandbox
test "$HOME" = /home/agent
model=route-a
case "$(cat)" in *drift*) model=route-b ;; esac
set -- "$model"
` + callRelay + `case "$model" in route-b) echo '{"result":"x","modelUsage":{"route-b":{}}}'; exit 0 ;; esac
echo '{"subtype":"success","result":"完成","num_turns":4,"modelUsage":{"route-a":{}},"usage":{"input_tokens":3,"output_tokens":2}}'
`
	var argv []string
	resp, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "private-source ok", Agent: scriptLauncher(t, script, &argv)})
	if err != nil || resp.Agent == nil || resp.Agent.Turns != 4 || resp.Agent.ModelRequests != 1 || resp.Usage.TotalTokens != 5 {
		t.Fatalf("valid session failed: %+v %v", resp.Agent, err)
	}
	joined := strings.Join(argv, "\x00")
	for _, want := range []string{"--setting-sources\x00\x00", "--strict-mcp-config", "--max-turns\x007", "--permission-mode\x00bypassPermissions", "ANTHROPIC_MODEL=route-a", AgentRelayCommand} {
		if !strings.Contains(joined, want) {
			t.Fatalf("session command lacks %q", want)
		}
	}
	if strings.Contains(joined, "fixture") || strings.Contains(joined, "private") {
		t.Fatal("credential or host value reached the session")
	}
	if _, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "drift", Agent: scriptLauncher(t, script, nil)}); err == nil ||
		!strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("model outside whitelist accepted: %v", err)
	}
	if len(*seen) != 1 {
		t.Fatalf("relay forwarded %d requests, want only the whitelisted one", len(*seen))
	}
	lines := readTraceLines(t, trace)
	if len(lines) != 2 || lines[0]["mode"] != "worktree_agent" || lines[0]["agent_turns"] != float64(4) || lines[1]["attempt_status"] != AttemptStatusError {
		t.Fatalf("unexpected agent trace %+v", lines)
	}
	if data, _ := os.ReadFile(trace); strings.Contains(string(data), "private-source") || strings.Contains(string(data), "完成") {
		t.Fatal("trace carries prompt or session text")
	}
}

func TestAgentFailsClosed(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)
	cases := map[string]string{
		"no model usage":  "set -- route-a\n" + callRelay + `echo '{"result":"x","modelUsage":{}}'`,
		"no model call":   `echo '{"result":"x","modelUsage":{"route-a":{}}}'`,
		"stdout flood":    `head -c 5000000 /dev/zero | tr '\0' a`,
		"bad path":        `curl -s --unix-socket "$RUN/llm.sock" -d '{"model":"route-a"}' http://relay/v1/models >/dev/null; echo '{"result":"x","modelUsage":{"route-a":{}}}'`,
		"head with query": `curl -sI --unix-socket "$RUN/llm.sock" "http://relay/?leak=1" >/dev/null; set -- route-a; ` + callRelay + `echo '{"result":"x","modelUsage":{"route-a":{}}}'`,
	}
	for name, script := range cases {
		if _, err := callAgent(context.Background(), "worker", pool, CompletionRequest{Agent: scriptLauncher(t, script, nil)}, 64); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// Bare HEAD / liveness probes are answered locally without reaching upstream or tripping POLICY_DENIED.
	headProbeScript := `code=$(curl -s -o /dev/null -w '%{http_code}' -I --unix-socket "$RUN/llm.sock" http://relay/)
test "$code" = "204"
set -- route-a
` + callRelay + `echo '{"subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'`
	if resp, err := callAgent(context.Background(), "worker", pool, CompletionRequest{Agent: scriptLauncher(t, headProbeScript, nil)}, 64); err != nil || resp.Content != "ok" {
		t.Fatalf("bare HEAD / liveness probe failed: resp=%+v err=%v", resp, err)
	}
	// Directly verify ForceQuery ("/?") rejection in modelRelay without depending on curl's URL normalization.
	headRelay := &modelRelay{models: []string{"route-a"}}
	bareRec := httptest.NewRecorder()
	headRelay.ServeHTTP(bareRec, httptest.NewRequest(http.MethodHead, "http://relay/", nil))
	if bareRec.Code != http.StatusNoContent || headRelay.violations != 0 {
		t.Fatalf("bare HEAD / failed: code=%d violations=%d", bareRec.Code, headRelay.violations)
	}
	forceQueryReq := httptest.NewRequest(http.MethodHead, "http://relay/?", nil)
	if !forceQueryReq.URL.ForceQuery {
		t.Fatal("expected ForceQuery=true for http://relay/?")
	}
	forceQueryRec := httptest.NewRecorder()
	headRelay.ServeHTTP(forceQueryRec, forceQueryReq)
	if forceQueryRec.Code != http.StatusForbidden || headRelay.violations != 1 {
		t.Fatalf("HEAD /? (ForceQuery) must be forbidden: code=%d violations=%d", forceQueryRec.Code, headRelay.violations)
	}
	if _, err := callAgent(context.Background(), "worker", pool, CompletionRequest{}, 64); err == nil {
		t.Fatal("session without sandbox launcher accepted")
	}
	pool.AllowedModels = []string{"route-b"}
	if _, err := callAgent(context.Background(), "worker", pool, CompletionRequest{Agent: scriptLauncher(t, "true", nil)}, 64); err == nil {
		t.Fatal("pool model outside whitelist accepted")
	}
	http := pool
	http.Mode = "http"
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": http}})
	if _, err := router.Complete(context.Background(), CompletionRequest{Agent: scriptLauncher(t, "true", nil)}); err == nil {
		t.Fatal("http pool ran an agent session")
	}
}

func TestAgentGroupCancelled(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	dir := t.TempDir()
	ready, orphan := filepath.Join(dir, "ready"), filepath.Join(dir, "orphan")
	spec := scriptLauncher(t, "(sleep 0.4; touch "+orphan+") &\ntouch "+ready+"\nwait\n", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := callAgent(ctx, "worker", agentPool(t, gateway.URL), CompletionRequest{Agent: spec}, 64)
		finished <- err
	}()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case err := <-finished:
			t.Fatalf("session failed to start: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	if err := <-finished; err != context.Canceled {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("orphan survived cancellation")
	}
}

func TestRelayMainForwardsLoopbackOnly(t *testing.T) {
	if RelayMain([]string{"--listen", "0.0.0.0:1", "--", "true"}) != 2 {
		t.Fatal("non-loopback listener accepted")
	}
	dir := t.TempDir()
	if runtime.GOOS == "darwin" && len(dir) > 80 {
		short, err := os.MkdirTemp("/private/tmp", "ak-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(short) })
		dir = short
	}
	socket := filepath.Join(dir, "llm.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("relayed")) }))
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	out := filepath.Join(dir, "out")
	address := "127.0.0.1:" + strconv.Itoa(port)
	code := RelayMain([]string{"--listen", address, "--socket", socket, "--", "/bin/sh", "-c", "curl -s http://" + address + "/v1/messages > " + out})
	if data, _ := os.ReadFile(out); code != 0 || string(data) != "relayed" {
		t.Fatalf("relay exit %d output %q", code, data)
	}
}

func TestAgentIgnoresSyntheticStreamModelAnd413NotPolicyDenied(t *testing.T) {
	gateway, seen := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)

	// Local "<synthetic>" assistant placeholder emitted by Claude Code on an aborted turn
	// must not be misclassified as POLICY_DENIED; it falls through to normal execution failure.
	syntheticFail := "set -- route-a\n" + callRelay +
		`echo '{"type":"assistant","message":{"model":"route-a","usage":{"input_tokens":2,"output_tokens":1}}}'` + "\n" +
		`echo '{"type":"assistant","message":{"model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0}}}'` + "\n" +
		"exit 1\n"
	_, err := callAgent(context.Background(), "worker", pool, CompletionRequest{Agent: scriptLauncher(t, syntheticFail, nil)}, 64)
	if err == nil || strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("local <synthetic> placeholder triggered POLICY_DENIED or succeeded: %v", err)
	}

	// Sending "<synthetic>" over the network to modelRelay is still blocked as a whitelist violation.
	syntheticWire := "set -- '<synthetic>'\n" + callRelay +
		`echo '{"subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'` + "\n"
	_, err = callAgent(context.Background(), "worker", pool, CompletionRequest{Agent: scriptLauncher(t, syntheticWire, nil)}, 64)
	if err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("wire <synthetic> request must still be denied: %v", err)
	}
	if len(*seen) != 1 {
		t.Fatalf("unexpected upstream forwards: %d", len(*seen))
	}

	// Oversized body (> agentMaxBody) returns HTTP 413 without incrementing relay.violations.
	relay := &modelRelay{models: []string{"route-a"}}
	oversized := bytes.NewReader(make([]byte, agentMaxBody+1))
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", oversized)
	rec := httptest.NewRecorder()
	relay.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
	if relay.violations != 0 {
		t.Fatalf("413 body limit must not count as a policy violation, got %d", relay.violations)
	}
}

func TestAgentReadOnlyCarriesNoToolListAndLoopbackKeyless(t *testing.T) {
	gateway, _ := fakeGateway(t)
	// Loopback gateway must work without an API key when APIKeyEnv is unset.
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "")
	pool := agentPool(t, gateway.URL)
	var seenArgv []string
	script := "set -- route-a\n" + callRelay + `echo '{"subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'`
	resp, err := callAgent(context.Background(), "worker", pool, CompletionRequest{
		UserPrompt: "read-only inspect",
		Agent:      &AgentSpec{Launch: scriptLauncher(t, script, &seenArgv).Launch, ReadOnly: true},
	}, 64)
	if err != nil {
		t.Fatalf("loopback keyless read-only agent failed: %v", err)
	}
	if resp.Content != "ok" {
		t.Fatalf("unexpected content: %q", resp.Content)
	}
	// Read-only is enforced by the sandbox mount, not by a tool list.
	joined := strings.Join(seenArgv, " ")
	if strings.Contains(joined, "--allowedTools") || strings.Contains(joined, "--disallowedTools") {
		t.Fatalf("read-only session must not carry a tool list, got argv: %s", joined)
	}

	// Non-loopback gateway must still fail closed when API key is missing.
	remotePool := pool
	remotePool.Endpoint = "https://gateway.example.com/v1/messages"
	if _, err := callAgent(context.Background(), "worker", remotePool, CompletionRequest{
		UserPrompt: "remote keyless",
		Agent:      &AgentSpec{Launch: scriptLauncher(t, "true", nil).Launch, ReadOnly: true},
	}, 64); err == nil {
		t.Fatal("non-loopback keyless worktree_agent pool must fail closed")
	}
}

func TestAgentCollectsNotesOnMaxTurnsAndTimeoutAndCapsTurns(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv(TraceFileEnv, trace)
	pool := agentPool(t, gateway.URL)
	pool.AgentMaxTurns = 45
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})

	var seenArgv []string
	maxTurnsScript := "set -- route-a\n" + callRelay +
		`echo '{"type":"assistant","message":{"model":"route-a","content":[{"type":"text","text":"Checked vite.config.ts L12-L40"}],"usage":{"input_tokens":5,"output_tokens":3}}}'` + "\n" +
		`echo '{"type":"result","subtype":"error_max_turns","result":"","num_turns":18,"modelUsage":{"route-a":{}}}'` + "\n"
	spec := scriptLauncher(t, maxTurnsScript, &seenArgv)
	spec.MaxTurns = 18
	resp, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "check", Agent: spec})
	if err != nil {
		t.Fatalf("error_max_turns session failed unexpectedly: %v", err)
	}
	if resp.FinishReason != "error_max_turns" || len(resp.AgentNotes) != 1 || !strings.Contains(resp.AgentNotes[0], "vite.config.ts") {
		t.Fatalf("expected captured AgentNotes on error_max_turns, got finish=%q notes=%+v", resp.FinishReason, resp.AgentNotes)
	}
	joined := strings.Join(seenArgv, " ")
	if !strings.Contains(joined, "--max-turns 18") {
		t.Fatalf("expected tightened --max-turns 18, got argv: %s", joined)
	}
	// Trace must NEVER contain assistant notes text.
	if data, _ := os.ReadFile(trace); strings.Contains(string(data), "vite.config.ts") {
		t.Fatal("trace leaked AgentNotes text")
	}

	// Deadline termination must still attach partial AgentNotes before returning context.DeadlineExceeded.
	timeoutScript := "set -- route-a\n" + callRelay +
		`echo '{"type":"assistant","message":{"model":"route-a","content":[{"type":"text","text":"Partial discovery note"}],"usage":{"input_tokens":4,"output_tokens":2}}}'` + "\n" +
		"sleep 8\n"
	tSpec := scriptLauncher(t, timeoutScript, nil)
	tSpec.TimeoutSeconds = 2
	tResp, tErr := router.Complete(context.Background(), CompletionRequest{UserPrompt: "slow", Agent: tSpec})
	if tErr != context.DeadlineExceeded {
		t.Fatalf("expected DeadlineExceeded, got %v", tErr)
	}
	if len(tResp.AgentNotes) != 1 || tResp.AgentNotes[0] != "Partial discovery note" {
		t.Fatalf("expected partial AgentNotes on timeout, got %+v", tResp.AgentNotes)
	}
}

func TestAgentCollectsToolTrajectoryWithoutAssistantTextAndZeroTraceLeak(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv(TraceFileEnv, trace)
	pool := agentPool(t, gateway.URL)
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})

	// Simulate a silent tool-calling session (zero assistant text blocks) that hits error_max_turns.
	script := "set -- route-a\n" + callRelay +
		`printf '%s\n' '{"type":"assistant","message":{"model":"route-a","content":[{"type":"tool_use","id":"tu_1","name":"Read","input":{"file_path":"/work/src/router.go","offset":10,"limit":40}}],"usage":{"input_tokens":5,"output_tokens":3}}}'` + "\n" +
		`printf '%s\n' '{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu_1","content":"L10: DispatchRoute inspects /work/src/router.go branch table"}]}}'` + "\n" +
		`printf '%s\n' '{"type":"assistant","message":{"model":"route-a","content":[{"type":"tool_use","id":"tu_2","name":"Bash","input":{"command":"node --test scripts/app.test.mjs"}}],"usage":{"input_tokens":6,"output_tokens":4}}}'` + "\n" +
		`printf '%s\n' '{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu_2","content":[{"type":"text","text":"tests 12\npass 12\nfail 0\nskipped 0"}]}]}}'` + "\n" +
		`printf '%s\n' '{"type":"result","subtype":"error_max_turns","result":"","num_turns":22,"modelUsage":{"route-a":{}}}'` + "\n"

	resp, err := router.Complete(context.Background(), CompletionRequest{
		UserPrompt: "investigate router",
		Agent:      scriptLauncher(t, script, nil),
	})
	if err != nil {
		t.Fatalf("silent tool session failed unexpectedly: %v", err)
	}
	if len(resp.AgentNotes) != 0 {
		t.Fatalf("expected 0 assistant text notes, got %+v", resp.AgentNotes)
	}
	if len(resp.AgentToolNotes) != 2 {
		t.Fatalf("expected 2 captured tool trajectory notes, got %+v", resp.AgentToolNotes)
	}
	if !strings.Contains(resp.AgentToolNotes[0], "[Read src/router.go (L10+40)]") || strings.Contains(resp.AgentToolNotes[0], "/work/") {
		t.Fatalf("expected stripped relative path in Read tool note, got %q", resp.AgentToolNotes[0])
	}
	if !strings.Contains(resp.AgentToolNotes[1], "[Bash node --test scripts/app.test.mjs]") || !strings.Contains(resp.AgentToolNotes[1], "pass 12") {
		t.Fatalf("expected Bash tool result summary in note, got %q", resp.AgentToolNotes[1])
	}
	if data, _ := os.ReadFile(trace); strings.Contains(string(data), "DispatchRoute") || strings.Contains(string(data), "src/router.go") {
		t.Fatal("trace leaked AgentToolNotes text")
	}
}

func TestHostLoopbackRelayRequiresSessionTokenAndStripsHostWorkDir(t *testing.T) {
	gateway, seen := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})
	hostWork := filepath.Join(t.TempDir(), "HostControlledRepo")
	if err := os.MkdirAll(hostWork, 0o700); err != nil {
		t.Fatal(err)
	}
	realWork, err := canonicalPath(hostWork)
	if err != nil {
		realWork = hostWork
	}
	specWorkDir := realWork
	if runtime.GOOS == "darwin" {
		// Pass mismatched APFS casing to verify canonicalPath (F_GETPATH)
		// still strips realWork from collected AgentToolNotes.
		lowerWork := filepath.Join(filepath.Dir(realWork), strings.ToLower(filepath.Base(realWork)))
		if _, statErr := os.Stat(lowerWork); statErr == nil {
			specWorkDir = lowerWork
		}
	}

	// 1. Foreign unauthenticated requests (including unauthenticated HEAD /)
	//    get 401 before route handling and must neither reach upstream nor
	//    abort the legitimate session; authenticated bare HEAD / returns 204.
	script := `set -eu
test "$ANTHROPIC_API_KEY" != "sandbox"
test "${#ANTHROPIC_API_KEY}" -ge 32
unauth_code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -d '{"model":"route-a"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$unauth_code" = "401"
unauth_head=$(curl -s -o /dev/null -w '%{http_code}' -I "$ANTHROPIC_BASE_URL/")
test "$unauth_head" = "401"
foreign_probe=$(curl -s -o /dev/null -w '%{http_code}' -H 'x-api-key: wrong-token' "$ANTHROPIC_BASE_URL/v1/models")
test "$foreign_probe" = "401"
head_code=$(curl -s -o /dev/null -w '%{http_code}' -H "x-api-key: $ANTHROPIC_API_KEY" -I "$ANTHROPIC_BASE_URL/")
test "$head_code" = "204"
ok_code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"model":"route-a"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$ok_code" = "200"
printf '%s\n' '{"type":"assistant","message":{"model":"route-a","content":[{"type":"tool_use","id":"tu_1","name":"Read","input":{"file_path":"` + realWork + `/pkg/main.go"}}],"usage":{"input_tokens":4,"output_tokens":2}}}'
printf '%s\n' '{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"tu_1","content":"inspecting ` + realWork + `/pkg/main.go"}]}}'
printf '%s\n' '{"type":"result","subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'
`
	spec := scriptLauncher(t, script, nil)
	spec.HostLoopbackRelay = true
	spec.WorkDir = specWorkDir
	resp, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "check", Agent: spec})
	if err != nil || resp.Content != "ok" {
		t.Fatalf("host loopback relay session failed: resp=%+v err=%v", resp, err)
	}
	if len(*seen) != 1 {
		t.Fatalf("expected exactly 1 authenticated upstream request, got %d", len(*seen))
	}
	if len(resp.AgentToolNotes) != 1 || strings.Contains(resp.AgentToolNotes[0], realWork) || !strings.Contains(resp.AgentToolNotes[0], "pkg/main.go") {
		t.Fatalf("expected WorkDir stripped from AgentToolNotes, got %+v", resp.AgentToolNotes)
	}

	// 2. Authenticated HEAD / with query MUST fail closed with 403 POLICY_DENIED.
	badHeadScript := `set -eu
code=$(curl -s -o /dev/null -w '%{http_code}' -H "x-api-key: $ANTHROPIC_API_KEY" -I "$ANTHROPIC_BASE_URL/?leak=1")
test "$code" = "403"
ok_code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"model":"route-a"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$ok_code" = "200"
printf '%s\n' '{"type":"result","subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'
`
	badHeadSpec := scriptLauncher(t, badHeadScript, nil)
	badHeadSpec.HostLoopbackRelay = true
	if _, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "head-query", Agent: badHeadSpec}); err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("expected POLICY_DENIED for authenticated HEAD /?leak=1, got %v", err)
	}

	// 3. Authenticated request with an un-whitelisted model MUST still fail closed with POLICY_DENIED.
	badModelScript := `set -eu
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H "x-api-key: $ANTHROPIC_API_KEY" -d '{"model":"route-b"}' "$ANTHROPIC_BASE_URL/v1/messages")
test "$code" = "403"
printf '%s\n' '{"type":"result","subtype":"success","result":"ok","num_turns":1,"modelUsage":{"route-a":{}}}'
`
	badSpec := scriptLauncher(t, badModelScript, nil)
	badSpec.HostLoopbackRelay = true
	if _, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "drift", Agent: badSpec}); err == nil || !strings.Contains(err.Error(), "POLICY_DENIED") {
		t.Fatalf("expected POLICY_DENIED for authenticated model drift, got %v", err)
	}
}
