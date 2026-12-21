package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

const idleResult = `echo '{"type":"result","subtype":"success","result":"{\"status\":\"OK\"}","num_turns":3,"modelUsage":{"route-a":{}}}'` + "\n"

// idlePool is an idle-mode pool with a 1 s idle limit; its old 1 s wall
// clock must no longer cut sessions short.
func idlePool(t *testing.T, endpoint string) config.LLMPoolConfig {
	pool := agentPool(t, endpoint)
	pool.AgentTimeoutSeconds = 1
	pool.AgentIdleTimeoutSeconds = 1
	return pool
}

func runIdleSession(t *testing.T, ctx context.Context, pool config.LLMPoolConfig, script string) (CompletionResponse, error, time.Duration) {
	t.Helper()
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})
	started := time.Now()
	resp, err := router.Complete(ctx, CompletionRequest{UserPrompt: "run", Agent: scriptLauncher(t, script, nil)})
	return resp, err, time.Since(started)
}

func TestIdleModeKeepsProgressingSessionPastOldWallClock(t *testing.T) {
	gateway, seen := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := idlePool(t, gateway.URL)
	// Six model calls 0.5 s apart: 3 s in total, three times the old wall
	// clock and the idle limit, but never 1 s without progress.
	script := "set -- route-a\nfor i in 1 2 3 4 5 6; do\n" + callRelay + "sleep 0.5\ndone\n" + idleResult
	resp, err, took := runIdleSession(t, context.Background(), pool, script)
	if err != nil || !strings.Contains(resp.Content, "OK") || resp.Agent.StopReason != "" {
		t.Fatalf("progressing session was stopped: %v %+v", err, resp.Agent)
	}
	if took < 3*time.Second || len(*seen) != 6 {
		t.Fatalf("session did not run to completion: %s, %d requests", took, len(*seen))
	}
}

func TestIdleModeCountsStreamOutputAsProgress(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := idlePool(t, gateway.URL)
	// One model call, then 2.5 s of stream events and no model traffic.
	script := "set -- route-a\n" + callRelay +
		"for i in 1 2 3 4 5; do echo '{\"type\":\"system\"}'; sleep 0.5; done\n" + idleResult
	resp, err, _ := runIdleSession(t, context.Background(), pool, script)
	if err != nil || !strings.Contains(resp.Content, "OK") {
		t.Fatalf("stream output did not count as progress: %v", err)
	}
}

func TestIdleModeWaitsForSlowRequestWithinRequestTimeout(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2500 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message"}`))
	}))
	t.Cleanup(gateway.Close)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := idlePool(t, gateway.URL)
	// A 2.5 s silent request stays under timeout_seconds (30 s), so the 1 s
	// idle limit does not apply while it is in flight.
	resp, err, took := runIdleSession(t, context.Background(), pool, "set -- route-a\n"+callRelay+idleResult)
	if err != nil || !strings.Contains(resp.Content, "OK") || took < 2500*time.Millisecond {
		t.Fatalf("in-flight request was treated as a stall: %v after %s", err, took)
	}
}

func TestIdleModeStopsStalledSession(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv(TraceFileEnv, trace)
	pool := idlePool(t, gateway.URL)
	script := "set -- route-a\n" + callRelay + "echo '{\"type\":\"system\"}'\nsleep 30\n" + idleResult
	resp, err, took := runIdleSession(t, context.Background(), pool, script)
	if !IsAgentIdleTimeout(err) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled session not ended by the idle watchdog: %v", err)
	}
	if took > 6*time.Second {
		t.Fatalf("idle watchdog took %s to stop a 1 s stall", took)
	}
	if resp.Agent == nil || resp.Agent.StopReason != StopReasonIdle || resp.Agent.ModelRequests != 1 {
		t.Fatalf("partial session counters lost: %+v", resp.Agent)
	}
	lines := readTraceLines(t, trace)
	if len(lines) != 1 || lines[0]["agent_stop_reason"] != StopReasonIdle || lines[0]["error"] != "INNER_LLM_CALL_FAILED" {
		t.Fatalf("idle stop not traced: %+v", lines)
	}
	if data, _ := os.ReadFile(trace); strings.Contains(string(data), "AGENT_IDLE_TIMEOUT") {
		t.Fatal("trace carries free error text")
	}
}

func TestIdleModeHonoursCallerCancellation(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := idlePool(t, gateway.URL)
	pool.AgentIdleTimeoutSeconds = 60
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(500*time.Millisecond, cancel)
	resp, err, took := runIdleSession(t, ctx, pool, "set -- route-a\n"+callRelay+"sleep 30\n"+idleResult)
	if !errors.Is(err, context.Canceled) || IsAgentIdleTimeout(err) || took > 5*time.Second {
		t.Fatalf("caller cancellation not honoured: %v after %s", err, took)
	}
	if resp.Agent == nil || resp.Agent.StopReason != "" {
		t.Fatalf("caller cancellation reported as a kernel stop: %+v", resp.Agent)
	}
}

func TestIdleModeSafetyLimitEndsEndlessSession(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := idlePool(t, gateway.URL)
	pool.AgentIdleTimeoutSeconds = 60
	pool.AgentMaxSessionSeconds = 2
	// Endless stream output: never idle, so only the safety limit ends it.
	script := "set -- route-a\n" + callRelay + "while true; do echo '{\"type\":\"system\"}'; sleep 0.2; done\n"
	resp, err, took := runIdleSession(t, context.Background(), pool, script)
	if !errors.Is(err, context.DeadlineExceeded) || IsAgentIdleTimeout(err) || took > 6*time.Second {
		t.Fatalf("safety limit did not end the session: %v after %s", err, took)
	}
	if resp.Agent == nil || resp.Agent.StopReason != StopReasonSessionCap {
		t.Fatalf("safety stop not labelled: %+v", resp.Agent)
	}
}

func TestIdleModeBoundsBashBelowIdleLimit(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := agentPool(t, gateway.URL)
	pool.AgentIdleTimeoutSeconds = 300
	script := "set -- route-a\n" + callRelay + idleResult
	envOf := func(pool config.LLMPoolConfig, readOnly bool) string {
		var argv []string
		spec := scriptLauncher(t, script, &argv)
		spec.ReadOnly = readOnly
		if _, err := callAgent(context.Background(), "worker", pool, CompletionRequest{Agent: spec}, 64); err != nil {
			t.Fatal(err)
		}
		return strings.Join(argv, "\n")
	}
	if got := envOf(pool, false); !strings.Contains(got, "BASH_MAX_TIMEOUT_MS=270000") || !strings.Contains(got, "BASH_DEFAULT_TIMEOUT_MS=120000") {
		t.Fatalf("writable idle session lacks the Bash bound:\n%s", got)
	}
	if got := envOf(pool, true); !strings.Contains(got, "BASH_MAX_TIMEOUT_MS=270000") {
		t.Fatalf("read-only idle session runs Bash too and needs the bound:\n%s", got)
	}
	pool.AgentTimeoutMode = config.AgentTimeoutModeWall
	if got := envOf(pool, false); strings.Contains(got, "BASH_MAX_TIMEOUT_MS") {
		t.Fatal("wall mode changed the 0.3.9 session environment")
	}
}

func TestAgentSessionLimitByMode(t *testing.T) {
	pool := config.LLMPoolConfig{AgentTimeoutSeconds: 300}
	spec := &AgentSpec{SessionTimeoutSeconds: 900}
	if got := agentSessionLimit(pool, spec); got != time.Duration(config.DefaultAgentMaxSessionSeconds)*time.Second {
		t.Fatalf("idle mode must use the safety limit, got %s", got)
	}
	pool.AgentMaxSessionSeconds = 2400
	if got := agentSessionLimit(pool, spec); got != 2400*time.Second {
		t.Fatalf("configured safety limit ignored, got %s", got)
	}
	specCap := &AgentSpec{SessionTimeoutSeconds: 900, SessionCapSeconds: 600}
	if got := agentSessionLimit(pool, specCap); got != 600*time.Second {
		t.Fatalf("per-mode idle safety cap ignored, got %s", got)
	}
	pool.AgentTimeoutMode = config.AgentTimeoutModeWall
	if got := agentSessionLimit(pool, nil); got != 300*time.Second {
		t.Fatalf("wall mode must keep the pool wall clock, got %s", got)
	}
	if got := agentSessionLimit(pool, specCap); got != 900*time.Second {
		t.Fatalf("wall mode must ignore SessionCapSeconds and keep per-mode wall clock, got %s", got)
	}
}

func TestIdleModePerModeSessionCapEndsSession(t *testing.T) {
	gateway, _ := fakeGateway(t)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	pool := idlePool(t, gateway.URL)
	pool.AgentIdleTimeoutSeconds = 60
	pool.AgentMaxSessionSeconds = 60
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "worker", Pools: map[string]config.LLMPoolConfig{"worker": pool}})
	spec := scriptLauncher(t, "set -- route-a\n"+callRelay+"while true; do echo '{\"type\":\"system\"}'; sleep 0.2; done\n", nil)
	spec.SessionCapSeconds = 2
	started := time.Now()
	resp, err := router.Complete(context.Background(), CompletionRequest{UserPrompt: "run", Agent: spec})
	took := time.Since(started)
	if !errors.Is(err, context.DeadlineExceeded) || IsAgentIdleTimeout(err) || took > 6*time.Second {
		t.Fatalf("per-mode cap did not end session: %v after %s", err, took)
	}
	if resp.Agent == nil || resp.Agent.StopReason != StopReasonSessionCap {
		t.Fatalf("per-mode cap stop not labelled: %+v", resp.Agent)
	}
}

func TestTruncatedSessionRecordsRelayUsageInTrace(t *testing.T) {
	var calls int
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls <= 2 {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":1000,\"cache_read_input_tokens\":4000,\"cache_creation_input_tokens\":500}}}\n\n"))
			_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":250}}\n\n"))
			_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message","usage":{"input_tokens":300,"output_tokens":100,"cache_read_input_tokens":2000}}`))
	}))
	t.Cleanup(gateway.Close)
	t.Setenv("ASSET_KERNEL_INNER_API_KEY", "fixture")
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv(TraceFileEnv, trace)

	pool := idlePool(t, gateway.URL)
	pool.AgentIdleTimeoutSeconds = 1
	// Three completed upstream calls with zero usage in CLI stdout, then stall until idle kill.
	script := "set -- route-a\n" +
		callRelay + callRelay + callRelay +
		`echo '{"type":"assistant","message":{"model":"route-a","content":[{"type":"text","text":"probing"}]}}'` + "\n" +
		"sleep 30\n"
	resp, err, _ := runIdleSession(t, context.Background(), pool, script)
	if !IsAgentIdleTimeout(err) {
		t.Fatalf("expected idle timeout, got %v", err)
	}
	// Expected totals: 2*(1000+250+4000+500) + (300+100+2000) = 11500 + 2400 = 13900
	if resp.Usage.PromptTokens != 2300 || resp.Usage.CompletionTokens != 600 ||
		resp.Usage.CacheReadTokens != 10000 || resp.Usage.CacheCreationTokens != 1000 ||
		resp.Usage.TotalTokens != 13900 {
		t.Fatalf("truncated session lost relay usage: %+v", resp.Usage)
	}
	lines := readTraceLines(t, trace)
	if len(lines) != 1 {
		t.Fatalf("expected 1 trace line, got %d", len(lines))
	}
	if got := int(lines[0]["total_tokens"].(float64)); got != 13900 {
		t.Fatalf("trace total_tokens: got %d, want 13900 (%+v)", got, lines[0])
	}
	if got := int(lines[0]["cache_read_tokens"].(float64)); got != 10000 {
		t.Fatalf("trace cache_read_tokens: got %d, want 10000", got)
	}
}

func TestActivityWatchWidensWhileRequestInFlight(t *testing.T) {
	w := newActivityWatch(time.Second, 10*time.Second)
	base := time.Now()
	if w.stalled(base.Add(500 * time.Millisecond)) {
		t.Fatal("stalled before the idle limit")
	}
	if !w.stalled(base.Add(2 * time.Second)) {
		t.Fatal("not stalled after the idle limit")
	}
	w.begin()
	if w.stalled(time.Now().Add(5 * time.Second)) {
		t.Fatal("in-flight request cut at the idle limit")
	}
	if !w.stalled(time.Now().Add(11 * time.Second)) {
		t.Fatal("in-flight request outlived the request timeout")
	}
	w.end()
	if w.stalled(time.Now().Add(500 * time.Millisecond)) {
		t.Fatal("request end did not count as progress")
	}
}
