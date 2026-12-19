package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// newWP7Relay spins an upstream that returns the given status and a minimal
// JSON body. The relay under test is returned with a matching upstream URL.
func newWP7Relay(t *testing.T, status int, body string) (*modelRelay, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(upstream.Close)
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	relay := &modelRelay{
		upstream:       upURL,
		models:         []string{"m1"},
		client:         upstream.Client(),
		maxTurns:       4,
		startedAt:      time.Now(),
		sessionTimeout: 480 * time.Second,
	}
	return relay, upstream
}

func wp7Post(t *testing.T, relay *modelRelay, path, payload string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload))
	rec := httptest.NewRecorder()
	relay.ServeHTTP(rec, req)
}

func TestWP7RelaySplitsMessagesAndCountTokens(t *testing.T) {
	relay, _ := newWP7Relay(t, http.StatusOK, `{"id":"ok","usage":{"input_tokens":1,"output_tokens":2}}`)
	msg := `{"model":"m1","messages":[{"role":"user","content":"hi"}]}`
	// The historical distortion: 8 relay hits but only 7 /v1/messages metrics
	// because one call was count_tokens.
	for range 7 {
		wp7Post(t, relay, "/v1/messages", msg)
	}
	for range 1 {
		wp7Post(t, relay, "/v1/messages/count_tokens", msg)
	}

	relay.mu.Lock()
	total := relay.requests
	msgs := relay.messageRequests
	counts := relay.countTokenRequests
	metrics := append([]RequestMetric(nil), relay.metrics...)
	metricsTotal := relay.metricsTotal
	relay.mu.Unlock()

	if total != 8 {
		t.Fatalf("total relay hits=%d want 8", total)
	}
	if msgs != 7 {
		t.Fatalf("message requests=%d want 7", msgs)
	}
	if counts != 1 {
		t.Fatalf("count_token requests=%d want 1", counts)
	}
	if len(metrics) != 7 {
		t.Fatalf("per-message metrics=%d want 7 (8-request vs 7-metric distortion)", len(metrics))
	}
	if metricsTotal != 7 {
		t.Fatalf("metricsTotal=%d want 7 (total retained separately from capped slice)", metricsTotal)
	}

	tel := buildAgentTelemetry(msgs, counts, agentStream{tel: newToolTelemetryAccumulator()}, metrics, TokenUsage{}, ToolResultBudgetReport{}, 0)
	if tel.ModelRequests != 7 || tel.CountTokenRequests != 1 {
		t.Fatalf("telemetry split wrong: model=%d count=%d", tel.ModelRequests, tel.CountTokenRequests)
	}
	if len(tel.Requests) != 7 {
		t.Fatalf("telemetry requests len=%d want 7", len(tel.Requests))
	}
}

func TestWP7RelayRecordsNon2xxMessageMetric(t *testing.T) {
	relay, _ := newWP7Relay(t, http.StatusTooManyRequests, `{"error":"rate"}`)
	msg := `{"model":"m1","messages":[{"role":"user","content":"hi"}]}`
	wp7Post(t, relay, "/v1/messages", msg)
	relay.mu.Lock()
	metrics := append([]RequestMetric(nil), relay.metrics...)
	relay.mu.Unlock()
	if len(metrics) != 1 {
		t.Fatalf("non-2xx message must still record a metric, got %d", len(metrics))
	}
	if metrics[0].Status != http.StatusTooManyRequests {
		t.Fatalf("metric status=%d want 429", metrics[0].Status)
	}
}

func TestWP7BudgetStatusReportedWhenEnabledEvenWithZeroTruncation(t *testing.T) {
	relay, _ := newWP7Relay(t, http.StatusOK, `{"id":"ok"}`)
	relay.toolResultMaxChars = 1024
	// A short tool_result: enabled but nothing truncated.
	payload := `{"model":"m1","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"u1","content":"short"}]}]}`
	wp7Post(t, relay, "/v1/messages", payload)

	relay.mu.Lock()
	rep := relay.resultBudgetReport
	metrics := append([]RequestMetric(nil), relay.metrics...)
	relay.mu.Unlock()
	if rep.ToolResults != 1 || rep.Truncated != 0 {
		t.Fatalf("expected 1 inspected / 0 truncated, got %+v", rep)
	}
	if len(metrics) != 1 || metrics[0].Budget == nil {
		t.Fatalf("per-request budget report missing: %+v", metrics)
	}
	if metrics[0].Budget.Truncated != 0 || !metrics[0].Budget.Enabled {
		t.Fatalf("per-request budget must be enabled with zero truncation: %+v", metrics[0].Budget)
	}

	tel := buildAgentTelemetry(1, 0, agentStream{tel: newToolTelemetryAccumulator()}, metrics, TokenUsage{}, rep, 1024)
	if tel.ToolResultBudget == nil {
		t.Fatal("enabled budget must surface a report even at zero truncation")
	}
	if !tel.ToolResultBudget.Enabled || tel.ToolResultBudget.MaxChars != 1024 || tel.ToolResultBudget.Truncated != 0 {
		t.Fatalf("telemetry budget report wrong: %+v", tel.ToolResultBudget)
	}
}

func TestWP7RequestMetricCapKeepsTotalSeparate(t *testing.T) {
	var metrics []RequestMetric
	for i := range maxTelemetryRequests + 30 {
		metrics = recordRequestMetric(metrics, RequestMetric{WallMs: int64(i)})
	}
	if len(metrics) != maxTelemetryRequests {
		t.Fatalf("metrics len=%d want cap %d", len(metrics), maxTelemetryRequests)
	}
}

func TestWP7TraceCarriesWorkerRunID(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/llm-trace.jsonl"
	t.Setenv(TraceFileEnv, path)

	if err := recordLLMTrace(traceRecord{
		tag:         "sidecar-research-repo",
		workerRunID: "wr_0123456789abcdef0123456789abcdef",
		kind:        "worktree_agent",
		pool:        "p",
		model:       "m",
		resp:        CompletionResponse{},
	}); err != nil {
		t.Fatalf("record trace: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &rec); err != nil {
		t.Fatalf("trace line not json: %v", err)
	}
	if rec["worker_run_id"] != "wr_0123456789abcdef0123456789abcdef" {
		t.Fatalf("trace worker_run_id=%v", rec["worker_run_id"])
	}

	// An invalid id must be dropped rather than written verbatim.
	path2 := dir + "/llm-trace2.jsonl"
	t.Setenv(TraceFileEnv, path2)
	if err := recordLLMTrace(traceRecord{workerRunID: "../evil/with space", resp: CompletionResponse{}}); err != nil {
		t.Fatal(err)
	}
	raw2, _ := os.ReadFile(path2)
	var rec2 map[string]any
	_ = json.Unmarshal(bytes.TrimSpace(raw2), &rec2)
	if rec2["worker_run_id"] != "" {
		t.Fatalf("invalid worker_run_id must be sanitized to empty, got %v", rec2["worker_run_id"])
	}
}
