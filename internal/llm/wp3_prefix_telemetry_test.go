package llm

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func wp3UsageRelay(t *testing.T, responses []string) *modelRelay {
	t.Helper()
	var mu sync.Mutex
	call := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		idx := call
		call++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if idx >= len(responses) {
			idx = len(responses) - 1
		}
		_, _ = w.Write([]byte(responses[idx]))
	}))
	t.Cleanup(upstream.Close)
	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	return &modelRelay{
		upstream:       upURL,
		models:         []string{"m1"},
		client:         upstream.Client(),
		maxTurns:       0,
		startedAt:      time.Now(),
		sessionTimeout: 480 * time.Second,
	}
}

func wp3UsageBody() string {
	return `{"model":"m1","system":"s","tools":[{"name":"Read"}],"messages":[{"role":"user","content":"hi"}]}`
}

func TestWP3CacheMissAttributionAndUnknownUsage(t *testing.T) {
	responses := []string{
		`{"id":"ok","usage":{"input_tokens":100,"output_tokens":2,"cache_read_input_tokens":0}}`,
		`{"id":"ok","usage":{"input_tokens":20,"output_tokens":3,"cache_read_input_tokens":100}}`,
		`{"id":"ok","usage":{"input_tokens":30,"output_tokens":4,"cache_read_input_tokens":0}}`,
		`{"id":"ok"}`,
		`{"id":"ok","usage":{"input_tokens":5,"output_tokens":6,"cache_read_input_tokens":30}}`,
	}
	relay := wp3UsageRelay(t, responses)
	for range responses {
		wp7Post(t, relay, "/v1/messages", wp3UsageBody())
	}
	relay.mu.Lock()
	metrics := append([]RequestMetric(nil), relay.metrics...)
	relay.mu.Unlock()
	if len(metrics) != len(responses) {
		t.Fatalf("metrics=%d want %d", len(metrics), len(responses))
	}
	if metrics[0].CacheMissStatus != "no_previous" || metrics[0].PromptTokens != 100 {
		t.Fatalf("first request attribution wrong: %+v", metrics[0])
	}
	if metrics[1].CacheMissExtra == nil || *metrics[1].CacheMissExtra != 0 || metrics[1].PromptTokens != 120 {
		t.Fatalf("cache-hit request miss extra wrong: %+v", metrics[1])
	}
	if metrics[2].CacheMissExtra == nil || *metrics[2].CacheMissExtra != 120 {
		t.Fatalf("expected cache_miss_extra=120: %+v", metrics[2])
	}
	if metrics[3].UsageStatus != "unknown" || metrics[3].CacheMissExtra != nil || metrics[3].CacheMissStatus != "unknown" {
		t.Fatalf("missing usage must stay unknown, not zero: %+v", metrics[3])
	}
	if metrics[4].CacheMissStatus != "previous_unknown" || metrics[4].CacheMissExtra != nil {
		t.Fatalf("broken usage chain must not fabricate a miss: %+v", metrics[4])
	}
	for i, m := range metrics {
		if m.Prefix == nil || !m.Prefix.Raw.Valid || !m.Prefix.Forwarded.Valid {
			t.Fatalf("request %d missing valid prefix fingerprints: %+v", i, m.Prefix)
		}
	}

	tel := buildAgentTelemetry(len(metrics), 0, agentStream{tel: newToolTelemetryAccumulator()}, metrics, TokenUsage{}, ToolResultBudgetReport{}, 0)
	if tel.CacheMissExtraTokens != 120 || tel.CacheMissRequests != 1 {
		t.Fatalf("session miss totals wrong: extra=%d requests=%d", tel.CacheMissExtraTokens, tel.CacheMissRequests)
	}
	if tel.CacheMissKnownRequests != 4 || tel.CacheMissUnknownRequests != 1 {
		t.Fatalf("usage known/unknown counts wrong: %+v", tel)
	}
	raw, err := json.Marshal(tel)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"hi"`) || strings.Contains(string(raw), `"system"`) {
		t.Fatalf("telemetry must not retain message/system content: %s", raw)
	}
}

func wp3HistoryBody(turns int) string {
	msgs := make([]any, 0, turns*2)
	for i := 0; i < turns; i++ {
		id := fmt.Sprintf("n%d", i)
		msgs = append(msgs,
			map[string]any{"role": "assistant", "content": []any{
				map[string]any{"type": "tool_use", "id": id, "name": "Read"},
			}},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": id, "content": fmt.Sprintf("result %d", i)},
			}},
		)
	}
	raw, _ := json.Marshal(map[string]any{"model": "m1", "messages": msgs})
	return string(raw)
}

func TestWP3NoticeReplayKeepsOldPrefixStable(t *testing.T) {
	relay := wp3UsageRelay(t, []string{`{"id":"ok","usage":{"input_tokens":10,"output_tokens":1,"cache_read_input_tokens":0}}`})
	relay.maxTurns = 4
	for turn := 1; turn <= 3; turn++ {
		wp7Post(t, relay, "/v1/messages", wp3HistoryBody(turn))
	}
	relay.mu.Lock()
	metrics := append([]RequestMetric(nil), relay.metrics...)
	notices := len(relay.noticesByMessage)
	relay.mu.Unlock()
	if notices == 0 {
		t.Fatal("test did not trigger a budget notice")
	}
	if len(metrics) != 3 {
		t.Fatalf("metrics=%d", len(metrics))
	}
	for i := 1; i < len(metrics); i++ {
		p := metrics[i].Prefix
		if p == nil {
			t.Fatalf("request %d missing prefix", i)
		}
		if p.Raw.CacheBreak {
			t.Fatalf("CLI history should be append-only at request %d: %+v", i, p.Raw)
		}
		if p.Forwarded.CacheBreak {
			t.Fatalf("notice injection/replay broke forwarded prefix at request %d: %+v", i, p.Forwarded)
		}
		if p.KernelBreak {
			t.Fatalf("kernel unexpectedly broke prefix at request %d", i)
		}
	}
}

func TestWP3ConcurrentRelayRequestsRaceSafe(t *testing.T) {
	relay := wp3UsageRelay(t, []string{`{"id":"ok","usage":{"input_tokens":10,"output_tokens":1,"cache_read_input_tokens":0}}`})
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(wp3UsageBody()))
			rec := httptest.NewRecorder()
			relay.ServeHTTP(rec, req)
		}()
	}
	wg.Wait()
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if len(relay.metrics) != 12 {
		t.Fatalf("metrics=%d want 12", len(relay.metrics))
	}
}
