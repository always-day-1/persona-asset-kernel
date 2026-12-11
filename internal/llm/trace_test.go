package llm

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func hexSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestTraceRecordsAuditFieldsPerAttempt checks that every attempt (including a
// transient 502) is traced with RFC3339 ts, x-request-id, upstream id and
// SHA-256 digests that match the exact bytes on the wire.
func TestTraceRecordsAuditFieldsPerAttempt(t *testing.T) {
	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_01Audit","usage":{"input_tokens":9,"output_tokens":1}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"{\"ok\":true}"}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":4}}`,
		``,
	}, "\n") + "\n"
	var mu sync.Mutex
	var reqBodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			// Ignore transport-level probes; only real attempts are counted.
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		reqBodies = append(reqBodies, body)
		n := len(reqBodies)
		mu.Unlock()
		if n == 1 {
			w.Header().Set("x-request-id", "gw-req-1")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("x-request-id", "gw-req-2")
		_, _ = w.Write([]byte(sse))
	}))
	defer srv.Close()

	tracePath := filepath.Join(t.TempDir(), "llm_trace.jsonl")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	router := NewRouter(config.InnerLLMConfig{
		DefaultPool: "p",
		Pools: map[string]config.LLMPoolConfig{
			"p": {Kind: "anthropic_messages", Endpoint: srv.URL, Model: "m-1", MaxTokens: 64, TimeoutSeconds: 10},
		},
	})
	resp, err := router.Complete(context.Background(), CompletionRequest{SystemPrompt: "s", UserPrompt: "u", TraceTag: "task-1/turn-1"})
	if err != nil || resp.Content != `{"ok":true}` {
		t.Fatalf("Complete: %+v err=%v", resp, err)
	}
	if resp.Audit.RequestID != "gw-req-2" || resp.Audit.UpstreamID != "msg_01Audit" || resp.Audit.ResponseSHA256 != hexSHA([]byte(sse)) {
		t.Fatalf("unexpected audit: %+v", resp.Audit)
	}

	f, err := os.Open(tracePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var recs []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(recs) != 2 || len(reqBodies) != 2 {
		t.Fatalf("expected one trace line per attempt, got %d", len(recs))
	}
	for i, rec := range recs {
		if _, err := time.Parse(time.RFC3339, rec["ts"].(string)); err != nil {
			t.Fatalf("ts is not RFC3339: %v", rec["ts"])
		}
		if rec["trace_tag"] != "task-1/turn-1" || rec["attempt"].(float64) != float64(i+1) {
			t.Fatalf("trace binding missing: %v", rec)
		}
		if rec["request_sha256"] != hexSHA(reqBodies[i]) {
			t.Fatalf("request_sha256 mismatch on attempt %d", i+1)
		}
		if strings.Contains(string(mustJSON(rec)), `"u"`) && strings.Contains(string(mustJSON(rec)), "user_prompt") {
			t.Fatalf("prompts must never be traced")
		}
	}
	if recs[0]["http_status"].(float64) != 502 || recs[0]["request_id"] != "gw-req-1" || recs[0]["response_sha256"] != hexSHA([]byte("bad gateway")) || recs[0]["error"] == nil {
		t.Fatalf("failed attempt audit wrong: %v", recs[0])
	}
	if recs[1]["request_id"] != "gw-req-2" || recs[1]["upstream_id"] != "msg_01Audit" || recs[1]["response_sha256"] != hexSHA([]byte(sse)) || recs[1]["total_tokens"].(float64) != 13 {
		t.Fatalf("success attempt audit wrong: %v", recs[1])
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
