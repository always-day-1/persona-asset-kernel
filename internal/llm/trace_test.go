package llm

import (
	"bufio"
	"bytes"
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
		`data: {"type":"message_start","message":{"id":"msg_01Audit","usage":{"input_tokens":9,"output_tokens":1,"cache_read_input_tokens":6,"cache_creation_input_tokens":3}}}`,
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
	if resp.Usage.CacheCreationTokens != 3 || resp.Usage.CacheReadTokens != 6 || resp.Usage.TotalTokens != 22 {
		t.Fatalf("unexpected usage: %+v", resp.Usage)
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
	if recs[1]["request_id"] != "gw-req-2" || recs[1]["upstream_id"] != "msg_01Audit" || recs[1]["response_sha256"] != hexSHA([]byte(sse)) ||
		recs[1]["mode"] != "http" || recs[1]["total_tokens"] != float64(22) || recs[1]["input_tokens"] != float64(9) ||
		recs[1]["output_tokens"] != float64(4) || recs[1]["cache_read_tokens"] != float64(6) || recs[1]["cache_creation_tokens"] != float64(3) {
		t.Fatalf("success attempt audit wrong: %v", recs[1])
	}
	for i, rec := range recs {
		if rec["slice_audit"] != SliceAuditNotApplicable || rec["slice_manifest_sha256"] != "" || rec["slice_count"].(float64) != 0 || rec["any_truncated"].(bool) != false || rec["artifact_sha256"] != "" {
			t.Fatalf("attempt %d missing explicit default slice/artifact audit fields: %v", i+1, rec)
		}
	}
}

func TestTraceAuditContextPropagationAndArtifactBinding(t *testing.T) {
	var attempts int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		n := attempts
		mu.Unlock()
		w.Header().Set("x-request-id", "gw-audit-req")
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("transient"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl_audit_1",
			"choices": []map[string]any{
				{"finish_reason": "stop", "message": map[string]any{"content": `{"ok":true}`}},
			},
			"usage": map[string]any{"prompt_tokens": 11, "completion_tokens": 3, "total_tokens": 14},
		})
	}))
	defer srv.Close()

	tracePath := filepath.Join(t.TempDir(), "llm_trace.jsonl")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)

	router := NewRouter(config.InnerLLMConfig{
		DefaultPool: "p",
		Pools: map[string]config.LLMPoolConfig{
			"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m-audit", MaxTokens: 64, TimeoutSeconds: 10},
		},
	})

	s1 := SliceAuditEntry{Path: "pkg/b.go", Mode: "symbol", StartLine: 10, EndLine: 30, Truncated: false, SliceSHA256: hexSHA([]byte("func B(){}\n"))}
	s2 := SliceAuditEntry{Path: "pkg/a.go", Mode: "window", StartLine: 1, EndLine: 500, Truncated: true, SliceSHA256: hexSHA([]byte("package a\n"))}
	// Manifest digest must be order-independent.
	if ComputeSliceManifestSHA256([]SliceAuditEntry{s1, s2}) != ComputeSliceManifestSHA256([]SliceAuditEntry{s2, s1}) {
		t.Fatalf("slice manifest sha256 must be order-independent")
	}

	audit := BuildSliceAudit([]SliceAuditEntry{s1, s2}, false)
	ctx := WithTraceAudit(context.Background(), audit)
	resp, err := router.Complete(ctx, CompletionRequest{SystemPrompt: "s", UserPrompt: "u", TraceTag: "review-1/synth"})
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	if resp.Audit.SliceAudit != SliceAuditAttached || resp.Audit.SliceCount != 2 || !resp.Audit.AnyTruncated || resp.Audit.SliceManifestSHA256 != audit.SliceManifestSHA256 {
		t.Fatalf("unexpected CallAudit: %+v", resp.Audit)
	}

	// Unrelated call without slices must explicitly record not_applicable.
	if _, err := router.Complete(context.Background(), CompletionRequest{SystemPrompt: "s", UserPrompt: "u", TraceTag: "plan-1/hop1"}); err != nil {
		t.Fatalf("second Complete failed: %v", err)
	}

	// Reject malformed artifact digest.
	if err := BindTraceArtifact("review-1/synth", "not-a-sha256"); err == nil {
		t.Fatalf("expected invalid artifact_sha256 error")
	}
	wantArtifact := hexSHA([]byte("final review output"))
	if err := BindTraceArtifact("review-1/synth", wantArtifact); err != nil {
		t.Fatalf("BindTraceArtifact failed: %v", err)
	}

	recs := readTraceLines(t, tracePath)
	if len(recs) != 3 {
		t.Fatalf("expected 3 trace lines (1 failed retry + 2 ok), got %d", len(recs))
	}
	// Failed attempt preserves slice audit, keeps empty artifact_sha256.
	if recs[0]["error"] == nil || recs[0]["slice_audit"] != SliceAuditAttached || recs[0]["artifact_sha256"] != "" {
		t.Fatalf("failed attempt trace wrong: %v", recs[0])
	}
	// Successful retry attempt has both slice audit and bound artifact_sha256.
	if recs[1]["trace_tag"] != "review-1/synth" ||
		recs[1]["slice_audit"] != SliceAuditAttached ||
		recs[1]["slice_manifest_sha256"] != audit.SliceManifestSHA256 ||
		recs[1]["slice_count"].(float64) != 2 ||
		recs[1]["any_truncated"].(bool) != true ||
		recs[1]["artifact_sha256"] != wantArtifact {
		t.Fatalf("successful attached trace wrong: %v", recs[1])
	}
	// Unrelated call stays not_applicable and unbound.
	if recs[2]["trace_tag"] != "plan-1/hop1" ||
		recs[2]["slice_audit"] != SliceAuditNotApplicable ||
		recs[2]["slice_manifest_sha256"] != "" ||
		recs[2]["slice_count"].(float64) != 0 ||
		recs[2]["any_truncated"].(bool) != false ||
		recs[2]["artifact_sha256"] != "" {
		t.Fatalf("unrelated not_applicable trace wrong: %v", recs[2])
	}
}

func TestNormalizeAndResolveTraceAuditEdgeCases(t *testing.T) {
	// Attached without valid manifest or count must fail closed to not_applicable.
	got := NormalizeTraceAudit(TraceAudit{
		SliceAudit:          SliceAuditAttached,
		SliceManifestSHA256: "bad-hash",
		SliceCount:          3,
		AnyTruncated:        true,
		ArtifactSHA256:      "free text leak",
	})
	if got.SliceAudit != SliceAuditNotApplicable || got.SliceManifestSHA256 != "" || got.SliceCount != 0 || got.AnyTruncated || got.ArtifactSHA256 != "" {
		t.Fatalf("expected fail-closed normalization, got %+v", got)
	}

	// Request slice audit overrides context slice audit while inheriting context artifact_sha256.
	art := hexSHA([]byte("artifact"))
	ctx := WithTraceAudit(context.Background(), TraceAudit{
		SliceAudit:          SliceAuditAttached,
		SliceManifestSHA256: hexSHA([]byte("ctx-manifest")),
		SliceCount:          5,
		AnyTruncated:        true,
		ArtifactSHA256:      art,
	})
	reqOverride := NotApplicableSliceAudit()
	resolved := ResolveTraceAudit(ctx, CompletionRequest{TraceAudit: &reqOverride})
	if resolved.SliceAudit != SliceAuditNotApplicable || resolved.SliceCount != 0 || resolved.AnyTruncated || resolved.ArtifactSHA256 != art {
		t.Fatalf("unexpected resolved audit: %+v", resolved)
	}
}

func TestBindTraceArtifactsConcurrentRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-request-id", "gw-conc")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "up-conc",
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "ok"}}},
		})
	}))
	defer srv.Close()

	tracePath := filepath.Join(t.TempDir(), "llm_trace.jsonl")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	router := NewRouter(config.InnerLLMConfig{
		DefaultPool: "p",
		Pools: map[string]config.LLMPoolConfig{
			"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 32, TimeoutSeconds: 10},
		},
	})

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tag := "conc-task/" + string(rune('a'+idx))
			if _, err := router.Complete(context.Background(), CompletionRequest{SystemPrompt: "s", UserPrompt: "u", TraceTag: tag}); err != nil {
				t.Errorf("Complete %s: %v", tag, err)
				return
			}
			if err := BindTraceArtifact(tag, hexSHA([]byte(tag))); err != nil {
				t.Errorf("BindTraceArtifact %s: %v", tag, err)
			}
		}(i)
	}
	wg.Wait()

	recs := readTraceLines(t, tracePath)
	if len(recs) != workers {
		t.Fatalf("expected %d trace lines, got %d", workers, len(recs))
	}
	for _, rec := range recs {
		tag := rec["trace_tag"].(string)
		if rec["artifact_sha256"] != hexSHA([]byte(tag)) {
			t.Fatalf("artifact_sha256 mismatch for %s: %v", tag, rec)
		}
	}
}

func readTraceLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := ResolveTraceRecords(raw)
	if err != nil {
		t.Fatalf("invalid trace: %v", err)
	}
	return recs
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestBindTraceAppendOnly(t *testing.T) {
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	t.Setenv(WitnessDirEnv, "")
	var lines []string
	for _, rec := range []map[string]any{
		{"trace_tag": "a/turn-1", "attempt": 1, "attempt_status": AttemptStatusError, "error": "x", "artifact_sha256": ""},
		{"trace_tag": "a/turn-1", "attempt": 2, "attempt_status": AttemptStatusOK, "artifact_sha256": ""},
		{"trace_tag": "b/turn-1", "attempt": 1, "attempt_status": AttemptStatusOK, "artifact_sha256": ""},
	} {
		lines = append(lines, string(mustJSON(rec)))
	}
	original := []byte(strings.Join(lines, "\n") + "\n")
	if err := os.WriteFile(tracePath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	if err := BindTraceArtifacts([]string{"a/turn-1"}, digest); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(after, original) {
		t.Fatal("binding rewrote existing trace lines")
	}
	appended := bytes.Split(bytes.TrimSuffix(after[len(original):], []byte("\n")), []byte("\n"))
	var binding map[string]any
	if len(appended) != 1 || json.Unmarshal(appended[0], &binding) != nil || binding["kind"] != TraceBindingKind ||
		binding["artifact_sha256"] != digest || binding["attempt_status"] != nil || binding["trace_tag"] != nil {
		t.Fatalf("expected one artifact_binding line, got %q", after[len(original):])
	}
	recs := readTraceLines(t, tracePath)
	if len(recs) != 3 || recs[0]["artifact_sha256"] != "" || recs[1]["artifact_sha256"] != digest || recs[2]["artifact_sha256"] != "" {
		t.Fatalf("binding resolved to wrong lines: %v", recs)
	}
	// Re-binding the same digest is a no-op; another digest never rebinds.
	if err := BindTraceArtifacts([]string{"a/turn-1"}, digest); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(tracePath); !bytes.Equal(again, after) {
		t.Fatal("idempotent binding appended a line")
	}
	if err := BindTraceArtifacts([]string{"a/turn-1"}, strings.Repeat("cd", 32)); err == nil {
		t.Fatal("bound history was rebound to another digest")
	}
	// A binding line that references a later or missing line is corrupt.
	forged := append(append([]byte{}, after...), []byte(`{"kind":"artifact_binding","artifact_sha256":"`+digest+`","trace_tags":["b/turn-1"],"lines":[9]}`+"\n")...)
	if _, err := ParseTrace(forged); err == nil {
		t.Fatal("dangling binding accepted")
	}
}
