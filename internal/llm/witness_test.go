package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// Every HTTP attempt (including a retried 502) gets its own witness written
// before the request, and the trace line carries its digest and status.
func TestWitnessPerRetryAttempt(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "up-1",
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": "ok"}}},
		})
	}))
	defer srv.Close()
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	witnessDir := filepath.Join(t.TempDir(), "w")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	t.Setenv(WitnessDirEnv, witnessDir)
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "p", Pools: map[string]config.LLMPoolConfig{
		"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 32, TimeoutSeconds: 10},
	}})
	src := []byte("package a\n\nfunc A() {}\n")
	sum := SHA256Hex(src)
	wit := &InputWitness{Blobs: map[string][]byte{sum: append([]byte(nil), src...)}}
	wit.Entries = []InputWitnessEntry{{
		Path: "a.go", Mode: "full", WorktreeFileSHA256: sum, SourceBytes: len(src), SourceLines: 3,
		RawSliceSHA256: sum, RawBytes: len(src), EffectiveStartLine: 1, EffectiveEndLine: 3,
		EffectiveBytes: len(src), EffectiveRanges: [][2]int{{1, 3}}, EffectiveSliceSHA256: sum,
	}}
	audit := BuildSliceAudit([]SliceAuditEntry{{Path: "a.go", Mode: "full", StartLine: 1, EndLine: 3, SliceSHA256: sum}}, false)
	audit.Witness = wit
	resp, err := router.Complete(context.WithValue(context.Background(), traceAuditKey{}, NormalizeTraceAudit(audit)), CompletionRequest{SystemPrompt: "s", UserPrompt: string(src), TraceTag: "pkt/turn-1"})
	if err != nil || resp.Attempts != 2 || resp.FailedAttempts != 1 {
		t.Fatalf("expected 2 attempts with 1 failure, got %+v err=%v", resp, err)
	}
	recs := readTraceLines(t, tracePath)
	files, _ := filepath.Glob(filepath.Join(witnessDir, "attempts", "*", "*.json"))
	if len(recs) != 2 || len(files) != 2 {
		t.Fatalf("expected 2 trace lines and 2 witnesses, got %d/%d", len(recs), len(files))
	}
	digests := map[string]bool{}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		digests[SHA256Hex(raw)] = true
		info, _ := os.Stat(f)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("witness file must be 0600, got %v", info.Mode().Perm())
		}
	}
	for i, rec := range recs {
		if !digests[rec["witness_sha256"].(string)] {
			t.Fatalf("trace %d witness_sha256 unresolved", i)
		}
		if rec["attempt_status"] != []string{AttemptStatusError, AttemptStatusOK}[i] {
			t.Fatalf("trace %d attempt_status wrong: %v", i, rec)
		}
		if rec["effective_slice_manifest_sha256"] != ComputeEffectiveSliceManifestSHA256(wit.Entries) ||
			rec["raw_slice_manifest_sha256"] != ComputeRawSliceManifestSHA256(wit.Entries) ||
			rec["slice_manifest_sha256"] != audit.SliceManifestSHA256 || rec["truncation_reason"] != "" {
			t.Fatalf("trace %d manifest fields wrong: %v", i, rec)
		}
		if strings.Contains(string(mustJSON(rec)), "func A") {
			t.Fatal("trace must stay plaintext-free")
		}
	}
	if b, err := os.ReadFile(filepath.Join(witnessDir, "blobs", sum)); err != nil || string(b) != string(src) {
		t.Fatalf("input blob missing: %v", err)
	}
	if info, _ := os.Stat(witnessDir); info.Mode().Perm() != 0o700 {
		t.Fatalf("witness dir must be 0700, got %v", info.Mode().Perm())
	}
}

// When the witness cannot be written the call fails closed: no request
// leaves the process and the attempt is traced as an error.
func TestWitnessWriteFailureFailsClosed(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
	t.Setenv("ASSET_KERNEL_LLM_TRACE_FILE", tracePath)
	t.Setenv(WitnessDirEnv, blocker)
	router := NewRouter(config.InnerLLMConfig{DefaultPool: "p", Pools: map[string]config.LLMPoolConfig{
		"p": {Kind: "openai_compatible", Endpoint: srv.URL, Model: "m", MaxTokens: 32, TimeoutSeconds: 10},
	}})
	_, err := router.Complete(context.Background(), CompletionRequest{SystemPrompt: "s", UserPrompt: "u", TraceTag: "pkt/turn-1"})
	if err == nil || !strings.Contains(err.Error(), "AUDIT_WITNESS_WRITE_FAILED") {
		t.Fatalf("expected witness failure, got %v", err)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("no request may be sent without a witness")
	}
	recs := readTraceLines(t, tracePath)
	if len(recs) != 1 || recs[0]["attempt_status"] != AttemptStatusError || recs[0]["witness_sha256"] != "" {
		t.Fatalf("failed witness attempt must be traced as error: %v", recs)
	}
}
