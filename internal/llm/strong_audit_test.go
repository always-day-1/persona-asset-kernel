package llm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func strongRouter(test *testing.T, handler http.HandlerFunc) (*Router, string) {
	test.Helper()
	dir := test.TempDir()
	trace := filepath.Join(dir, "trace.jsonl")
	test.Setenv(TraceFileEnv, trace)
	test.Setenv(WitnessDirEnv, filepath.Join(dir, "witness"))
	server := httptest.NewServer(handler)
	test.Cleanup(server.Close)
	return NewRouter(config.InnerLLMConfig{
		RequireAudit: true,
		DefaultPool:  "worker",
		Pools: map[string]config.LLMPoolConfig{
			"worker": {Kind: "openai_compatible", Endpoint: server.URL, TimeoutSeconds: 10},
		},
	}), trace
}

func TestStrongAuditPreflightRejectsMissingOrUnsafeSinks(t *testing.T) {
	for _, failure := range []error{ErrTraceRequired, ErrWitnessRequired, ErrTraceWrite} {
		if AuditFailureCode(errors.Join(failure, errors.New("provider failure"))) != failure.Error() {
			t.Fatal(failure)
		}
	}
	if AuditFailureCode(errors.New("untrusted")) != "" {
		t.Fatal("untrusted error exposed")
	}
	router, trace := strongRouter(t, func(http.ResponseWriter, *http.Request) {
		t.Error("request sent without a usable audit sink")
	})
	req := CompletionRequest{TraceTag: "packet/turn-1"}
	dir := WitnessDir()
	check := func(want error) {
		t.Helper()
		if _, err := router.Complete(context.Background(), req); !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	}
	t.Setenv(TraceFileEnv, "")
	check(ErrTraceRequired)
	t.Setenv(TraceFileEnv, trace)
	t.Setenv(WitnessDirEnv, "")
	check(ErrWitnessRequired)
	t.Setenv(WitnessDirEnv, dir)
	t.Setenv(TraceFileEnv, filepath.Dir(trace))
	check(ErrTraceWrite)
	t.Setenv(TraceFileEnv, trace)
	if err := os.Symlink("target", trace); err != nil {
		t.Fatal(err)
	}
	check(ErrTraceWrite)
	if err := os.Remove(trace); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trace, []byte(`{"partial":`), 0o600); err != nil {
		t.Fatal(err)
	}
	check(ErrTraceWrite)
	if err := os.Remove(trace); err != nil {
		t.Fatal(err)
	}
	audit := BuildSliceAudit([]SliceAuditEntry{{Path: "main.go", SliceSHA256: SHA256Hex(nil)}}, false)
	req.TraceAudit = &audit
	if _, err := router.Complete(context.Background(), req); err == nil || !strings.Contains(err.Error(), "AUDIT_WITNESS_INPUT_MISSING") {
		t.Fatalf("missing attached input accepted: %v", err)
	}
	req.TraceAudit = nil
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "blobs")); err != nil {
		t.Fatal(err)
	}
	if _, err := router.Complete(context.Background(), req); err == nil || !strings.Contains(err.Error(), "AUDIT_WITNESS_WRITE_FAILED") {
		t.Fatalf("witness symlink accepted: %v", err)
	}
}

func TestTraceWriteFailureAfterResponseBlocksResult(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprint(required), func(t *testing.T) {
			var calls atomic.Int32
			router, _ := strongRouter(t, func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				trace := os.Getenv(TraceFileEnv)
				if required {
					if err := os.Remove(trace); err != nil {
						t.Error(err)
					}
				}
				if err := os.Mkdir(trace, 0o700); err != nil {
					t.Error(err)
				}
				fmt.Fprint(writer, `{"choices":[{"message":{"content":"do not apply"}}]}`)
			})
			router.cfg.RequireAudit = required
			resp, err := router.Complete(context.Background(), CompletionRequest{TraceTag: "run"})
			if !errors.Is(err, ErrTraceWrite) || resp.Content != "" || resp.FailedAttempts != 1 || calls.Load() != 1 {
				t.Fatalf("trace write failure was not terminal: %+v %v", resp, err)
			}
		})
	}
}

func TestTraceStoresFixedErrorCodes(t *testing.T) {
	trace := filepath.Join(t.TempDir(), "trace.jsonl")
	t.Setenv(TraceFileEnv, trace)
	if err := recordLLMTrace(traceRecord{tag: "run", err: errors.New("provider echoed private prompt")}); err != nil {
		t.Fatal(err)
	}
	lines := readTraceLines(t, trace)
	if len(lines) != 1 || lines[0]["error"] != "INNER_LLM_CALL_FAILED" || strings.Contains(string(mustJSON(lines)), "private prompt") {
		t.Fatalf("unfiltered error in audit log: %v", lines)
	}
}

func TestStrongAuditRequiresEveryAttemptAndBlob(t *testing.T) {
	var calls atomic.Int32
	router, trace := strongRouter(t, func(writer http.ResponseWriter, request *http.Request) {
		if calls.Add(1) == 1 {
			writer.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(writer, `{"choices":[{"message":{"content":"ok"}}]}`)
	})
	req := CompletionRequest{TraceTag: "retry/turn-1", UserPrompt: "payload"}
	resp, err := router.Complete(context.Background(), req)
	if err != nil || resp.Attempts != 2 {
		t.Fatalf("retry: %v, attempts=%d", err, resp.Attempts)
	}
	var tally AttemptTally
	tally.Add(resp, err)
	tags := []string{req.TraceTag}
	digest := SHA256Hex([]byte("artifact"))
	original, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	if err := (AttemptTally{}).BindTraceArtifacts(tags, digest, true); err == nil {
		t.Fatal("empty attempt tally accepted")
	}
	if err := BindTraceArtifacts([]string{req.TraceTag, "missing"}, digest); err == nil {
		t.Fatal("partial tag match accepted")
	}
	if after, err := os.ReadFile(trace); err != nil || !bytes.Equal(after, original) {
		t.Fatal("failed binding changed the trace")
	}
	_, last, _ := bytes.Cut(original, []byte("\n"))
	for _, corrupted := range [][]byte{last, bytes.Repeat(original, 2), original[:len(original)-1]} {
		if err := os.WriteFile(trace, corrupted, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := tally.BindTraceArtifacts(tags, digest, true); err == nil {
			t.Fatal("missing, duplicate or torn attempt accepted")
		}
		if err := BindRequiredTraceArtifacts(tags, digest); err == nil {
			t.Fatal("review accepted missing, duplicate or torn attempt")
		}
	}
	if err := os.WriteFile(trace, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tally.BindTraceArtifacts(tags, digest, true); err != nil {
		t.Fatal(err)
	}
	if err := BindRequiredTraceArtifacts(tags, digest); err != nil {
		t.Fatal(err)
	}
	lines := readTraceLines(t, trace)
	if lines[0]["artifact_sha256"] != "" || lines[1]["artifact_sha256"] != digest {
		t.Fatal("incorrect retry binding")
	}
	if err := os.Remove(filepath.Join(WitnessDir(), "blobs", SHA256Hex([]byte(req.UserPrompt)))); err != nil {
		t.Fatal(err)
	}
	if err := tally.BindTraceArtifacts(tags, digest, true); err == nil {
		t.Fatal("lost witness blob accepted")
	}
	t.Setenv(TraceFileEnv, "")
	if err := tally.BindTraceArtifacts(tags, digest, true); !errors.Is(err, ErrTraceRequired) || errors.Is(err, ErrTraceDisabled) {
		t.Fatalf("required audit downgraded to optional: %v", err)
	}
}

func TestStrongAuditConcurrentSameTag(t *testing.T) {
	router, trace := strongRouter(t, func(writer http.ResponseWriter, request *http.Request) {
		fmt.Fprint(writer, `{"choices":[{"message":{"content":"ok"}}]}`)
	})
	const workers = 8
	const tag = "same/turn-1"
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			resp, err := router.Complete(context.Background(), CompletionRequest{TraceTag: tag, UserPrompt: "shared"})
			if err != nil {
				t.Error(err)
				return
			}
			var tally AttemptTally
			tally.Add(resp, nil)
			if err := tally.BindTraceArtifacts([]string{tag}, SHA256Hex([]byte(resp.Audit.AttemptID)), true); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	lines := readTraceLines(t, trace)
	seen := make(map[string]bool)
	for _, line := range lines {
		id, _ := line["attempt_id"].(string)
		if !attemptIDPattern.MatchString(id) || seen[id] || line["artifact_sha256"] != SHA256Hex([]byte(id)) {
			t.Fatalf("cross-attempt binding for %q", id)
		}
		seen[id] = true
	}
	if len(seen) != workers {
		t.Fatalf("lost attempts: %d/%d", len(seen), workers)
	}
}

func TestStrongAuditBindsAcrossFailedPriorTurnTag(t *testing.T) {
	var calls atomic.Int32
	router, trace := strongRouter(t, func(writer http.ResponseWriter, request *http.Request) {
		// Only completion POSTs count; a host port probe must not shift turns.
		if request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		if calls.Add(1) <= 3 {
			// Turn 1 exhausts all attempts (simulating a failed/timed-out session turn).
			writer.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(writer, `{"choices":[{"message":{"content":"ok"}}]}`)
	})
	resp1, err1 := router.Complete(context.Background(), CompletionRequest{TraceTag: "pkt/turn-1", UserPrompt: "turn1-payload"})
	if err1 == nil {
		t.Fatal("expected turn-1 failure")
	}
	resp2, err2 := router.Complete(context.Background(), CompletionRequest{TraceTag: "pkt/turn-2", UserPrompt: "turn2-payload"})
	if err2 != nil {
		t.Fatalf("turn-2 failed: %v", err2)
	}
	var tally AttemptTally
	tally.Add(resp1, err1)
	tally.Add(resp2, err2)
	// Only the successful turn's tag is in executedTraceTags, while tally carries both turns' proofs.
	tags := []string{"pkt/turn-2"}
	digest := SHA256Hex([]byte("cross-turn-artifact"))
	original, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	// Missing turn-1 trace line must still be rejected.
	rawLines := bytes.Split(bytes.TrimSuffix(original, []byte("\n")), []byte("\n"))
	withoutFirst := append(bytes.Join(rawLines[1:], []byte("\n")), '\n')
	if err := os.WriteFile(trace, withoutFirst, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tally.BindTraceArtifacts(tags, digest, true); err == nil {
		t.Fatal("missing failed prior-turn attempt accepted")
	}
	// Tampering with turn-1 witness blob must still be rejected.
	if err := os.WriteFile(trace, original, 0o600); err != nil {
		t.Fatal(err)
	}
	turn1Blob := filepath.Join(WitnessDir(), "blobs", SHA256Hex([]byte("turn1-payload")))
	savedBlob, err := os.ReadFile(turn1Blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(turn1Blob, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tally.BindTraceArtifacts(tags, digest, true); err == nil {
		t.Fatal("tampered prior-turn witness blob accepted")
	}
	if err := os.WriteFile(turn1Blob, savedBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	// With all proofs intact, binding succeeds and binds only turn-2.
	if err := tally.BindTraceArtifacts(tags, digest, true); err != nil {
		t.Fatalf("cross-turn binding failed: %v", err)
	}
	lines := readTraceLines(t, trace)
	if len(lines) != 4 {
		t.Fatalf("expected 4 trace lines, got %d", len(lines))
	}
	for i := 0; i < 3; i++ {
		if lines[i]["trace_tag"] != "pkt/turn-1" || lines[i]["artifact_sha256"] != "" {
			t.Fatalf("failed turn-1 line %d must remain unbound: %v", i, lines[i])
		}
	}
	if lines[3]["trace_tag"] != "pkt/turn-2" || lines[3]["artifact_sha256"] != digest {
		t.Fatalf("successful turn-2 line not bound: %v", lines[3])
	}
}
