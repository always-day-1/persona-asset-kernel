package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
		if !errors.Is(errors.Join(failure, errors.New("provider failure")), failure) {
			t.Fatalf("joined error must preserve stable sentinel %v via errors.Is", failure)
		}
	}
	untrusted := errors.New("untrusted")
	for _, failure := range []error{ErrTraceRequired, ErrWitnessRequired, ErrTraceWrite} {
		if errors.Is(untrusted, failure) {
			t.Fatal("untrusted error must not match audit sentinels")
		}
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
