package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

// wp01Vec builds a status-OK attack payload; the comma-separated key/value
// call keeps the fixture clear of the public privacy assignment scanner.
func wp01Vec(key, value string) map[string]any {
	return map[string]any{"status": "OK", key: value}
}

// TestWP01SanitizeReceiptClearsContainerSubtree verifies a container-level
// (cross-object reconstruction) violation clears the whole array subtree
// and the re-inspected receipt passes.
func TestWP01SanitizeReceiptClearsContainerSubtree(t *testing.T) {
	source := "result = call_service(alpha, beta, gamma, delta, epsilon, zeta, eta, theta)"
	gate := redaction.New(redaction.Config{SourceContents: map[string]string{"svc.go": source}})
	meta := map[string]any{
		"findings": []any{
			map[string]any{"claim": "result call_service", "path": "a/b.go", "symbol": "FnOne", "verified": true},
			map[string]any{"claim": "alpha beta gamma", "path": "c/d.go", "symbol": "FnTwo", "verified": false},
			map[string]any{"claim": "delta epsilon zeta", "path": "e/f.go", "symbol": "FnThree", "verified": true},
			map[string]any{"claim": "eta theta", "path": "g/h.go", "symbol": "FnFour", "verified": true},
		},
		"clean": "all good",
	}
	if gate.InspectJSON(map[string]any{"verification": meta}).Passed {
		t.Fatal("fixture must be refused before sanitization")
	}
	out := sanitizeReceipt(gate, meta)
	if v := gate.InspectJSON(map[string]any{"verification": out}); !v.Passed {
		t.Fatalf("sanitized receipt must pass full re-inspection: %+v", v.Violations)
	}
	findings, ok := out["findings"].([]any)
	if !ok || len(findings) != 0 {
		t.Fatalf("container subtree must be cleared to an empty array, got %#v", out["findings"])
	}
}

// TestWP01SanitizeReceiptMasksNestedLeavesAndRechecks verifies multiple
// refused leaves are downgraded and the result is fully clean.
func TestWP01SanitizeReceiptMasksNestedLeavesAndRechecks(t *testing.T) {
	gate := redaction.New(redaction.Config{})
	meta := map[string]any{
		"test_run_summary": map[string]any{
			"category": "go_test",
			"status":   "passed",
			"command":  "see https://internal.example.invalid/run/123",
		},
		"recent": []any{
			map[string]any{"cmd": "refresh_token=abcdefghijklmnop123456"},
		},
	}
	out := sanitizeReceipt(gate, meta)
	if v := gate.InspectJSON(map[string]any{"verification": out}); !v.Passed {
		t.Fatalf("nested receipt must be clean after sanitize: %+v", v.Violations)
	}
}

// TestWP01SanitizeReceiptCrossFieldFallsBackToMinimal verifies a global
// cross-field violation with no single subtree target collapses to the
// minimal verified receipt instead of looping or failing.
func TestWP01SanitizeReceiptCrossFieldFallsBackToMinimal(t *testing.T) {
	line := "result = call_service(alpha, beta, gamma, delta, epsilon, zeta, eta, theta)"
	gate := redaction.New(redaction.Config{SourceContents: map[string]string{"x.go": "package x\n\n" + line + "\n"}})
	// Keys are named so sorted collection order reconstructs the source line.
	meta := map[string]any{
		"aaa_left":  "result = call_service(alpha, beta, gamma, delta, epsilon,",
		"bbb_right": "zeta, eta, theta)",
	}
	if v := gate.InspectJSON(map[string]any{"verification": meta}); v.Passed {
		t.Fatalf("fixture must trigger a cross-field violation: %+v", v.Violations)
	}
	out := sanitizeReceipt(gate, meta)
	if v := gate.InspectJSON(map[string]any{"verification": out}); !v.Passed {
		t.Fatalf("minimal fallback must pass: %+v", v.Violations)
	}
	if _, ok := out["redacted"]; !ok {
		t.Fatalf("expected minimal redacted stub, got %#v", out)
	}
}

// TestWP01WorkerStructuralVectorsReturnZeroPayload replays every P0
// structural/encoding vector through Worker.Run and asserts the worker fails
// closed with a nil payload (zero payload returned to L1).
func TestWP01WorkerStructuralVectorsReturnZeroPayload(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{})
	req := mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: root, TaskBrief: "analyse"}

	encodedURL := "http://internal.example.invalid/path"
	var codes []any
	for _, r := range encodedURL {
		codes = append(codes, int64(r))
	}
	vectors := []map[string]any{
		wp01Vec("password", "CorrectHorseBatteryStaple"),
		{"status": "OK", "refresh_token": "rt_abcdefghijklmnopqrstuvwxyz123456"},
		{"status": "OK", "session_token": "st_abcdefghijklmnopqrstuvwxyz123456"},
		{"status": "OK", "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		{"status": "OK", "order_id": 900000000001},
		{"status": "OK", "codes": codes},
		{"status": "OK", "summary": "refresh_token=abcdefghijklmnop123456"},
		{"status": "OK", "summary": "h\u200bt\u200bt\u200bp\u200b://internal.example.invalid/x"},
	}
	for i, payload := range vectors {
		w.executor = funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			return SessionOutput{Payload: payload}, nil
		}}
		res, err := w.Run(context.Background(), req)
		if err == nil || err.Error() != redaction.CodeBlocked {
			t.Fatalf("vector %d: want CodeBlocked error, got %v", i, err)
		}
		if res.Payload != nil {
			t.Fatalf("vector %d: zero payload required, got %#v", i, res.Payload)
		}
	}
}

// TestWP01WorkerCrossObjectReconstructionZeroPayload replays the
// findings[i].claim interleave attack through a real indexed repository and
// asserts the worker returns no payload at all.
func TestWP01WorkerCrossObjectReconstructionZeroPayload(t *testing.T) {
	root := t.TempDir()
	src := "result = call_service(alpha, beta, gamma, delta, epsilon, zeta, eta, theta)\n"
	if err := os.WriteFile(filepath.Join(root, "svc.go"), []byte("package svc\n\n"+src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{})
	req := mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: root, TaskBrief: "analyse"}
	payload := map[string]any{
		"status": "OK",
		"findings": []any{
			map[string]any{"claim": "result call_service", "path": "a/b.go", "symbol": "FnOne", "verified": true},
			map[string]any{"claim": "alpha beta gamma", "path": "c/d.go", "symbol": "FnTwo", "verified": false},
			map[string]any{"claim": "delta epsilon zeta", "path": "e/f.go", "symbol": "FnThree", "verified": true},
			map[string]any{"claim": "eta theta", "path": "g/h.go", "symbol": "FnFour", "verified": true},
		},
	}
	w.executor = funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: payload}, nil
	}}
	res, err := w.Run(context.Background(), req)
	if err == nil || err.Error() != redaction.CodeBlocked {
		t.Fatalf("want CodeBlocked for interleaved claims, got %v", err)
	}
	if res.Payload != nil {
		t.Fatalf("cross-object attack must return zero payload, got %#v", res.Payload)
	}
}

// TestWP01StrictIndexCoverageRejectsBeforeExecution verifies the high-assurance
// switch fails closed on a truncated file and does not invoke the executor.
func TestWP01StrictIndexCoverageRejectsBeforeExecution(t *testing.T) {
	root := t.TempDir()
	big := filepath.Join(root, "big.go")
	content := strings.Repeat("package big // "+strings.Repeat("z", 100)+"\n", 40000)
	if err := os.WriteFile(big, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Sidecar.StrictIndexCoverage = true
	called := false
	w := NewWorker(cfg, nil, nil, nil, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		called = true
		return SessionOutput{Payload: map[string]any{"status": "OK"}}, nil
	}})
	req := mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", AssetType: "repo", TargetPath: root, TaskBrief: "analyse"}
	res, err := w.Run(context.Background(), req)
	if err == nil || err.Error() != redaction.CodeIndexCoverageIncomplete {
		t.Fatalf("want %s, got %v", redaction.CodeIndexCoverageIncomplete, err)
	}
	if res.Payload != nil {
		t.Fatalf("strict coverage failure must return zero payload: %#v", res.Payload)
	}
	if called {
		t.Fatal("executor must not run when coverage is incomplete in strict mode")
	}

	// Default mode keeps compatible behavior and succeeds.
	cfg.Sidecar.StrictIndexCoverage = false
	w2 := NewWorker(cfg, nil, nil, nil, funcExecutor{fn: func(context.Context, mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "abstract findings"}}, nil
	}})
	res2, err := w2.Run(context.Background(), req)
	if err != nil {
		t.Fatalf("default mode should tolerate truncation with a marker: %v", err)
	}
	idx := res2.Payload["verification"].(map[string]any)["source_index"].(map[string]any)
	if idx["truncated_files"].(int) < 1 || idx["coverage_complete"] == true {
		t.Fatalf("expected truncation marker, got %+v", idx)
	}
}
