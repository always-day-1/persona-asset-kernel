package mcp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func relPathSetForTest(rel string) *redaction.RelPathSet {
	return redaction.New(redaction.Config{KnownRelPaths: []string{rel}}).RelPathSet()
}

func TestMCPFinalAndL1BackstopShareRequestRelPaths(t *testing.T) {
	const rel = "mcp/internal/runtimepath/local_secrets.go"
	set := relPathSetForTest(rel)
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{
			Payload:  map[string]any{"status": "OK", "summary": "检查 " + rel},
			RelPaths: set,
		}, nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
	})
	if reply.isError {
		t.Fatalf("known repo-relative path must pass mcp_final and L1: %s", reply.raw)
	}

	// Skip mcp_final to prove the outer structural backstop independently
	// receives the same request-scoped set.
	cfg2 := newSidecarTestConfig()
	worker2 := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{
			Payload:  map[string]any{"status": "OK", "summary": "检查 " + rel},
			RelPaths: set,
		}, nil
	}}
	srv2 := NewServer(cfg2, nil, nil, worker2)
	srv2.sidecarGate = nil
	reply2 := callTool(t, srv2, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
	})
	if reply2.isError {
		t.Fatalf("L1 structural backstop did not receive rel paths: %s", reply2.raw)
	}
}

func TestFinalCheckDoesNotDoubleScanContentEnvelope(t *testing.T) {
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{Payload: map[string]any{
			"status":  "OK",
			"summary": "结论：机制已就绪。\n<svg viewBox=\"0 0 600 180\"><text x=\"20\" y=\"40\">Card 1</text></svg>",
		}}, nil
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
	})
	if reply.isError || strings.Contains(reply.raw, CodeControlPlaneLeakBlocked) {
		t.Fatalf("SVG summary must not be rejected by envelope double scan: %s", reply.raw)
	}
}

// A kernel-minted operation_id whose random hex holds a 20-digit run used to
// trip LONG_NUMERIC_ID_DENIED in the final check (~3% of doc frames). The nonce
// is exempt only under its own key; the same text in worker prose stays gated.
func TestFinalCheckExemptsKernelOperationIDOnly(t *testing.T) {
	const op = "56922917169954028652b100d7d85a94"
	for _, tc := range []struct {
		name    string
		payload map[string]any
		blocked bool
	}{
		{"operation_id", map[string]any{"status": "OK", "summary": "已写入。", "revision": "2",
			"verification": map[string]any{"doc_gate": map[string]any{"committed": true, "operation_id": op + "-1"}}}, false},
		{"summary", map[string]any{"status": "OK", "summary": "trace " + op}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
				return SidecarWorkerResult{Payload: tc.payload}, nil
			}}
			srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
			reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
				"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
			})
			if got := reply.isError; got != tc.blocked {
				t.Fatalf("blocked=%v want %v: %s", got, tc.blocked, reply.raw)
			}
		})
	}
}

func TestMCPFinalAbsoluteHostPathStillBlockedAndAuditSanitized(t *testing.T) {
	const rel = "mcp/internal/runtimepath/local_secrets.go"
	const hostPath = "/home/u/private/mcp/internal/runtimepath/local_secrets.go"
	cfg := newSidecarTestConfig()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, _ := auditlog.New(logPath)
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{
			Payload: map[string]any{
				"status":          "OK",
				"summary":         "检查 " + hostPath,
				"CANARY_KEY_X991": hostPath,
			},
			RelPaths: relPathSetForTest(rel),
		}, nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	srv.SetSecurityLogger(logger)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
	})
	if !reply.isError || !strings.Contains(reply.raw, redaction.CodeBlocked) {
		t.Fatalf("absolute host prefix must remain blocked: %s", reply.raw)
	}
	if strings.Contains(reply.raw, hostPath) || strings.Contains(reply.raw, "CANARY_KEY_X991") {
		t.Fatalf("blocked response echoed raw attribution: %s", reply.raw)
	}
	rawLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawLog), hostPath) || strings.Contains(string(rawLog), "CANARY_KEY_X991") {
		t.Fatalf("audit log leaked raw path/key: %s", rawLog)
	}
	var sawFinal bool
	for _, ev := range wp6ReadEvents(t, logPath) {
		if ev["event"] != auditlog.EventSecurityDecision || ev["stage"] != "mcp_final" {
			continue
		}
		sawFinal = true
		paths, _ := ev["field_paths"].([]any)
		var joined string
		for _, p := range paths {
			joined += " " + fmt.Sprint(p)
		}
		if !strings.Contains(joined, "summary") || !strings.Contains(joined, "*") {
			t.Fatalf("sanitized field_paths missing summary/*: %+v", ev)
		}
	}
	if !sawFinal {
		t.Fatal("missing mcp_final gate_blocked decision")
	}
}
