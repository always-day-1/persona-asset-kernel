package mcp

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type stageAccountingStubWorker struct {
	accounting *WorkerStageAccounting
	payload    map[string]any
}

func (w *stageAccountingStubWorker) Run(_ context.Context, _ SidecarWorkerRequest) (SidecarWorkerResult, error) {
	payload := w.payload
	if payload == nil {
		payload = map[string]any{
			"status":   "OK",
			"summary":  "clean audit",
			"findings": []any{},
			"gaps":     []any{},
		}
	}
	return SidecarWorkerResult{
		Payload:         payload,
		GateAttempts:    2,
		GateRewrites:    1,
		Fallback:        true,
		StageAccounting: w.accounting,
	}, nil
}

// TestV0316Clean_StageAccountingPrivate0600OnlyZeroL1Leak verifies that the
// 6-stage pure-numeric accounting ledger is written ONLY to the 0600 private
// security audit log (with closure & falsifier zero and zero text fields), and
// NEVER serialized into the L1 outbound MCP response.
func TestV0316Clean_StageAccountingPrivate0600OnlyZeroL1Leak(t *testing.T) {
	acct := &WorkerStageAccounting{
		Round1: StageMetrics{
			Calls:               1,
			InputTokens:         100,
			OutputTokens:        40,
			CacheReadTokens:     25,
			CacheCreationTokens: 10,
			TotalTokens:         175,
			DurationMs:          320,
		},
		Recover: StageMetrics{
			Calls:        1,
			InputTokens:  30,
			OutputTokens: 12,
			TotalTokens:  42,
			DurationMs:   85,
		},
		Rewrite: StageMetrics{
			Calls:        1,
			InputTokens:  20,
			OutputTokens: 8,
			TotalTokens:  28,
			DurationMs:   60,
		},
		FallbackRepair: StageMetrics{
			Calls:        1,
			InputTokens:  15,
			OutputTokens: 5,
			TotalTokens:  20,
			DurationMs:   45,
		},
	}

	srv, logPath := newEventServer(t, &stageAccountingStubWorker{accounting: acct})
	resp := callFresh(srv)
	if resp.Result.(map[string]any)["isError"] == true {
		t.Fatalf("expected success, got %+v", resp.Result)
	}

	// 1. L1 outbound bytes must contain ZERO stage_accounting leakage.
	wireBytes, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal L1 response: %v", err)
	}
	wire := string(wireBytes)
	for _, forbidden := range []string{
		"stage_accounting", "fallback_repair", "cache_read_tokens",
		"cache_creation_tokens", "falsifier", `"closure"`,
	} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("private accounting field %q leaked into L1 response: %s", forbidden, wire)
		}
	}

	// 2. Private security audit log must be mode 0600.
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat security log: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("security log permission must be 0600, got %04o", perm)
	}

	// 3. Parse worker_run audit event and verify all 6 purely numeric buckets.
	raw := readEventLog(t, logPath)
	var workerEvent map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("decode security log line: %v", err)
		}
		if ev["event"] == "worker_run" {
			workerEvent = ev
		}
	}
	if workerEvent == nil {
		t.Fatalf("missing worker_run event in security log:\n%s", raw)
	}
	sa, ok := workerEvent["stage_accounting"].(map[string]any)
	if !ok {
		t.Fatalf("missing stage_accounting object in worker_run: %+v", workerEvent)
	}
	if len(sa) != 6 {
		t.Fatalf("expected exact 6 stage buckets, got %d: %+v", len(sa), sa)
	}
	for _, bucket := range []string{"round1", "closure", "recover", "rewrite", "fallback_repair", "falsifier"} {
		m, ok := sa[bucket].(map[string]any)
		if !ok {
			t.Fatalf("missing stage bucket %q in %+v", bucket, sa)
		}
		// Every field inside every bucket must be purely numeric (float64 from JSON).
		for k, v := range m {
			if _, isNum := v.(float64); !isNum {
				t.Fatalf("stage_accounting.%s.%s must be numeric, got %T (%v)", bucket, k, v, v)
			}
		}
	}
	// Closure and Falsifier must remain strictly zero.
	for _, zeroBucket := range []string{"closure", "falsifier"} {
		m := sa[zeroBucket].(map[string]any)
		for k, v := range m {
			if v.(float64) != 0 {
				t.Fatalf("expected %s.%s == 0, got %v", zeroBucket, k, v)
			}
		}
	}
	r1 := sa["round1"].(map[string]any)
	if r1["calls"].(float64) != 1 || r1["total_tokens"].(float64) != 175 || r1["duration_ms"].(float64) != 320 {
		t.Fatalf("unexpected round1 metrics: %+v", r1)
	}
	fb := sa["fallback_repair"].(map[string]any)
	if fb["calls"].(float64) != 1 || fb["total_tokens"].(float64) != 20 {
		t.Fatalf("unexpected fallback_repair metrics: %+v", fb)
	}
}
