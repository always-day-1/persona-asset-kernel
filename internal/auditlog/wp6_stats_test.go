package auditlog

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestSummarizeCountsPairedRejectionOnce pins F1: one rejection emits both a
// worker_run and a security_decision. The circuit/budget scalars must be
// derived solely from ByDecision so a paired pair counts once, while by_result
// still records the worker_run dimension.
func TestSummarizeCountsPairedRejectionOnce(t *testing.T) {
	lines := []map[string]any{
		// One circuit rejection: paired worker_run + decision.
		{"event": EventWorkerRun, "mode": "research", "result": ResultCircuitOpen, "error_code": "REDACTION_CIRCUIT_OPEN"},
		{"event": EventSecurityDecision, "decision": DecisionCircuitOpen, "mode": "research"},
		// Two budget rejections, each paired.
		{"event": EventWorkerRun, "mode": "code", "result": ResultBudgetExceeded, "error_code": "WORKER_CALL_BUDGET_EXCEEDED"},
		{"event": EventSecurityDecision, "decision": DecisionBudgetExceeded, "mode": "code"},
		{"event": EventWorkerRun, "mode": "doc", "result": ResultBudgetExceeded, "error_code": "WORKER_CALL_BUDGET_EXCEEDED"},
		{"event": EventSecurityDecision, "decision": DecisionBudgetExceeded, "mode": "doc"},
		// A legacy decision-only log line (pre-paired emission) still counts.
		{"event": EventSecurityDecision, "decision": DecisionCircuitOpen},
		// A cancellation is its own dimension and must not touch by_result.error.
		{"event": EventWorkerRun, "mode": "research", "result": ResultCancelled, "error_code": "REQUEST_CANCELLED"},
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	for _, ev := range lines {
		if err := enc.Encode(ev); err != nil {
			t.Fatal(err)
		}
	}
	s := Summarize(strings.NewReader(buf.String()), time.Time{})

	if s.CircuitOpens != 2 { // one paired decision + one legacy decision-only
		t.Fatalf("CircuitOpens=%d want 2 (paired counted once + legacy)", s.CircuitOpens)
	}
	if s.BudgetExceeded != 2 {
		t.Fatalf("BudgetExceeded=%d want 2", s.BudgetExceeded)
	}
	if s.ByResult[ResultCircuitOpen] != 1 {
		t.Fatalf("by_result.circuit_open=%d want 1", s.ByResult[ResultCircuitOpen])
	}
	if s.ByResult[ResultBudgetExceeded] != 2 {
		t.Fatalf("by_result.budget_exceeded=%d want 2", s.ByResult[ResultBudgetExceeded])
	}
	if s.CancelledRuns != 1 || s.ByResult[ResultCancelled] != 1 {
		t.Fatalf("cancelled=%d by_result=%d want 1/1", s.CancelledRuns, s.ByResult[ResultCancelled])
	}
	if s.ByResult[ResultError] != 0 {
		t.Fatalf("cancellation must not count as error, by_result.error=%d", s.ByResult[ResultError])
	}
	// 1 circuit + 2 budget + 1 cancelled worker_run = 4.
	if s.WorkerRuns != 4 {
		t.Fatalf("WorkerRuns=%d want 4", s.WorkerRuns)
	}
}
