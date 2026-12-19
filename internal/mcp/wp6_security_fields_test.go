package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
)

func wp6ReadEvents(t *testing.T, path string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("bad event line %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

// TestWP6CircuitEventsCarryWhitelistedMode pins F2: both the
// redaction_circuit_open decision and its paired worker_run carry the
// whitelisted mode, so by_mode.research (not unknown) accumulates the open.
func TestWP6CircuitEventsCarryWhitelistedMode(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.RedactionBreakerThreshold = 1
	logPath := filepath.Join(t.TempDir(), "events.jsonl")
	logger, _ := auditlog.New(logPath)
	srv := NewServer(cfg, nil, nil, blockingWorker())
	srv.SetSecurityLogger(logger)
	ctx := withSession(context.Background())

	// First call trips the breaker with an outbound block.
	first := wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
	})
	if code, _, _ := wpErrorStruct(t, first); code != "OUTBOUND_REDACTION_BLOCKED" {
		t.Fatalf("tripping call code=%s want OUTBOUND_REDACTION_BLOCKED", code)
	}
	// Second research call is rejected at circuit admission.
	second := wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
	})
	if code, _, _ := wpErrorStruct(t, second); code != CodeRedactionCircuitOpen {
		t.Fatalf("open call code=%s want %s", code, CodeRedactionCircuitOpen)
	}

	var sawDecision, sawRun bool
	for _, ev := range wp6ReadEvents(t, logPath) {
		if ev["event"] == auditlog.EventSecurityDecision && ev["decision"] == auditlog.DecisionCircuitOpen {
			sawDecision = true
			if ev["mode"] != "research" {
				t.Fatalf("circuit decision mode=%v want research: %+v", ev["mode"], ev)
			}
			if ev["asset_ref"] != "repo_main" {
				t.Fatalf("circuit decision asset_ref=%v want repo_main", ev["asset_ref"])
			}
		}
		if ev["event"] == auditlog.EventWorkerRun && ev["result"] == auditlog.ResultCircuitOpen {
			sawRun = true
			if ev["mode"] != "research" {
				t.Fatalf("circuit worker_run mode=%v want research", ev["mode"])
			}
		}
	}
	if !sawDecision || !sawRun {
		t.Fatalf("missing circuit events decision=%v run=%v", sawDecision, sawRun)
	}

	raw, _ := os.ReadFile(logPath)
	sum := auditlog.Summarize(bytes.NewReader(raw), time.Time{})
	if sum.ByMode["research"] < 2 {
		t.Fatalf("by_mode.research=%d want >=2 (block + open)", sum.ByMode["research"])
	}
	if sum.ByMode["unknown"] != 0 {
		t.Fatalf("circuit research must not fall into unknown: %v", sum.ByMode)
	}
	if sum.CircuitOpens != 1 {
		t.Fatalf("CircuitOpens=%d want 1 (single decision source)", sum.CircuitOpens)
	}
}

// TestWP6BudgetDecisionCarriesResolvedPool pins F2's pool enrichment.
func TestWP6BudgetDecisionCarriesResolvedPool(t *testing.T) {
	cfg := newSidecarTestConfig()
	logPath := filepath.Join(t.TempDir(), "budget.jsonl")
	logger, _ := auditlog.New(logPath)
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	srv.SetSecurityLogger(logger)
	ctx := withSession(context.Background())
	for i := 0; i < cfg.Sidecar.MaxWorkerCalls+1; i++ {
		wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
			"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
		})
	}
	var found bool
	for _, ev := range wp6ReadEvents(t, logPath) {
		if ev["event"] == auditlog.EventSecurityDecision && ev["decision"] == auditlog.DecisionBudgetExceeded {
			found = true
			if ev["pool"] != "primary_agent" {
				t.Fatalf("budget decision pool=%v want primary_agent: %+v", ev["pool"], ev)
			}
			if ev["mode"] != "research" {
				t.Fatalf("budget decision mode=%v want research", ev["mode"])
			}
		}
	}
	if !found {
		t.Fatal("missing budget_exceeded decision")
	}
}
