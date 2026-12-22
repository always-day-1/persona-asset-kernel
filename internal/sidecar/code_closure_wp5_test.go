package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// wp5Changed is an in-scope harvest result with one modified file.
func wp5Changed() repokernel.HarvestScopeResult {
	return repokernel.HarvestScopeResult{ModifiedFiles: []string{"pkg/a.go", "pkg/a_test.go"}}
}

// wp5Reconcile runs the deterministic evaluation plus final reconcile against a
// payload reporting the given status, returning the reconciled payload/verdict.
func wp5Reconcile(t *testing.T, harvest repokernel.HarvestScopeResult, runs []llm.TestRunSummary, synthesized, timedOut bool, reported string) (map[string]any, codeClosureEvaluation) {
	t.Helper()
	ev := evaluateCodeClosure(harvest, runs, synthesized, timedOut)
	payload := map[string]any{"status": reported}
	reconcileCodeClosure(payload, ev)
	return payload, ev
}

func wp5Codes(ev codeClosureEvaluation) []string {
	codes := make([]string, 0, len(ev.Blockers))
	for _, b := range ev.Blockers {
		codes = append(codes, b.Code)
	}
	return codes
}

func wp5PayloadCodes(t *testing.T, payload map[string]any) []string {
	t.Helper()
	ver, ok := payload["verification"].(map[string]any)
	if !ok {
		t.Fatalf("missing verification map: %+v", payload)
	}
	switch blockers := ver["closure_blockers"].(type) {
	case []closureBlocker:
		return wp5Codes(codeClosureEvaluation{Blockers: blockers})
	case []any:
		out := make([]string, 0, len(blockers))
		for _, b := range blockers {
			m, _ := b.(map[string]any)
			out = append(out, strings.TrimSpace(asString(m["code"])))
		}
		return out
	default:
		t.Fatalf("unexpected closure_blockers type %T", ver["closure_blockers"])
		return nil
	}
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// A1-1: changes + nil runs + OK -> PARTIAL with test_run_missing.
func TestCodeClosureOKToPartialWhenTestMissing(t *testing.T) {
	payload, ev := wp5Reconcile(t, wp5Changed(), nil, false, false, "OK")
	if payload["status"] != "PARTIAL" {
		t.Fatalf("expected PARTIAL, got %v", payload["status"])
	}
	if payload["worker_reported_status"] != "OK" {
		t.Fatalf("expected worker_reported_status=OK, got %v", payload["worker_reported_status"])
	}
	if payload["status_reconciled"] != "code_closure_blocked" {
		t.Fatalf("expected status_reconciled=code_closure_blocked, got %v", payload["status_reconciled"])
	}
	codes := wp5Codes(ev)
	if len(codes) != 1 || codes[0] != closureBlockerMissing {
		t.Fatalf("expected only %s, got %v", closureBlockerMissing, codes)
	}
	if ev.VerificationReady != false {
		t.Fatal("verification_ready must be false with no runs")
	}
	if payload["next_action"] != codeClosureNextAction {
		t.Fatalf("kernel must write fixed next_action, got %v", payload["next_action"])
	}
}

// A1-2: failed/exit1 run -> PARTIAL, preserving category and exit code.
func TestCodeClosureOKToPartialWhenLastRunFailed(t *testing.T) {
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "failed", ExitCode: 1, Passed: 3, Failed: 1, CountUnit: "tests"},
	}
	payload, ev := wp5Reconcile(t, wp5Changed(), runs, false, false, "OK")
	if payload["status"] != "PARTIAL" {
		t.Fatalf("expected PARTIAL, got %v", payload["status"])
	}
	if got := wp5Codes(ev); len(got) != 1 || got[0] != closureBlockerFailed {
		t.Fatalf("expected %s blocker, got %v", closureBlockerFailed, got)
	}
	b := ev.Blockers[0]
	if b.ObservedCategory != "go_test" || b.ObservedStatus != "failed" || b.ObservedExitCode != 1 {
		t.Fatalf("blocker must preserve category/status/exit, got %+v", b)
	}
}

// A1-3: a green test followed by an edit (Stale), even with a trailing passing
// vet, -> PARTIAL with test_run_stale.
func TestCodeClosureOKToPartialWhenStale(t *testing.T) {
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", ExitCode: 0, Passed: 12, CountUnit: "tests", Stale: true},
		{Category: "go_vet", Status: "passed", ExitCode: 0},
	}
	payload, ev := wp5Reconcile(t, wp5Changed(), runs, false, false, "OK")
	if payload["status"] != "PARTIAL" {
		t.Fatalf("expected PARTIAL, got %v", payload["status"])
	}
	if got := wp5Codes(ev); len(got) != 1 || got[0] != closureBlockerStale {
		t.Fatalf("expected %s blocker despite trailing vet, got %v", closureBlockerStale, got)
	}
	if ev.Blockers[0].ObservedCategory != "go_test" {
		t.Fatalf("stale observation should name the test category, got %+v", ev.Blockers[0])
	}
}

// A1-4: exit 0 but no parsed counts -> test_run_uncounted.
func TestCodeClosureOKToPartialWhenZeroCounts(t *testing.T) {
	cases := []struct {
		name string
		run  llm.TestRunSummary
	}{
		{"empty unit", llm.TestRunSummary{Category: "go_test", Status: "passed", ExitCode: 0}},
		{"zero passed", llm.TestRunSummary{Category: "go_test", Status: "passed", ExitCode: 0, CountUnit: "tests", Passed: 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload, ev := wp5Reconcile(t, wp5Changed(), []llm.TestRunSummary{tc.run}, false, false, "OK")
			if payload["status"] != "PARTIAL" {
				t.Fatalf("expected PARTIAL, got %v", payload["status"])
			}
			if got := wp5Codes(ev); len(got) != 1 || got[0] != closureBlockerUncounted {
				t.Fatalf("expected %s blocker, got %v", closureBlockerUncounted, got)
			}
		})
	}
}

// A1-5: an original FAILED status is never downgraded to PARTIAL.
func TestCodeClosureFailedStatusIsNotDowngraded(t *testing.T) {
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "failed", ExitCode: 1, Failed: 2, CountUnit: "tests"},
	}
	payload, ev := wp5Reconcile(t, wp5Changed(), runs, false, false, "FAILED")
	if payload["status"] != "FAILED" {
		t.Fatalf("FAILED must be preserved, got %v", payload["status"])
	}
	if asString(payload["status_reconciled"]) != "" {
		t.Fatalf("FAILED must not be marked reconciled, got %v", payload["status_reconciled"])
	}
	if _, ok := payload["worker_reported_status"]; ok {
		t.Fatal("worker_reported_status must not overwrite a retained FAILED status")
	}
	if len(ev.Blockers) != 1 || ev.Blockers[0].Code != closureBlockerFailed {
		t.Fatalf("blockers must still be recorded for FAILED, got %+v", ev.Blockers)
	}
}

// A1-6: no in-scope change means the test rule does not touch the status.
func TestCodeClosureNoChangesDoesNotOverrideOK(t *testing.T) {
	noChange := repokernel.HarvestScopeResult{}
	payload, ev := wp5Reconcile(t, noChange, nil, false, false, "OK")
	if payload["status"] != "OK" {
		t.Fatalf("OK with no changes must not be overridden, got %v", payload["status"])
	}
	if asString(payload["status_reconciled"]) != "" || payload["worker_reported_status"] != nil {
		t.Fatalf("no reconciliation markers expected, got %+v", payload)
	}
	if len(ev.Blockers) != 0 {
		t.Fatalf("no blockers without changes, got %+v", ev.Blockers)
	}
	if ev.VerificationReady != false {
		t.Fatal("verification_ready stays false without a change set")
	}
}

// A1-7: a gate rewrite that restores status=OK cannot escape the final
// post-publish reconcile; the delivered payload stays PARTIAL with blockers.
func TestCodeClosureFinalReconcileAfterGateRewrite(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.MaxRedactionRetries = 2
	repoK := repokernel.New(cfg, nil)

	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent != nil {
			copyPath := copyPathFromLaunch(t, req.Agent)
			if err := os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 2;\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			// The agent reports OK but its summary carries an absolute-path
			// leak, forcing one outbound rewrite; its only test is failed.
			return llm.CompletionResponse{
				Content: `{"status":"OK","summary":"done, see /home/u/private/notes.md","findings":[]}`,
				Agent:   &llm.AgentRun{Turns: 3, ModelRequests: 3},
				AgentTestRuns: []llm.TestRunSummary{
					{Category: "go_test", Status: "failed", ExitCode: 1, Passed: 2, Failed: 1, CountUnit: "tests"},
				},
			}, nil
		}
		// Rewrite produces a clean payload that optimistically restores OK.
		return llm.CompletionResponse{
			Content: `{"status":"OK","summary":"updated the constant and ran the suite","findings":[]}`,
		}, nil
	}}

	worker := NewWorker(cfg, nil, repoK, client, nil)
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "code_primary", TaskBrief: "fix app", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("rewrite-then-reconcile run should succeed, got %v", err)
	}
	if res.GateRewrites < 1 {
		t.Fatalf("expected at least one gate rewrite, got %d", res.GateRewrites)
	}
	if res.Payload["status"] != "PARTIAL" {
		t.Fatalf("post-rewrite OK must be reconciled to PARTIAL, got %v", res.Payload["status"])
	}
	if res.Payload["worker_reported_status"] != "OK" {
		t.Fatalf("expected worker_reported_status=OK, got %v", res.Payload["worker_reported_status"])
	}
	if res.Payload["status_reconciled"] != "code_closure_blocked" {
		t.Fatalf("expected code_closure_blocked, got %v", res.Payload["status_reconciled"])
	}
	codes := wp5PayloadCodes(t, res.Payload)
	if !containsCode(codes, closureBlockerFailed) {
		t.Fatalf("final verification must retain failed blocker, got %v", codes)
	}
	if res.Payload["next_action"] != codeClosureNextAction {
		t.Fatalf("kernel next_action required, got %v", res.Payload["next_action"])
	}
}

func containsCode(codes []string, want string) bool {
	for _, c := range codes {
		if c == want {
			return true
		}
	}
	return false
}

// A1-8: the complete sanitized closure metadata passes the default redaction
// gate and survives receipt sanitization without being downgraded/redacted.
func TestCodeClosureMetadataPassesRedactionGate(t *testing.T) {
	ev := evaluateCodeClosure(wp5Changed(), []llm.TestRunSummary{
		{Category: "go_test", Status: "failed", ExitCode: 1, Failed: 1, CountUnit: "tests"},
	}, false, false)
	meta := map[string]any{
		"delivery":         "published",
		"published":        true,
		"modified_files":   []string{"pkg/a.go", "pkg/a_test.go"},
		"test_run_summary": llm.TestRunSummary{Category: "go_test", Status: "failed", ExitCode: 1, Failed: 1, CountUnit: "tests"},
		"closure_ready":    false,
	}
	applyCodeClosureReceipt(meta, ev)

	gate := redaction.New(redaction.Config{})
	verdict := gate.InspectJSON(map[string]any{"verification": meta})
	if !verdict.Passed {
		t.Fatalf("closure metadata must pass the default gate, violations=%+v", verdict.Violations)
	}
	sanitized := sanitizeReceipt(gate, meta)
	blockers, ok := sanitized["closure_blockers"].([]closureBlocker)
	if !ok {
		t.Fatalf("blockers must survive sanitization as structured data, got %T", sanitized["closure_blockers"])
	}
	if len(blockers) != 1 || blockers[0].Code != closureBlockerFailed {
		t.Fatalf("blocker code must not be redacted, got %+v", blockers)
	}
	if sanitized["next_action"] != codeClosureNextAction {
		t.Fatalf("fixed next_action must survive sanitization, got %v", sanitized["next_action"])
	}
	if sanitized["verification_ready"] != false {
		t.Fatalf("verification_ready must remain false")
	}
}

// A1-9: the legacy in-place HTTP/custom executor has changes but no structured
// test sequence -> treated as test_run_missing and reconciled to PARTIAL.
func TestCodeClosureLegacyExecutorMissingRunsIsPartial(t *testing.T) {
	parentDir, repoDir := initReceiptRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	repoK := repokernel.New(cfg, nil)

	exec := funcExecutor{fn: func(_ context.Context, req mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		if err := os.WriteFile(filepath.Join(req.TargetPath, "scripts", "app.mjs"), []byte("export const a = 9;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return SessionOutput{Payload: map[string]any{"status": "OK", "summary": "edited in place"}}, nil
	}}
	worker := NewWorker(cfg, nil, repoK, nil, exec)
	res, err := worker.Run(context.Background(), mcp.SidecarWorkerRequest{
		Mode: "code", AssetRef: "repo_main", AssetType: "repo", TargetPath: repoDir,
		Pool: "custom", TaskBrief: "fix app", AllowedPaths: []string{"scripts/"},
	})
	if err != nil {
		t.Fatalf("legacy run should succeed with receipt, got %v", err)
	}
	if res.Payload["status"] != "PARTIAL" {
		t.Fatalf("legacy missing runs must reconcile OK to PARTIAL, got %v", res.Payload["status"])
	}
	codes := wp5PayloadCodes(t, res.Payload)
	if !containsCode(codes, closureBlockerMissing) {
		t.Fatalf("expected test_run_missing for legacy executor, got %v", codes)
	}
}

// A1-10: a failed test followed by a trailing count-less passed go_vet must not
// be reported as a passing/zero-count vet that hides the failure.
func TestSelectAuthoritativeTestRunDoesNotHideFailureBehindVet(t *testing.T) {
	runs := []llm.TestRunSummary{
		{Category: "go_test", Status: "failed", ExitCode: 1, Passed: 3, Failed: 1, CountUnit: "tests"},
		{Category: "go_vet", Status: "passed", ExitCode: 0},
	}
	got := selectAuthoritativeTestRun(runs)
	if got.Category != "go_test" || got.Status != "failed" || got.ExitCode != 1 {
		t.Fatalf("failed test must remain authoritative behind trailing vet, got %+v", got)
	}
	if got.CountUnit == "" || got.Passed == 0 {
		t.Fatalf("authoritative run must retain the counted failed test, got %+v", got)
	}
	// The same full sequence must surface the failed blocker, not uncounted.
	ev := evaluateCodeClosure(wp5Changed(), runs, false, false)
	if codes := wp5Codes(ev); !containsCode(codes, closureBlockerFailed) {
		t.Fatalf("expected test_run_failed from full sequence, got %v", codes)
	}
}
