package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

var (
	v0315Visible = llm.TestRunSummary{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests"}
	v0315Skipped = llm.TestRunSummary{Category: "go_test", Status: "passed", Passed: 9, CountUnit: "tests", DBUnverified: true}
	v0315Hidden  = llm.TestRunSummary{Category: "cargo_test", Status: "passed", Passed: 51, CountUnit: "tests", OutputHidden: true}
	v0315Package = llm.TestRunSummary{Category: "go_test", Status: "passed", Passed: 3, CountUnit: "packages"}
	v0315Failed  = llm.TestRunSummary{Category: "cargo_test", Status: "failed", ExitCode: 1, Passed: 50, Failed: 1, CountUnit: "tests", OutputHidden: true}
)

// Readiness reads the database state: skipped is false, unobservable is nil.
func TestV0315ReadinessFollowsDatabaseState(t *testing.T) {
	changed := repokernel.HarvestScopeResult{ModifiedFiles: []string{"src/a.rs"}}
	for _, tc := range []struct {
		name      string
		runs      []llm.TestRunSummary
		db, ready any
	}{
		{"visible_clean", []llm.TestRunSummary{v0315Visible}, false, true},
		{"identified_skip", []llm.TestRunSummary{v0315Skipped}, true, false},
		{"trailing_vet_keeps_skip", []llm.TestRunSummary{v0315Skipped, {Category: "go_vet", Status: "passed"}}, true, false},
		{"hidden_output_C04", []llm.TestRunSummary{v0315Hidden}, "unknown", nil},
		{"package_level", []llm.TestRunSummary{v0315Package}, "unknown", nil},
		{"hidden_cannot_clear_earlier_skip", []llm.TestRunSummary{v0315Skipped, v0315Hidden}, true, false},
		{"visible_rerun_resolves_unknown", []llm.TestRunSummary{v0315Hidden, v0315Visible}, false, true},
		{"visible_rerun_clears_skip", []llm.TestRunSummary{v0315Skipped, v0315Visible}, false, true},
		{"hidden_failure_is_not_unknown_ready", []llm.TestRunSummary{v0315Failed}, "unknown", false},
		{"no_runs", nil, "unknown", false},
	} {
		if got := buildTestEvidence(tc.runs).DBUnverified; got != tc.db {
			t.Errorf("%s: db_unverified=%v want %v", tc.name, got, tc.db)
		}
		if got := codeClosureReady(changed, tc.runs, false, false); got != tc.ready {
			t.Errorf("%s: ready=%v want %v", tc.name, got, tc.ready)
		}
	}
}

// v0315Run drives one full code session; draft is the worker's final JSON.
func v0315Run(t *testing.T, draft string, publish bool, runs ...llm.TestRunSummary) map[string]any {
	t.Helper()
	parentDir, repoDir := initReceiptRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	cfg.Sidecar.CodePublish = &publish
	client := &stubAgentLLM{agentPool: true, fn: func(req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if req.Agent == nil { // outbound rewrite: tries to smuggle readiness back in
			return llm.CompletionResponse{Content: `{"status":"OK","summary":"已完成","findings":[],"db_unverified":false,"verification":{"closure_ready":true,"verification_ready":true,"db_unverified":false}}`}, nil
		}
		copyPath := copyPathFromLaunch(t, req.Agent)
		if err := os.WriteFile(filepath.Join(copyPath, "scripts", "app.mjs"), []byte("export const a = 2;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return llm.CompletionResponse{Content: draft, Agent: &llm.AgentRun{Turns: 3, ModelRequests: 3}, AgentTestRuns: runs}, nil
	}}
	res, err := NewWorker(cfg, nil, repokernel.New(cfg, nil), client, nil).Run(context.Background(), wp04CodeReq(repoDir, "code_primary"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(res.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	return wire
}

// The delivered JSON receipt, after gate, publish and final reconciliation.
func TestV0315DeliveredReceiptNeverClaimsFalseReady(t *testing.T) {
	const (
		ok      = `{"status":"OK","summary":"已更新常量","findings":[]}`
		claimed = `{"status":"OK","summary":"已更新常量","findings":[],"db_unverified":false}`
		honest  = `{"status":"OK","summary":"已更新常量","findings":[],"db_unverified":true}`
		partial = `{"status":"PARTIAL","summary":"已更新常量","findings":[]}`
		leaking = `{"status":"OK","summary":"见 /home/u/private/notes.md","findings":[]}`
	)
	for _, tc := range []struct {
		name, draft           string
		publish               bool
		run                   llm.TestRunSummary
		db, verified, closure any
		gap                   string
	}{
		{"visible_clean", ok, true, v0315Visible, false, true, true, ""},
		{"identified_skip", ok, true, v0315Skipped, true, false, false, dbUnverifiedGap},
		{"identified_skip_after_rewrite", leaking, true, v0315Skipped, true, false, false, dbUnverifiedGap},
		{"hidden_output", ok, true, v0315Hidden, "unknown", nil, nil, dbUnknownGap},
		{"hidden_output_after_rewrite", leaking, true, v0315Hidden, "unknown", nil, nil, dbUnknownGap},
		{"hidden_output_self_report_false", claimed, true, v0315Hidden, "unknown", nil, nil, dbUnknownGap},
		{"hidden_output_partial", partial, true, v0315Hidden, "unknown", nil, false, dbUnknownGap},
		{"hidden_output_discarded", ok, false, v0315Hidden, "unknown", nil, false, dbUnknownGap},
		{"self_reported_skip", honest, true, v0315Visible, false, true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := v0315Run(t, tc.draft, tc.publish, tc.run)
			ver := payload["verification"].(map[string]any)
			for key, want := range map[string]any{"db_unverified": tc.db, "verification_ready": tc.verified, "closure_ready": tc.closure} {
				if got, present := ver[key]; !present || got != want {
					t.Errorf("%s=%v (present=%v) want %v", key, got, present, want)
				}
			}
			if tests := ver["evidence_verify"].(map[string]any)["tests"].(map[string]any); tests["db_unverified"] != tc.db {
				t.Errorf("evidence receipt disagrees: %+v", tests)
			}
			if claim, ok := payload["db_unverified"]; ok && claim == false && tc.db != false {
				t.Errorf("self-report still claims the database was exercised")
			}
			gaps, _ := json.Marshal(payload["gaps"])
			for _, gap := range []string{dbUnverifiedGap, dbUnknownGap} {
				if strings.Contains(string(gaps), gap[:60]) != (gap == tc.gap) {
					t.Errorf("gap mismatch: %s", gaps)
				}
			}
		})
	}
}
