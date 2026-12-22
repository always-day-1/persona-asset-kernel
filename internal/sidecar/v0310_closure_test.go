package sidecar

import (
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func TestCodeClosureReadyRequiresGreenCountedPostEditReceipt(t *testing.T) {
	changed := repokernel.HarvestScopeResult{ModifiedFiles: []string{"pkg/a.go", "pkg/a_test.go"}}
	green := []llm.TestRunSummary{
		{Category: "go_test", Status: "passed", Passed: 14, CountUnit: "tests"},
		{Category: "go_vet", Status: "passed"},
	}
	if evaluateCodeClosure(changed, green, false, false).VerificationReady != true {
		t.Fatal("passing counted post-edit receipt with changes must be closure ready")
	}
	cases := []struct {
		name        string
		harvest     repokernel.HarvestScopeResult
		runs        []llm.TestRunSummary
		synth, tout bool
	}{
		{"no changes", repokernel.HarvestScopeResult{}, green, false, false},
		{"no test runs", changed, nil, false, false},
		{"synthesized", changed, green, true, false},
		{"timed out", changed, green, false, true},
		{"failed", changed, []llm.TestRunSummary{{Category: "go_test", Status: "failed", Passed: 3, Failed: 1, CountUnit: "tests"}}, false, false},
		{"stale after edit", changed, []llm.TestRunSummary{{Category: "go_test", Status: "passed", Passed: 3, CountUnit: "tests", Stale: true}}, false, false},
		{"uncounted build only", changed, []llm.TestRunSummary{{Category: "go_build", Status: "passed"}}, false, false},
		{"zero tests passed", changed, []llm.TestRunSummary{{Category: "go_test", Status: "passed", CountUnit: "packages"}}, false, false},
	}
	for _, tc := range cases {
		if evaluateCodeClosure(tc.harvest, tc.runs, tc.synth, tc.tout).VerificationReady != false {
			t.Fatalf("%s: must not be closure ready", tc.name)
		}
	}
}
