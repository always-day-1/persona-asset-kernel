package sidecar

import (
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
)

func TestWP05SlimCodeReceiptRemovesTestResultsAndDuplicateFiles(t *testing.T) {
	raw := map[string]any{
		"status":  "OK",
		"summary": "done",
		"findings": []any{
			map[string]any{"claim": "ok"},
		},
		"test_results": map[string]any{"passed": 30, "failed": 0},
		"changes": map[string]any{
			"modified_files":   []any{"a.go", "b.go"},
			"symbols_changed":  []any{"run"},
			"behavior_summary": "updated retry",
		},
		"recommendations": []any{"unused"},
		"metrics":         map[string]any{"x": 1},
		"decisions":       []any{"d1"},
	}
	meta := map[string]any{
		"modified_files": []string{"a.go", "b.go"},
		"test_run_summary": map[string]any{
			"status": "passed", "passed": 30, "failed": 0,
		},
	}
	req := mcp.SidecarWorkerRequest{Mode: "code", AssetRef: "repo_main", TaskBrief: "implement"}
	out := buildCandidate(raw, req, meta)
	slimCandidateReceipt(out, req, meta)

	if _, ok := out["test_results"]; ok {
		t.Fatal("LLM test_results must be stripped; verification.test_run_summary is authoritative")
	}
	changes := out["changes"].(map[string]any)
	if _, ok := changes["modified_files"]; ok {
		t.Fatal("changes.modified_files must be deduped in favor of verification.modified_files")
	}
	if changes["symbols_changed"] == nil || changes["behavior_summary"] == nil {
		t.Fatalf("non-duplicate change fields must survive: %+v", changes)
	}
	if _, ok := out["recommendations"]; ok {
		t.Fatal("unrequested recommendations must be pruned")
	}
	if _, ok := out["metrics"]; ok {
		t.Fatal("unrequested metrics must be pruned")
	}
	if _, ok := out["decisions"]; ok {
		t.Fatal("unrequested decisions must be pruned")
	}
	ver := out["verification"].(map[string]any)
	if ver["modified_files"] == nil || ver["test_run_summary"] == nil {
		t.Fatalf("deterministic receipt must remain: %+v", ver)
	}
}

func TestWP05SlimKeepsExplicitlyRequestedExtras(t *testing.T) {
	raw := map[string]any{
		"status":          "OK",
		"summary":         "done",
		"recommendations": []any{"rec-1"},
		"metrics":         map[string]any{"coverage": "91%"},
		"decisions":       []any{"choose A"},
	}
	req := mcp.SidecarWorkerRequest{
		Mode:           "research",
		AssetRef:       "repo_main",
		TaskBrief:      "audit and give recommendations plus metrics",
		FocusQuestions: []string{"also list decisions and 决策依据"},
	}
	slimMeta := map[string]any{"read_only_sandbox": true}
	out := buildCandidate(raw, req, slimMeta)
	slimCandidateReceipt(out, req, slimMeta)
	if out["recommendations"] == nil || out["metrics"] == nil || out["decisions"] == nil {
		t.Fatalf("explicitly requested extras must survive: %+v", out)
	}
}

func TestWP05SlimDropsEmptyExtrasAndKeepsResearchChanges(t *testing.T) {
	raw := map[string]any{
		"status":          "OK",
		"summary":         "done",
		"recommendations": []any{},
		"metrics":         map[string]any{},
		"decisions":       []any{},
		"changes":         map[string]any{"modified_files": []any{"x.go"}},
	}
	req := mcp.SidecarWorkerRequest{Mode: "research", AssetRef: "repo_main", TaskBrief: "investigate"}
	slimMeta := map[string]any{"read_only_sandbox": true}
	out := buildCandidate(raw, req, slimMeta)
	slimCandidateReceipt(out, req, slimMeta)
	for _, key := range []string{"recommendations", "metrics", "decisions"} {
		if _, ok := out[key]; ok {
			t.Fatalf("empty %s must be omitted", key)
		}
	}
	// Research has no deterministic modified_files receipt, so the LLM change
	// list is not treated as a duplicate and is retained.
	changes := out["changes"].(map[string]any)
	if changes["modified_files"] == nil {
		t.Fatalf("research changes.modified_files should be retained: %+v", changes)
	}
}
