package mcp

import (
	"encoding/json"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// DOC_BASE_CHANGED from the doc commit path must reach L1 as a bare code in
// content plus structured recovery fields (current_revision/conflict
// sections) so L1 skips a list_assets round trip.
func TestWP03DocConflictErrorEnvelope(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &dockernel.DocCommitError{
			Code:             dockernel.CodeBaseChanged,
			CurrentRevision:  "42",
			ConflictSections: []string{"sec_a", "sec_b"},
			ChangedSections:  []string{"sec_0"},
			Revision:         "42",
		}
	}}
	srv := NewServer(cfg, nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "局部更新",
	})
	if !reply.isError {
		t.Fatalf("expected isError response: %s", reply.raw)
	}
	var body struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured struct {
			Code             string   `json:"code"`
			CurrentRevision  string   `json:"current_revision"`
			ConflictSections []string `json:"conflict_sections"`
			Recoverable      bool     `json:"recoverable"`
		} `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Content) != 1 || body.Content[0].Text != "DOC_BASE_CHANGED" {
		t.Fatalf("content must carry bare code, got %+v", body.Content)
	}
	if body.Structured.CurrentRevision != "42" || len(body.Structured.ConflictSections) != 2 ||
		body.Structured.ConflictSections[0] != "sec_a" || !body.Structured.Recoverable {
		t.Fatalf("structured recovery details wrong: %+v", body.Structured)
	}
}

// DOC_PARTIAL_COMMIT is a successful tool call carrying the structured
// receipt inside the payload (the worker maps it to status PARTIAL).
func TestWP03PartialCommitReceiptThroughWorker(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{Payload: map[string]any{
			"status": "PARTIAL",
			"verification": map[string]any{
				"doc_gate": map[string]any{
					"commit_code":      dockernel.CodePartialCommit,
					"changed_sections": []string{"sec_a"},
					"revision":         "3",
				},
			},
		}}, nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "多节更新",
	})
	if reply.isError {
		t.Fatalf("partial receipt must not be an RPC error: %s", reply.raw)
	}
	var body struct {
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &body); err != nil {
		t.Fatal(err)
	}
	ver := body.Structured["verification"].(map[string]any)
	gate := ver["doc_gate"].(map[string]any)
	if gate["commit_code"] != "DOC_PARTIAL_COMMIT" || gate["revision"] != "3" {
		t.Fatalf("partial receipt missing fields: %+v", gate)
	}
}
