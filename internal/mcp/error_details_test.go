package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type mapL1DetailsError struct {
	details map[string]any
	cause   error
}

func (e *mapL1DetailsError) Error() string { return "DOC_PATCH_FAILED" }
func (e *mapL1DetailsError) Unwrap() error { return e.cause }
func (e *mapL1DetailsError) L1ErrorDetails() map[string]any {
	return e.details
}

func TestErrorL1DetailsMergeDeepestLifecycleFacts(t *testing.T) {
	op := "0123456789abcdef0123456789abcdef"
	inner := &dockernel.DocCommitError{
		Code: dockernel.CodeRequestCancelled, Phase: "doc_commit", Action: "doc_patch",
		Reason: "cancelled", WriteStarted: true, Partial: true, Uncertain: true,
		ChangedSections: []string{"blk_001"}, Revision: "2", OperationID: op,
		Cause: context.Canceled,
	}
	outer := &mapL1DetailsError{
		details: map[string]any{"code": dockernel.CodeRequestCancelled, "phase": "worker_run", "reason": "cancelled"},
		cause:   inner,
	}
	got := errorL1Details(outer)
	if got["phase"] != "doc_commit" || got["action"] != "doc_patch" {
		t.Fatalf("inner phase/action did not win: %+v", got)
	}
	if got["operation_id"] != op || got["revision"] != "2" || got["write_started"] != true || got["partial"] != true {
		t.Fatalf("inner write facts missing: %+v", got)
	}
	if got["code"] != dockernel.CodeRequestCancelled || got["error_code"] != dockernel.CodeRequestCancelled {
		t.Fatalf("outer terminal code not synchronized: %+v", got)
	}
}

func TestCancelAndTimeoutDoNotTripRedactionBreaker(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "cancel", err: context.Canceled},
		{name: "deadline", err: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newSidecarTestConfig()
			cfg.Sidecar.RedactionBreakerThreshold = 1
			var calls atomic.Int32
			worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
				if calls.Add(1) == 1 {
					return SidecarWorkerResult{}, tc.err
				}
				return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": "已完成。"}}, nil
			}}
			srv := NewServer(cfg, nil, nil, worker)
			first := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
				"mode": "research", "asset_ref": "repo_main", "task_brief": "first",
			})
			if !first.isError {
				t.Fatalf("first call should stop: %s", first.raw)
			}
			second := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
				"mode": "research", "asset_ref": "repo_main", "task_brief": "second",
			})
			if strings.Contains(second.raw, CodeRedactionCircuitOpen) {
				t.Fatalf("%s incorrectly tripped the redaction breaker: %s", tc.name, second.raw)
			}
			if second.isError {
				t.Fatalf("follow-up should succeed: %s", second.raw)
			}
		})
	}
}

func TestMCPErrorFrameWhitelistAndFinalCheck(t *testing.T) {
	const marker = "PROVIDER_CANARY_7F3A"
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &mapL1DetailsError{details: map[string]any{
			"code":             "DOC_PATCH_FAILED",
			"phase":            "doc_commit",
			"action":           "doc_patch",
			"reason":           "provider_error",
			"revision":         "rev/../../" + marker,
			"current_revision": "https://internal.example/" + marker,
			"operation_id":     "op-2",
			"changed_sections": []any{"blk_001", "BAD SECTION " + marker},
			"provider_code":    marker,
			"exit_code":        999,
			"stderr_sha256":    marker,
			"detail":           "/home/u/private/" + marker,
			"cause":            marker,
			"stderr_tail":      marker,
			"future_unknown":   marker,
			"write_started":    true,
			"unknown_bool":     true,
		}}
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "写入",
	})
	if !reply.isError || !strings.Contains(reply.raw, "DOC_PATCH_FAILED") {
		t.Fatalf("stable error code missing: %s", reply.raw)
	}
	for _, forbidden := range []string{marker, "/home/u", "op-2", "BAD SECTION", "stderr_tail", "future_unknown", "unknown_bool", "detail"} {
		if strings.Contains(reply.raw, forbidden) {
			t.Fatalf("error frame leaked %q: %s", forbidden, reply.raw)
		}
	}
	var body struct {
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &body); err != nil {
		t.Fatal(err)
	}
	sc := body.Structured
	if sc["phase"] != "doc_commit" || sc["action"] != "doc_patch" || sc["write_started"] != true {
		t.Fatalf("safe lifecycle facts dropped: %+v", sc)
	}
	changed, _ := sc["changed_sections"].([]any)
	if len(changed) != 1 || changed[0] != "blk_001" {
		t.Fatalf("section whitelist wrong: %+v", sc["changed_sections"])
	}
	if _, exists := sc["worker_budget"]; !exists {
		t.Fatalf("worker error frame must retain live budget: %+v", sc)
	}
}
