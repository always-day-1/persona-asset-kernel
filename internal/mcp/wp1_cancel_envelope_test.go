package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// B3 #7: a typed DOC_COMMIT_TIMEOUT and a bare context.Canceled must both reach
// L1 as stable codes with structured lifecycle fields, and the worker_run audit
// category must be timeout/cancelled rather than error/KERNEL_ERROR.
func TestWP1CancelAndTimeoutEnvelopeAndAudit(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := auditlog.New(auditPath)
	if err != nil {
		t.Fatal(err)
	}

	timeoutWorker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &dockernel.DocCommitError{
			Code:         dockernel.CodeCommitTimeout,
			Phase:        "doc_commit",
			Action:       "doc_meta",
			Reason:       "deadline_exceeded",
			WriteStarted: false,
			OperationID:  "fedcba9876543210fedcba9876543210",
		}
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, timeoutWorker)
	srv.security = logger
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "超时",
	})
	if !reply.isError {
		t.Fatalf("timeout should be an error result: %s", reply.raw)
	}
	var tb struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &tb); err != nil {
		t.Fatal(err)
	}
	if len(tb.Content) != 1 || tb.Content[0].Text != dockernel.CodeCommitTimeout {
		t.Fatalf("text code wrong: %+v", tb.Content)
	}
	if tb.Structured["code"] != dockernel.CodeCommitTimeout ||
		tb.Structured["phase"] != "doc_commit" || tb.Structured["action"] != "doc_meta" ||
		tb.Structured["reason"] != "deadline_exceeded" {
		t.Fatalf("timeout envelope fields wrong: %+v", tb.Structured)
	}
	if tb.Structured["write_started"] == true {
		t.Fatal("write_started must be false/absent for pre-write meta timeout")
	}
	if tb.Structured["started"] != true || tb.Structured["budget_reserved"] != true {
		t.Fatalf("dispatched call should mark started/budget_reserved: %+v", tb.Structured)
	}

	cancelWorker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, context.Canceled
	}}
	srv2 := NewServer(newSidecarTestConfig(), nil, nil, cancelWorker)
	srv2.security = logger
	reply2 := callTool(t, srv2, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "取消",
	})
	if !reply2.isError {
		t.Fatalf("cancel should be an error result: %s", reply2.raw)
	}
	var cb struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply2.raw), &cb); err != nil {
		t.Fatal(err)
	}
	if len(cb.Content) != 1 || cb.Content[0].Text != dockernel.CodeRequestCancelled {
		t.Fatalf("bare context.Canceled must map to REQUEST_CANCELLED, got %+v", cb.Content)
	}
	if cb.Structured["code"] != dockernel.CodeRequestCancelled ||
		cb.Structured["started"] != true || cb.Structured["budget_reserved"] != true {
		t.Fatalf("cancel envelope wrong: %+v", cb.Structured)
	}

	// Direct classifier checks (the audit defer uses these exact functions).
	if cat := workerRunCategory(context.Canceled); cat != auditlog.ResultCancelled {
		t.Fatalf("cancel category=%s", cat)
	}
	if cat := workerRunCategory(context.DeadlineExceeded); cat != auditlog.ResultTimeout {
		t.Fatalf("deadline category=%s", cat)
	}
	if code := workerErrorCode(context.Canceled); code != dockernel.CodeRequestCancelled {
		t.Fatalf("cancel audit code=%s", code)
	}

	// Read the two worker_run audit lines and assert categories/codes.
	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cats := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev map[string]any
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		if ev["event"] == auditlog.EventWorkerRun {
			cats[ev["error_code"].(string)] = ev["result"].(string)
		}
	}
	if cats[dockernel.CodeCommitTimeout] != auditlog.ResultTimeout {
		t.Fatalf("timeout audit must be result=timeout, got %+v", cats)
	}
	if cats[dockernel.CodeRequestCancelled] != auditlog.ResultCancelled {
		t.Fatalf("cancel audit must be result=cancelled, got %+v", cats)
	}
}

// RC2 integration: a cancel that interrupts a doc commit after the first
// acknowledged section answers through the unified WP6 cancellation frame
// (REQUEST_CANCELLED, started/budget_reserved, live worker_budget) and still
// carries the WP1 lifecycle facts L1 needs before deciding to retry.
func TestRC2CancelFrameKeepsDocLifecycleFacts(t *testing.T) {
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, &dockernel.DocCommitError{
			Code:            dockernel.CodeRequestCancelled,
			Phase:           "doc_commit",
			Action:          "doc_patch",
			Reason:          "cancelled",
			WriteStarted:    true,
			Partial:         true,
			ChangedSections: []string{"s1"},
			OperationID:     "0123456789abcdef0123456789abcdef",
			Cause:           context.Canceled,
		}
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "doc", "asset_ref": "target_doc", "task_brief": "取消写入",
	})
	var body struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Structured map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal([]byte(reply.raw), &body); err != nil {
		t.Fatal(err)
	}
	sc := body.Structured
	if len(body.Content) != 1 || body.Content[0].Text != CodeRequestCancelled || sc["code"] != CodeRequestCancelled {
		t.Fatalf("cancel frame code wrong: %s", reply.raw)
	}
	if sc["started"] != true || sc["budget_reserved"] != true {
		t.Fatalf("started/budget_reserved wrong: %+v", sc)
	}
	if b, _ := sc["worker_budget"].(map[string]any); b == nil || b["scope"] != "daemon_process" {
		t.Fatalf("live worker_budget missing: %+v", sc)
	}
	if sc["write_started"] != true || sc["partial"] != true || sc["operation_id"] != "0123456789abcdef0123456789abcdef" || sc["phase"] != "doc_commit" {
		t.Fatalf("doc lifecycle facts dropped from cancel frame: %+v", sc)
	}
	if cs, _ := sc["changed_sections"].([]any); len(cs) != 1 || cs[0] != "s1" {
		t.Fatalf("changed_sections dropped: %+v", sc)
	}
}
