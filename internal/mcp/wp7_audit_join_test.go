package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/runid"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

type wp7CaptureWorker struct {
	seenCtxID string
	seenReqID string
}

func (w *wp7CaptureWorker) Run(ctx context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error) {
	w.seenCtxID = runid.FromContext(ctx)
	w.seenReqID = req.WorkerRunID
	return SidecarWorkerResult{
		Payload: map[string]any{"status": "OK", "summary": "done"},
		Timing: WorkerTiming{
			WalkMs: 3, IndexMs: 11, TokenizeMs: 4, IndexApplicable: true, CacheStatus: "disabled",
			GateBuildMs: 12, GateEnforceMs: 5, GateMs: 17, AgentSessionMs: 900,
		},
	}, nil
}

func TestWP7WorkerRunIDJoinsAuditEventAndContextButNotResponse(t *testing.T) {
	worker := &wp7CaptureWorker{}
	srv, logPath := newEventServer(t, worker)

	rawReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{
			"name": "l2_worker_run",
			"arguments": map[string]any{
				"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
			},
		},
	})
	resp := srv.HandleMessage(withSession(context.Background()), tier.L1, rawReq)
	if resp.Error != nil {
		t.Fatalf("call failed: %+v", resp.Error)
	}

	if worker.seenCtxID == "" || worker.seenReqID == "" {
		t.Fatalf("worker did not receive run id: ctx=%q req=%q", worker.seenCtxID, worker.seenReqID)
	}
	if worker.seenCtxID != worker.seenReqID {
		t.Fatalf("ctx id %q != req id %q", worker.seenCtxID, worker.seenReqID)
	}
	if !strings.HasPrefix(worker.seenCtxID, "wr_") {
		t.Fatalf("id not opaque run id: %q", worker.seenCtxID)
	}

	// Parse the worker_run audit event and assert the same id + timing.
	log := readEventLog(t, logPath)
	var event map[string]any
	found := false
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		var candidate map[string]any
		if json.Unmarshal([]byte(line), &candidate) != nil {
			continue
		}
		if candidate["event"] == "worker_run" {
			event = candidate
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no worker_run event: %s", log)
	}
	if event["worker_run_id"] != worker.seenCtxID {
		t.Fatalf("audit worker_run_id=%v want %s", event["worker_run_id"], worker.seenCtxID)
	}
	timing, ok := event["timing"].(map[string]any)
	if !ok {
		t.Fatalf("audit event missing timing object: %#v", event["timing"])
	}
	for _, key := range []string{"walk_ms", "index_ms", "tokenize_ms", "gate_build_ms", "gate_enforce_ms", "gate_ms", "agent_session_ms", "cache_status", "index_applicable"} {
		if _, ok := timing[key]; !ok {
			t.Fatalf("audit timing missing %s: %+v", key, timing)
		}
	}
	if timing["gate_ms"].(float64) != 17 {
		t.Fatalf("gate_ms=%v want 17", timing["gate_ms"])
	}

	// The id must not appear in the L1 response bytes.
	respBytes, _ := json.Marshal(resp)
	if strings.Contains(string(respBytes), worker.seenCtxID) || strings.Contains(string(respBytes), "worker_run_id") {
		t.Fatalf("worker_run_id leaked into L1 response: %s", respBytes)
	}
}
