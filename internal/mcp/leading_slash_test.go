package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestL1LeadingSlashPathIsRecoverableAndNamesField(t *testing.T) {
	srv := newTestServer()
	calls := 0
	srv.sidecarWorker = &stubSidecarWorker{fn: func(req SidecarWorkerRequest) (SidecarWorkerResult, error) {
		calls++
		return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": "ok"}}, nil
	}}
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "code", "asset_ref": "main", "task_brief": "fix the retry loop",
		"focus_questions": []string{"cover internal/x/retry.go", "also check /internal/x/backoff.go"},
	})
	if !reply.isError || calls != 0 {
		t.Fatalf("leading-slash argument dispatched: %+v calls=%d", reply, calls)
	}
	for _, want := range []string{"PLAN_A_ABS_PATH_DENIED", `"recoverable":true`, "CHECK_FOCUS_QUESTIONS_1", "LEADING_SLASH_PATH", `"field":"focus_questions[1]"`, "repository-relative"} {
		if !strings.Contains(reply.raw, want) {
			t.Fatalf("missing %q in %s", want, reply.raw)
		}
	}
	if strings.Contains(reply.raw, "backoff.go") {
		t.Fatalf("refused value echoed: %s", reply.raw)
	}
	ok := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "code", "asset_ref": "main", "task_brief": "fix internal/x/retry.go and the api route",
	})
	if ok.isError || calls != 1 {
		t.Fatalf("relative brief refused: %+v", ok)
	}
}

func TestBridgePreflightRefusesLeadingSlashPathLocally(t *testing.T) {
	args, _ := json.Marshal(map[string]any{"mode": "research", "asset_ref": "main", "task_brief": "trace /api/v1/orders handler"})
	rejected := PreflightL1RegisteredRefs("l2_worker_run", args, &RegisteredRefs{AssetKnown: true, AssetRefs: map[string]struct{}{"main": {}}})
	if rejected == nil {
		t.Fatal("leading-slash brief forwarded")
	}
	payload, _ := json.Marshal(rejected.Result)
	if !strings.Contains(string(payload), "PLAN_A_ABS_PATH_DENIED") || !strings.Contains(string(payload), `"recoverable":true`) || strings.Contains(string(payload), "orders") {
		t.Fatalf("unexpected bridge rejection %s", payload)
	}
	clean, _ := json.Marshal(map[string]any{"mode": "research", "asset_ref": "main", "task_brief": "trace the orders api route"})
	if rejected := PreflightL1RegisteredRefs("l2_worker_run", clean, &RegisteredRefs{AssetKnown: true, AssetRefs: map[string]struct{}{"main": {}}}); rejected != nil {
		t.Fatalf("clean brief refused: %+v", rejected)
	}
}
