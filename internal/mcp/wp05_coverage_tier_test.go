package mcp

import (
	"context"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestWP05NormalizeFocusCoverageComputesUncoveredQ(t *testing.T) {
	out := map[string]any{
		"findings": []any{
			map[string]any{"claim": "a"},
			map[string]any{"claim": "b"},
		},
		"coverage": []any{
			map[string]any{"q": float64(1), "status": "answered", "finding": float64(1)},
			map[string]any{"q": float64(2), "status": "PARTIAL", "finding": float64(2)},
			// q3 omitted -> completed unverified
			// invalid entries below must be ignored
			map[string]any{"q": float64(0), "status": "answered"},
			map[string]any{"q": float64(99), "status": "answered"},
			map[string]any{"q": float64(3), "status": "bogus"},
			map[string]any{"q": "2", "status": "answered"},                               // duplicate q2: first wins
			map[string]any{"q": float64(1), "status": "answered", "finding": float64(5)}, // out of range
		},
	}
	normalizeFocusCoverage(out, []string{"q1", "q2", "q3"})

	cov := out["coverage"].([]focusCoverageItem)
	if len(cov) != 3 {
		t.Fatalf("coverage must be total 3 entries, got %+v", cov)
	}
	if cov[0] != (focusCoverageItem{Q: 1, Status: "answered", Finding: 1}) {
		t.Fatalf("q1 normalized wrong: %+v", cov[0])
	}
	if cov[1].Q != 2 || cov[1].Status != "partial" || cov[1].Finding != 2 {
		t.Fatalf("q2 normalized wrong: %+v", cov[1])
	}
	if cov[2] != (focusCoverageItem{Q: 3, Status: "unverified"}) {
		t.Fatalf("q3 must default unverified: %+v", cov[2])
	}
	uncovered := out["uncovered_q"].([]int)
	if len(uncovered) != 2 || uncovered[0] != 2 || uncovered[1] != 3 {
		t.Fatalf("uncovered_q=%v want [2 3]", uncovered)
	}
}

func TestWP05CoverageAbsentIsLeftUntouched(t *testing.T) {
	out := map[string]any{"findings": []any{}}
	normalizeFocusCoverage(out, []string{"only"})
	if _, ok := out["coverage"]; ok {
		t.Fatal("coverage must not be synthesized when worker omits it")
	}
	if _, ok := out["uncovered_q"]; ok {
		t.Fatal("uncovered_q must not be emitted without a coverage report")
	}
}

func TestWP05CoverageEndToEndInWorkerResponse(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{
		fn: func(req SidecarWorkerRequest) (SidecarWorkerResult, error) {
			return SidecarWorkerResult{Payload: map[string]any{
				"status": "OK",
				"findings": []any{
					map[string]any{"path": "internal/x.go", "claim": "verified"},
				},
				"coverage": []any{
					map[string]any{"q": 1, "status": "answered", "finding": 1},
					map[string]any{"q": 2, "status": "unverified"},
				},
			}}, nil
		},
	}
	srv := NewServer(cfg, nil, nil, worker)
	resp := wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "audit two questions",
		"focus_questions": []string{"does x exist", "edge case y"},
	})
	res := wpResult(t, resp)
	if res["isError"] == true {
		t.Fatalf("unexpected error: %+v", res)
	}
	sc, ok := res["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("missing structuredContent: %+v", res)
	}
	cov, ok := sc["coverage"].([]any)
	if !ok || len(cov) != 2 {
		t.Fatalf("structured coverage missing: %+v", sc["coverage"])
	}
	uncovered, _ := sc["uncovered_q"].([]any)
	if len(uncovered) != 1 || uncovered[0].(float64) != 2 {
		t.Fatalf("uncovered_q=%v want [2]", uncovered)
	}
	// Coverage must survive the outbound gate and reach structured content.
	if sc["worker_budget"] == nil {
		t.Fatal("worker_budget still required on success")
	}
}

func TestWP05L2TransportCannotNestDispatchWorker(t *testing.T) {
	cfg := newSidecarTestConfig()
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})

	// tools/list on L2 omits l2_worker_run but may keep the read-only card.
	specs := srv.ToolSpecs(tier.L2)
	var names []string
	for _, sp := range specs {
		names = append(names, sp["name"].(string))
	}
	for _, n := range names {
		if n == "l2_worker_run" {
			t.Fatalf("l2_worker_run must not be visible on L2 transport: %v", names)
		}
	}
	if len(names) != 1 || names[0] != "list_assets" {
		t.Fatalf("L2 tool inventory=%v want only list_assets", names)
	}

	// Direct tools/call on L2 is rejected at the tier boundary (-32001).
	raw := []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"research","asset_ref":"repo_main","task_brief":"nested"}}}`)
	resp := srv.HandleMessage(context.Background(), tier.L2, raw)
	if resp == nil || resp.Error == nil {
		t.Fatalf("expected JSON-RPC tier error, got %+v", resp)
	}
	if resp.Error.Code != CodeTierMethodForbidden {
		t.Fatalf("code=%d want %d", resp.Error.Code, CodeTierMethodForbidden)
	}

	// L1 still dispatches both tools.
	l1Specs := srv.ToolSpecs(tier.L1)
	if len(l1Specs) != 2 {
		t.Fatalf("L1 must keep both tools, got %d", len(l1Specs))
	}
	l1Resp := wpCall(t, srv, withSession(context.Background()), "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "ok",
	})
	if wpResult(t, l1Resp)["isError"] == true {
		t.Fatalf("L1 dispatch must still work: %+v", l1Resp)
	}
}
