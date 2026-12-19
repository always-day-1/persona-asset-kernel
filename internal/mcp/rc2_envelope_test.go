package mcp

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// RC2 integration (WP6 x WP2/WP10): WP6 attaches the live worker_budget to
// every l2_worker_run error frame, so structuredContent now exists for plain
// errors too. It must still name the stable code, otherwise a client that
// reads structuredContent first (the WP10 red-team harness, L1 hosts) loses
// OUTBOUND_REDACTION_BLOCKED and reports a block as a pass-through.
func TestRC2ErrorFrameStructuredContentCarriesCode(t *testing.T) {
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, errors.New(redaction.CodeBlocked)
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	reply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "inspect",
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
	if !reply.isError || len(body.Content) != 1 || body.Content[0].Text != redaction.CodeBlocked {
		t.Fatalf("blocked frame text wrong: %s", reply.raw)
	}
	sc := body.Structured
	if sc["error_code"] != redaction.CodeBlocked || sc["code"] != redaction.CodeBlocked {
		t.Fatalf("structuredContent must carry the stable code: %+v", sc)
	}
	if b, _ := sc["worker_budget"].(map[string]any); b == nil || b["scope"] != "daemon_process" {
		t.Fatalf("live worker_budget missing: %+v", sc)
	}
}
