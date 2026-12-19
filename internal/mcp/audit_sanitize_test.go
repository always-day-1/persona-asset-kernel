package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestDeniedPoolAndUnknownRefNeverEnterResponseOrAudit(t *testing.T) {
	const poolMarker = "POOL_CANARY_7F3A"
	const refMarker = "REF_CANARY_7F3A"
	cfg := newSidecarTestConfig()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, _ := auditlog.New(logPath)
	srv := NewServer(cfg, nil, nil, &stubSidecarWorker{})
	srv.SetSecurityLogger(logger)

	poolReply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "pool": poolMarker, "task_brief": "inspect",
	})
	if !poolReply.isError || !strings.Contains(poolReply.raw, "INNER_LLM_POOL_DENIED") {
		t.Fatalf("pool denial must keep its recovery code: %s", poolReply.raw)
	}
	refReply := callTool(t, srv, tier.L1, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": refMarker, "task_brief": "inspect",
	})
	if !refReply.isError || !strings.Contains(refReply.raw, "ASSET_REF_UNKNOWN") {
		t.Fatalf("unknown ref must keep its recovery code: %s", refReply.raw)
	}
	if strings.Contains(poolReply.raw, poolMarker) || strings.Contains(refReply.raw, refMarker) {
		t.Fatalf("responses echoed rejected values: pool=%s ref=%s", poolReply.raw, refReply.raw)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), poolMarker) || strings.Contains(string(raw), refMarker) {
		t.Fatalf("audit log contains rejected marker: %s", raw)
	}
	var sawPool, sawRef bool
	for _, ev := range wp6ReadEvents(t, logPath) {
		if ev["event"] != auditlog.EventSecurityDecision {
			continue
		}
		switch ev["decision"] {
		case auditlog.DecisionPoolDenied:
			sawPool = true
			if _, exists := ev["requested_pool"]; exists {
				t.Fatalf("requested_pool must never be logged: %+v", ev)
			}
			if ev["pool_override_rejected"] != true {
				t.Fatalf("pool denial must carry boolean rejection marker: %+v", ev)
			}
		case auditlog.DecisionRefUnknown:
			sawRef = true
			if _, exists := ev["asset_ref"]; exists {
				t.Fatalf("unknown asset_ref must be omitted: %+v", ev)
			}
			if ev["asset_ref_unknown"] != true {
				t.Fatalf("unknown ref marker missing: %+v", ev)
			}
		}
	}
	if !sawPool || !sawRef {
		t.Fatalf("missing pool/ref decisions: pool=%v ref=%v events=%+v", sawPool, sawRef, wp6ReadEvents(t, logPath))
	}
}
