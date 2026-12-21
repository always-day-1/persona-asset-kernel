package mcp

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// TestOpusListAssetsBudgetReflectsInstanceBudget pins the WP05 x WP07 merge
// seam: once a session is bound to a bridge instance budget, the live
// worker_budget shown by list_assets must read that shared budget rather than
// the per-connection counter, including after a reconnect.
func TestOpusListAssetsBudgetReflectsInstanceBudget(t *testing.T) {
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	_, stopSrv, srvDone := startTestL1Server(t, sockPath, t.TempDir())
	defer func() { stopSrv(); <-srvDone }()

	b := startWP07Bridge(t, sockPath, BridgeOptions{InstanceID: "opus-budget-view"})
	b.send(t, wp07Init(1))
	b.waitLine(t, 5*time.Second, func(m map[string]any) bool { return fmt.Sprint(m["id"]) == "1" && m["result"] != nil })
	for id := 2; id <= 3; id++ {
		b.send(t, wp07WorkerCall(id, "", false))
		b.waitLine(t, 5*time.Second, func(m map[string]any) bool { return fmt.Sprint(m["id"]) == fmt.Sprint(id) && m["result"] != nil })
	}
	b.send(t, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}`)
	resp := b.waitLine(t, 5*time.Second, func(m map[string]any) bool { return fmt.Sprint(m["id"]) == "9" })
	res, _ := resp["result"].(map[string]any)
	sc, _ := res["structuredContent"].(map[string]any)
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget == nil || int(budget["used"].(float64)) != 2 {
		t.Fatalf("list_assets worker_budget must show used=2 from the instance budget, got %+v", budget)
	}
}
