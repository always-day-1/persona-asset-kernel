package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

func TestTierPoolsIsolated(t *testing.T) {
	srv := newTestServer()
	l1, l2, stop := startDualSockets(t, srv)
	defer stop()
	var held []*sockClient
	defer func() {
		for _, c := range held {
			c.conn.Close()
		}
	}()
	for range MaxTierConnections {
		c := dialSock(t, l1)
		held = append(held, c)
		if rep, err := c.call("ping", nil); err != nil || rep.Error != nil {
			t.Fatalf("L1 ping: %v %+v", err, rep.Error)
		}
	}
	extra := dialSock(t, l1)
	defer extra.conn.Close()
	if _, err := extra.call("ping", nil); err == nil {
		t.Fatal("L1 accepted a session beyond its pool")
	}
	control := dialSock(t, l2)
	defer control.conn.Close()
	if rep, err := control.call("ping", nil); err != nil || rep.Error != nil {
		t.Fatalf("saturated L1 starved L2: %v %+v", err, rep.Error)
	}
}

func TestIdleSessionClosedButRunningCallKept(t *testing.T) {
	srv := newTestServer()
	srv.idleTimeout = 150 * time.Millisecond
	srv.sidecarWorker = &stubSidecarWorker{
		fn: func(req SidecarWorkerRequest) (SidecarWorkerResult, error) {
			time.Sleep(400 * time.Millisecond)
			return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": "done"}}, nil
		},
	}
	l1, _, stop := startDualSockets(t, srv)
	defer stop()
	c := dialSock(t, l1)
	defer c.conn.Close()
	if rep, err := c.tool("l2_worker_run", map[string]any{"mode": "research", "asset_ref": "main", "task_brief": "slow"}); err != nil || rep.Error != nil || strings.Contains(string(rep.Result), `"isError":true`) {
		t.Fatalf("long call cut by idle timeout: %v %s", err, rep.Result)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := c.call("ping", nil); err == nil {
		t.Fatal("idle session stayed open")
	}
}

func TestL1RequestDeniesConfiguredSecrets(t *testing.T) {
	srv := newTestServer()
	srv.cfg.Domains.ControlledDocs = []string{"DocTokenAbc123XYZ"}
	for _, brief := range []string{"读取doctokenabc123xyz章节", "see DOCTOKENABC123XYZ"} {
		params, _ := json.Marshal(map[string]any{
			"name":      "l2_worker_run",
			"arguments": map[string]any{"mode": "doc", "asset_ref": "spec1", "task_brief": brief},
		})
		result, _ := json.Marshal(srv.handleToolCall(withSession(context.Background()), tier.L1, json.RawMessage("1"), params).Result)
		if !strings.Contains(string(result), "ASSET_RAW_IDENTIFIER_DENIED") {
			t.Fatalf("%q: %s", brief, result)
		}
	}
}
