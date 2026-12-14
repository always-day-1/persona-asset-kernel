package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/assertion"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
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
	for index, tool := range srv.tools {
		if tool.name == "doc_meta" {
			srv.tools[index].handler = func(context.Context, tier.Tier, json.RawMessage) (any, error) {
				time.Sleep(400 * time.Millisecond)
				return map[string]any{"ok": true}, nil
			}
		}
	}
	l1, _, stop := startDualSockets(t, srv)
	defer stop()
	c := dialSock(t, l1)
	defer c.conn.Close()
	if rep, err := c.tool("doc_meta", map[string]any{"doc_ref": "spec1"}); err != nil || rep.Error != nil || strings.Contains(string(rep.Result), `"isError":true`) {
		t.Fatalf("long call cut by idle timeout: %v %s", err, rep.Result)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := c.call("ping", nil); err == nil {
		t.Fatal("idle session stayed open")
	}
}

func TestL1TaskIDCheckedBeforeAnyWrite(t *testing.T) {
	root := t.TempDir()
	for env, dir := range map[string]string{llm.WitnessDirEnv: "witness", assertion.DirEnv: "assertions", "ASSET_KERNEL_DOC_JOURNAL_DIR": "journal"} {
		t.Setenv(env, filepath.Join(root, dir))
	}
	srv := newTestServer()
	var calls atomic.Int32
	for index, tool := range srv.tools {
		if tool.name == "doc_exec_packet" {
			srv.tools[index].handler = func(context.Context, tier.Tier, json.RawMessage) (any, error) {
				calls.Add(1)
				return map[string]any{"ok": true}, nil
			}
		}
	}
	for _, id := range []string{"/a/b", "a/b", "a..b", ".hidden", "x y", strings.Repeat("a", 65), "id-in-d-1-token"} {
		if id == "id-in-d-1-token" {
			srv.cfg.Domains.ControlledDocs = []string{"in-d-1-token"}
		}
		args := map[string]any{"task_id": id, "doc_ref": "spec1", "intent": "edit", "allowed_sections": []string{"s1"}}
		params, _ := json.Marshal(map[string]any{"name": "doc_exec_packet", "arguments": args})
		result, _ := json.Marshal(srv.handleToolCall(context.Background(), tier.L1, json.RawMessage("1"), params).Result)
		reason := "INVALID_TASK_ID"
		if strings.HasPrefix(id, "id-in") {
			reason = "ASSET_RAW_IDENTIFIER_DENIED"
		}
		if !strings.Contains(string(result), `"isError":true`) || !strings.Contains(string(result), reason) || strings.Contains(string(result), id) && len(id) > 3 {
			t.Fatalf("task_id %q: %s", id, result)
		}
	}
	srv.cfg.Domains.ControlledDocs = []string{"d-1"}
	if calls.Load() != 0 {
		t.Fatal("handler ran for an invalid task_id")
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("invalid task_id wrote %d entries", len(entries))
	}
	if reply := callTool(t, srv, tier.L1, "doc_exec_packet", map[string]any{"task_id": "fix-1.v2", "doc_ref": "spec1", "intent": "edit", "allowed_sections": []string{"s1"}}); reply.isError || calls.Load() != 1 {
		t.Fatalf("valid task_id refused: %+v", reply)
	}
}

func TestL1RequestDeniesConfiguredSecrets(t *testing.T) {
	srv := newTestServer()
	srv.cfg.Domains.ControlledDocs = []string{"DocTokenAbc123XYZ"}
	for _, intent := range []string{"读取doctokenabc123xyz章节", "see DOCTOKENABC123XYZ"} {
		params, _ := json.Marshal(map[string]any{"name": "doc_meta", "arguments": map[string]any{"doc_ref": "spec1", "intent": intent}})
		result, _ := json.Marshal(srv.handleToolCall(context.Background(), tier.L1, json.RawMessage("1"), params).Result)
		if !strings.Contains(string(result), "ASSET_RAW_IDENTIFIER_DENIED") {
			t.Fatalf("%q: %s", intent, result)
		}
	}
}
