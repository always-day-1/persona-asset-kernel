package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestOpusComboDefaultBudgetThenOversizedFrames closes PAK12-BUDGET-04-COMBOTEST:
// with the default per-instance budget, five worker calls succeed, then 9 MiB
// and 16 MiB frames return -32011 on the same connection without tearing it
// down; the budget is not reset by the oversized frames nor by a fresh
// connection carrying the same bridge instance id, so the sixth call is still
// refused.
func TestOpusComboDefaultBudgetThenOversizedFrames(t *testing.T) {
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	srv, stopSrv, srvDone := startTestL1Server(t, sockPath, t.TempDir())
	defer func() { stopSrv(); <-srvDone }()
	maxCalls := srv.cfg.Sidecar.MaxWorkerCalls
	if maxCalls != 5 {
		t.Fatalf("test assumes the default budget of 5, got %d", maxCalls)
	}
	const instance = "opus-combo-instance"
	initFrame := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"combo","version":"1","bridgeInstanceId":%q}}}`, instance)

	dial := func() (net.Conn, func(string), func() map[string]any) {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(conn)
		send := func(line string) {
			t.Helper()
			if _, err := io.WriteString(conn, line+"\n"); err != nil {
				t.Fatalf("write: %v", err)
			}
		}
		read := func() map[string]any {
			t.Helper()
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			raw, err := r.ReadBytes('\n')
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			var msg map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(raw), &msg); err != nil {
				t.Fatalf("decode: %v", err)
			}
			return msg
		}
		send(initFrame)
		if msg := read(); msg["result"] == nil {
			t.Fatalf("init failed: %+v", msg)
		}
		send(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		return conn, send, read
	}
	firstText := func(msg map[string]any) string {
		res, _ := msg["result"].(map[string]any)
		content, _ := res["content"].([]any)
		if len(content) == 0 {
			return ""
		}
		c, _ := content[0].(map[string]any)
		s, _ := c["text"].(string)
		return s
	}

	conn, send, read := dial()
	for i := 1; i <= maxCalls; i++ {
		send(wp07WorkerCall(10+i, "", false))
		msg := read()
		res, _ := msg["result"].(map[string]any)
		if res == nil || res["isError"] == true {
			t.Fatalf("call %d should succeed: %+v", i, msg)
		}
	}
	for _, size := range []int{9 << 20, 16 << 20} {
		pad := strings.Repeat("a", size)
		send(`{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"l2_worker_run","arguments":{"mode":"research","asset_ref":"main","task_brief":"` + pad + `"}}}`)
		msg := read()
		errObj, _ := msg["error"].(map[string]any)
		if errObj == nil || int(errObj["code"].(float64)) != CodeFrameTooLarge {
			t.Fatalf("size %d: want -32011, got %+v", size, msg)
		}
	}
	send(`{"jsonrpc":"2.0","id":95,"method":"ping","params":{}}`)
	if msg := read(); msg["result"] == nil {
		t.Fatalf("connection must survive oversized frames: %+v", msg)
	}
	send(wp07WorkerCall(96, "", false))
	if text := firstText(read()); !strings.Contains(text, "WORKER_CALL_BUDGET_EXCEEDED") {
		t.Fatalf("sixth call on same connection must be refused, got %q", text)
	}
	conn.Close()

	// A fresh connection with the same instance id must not reset the budget.
	conn2, send2, read2 := dial()
	defer conn2.Close()
	send2(wp07WorkerCall(97, "", false))
	if text := firstText(read2()); !strings.Contains(text, "WORKER_CALL_BUDGET_EXCEEDED") {
		t.Fatalf("sixth call after reconnect must be refused, got %q", text)
	}
}
