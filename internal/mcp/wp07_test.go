package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// ---- shared helpers ----

type wp07Bridge struct {
	in     *io.PipeWriter
	lines  <-chan []byte
	done   chan error
	cancel context.CancelFunc
}

func startWP07Bridge(t *testing.T, sockPath string, opts BridgeOptions) *wp07Bridge {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	opts.SocketPath = sockPath
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	b := &wp07Bridge{in: inW, done: make(chan error, 1), cancel: cancel}
	go func() {
		b.done <- RunBridge(ctx, opts, inR, outW)
		_ = outW.Close()
	}()
	ch := make(chan []byte, 128)
	b.lines = ch
	go func() {
		r := bufio.NewReader(outR)
		for {
			line, err := r.ReadBytes('\n')
			if len(line) > 0 {
				select {
				case ch <- append([]byte(nil), line...):
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		select {
		case <-b.done:
		case <-time.After(2 * time.Second):
		}
	})
	return b
}

func (b *wp07Bridge) send(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(b.in, line+"\n"); err != nil {
		t.Fatalf("write bridge stdin: %v", err)
	}
}

func (b *wp07Bridge) waitLine(t *testing.T, timeout time.Duration, match func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("timed out waiting for bridge line")
		}
		select {
		case raw := <-b.lines:
			var msg map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(raw), &msg); err != nil {
				t.Fatalf("decode bridge line %q: %v", string(raw), err)
			}
			if match == nil || match(msg) {
				return msg
			}
		case <-time.After(remaining):
			t.Fatalf("timed out waiting for matching bridge line")
		}
	}
}

func (b *wp07Bridge) drainFor(d time.Duration) []map[string]any {
	var out []map[string]any
	deadline := time.Now().Add(d)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return out
		}
		select {
		case raw := <-b.lines:
			var msg map[string]any
			_ = json.Unmarshal(bytes.TrimSpace(raw), &msg)
			out = append(out, msg)
		case <-time.After(remaining):
			return out
		}
	}
}

func wp07Init(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"wp07-test","version":"1"}}}`, id)
}

func wp07WorkerCall(id int, token string, hold bool) string {
	meta := ""
	if token != "" {
		meta = fmt.Sprintf(`,"_meta":{"progressToken":%q}`, token)
	}
	extra := ""
	if hold {
		extra = `,"hold":true`
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"l2_worker_run"%s,"arguments":{"mode":"research","asset_ref":"main","task_brief":"inspect modules"%s}}}`,
		id, meta, extra)
}

// ---- progress keepalive ----

type wp07GateWorker struct {
	mu      sync.Mutex
	gate    chan struct{}
	started chan struct{}
}

func (w *wp07GateWorker) Run(ctx context.Context, _ SidecarWorkerRequest) (SidecarWorkerResult, error) {
	w.mu.Lock()
	gate, started := w.gate, w.started
	w.mu.Unlock()
	if started != nil {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	select {
	case <-gate:
		return okPayload("done"), nil
	case <-ctx.Done():
		return SidecarWorkerResult{}, ctx.Err()
	}
}

func (w *wp07GateWorker) arm() {
	w.mu.Lock()
	w.gate = make(chan struct{})
	w.started = make(chan struct{})
	w.mu.Unlock()
}

func (w *wp07GateWorker) release() {
	w.mu.Lock()
	gate := w.gate
	w.mu.Unlock()
	if gate != nil {
		close(gate)
	}
}

func TestWP07ProgressKeepaliveStopsOnResponseAndSkipsNoToken(t *testing.T) {
	repoRoot := t.TempDir()
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	srv := newTestServer(repoRoot)
	worker := &wp07GateWorker{}
	srv.sidecarWorker = worker
	tl, err := ListenUnix(sockPath, tier.L1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListeners(ctx, tl) }()
	defer func() { cancel(); <-srvDone }()

	b := startWP07Bridge(t, sockPath, BridgeOptions{ProgressInterval: 20 * time.Millisecond, ReconnectBase: 10 * time.Millisecond})
	b.send(t, wp07Init(1))
	if resp := b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return m["id"] != nil && fmt.Sprint(m["id"]) == "1" && m["result"] != nil
	}); resp == nil {
		t.Fatal("no initialize response")
	}

	// Token-bearing call: progress ticks while in flight.
	worker.arm()
	b.send(t, wp07WorkerCall(3, "tok-1", false))
	select {
	case <-worker.started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start")
	}
	var ticks int
	deadline := time.Now().Add(3 * time.Second)
	for ticks < 2 && time.Now().Before(deadline) {
		msg := b.waitLine(t, time.Second, func(m map[string]any) bool {
			return m["method"] == "notifications/progress"
		})
		params, _ := msg["params"].(map[string]any)
		if fmt.Sprint(params["progressToken"]) != "tok-1" {
			t.Fatalf("wrong progress token: %+v", params)
		}
		ticks++
	}
	if ticks < 2 {
		t.Fatalf("expected >=2 progress ticks, got %d", ticks)
	}
	worker.release()
	resp := b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "3" && m["result"] != nil
	})
	if resp == nil {
		t.Fatal("no final response for id 3")
	}
	// No progress frame may arrive after the final response.
	for _, late := range b.drainFor(300 * time.Millisecond) {
		if late["method"] == "notifications/progress" {
			t.Fatalf("progress leaked after final response: %+v", late)
		}
	}

	// A call without progressToken must not produce any progress frame.
	worker.arm()
	b.send(t, wp07WorkerCall(4, "", false))
	select {
	case <-worker.started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start for tokenless call")
	}
	quiet := b.drainFor(180 * time.Millisecond)
	for _, msg := range quiet {
		if msg["method"] == "notifications/progress" {
			t.Fatalf("progress emitted without progressToken: %+v", msg)
		}
	}
	worker.release()
	b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "4" && m["result"] != nil
	})
}

// ---- oversized frames ----

func TestWP07ServerOversizedFrameRecoverableAndConnectionStays(t *testing.T) {
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	srv, stopSrv, srvDone := startTestL1Server(t, sockPath, t.TempDir())
	defer func() { stopSrv(); <-srvDone }()
	_ = srv

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)

	sendRaw := func(line string) {
		t.Helper()
		if _, err := io.WriteString(conn, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	readLine := func() map[string]any {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		raw, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var msg map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(raw), &msg); err != nil {
			t.Fatalf("decode %q: %v", string(raw), err)
		}
		return msg
	}

	sendRaw(wp07Init(1))
	if msg := readLine(); msg["result"] == nil {
		t.Fatalf("init failed: %+v", msg)
	}
	sendRaw(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	for _, size := range []int{9 * 1024 * 1024, 16 * 1024 * 1024} {
		pad := strings.Repeat("a", size)
		frame := `{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"list_assets","arguments":{"pad":"` + pad + `"}}}`
		sendRaw(frame)
		msg := readLine()
		errObj, _ := msg["error"].(map[string]any)
		if errObj == nil || int(errObj["code"].(float64)) != CodeFrameTooLarge {
			t.Fatalf("size %d: expected -32011, got %+v", size, msg)
		}
		data, _ := errObj["data"].(map[string]any)
		if data["recoverable"] != true {
			t.Fatalf("oversized error must be recoverable: %+v", errObj)
		}
	}

	// Same connection still serves ping after both oversized frames.
	sendRaw(`{"jsonrpc":"2.0","id":91,"method":"ping","params":{}}`)
	msg := readLine()
	if msg["result"] == nil {
		t.Fatalf("connection did not survive oversized frames: %+v", msg)
	}
}

func TestWP07BridgeOversizedStdinFrameRecoverableAndContinues(t *testing.T) {
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	_, stopSrv, srvDone := startTestL1Server(t, sockPath, t.TempDir())
	defer func() { stopSrv(); <-srvDone }()

	b := startWP07Bridge(t, sockPath, BridgeOptions{})
	b.send(t, wp07Init(1))
	b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "1" && m["result"] != nil
	})

	big := `{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"list_assets","arguments":{"pad":"` +
		strings.Repeat("b", 9*1024*1024) + `"}}}`
	b.send(t, big)
	msg := b.waitLine(t, 10*time.Second, func(m map[string]any) bool {
		if fmt.Sprint(m["id"]) != "40" {
			return false
		}
		e, ok := m["error"].(map[string]any)
		return ok && int(e["code"].(float64)) == CodeFrameTooLarge
	})
	data := msg["error"].(map[string]any)["data"].(map[string]any)
	if data["recoverable"] != true {
		t.Fatalf("expected recoverable frame error: %+v", msg)
	}

	// Bridge and upstream stay alive: a normal call after the huge frame works.
	b.send(t, `{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}`)
	resp := b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "41" && m["result"] != nil
	})
	if resp == nil {
		t.Fatal("call after oversized frame failed")
	}
}

// ---- budget continuity across idle-close reconnect ----

func TestWP07WorkerBudgetSurvivesIdleReconnectViaInstanceID(t *testing.T) {
	sockPath := filepath.Join(shortSocketDir(t), "run", "l1.sock")
	srv := newTestServer(t.TempDir())
	srv.idleTimeout = 120 * time.Millisecond
	srv.cfg.Sidecar.MaxWorkerCalls = 3
	tl, err := ListenUnix(sockPath, tier.L1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.ServeListeners(ctx, tl) }()
	defer func() { cancel(); <-srvDone }()

	b := startWP07Bridge(t, sockPath, BridgeOptions{
		InstanceID:        "wp07-stable-instance-1",
		ReconnectBase:     10 * time.Millisecond,
		ReconnectMaxDelay: 50 * time.Millisecond,
	})
	b.send(t, wp07Init(1))
	b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "1" && m["result"] != nil
	})

	for id := 3; id <= 5; id++ {
		b.send(t, wp07WorkerCall(id, "", false))
		resp := b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
			return fmt.Sprint(m["id"]) == fmt.Sprint(id) && m["result"] != nil
		})
		result := resp["result"].(map[string]any)
		if result["isError"] == true {
			t.Fatalf("worker call %d unexpectedly errored: %+v", id, result)
		}
		sc, _ := result["structuredContent"].(map[string]any)
		budget, _ := sc["worker_budget"].(map[string]any)
		if int(budget["used"].(float64)) != id-2 {
			t.Fatalf("call %d budget used=%v want %d", id, budget["used"], id-2)
		}
	}

	// Let the server's 120 ms idle timeout close the connection; the bridge
	// must reconnect carrying the same stable instance id.
	time.Sleep(700 * time.Millisecond)

	b.send(t, wp07WorkerCall(6, "", false))
	resp := b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "6"
	})
	result, _ := resp["result"].(map[string]any)
	content, _ := result["content"].([]any)
	text := ""
	if len(content) > 0 {
		if c, ok := content[0].(map[string]any); ok {
			text, _ = c["text"].(string)
		}
	}
	if !strings.Contains(text, "WORKER_CALL_BUDGET_EXCEEDED") {
		t.Fatalf("budget must persist across idle reconnect, got %+v", resp)
	}
}

// ---- fake kernel for exact retry / no-replay semantics ----

type wp07FakeKernel struct {
	ln net.Listener

	mu               sync.Mutex
	conns            map[net.Conn]chan struct{}
	listCalls        atomic.Int64
	workerCalls      atomic.Int64
	firstListConn    net.Conn
	firstWorkerConn  net.Conn
	blockFirstList   bool
	blockFirstWorker bool
}

func startWP07FakeKernel(t *testing.T) *wp07FakeKernel {
	t.Helper()
	dir := shortSocketDir(t)
	sock := filepath.Join(dir, "l1.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &wp07FakeKernel{ln: ln, conns: map[net.Conn]chan struct{}{}}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(c)
		}
	}()
	return f
}

func (f *wp07FakeKernel) path() string { return f.ln.Addr().String() }

func (f *wp07FakeKernel) handle(c net.Conn) {
	done := make(chan struct{})
	f.mu.Lock()
	f.conns[c] = done
	f.mu.Unlock()
	defer func() {
		close(done)
		f.mu.Lock()
		delete(f.conns, c)
		f.mu.Unlock()
		_ = c.Close()
	}()
	r := bufio.NewReader(c)
	write := func(v any) {
		raw, _ := json.Marshal(v)
		_, _ = c.Write(append(raw, '\n'))
	}
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var req rpcRequest
		if json.Unmarshal(line, &req) != nil {
			continue
		}
		switch req.Method {
		case "initialize":
			write(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"serverInfo":      map[string]any{"name": ServerName, "version": ServerVersion},
			}})
		case "tools/list":
			write(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": []map[string]any{
				{"name": "list_assets"}, {"name": "l2_worker_run"},
			}}})
		case "tools/call":
			var p struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &p)
			switch p.Name {
			case "list_assets":
				n := f.listCalls.Add(1)
				if n == 1 && f.blockFirstList {
					f.mu.Lock()
					f.firstListConn = c
					f.mu.Unlock()
					go func() { <-done }() // hold the response until conn drops
					continue
				}
				write(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
					"isError": false, "content": []map[string]any{{"type": "text", "text": "[]"}},
				}})
			case "l2_worker_run":
				n := f.workerCalls.Add(1)
				if n == 1 && f.blockFirstWorker {
					f.mu.Lock()
					f.firstWorkerConn = c
					f.mu.Unlock()
					go func() { <-done }()
					continue
				}
				write(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
					"isError": false, "content": []map[string]any{{"type": "text", "text": "ok"}},
				}})
			}
		}
	}
}

func (f *wp07FakeKernel) closeFirstListConn(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	c := f.firstListConn
	f.mu.Unlock()
	if c == nil {
		t.Fatal("no first list connection")
	}
	_ = c.Close()
}

func (f *wp07FakeKernel) closeFirstWorkerConn(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	c := f.firstWorkerConn
	f.mu.Unlock()
	if c == nil {
		t.Fatal("no first worker connection")
	}
	_ = c.Close()
}

func TestWP07ReadOnlyMetaRetriedOnceAfterReconnect(t *testing.T) {
	f := startWP07FakeKernel(t)
	f.blockFirstList = true
	b := startWP07Bridge(t, f.path(), BridgeOptions{ReconnectBase: 10 * time.Millisecond, ReconnectMaxDelay: 50 * time.Millisecond})
	b.send(t, wp07Init(1))
	b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "1" && m["result"] != nil
	})

	b.send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}`)
	deadline := time.Now().Add(3 * time.Second)
	for f.listCalls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.listCalls.Load() != 1 {
		t.Fatal("first list_assets did not reach kernel")
	}
	f.closeFirstListConn(t)

	resp := b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "2" && m["result"] != nil
	})
	if resp == nil {
		t.Fatal("retried list_assets response missing")
	}
	if got := f.listCalls.Load(); got != 2 {
		t.Fatalf("list_assets calls=%d want exactly 2 (original + one retry)", got)
	}
	if got := f.workerCalls.Load(); got != 0 {
		t.Fatalf("worker calls=%d want 0", got)
	}
}

func TestWP07WorkerNeverRetriedAfterTransportLoss(t *testing.T) {
	f := startWP07FakeKernel(t)
	f.blockFirstWorker = true
	b := startWP07Bridge(t, f.path(), BridgeOptions{ReconnectBase: 10 * time.Millisecond, ReconnectMaxDelay: 50 * time.Millisecond})
	b.send(t, wp07Init(1))
	b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "1" && m["result"] != nil
	})

	b.send(t, wp07WorkerCall(3, "", true))
	deadline := time.Now().Add(3 * time.Second)
	for f.workerCalls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	f.closeFirstWorkerConn(t)

	msg := b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "3" && m["error"] != nil
	})
	errObj := msg["error"].(map[string]any)
	if int(errObj["code"].(float64)) != CodeTransportConnectionLost {
		t.Fatalf("expected -32010, got %+v", errObj)
	}
	data := errObj["data"].(map[string]any)
	if data["safe_to_retry"] != false || data["recoverable"] != true || data["retryable"] != true {
		t.Fatalf("bad transport error data: %+v", data)
	}

	// Wait through a reconnect cycle and prove the worker frame was never replayed.
	time.Sleep(400 * time.Millisecond)
	if got := f.workerCalls.Load(); got != 1 {
		t.Fatalf("l2_worker_run replayed %d times, want exactly 1", got)
	}

	// Read-only metadata still works on the new connection.
	b.send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}`)
	b.waitLine(t, 5*time.Second, func(m map[string]any) bool {
		return fmt.Sprint(m["id"]) == "4" && m["result"] != nil
	})
}

// ---- unit-level helpers ----

func TestWP07ReadFrameLineDrainsOversizedAndResyncs(t *testing.T) {
	var buf bytes.Buffer
	big := bytes.Repeat([]byte("x"), MaxJSONFrameBytes+100)
	buf.Write(big)
	buf.WriteByte('\n')
	buf.WriteString(`{"jsonrpc":"2.0","id":7}`)
	buf.WriteByte('\n')

	r := bufio.NewReader(&buf)
	prefix, tooLarge, err := readFrameLine(r, MaxJSONFrameBytes)
	if err != nil || !tooLarge {
		t.Fatalf("first frame tooLarge=%v err=%v", tooLarge, err)
	}
	if len(prefix) > MaxJSONFrameBytes {
		t.Fatalf("prefix must be bounded")
	}
	line, tooLarge2, err := readFrameLine(r, MaxJSONFrameBytes)
	if err != nil || tooLarge2 {
		t.Fatalf("resync frame tooLarge=%v err=%v", tooLarge2, err)
	}
	if string(line) != `{"jsonrpc":"2.0","id":7}` {
		t.Fatalf("desynced after oversized frame: %q", string(line))
	}
}

func TestWP07SafeToRetryClassification(t *testing.T) {
	cases := []struct {
		method string
		params string
		want   bool
	}{
		{"initialize", `{}`, true},
		{"tools/list", `{}`, true},
		{"tools/call", `{"name":"list_assets"}`, true},
		{"tools/call", `{"name":"l2_worker_run"}`, false},
		{"tools/call", `{"name":"other_tool"}`, false},
		{"ping", `{}`, false},
	}
	for _, tc := range cases {
		if got := safeToRetryMethod(tc.method, json.RawMessage(tc.params)); got != tc.want {
			t.Fatalf("%s %s => %v want %v", tc.method, tc.params, got, tc.want)
		}
	}
}

func TestWP07ReconnectBackoffCappedAtFiveSeconds(t *testing.T) {
	o := BridgeOptions{ReconnectBase: 200 * time.Millisecond, ReconnectMaxDelay: 5 * time.Second}
	if d := o.reconnectDelay(1); d != 400*time.Millisecond {
		t.Fatalf("attempt 1 delay=%v", d)
	}
	if d := o.reconnectDelay(20); d != 5*time.Second {
		t.Fatalf("capped delay=%v", d)
	}
}

func TestWP07FirstConnectFailureStillExit69(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing", "l1.sock")
	err := RunBridge(context.Background(), BridgeOptions{SocketPath: missing, Log: io.Discard}, strings.NewReader(""), io.Discard)
	var berr *BridgeError
	if !errors.As(err, &berr) || berr.Code != ExitKernelUnavailable {
		t.Fatalf("missing socket must fail fast with 69, got %v", err)
	}
}
