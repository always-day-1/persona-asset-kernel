package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/tier"
)

// ctxWorker is a context-aware stub that tracks how many runs overlap.
type ctxWorker struct {
	active, peak, started atomic.Int64
	run                   func(ctx context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error)
}

func (w *ctxWorker) Run(ctx context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error) {
	n := w.active.Add(1)
	defer w.active.Add(-1)
	w.started.Add(1)
	for {
		p := w.peak.Load()
		if n <= p || w.peak.CompareAndSwap(p, n) {
			break
		}
	}
	return w.run(ctx, req)
}

func okPayload(summary string) SidecarWorkerResult {
	return SidecarWorkerResult{Payload: map[string]any{"status": "OK", "summary": summary}}
}

type wireResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  struct {
		IsError           bool             `json:"isError"`
		Content           []map[string]any `json:"content"`
		StructuredContent map[string]any   `json:"structuredContent"`
	} `json:"result"`
	Error *rpcError `json:"error"`
}

func (r wireResp) code() string {
	if r.Error != nil {
		return r.Error.Message
	}
	if r.Result.IsError && len(r.Result.Content) > 0 {
		return fmt.Sprint(r.Result.Content[0]["text"])
	}
	return "OK"
}

// stdioSession runs ServeStdio over pipes, as the Persona stdio host does.
type stdioSession struct {
	in     *io.PipeWriter
	out    *bufio.Reader
	done   chan error
	cancel context.CancelFunc
}

func startStdio(t *testing.T, srv *Server, wrap func(io.Writer) io.Writer) *stdioSession {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	sess := &stdioSession{in: inW, out: bufio.NewReader(outR), done: make(chan error, 1), cancel: cancel}
	var w io.Writer = outW
	if wrap != nil {
		w = wrap(outW)
	}
	go func() {
		err := srv.ServeStdio(ctx, tier.L1, inR, w)
		_ = outW.Close()
		sess.done <- err
	}()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		go func() { _, _ = io.Copy(io.Discard, outR) }()
		select {
		case <-sess.done:
		case <-time.After(5 * time.Second):
			t.Error("ServeStdio did not return")
		}
	})
	return sess
}

func workerCall(id any, brief string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{
		"name":      "l2_worker_run",
		"arguments": map[string]any{"mode": "research", "asset_ref": "repo_main", "task_brief": brief},
	}}
}

func (s *stdioSession) send(t *testing.T, msgs ...map[string]any) {
	t.Helper()
	var buf strings.Builder
	for _, m := range msgs {
		raw, _ := json.Marshal(m)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	if _, err := io.WriteString(s.in, buf.String()); err != nil {
		t.Fatal(err)
	}
}

func (s *stdioSession) read(t *testing.T, n int) []wireResp {
	t.Helper()
	out := make([]wireResp, 0, n)
	for range n {
		line, err := s.out.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read response %d/%d: %v", len(out)+1, n, err)
		}
		var resp wireResp
		if err := json.Unmarshal(line, &resp); err != nil || resp.JSONRPC != "2.0" {
			t.Fatalf("corrupt frame %q: %v", line, err)
		}
		out = append(out, resp)
	}
	return out
}

func TestConcurrentWorkerCallsOverlapOnOneSession(t *testing.T) {
	const single = 300 * time.Millisecond
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		time.Sleep(single)
		return okPayload("核实完成"), nil
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	sess := startStdio(t, srv, nil)

	start := time.Now()
	sess.send(t, workerCall(1, "a"), workerCall(2, "b"), workerCall(3, "c"))
	resps := sess.read(t, 3)
	elapsed := time.Since(start)

	var ids []string
	for _, r := range resps {
		if r.code() != "OK" {
			t.Fatalf("call %s failed: %s", r.ID, r.code())
		}
		ids = append(ids, string(r.ID))
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"1", "2", "3"}) {
		t.Fatalf("response ids %v", ids)
	}
	if worker.peak.Load() != 3 {
		t.Fatalf("3 calls on one session must overlap, peak %d", worker.peak.Load())
	}
	if elapsed >= 2*single {
		t.Fatalf("3 parallel calls took %v, want close to one call (%v), not %v", elapsed, single, 3*single)
	}
}

func TestConcurrentWorkerBudgetNeverOverIssued(t *testing.T) {
	cfg := newSidecarTestConfig()
	release := make(chan struct{})
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		<-release
		return okPayload("核实完成"), nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	sess := startStdio(t, srv, nil)

	const total = 12
	var msgs []map[string]any
	for i := range total {
		msgs = append(msgs, workerCall(i+1, "probe"))
	}
	sess.send(t, msgs...)
	denied := sess.read(t, total-cfg.Sidecar.MaxWorkerCalls)
	for _, r := range denied {
		if r.code() != "WORKER_CALL_BUDGET_EXCEEDED" {
			t.Fatalf("over-budget call %s: %s", r.ID, r.code())
		}
	}
	close(release)
	var seqs []int
	for _, r := range sess.read(t, cfg.Sidecar.MaxWorkerCalls) {
		budget, _ := r.Result.StructuredContent["worker_budget"].(map[string]any)
		if r.code() != "OK" || budget == nil {
			t.Fatalf("accepted call %s: %s", r.ID, r.code())
		}
		// At completion all five reservations exist, so the live shared
		// snapshot reports used=5/remaining=0 on every frame; the call's own
		// reservation number is preserved separately as reservation_seq.
		if budget["used"].(float64) != 5 || budget["remaining"].(float64) != 0 {
			t.Fatalf("concurrent completion budget must be the live 5/0 snapshot, got %+v", budget)
		}
		if budget["scope"] != "daemon_process" {
			t.Fatalf("worker_budget scope=%v want daemon_process", budget["scope"])
		}
		seqs = append(seqs, int(budget["reservation_seq"].(float64)))
	}
	slices.Sort(seqs)
	if !slices.Equal(seqs, []int{1, 2, 3, 4, 5}) {
		t.Fatalf("reservation_seq values %v, want each of 1..5 exactly once", seqs)
	}
	if got := worker.started.Load(); got != int64(cfg.Sidecar.MaxWorkerCalls) {
		t.Fatalf("worker dispatched %d times, max_worker_calls %d", got, cfg.Sidecar.MaxWorkerCalls)
	}
}

func TestConcurrentRedactionBreakerAcrossAndWithinSessions(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.MaxWorkerCalls = 20
	threshold := cfg.Sidecar.RedactionBreakerThreshold
	const perSession, sessions = 4, 2
	var entered sync.WaitGroup
	entered.Add(perSession * sessions)
	gate := make(chan struct{})
	go func() { entered.Wait(); close(gate) }()
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		entered.Done()
		<-gate
		return SidecarWorkerResult{}, errors.New(redaction.CodeBlocked)
	}}
	srv := NewServer(cfg, nil, nil, worker)

	var live []*stdioSession
	for range sessions {
		sess := startStdio(t, srv, nil)
		var msgs []map[string]any
		for i := range perSession {
			msgs = append(msgs, workerCall(i+1, "leak"))
		}
		sess.send(t, msgs...)
		live = append(live, sess)
	}
	var all []wireResp
	for _, sess := range live {
		all = append(all, sess.read(t, perSession)...)
	}
	for _, r := range all {
		if r.code() != redaction.CodeBlocked {
			t.Fatalf("blocked run reported %s", r.code())
		}
	}
	srv.breaker.mu.Lock()
	state, generation := srv.breaker.state, srv.breaker.generation
	srv.breaker.mu.Unlock()
	// The first threshold blocks open the breaker and bump the generation;
	// records from the remaining concurrent accepts carry the stale generation
	// and are ignored by design (late results cannot extend the new epoch).
	if state != breakerOpen || generation < 2 {
		t.Fatalf("breaker state %v generation %d after %d concurrent blocks (threshold %d)", state, generation, perSession*sessions, threshold)
	}
	assertToolErrorCode(t, callFresh(srv), CodeRedactionCircuitOpen)
	if got := worker.started.Load(); got != perSession*sessions {
		t.Fatalf("open breaker dispatched the worker: %d runs", got)
	}
}

// chunkWriter splits every write into tiny writes and yields between them, so
// two unsynchronised encoders would interleave bytes within a frame.
type chunkWriter struct{ w io.Writer }

func (c chunkWriter) Write(p []byte) (int, error) {
	for off := 0; off < len(p); off += 16 {
		end := min(off+16, len(p))
		if _, err := c.w.Write(p[off:end]); err != nil {
			return off, err
		}
		runtime.Gosched()
	}
	return len(p), nil
}

func TestConcurrentResponseFramesNeverInterleave(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.MaxWorkerCalls = 20
	big := strings.Repeat("核实完成，策略放行。", 400)
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		time.Sleep(20 * time.Millisecond)
		return okPayload(big), nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	sess := startStdio(t, srv, func(w io.Writer) io.Writer { return chunkWriter{w} })

	var msgs []map[string]any
	want := map[string]bool{}
	for i := range 20 {
		msgs = append(msgs, workerCall(i+1, "frame"))
		want[fmt.Sprint(i+1)] = true
	}
	for i := range 20 {
		id := fmt.Sprintf(`"list-%d"`, i)
		msgs = append(msgs, map[string]any{"jsonrpc": "2.0", "id": strings.Trim(id, `"`), "method": "tools/call",
			"params": map[string]any{"name": "list_assets", "arguments": map[string]any{}}})
		want[id] = true
	}
	sess.send(t, msgs...)
	for _, r := range sess.read(t, len(want)) {
		if !want[string(r.ID)] {
			t.Fatalf("unexpected or duplicate id %s", r.ID)
		}
		delete(want, string(r.ID))
		if r.code() != "OK" {
			t.Fatalf("call %s: %s", r.ID, r.code())
		}
	}
	if worker.peak.Load() < 2 {
		t.Fatalf("frame test never overlapped calls (peak %d)", worker.peak.Load())
	}
}

func TestInflightCallsBoundedPerSession(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.MaxWorkerCalls = 20
	release := make(chan struct{})
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		<-release
		return okPayload("核实完成"), nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	sess := startStdio(t, srv, nil)
	var msgs []map[string]any
	for i := range 20 {
		msgs = append(msgs, workerCall(i+1, "flood"))
	}
	go func() {
		for _, m := range msgs {
			raw, _ := json.Marshal(m)
			if _, err := sess.in.Write(append(raw, '\n')); err != nil {
				return
			}
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for worker.active.Load() < MaxSessionInflightCalls && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := worker.active.Load(); got != MaxSessionInflightCalls {
		t.Fatalf("in-flight calls %d, want capped at %d", got, MaxSessionInflightCalls)
	}
	close(release)
	sess.read(t, 20)
	if worker.peak.Load() > MaxSessionInflightCalls {
		t.Fatalf("peak %d exceeded the per-session cap", worker.peak.Load())
	}
}

func TestCancelledNotificationStopsOnlyThatCall(t *testing.T) {
	slowStarted := make(chan struct{})
	var slowOnce sync.Once
	worker := &ctxWorker{run: func(ctx context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error) {
		if req.TaskBrief == "slow" {
			slowOnce.Do(func() { close(slowStarted) })
			select {
			case <-ctx.Done():
				// The real agent path returns the context.Canceled sentinel
				// (possibly wrapped); the kernel must normalize it to the
				// unified REQUEST_CANCELLED code.
				return SidecarWorkerResult{}, context.Canceled
			case <-time.After(5 * time.Second):
				return okPayload("not cancelled"), nil
			}
		}
		time.Sleep(100 * time.Millisecond)
		return okPayload("核实完成"), nil
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	sess := startStdio(t, srv, nil)
	start := time.Now()
	sess.send(t, workerCall("slow-1", "slow"), workerCall(2, "fast"))
	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("slow call never entered the worker")
	}
	// Cancel only the named, already-running call.
	sess.send(t, map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": "slow-1"}})
	got := map[string]wireResp{}
	for _, r := range sess.read(t, 2) {
		got[string(r.ID)] = r
	}
	slow := got[`"slow-1"`]
	if slow.code() != "REQUEST_CANCELLED" || got[`"2"`].code() != "OK" {
		t.Fatalf("cancel must reach only the named call: %v / %v", slow.code(), got[`"2"`].code())
	}
	sc := slow.Result.StructuredContent
	if sc["code"] != "REQUEST_CANCELLED" {
		t.Fatalf("structured code=%v want REQUEST_CANCELLED: %+v", sc["code"], sc)
	}
	if sc["started"] != true || sc["budget_reserved"] != true {
		t.Fatalf("executing cancel must carry started=true/budget_reserved=true: %+v", sc)
	}
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget == nil || budget["scope"] != "daemon_process" {
		t.Fatalf("cancel frame must carry live daemon_process budget: %+v", sc["worker_budget"])
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancelled call was not interrupted")
	}
}

// TestCancelledWrappedContextCanceledMapsToUnifiedCode pins the wrapped-agent
// error chain (fmt.Errorf("agent: %w", context.Canceled)) to the same unified
// code as the bare sentinel.
func TestCancelledWrappedContextCanceledMapsToUnifiedCode(t *testing.T) {
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return SidecarWorkerResult{}, fmt.Errorf("agent session stopped: %w", context.Canceled)
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	ctx := withSession(context.Background())
	resp := wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "slow",
	})
	code, sc, _ := wpErrorStruct(t, resp)
	if code != "REQUEST_CANCELLED" {
		t.Fatalf("wrapped cancel code=%s want REQUEST_CANCELLED", code)
	}
	if sc["started"] != true || sc["budget_reserved"] != true {
		t.Fatalf("wrapped cancel must carry started/budget_reserved: %+v", sc)
	}
}

func TestServeStdioInputEOFDeliversInflightResponses(t *testing.T) {
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		time.Sleep(150 * time.Millisecond)
		return okPayload("核实完成"), nil
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	sess := startStdio(t, srv, nil)
	sess.send(t, workerCall(1, "a"), workerCall(2, "b"))
	_ = sess.in.Close()
	for _, r := range sess.read(t, 2) {
		if r.code() != "OK" {
			t.Fatalf("call %s after EOF: %s", r.ID, r.code())
		}
	}
	if err := <-sess.done; err != nil {
		t.Fatalf("ServeStdio after EOF: %v", err)
	}
	sess.done <- nil
	if worker.active.Load() != 0 {
		t.Fatal("worker still running after ServeStdio returned")
	}
}

func TestServeStdioCancelWaitsForInflightCalls(t *testing.T) {
	var cancelled atomic.Int64
	worker := &ctxWorker{run: func(ctx context.Context, _ SidecarWorkerRequest) (SidecarWorkerResult, error) {
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		cancelled.Add(1)
		return SidecarWorkerResult{}, ctx.Err()
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	sess := startStdio(t, srv, nil)
	sess.send(t, workerCall(1, "a"), workerCall(2, "b"), workerCall(3, "c"))
	for worker.started.Load() < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	go func() { _, _ = io.Copy(io.Discard, sess.out) }()
	sess.cancel()
	_ = sess.in.Close()
	select {
	case <-sess.done:
		sess.done <- nil
	case <-time.After(3 * time.Second):
		t.Fatal("ServeStdio did not return after cancel")
	}
	if worker.active.Load() != 0 || cancelled.Load() != 3 {
		t.Fatalf("returned with %d runs active, %d cancelled", worker.active.Load(), cancelled.Load())
	}
}

func TestServeListenersShutdownCancelsInflightCalls(t *testing.T) {
	worker := &ctxWorker{run: func(ctx context.Context, _ SidecarWorkerRequest) (SidecarWorkerResult, error) {
		<-ctx.Done()
		return SidecarWorkerResult{}, ctx.Err()
	}}
	srv := newTestServer()
	srv.sidecarWorker = worker
	l1, _, stop := startDualSockets(t, srv)
	c := dialSock(t, l1)
	defer c.conn.Close()
	for i := range 3 {
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": i + 1, "method": "tools/call", "params": map[string]any{
			"name": "l2_worker_run", "arguments": map[string]any{"mode": "research", "asset_ref": "main", "task_brief": "hold"}}})
		if _, err := c.conn.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	for worker.started.Load() < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListeners did not return with calls in flight")
	}
	if worker.active.Load() != 0 {
		t.Fatalf("%d worker runs leaked past shutdown", worker.active.Load())
	}
}

func TestInitializeAndListAnsweredInlineAheadOfCalls(t *testing.T) {
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		time.Sleep(200 * time.Millisecond)
		return okPayload("核实完成"), nil
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	sess := startStdio(t, srv, nil)
	sess.send(t,
		map[string]any{"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": map[string]any{}},
		map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"},
		workerCall("call", "a"),
		map[string]any{"jsonrpc": "2.0", "id": "list", "method": "tools/list"},
	)
	var order []string
	for _, r := range sess.read(t, 3) {
		order = append(order, strings.Trim(string(r.ID), `"`))
	}
	if !slices.Equal(order, []string{"init", "list", "call"}) {
		t.Fatalf("response order %v", order)
	}
}

func TestIdleTimerPausedWhileCallRuns(t *testing.T) {
	srv := newTestServer()
	srv.idleTimeout = 150 * time.Millisecond
	srv.sidecarWorker = &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		time.Sleep(600 * time.Millisecond)
		return okPayload("done"), nil
	}}
	l1, _, stop := startDualSockets(t, srv)
	defer stop()
	c := dialSock(t, l1)
	defer c.conn.Close()
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "slow", "method": "tools/call", "params": map[string]any{
		"name": "l2_worker_run", "arguments": map[string]any{"mode": "research", "asset_ref": "main", "task_brief": "slow"}}})
	if _, err := c.conn.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond) // > idle, < call
	if _, err := c.conn.Write([]byte(`{"jsonrpc":"2.0","id":"ping","method":"ping"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for range 2 {
		line, err := c.r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("session closed while a call was running: %v", err)
		}
		var resp wireResp
		_ = json.Unmarshal(line, &resp)
		seen[strings.Trim(string(resp.ID), `"`)] = resp.code() == "OK"
	}
	if !seen["slow"] || !seen["ping"] {
		t.Fatalf("responses %v", seen)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := c.call("ping", nil); err == nil {
		t.Fatal("idle session stayed open after the last call finished")
	}
}

func TestSameAssetWritesStaySerialWhileReadsOverlap(t *testing.T) {
	var mu sync.Mutex
	var order []string
	var writing atomic.Int64
	worker := &ctxWorker{run: func(_ context.Context, req SidecarWorkerRequest) (SidecarWorkerResult, error) {
		if req.Mode == "code" {
			if writing.Add(1) > 1 {
				t.Error("two code runs on one asset overlapped")
			}
			defer writing.Add(-1)
		}
		mu.Lock()
		order = append(order, req.TaskBrief)
		mu.Unlock()
		time.Sleep(150 * time.Millisecond)
		return okPayload("核实完成"), nil
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	sess := startStdio(t, srv, nil)
	code := func(id any, brief string) map[string]any {
		m := workerCall(id, brief)
		m["params"].(map[string]any)["arguments"].(map[string]any)["mode"] = "code"
		return m
	}
	start := time.Now()
	sess.send(t, code(1, "w1"), code(2, "w2"), workerCall(3, "r1"))
	for _, r := range sess.read(t, 3) {
		if r.code() != "OK" {
			t.Fatalf("call %s: %s", r.ID, r.code())
		}
	}
	elapsed := time.Since(start)
	if i1, i2 := slices.Index(order, "w1"), slices.Index(order, "w2"); i1 < 0 || i2 < i1 {
		t.Fatalf("writes ran out of arrival order: %v", order)
	}
	if worker.peak.Load() != 2 || elapsed >= 450*time.Millisecond {
		t.Fatalf("research must overlap the serial writes: peak %d elapsed %v", worker.peak.Load(), elapsed)
	}

	// A queued write cancelled before it starts never reaches the worker.
	before := worker.started.Load()
	sess.send(t, code("w3", "w3"), code("w4", "w4"),
		map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": "w4"}})
	got := map[string]string{}
	for _, r := range sess.read(t, 2) {
		got[strings.Trim(string(r.ID), `"`)] = r.code()
	}
	if got["w3"] != "OK" || got["w4"] != "REQUEST_CANCELLED" || worker.started.Load() != before+1 {
		t.Fatalf("queued cancel: %v, runs %d", got, worker.started.Load()-before)
	}
}
