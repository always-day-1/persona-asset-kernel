package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// TestWP02ControlMessagesNotBlockedByFullSlots proves the read loop keeps
// processing notifications/cancelled and ping while all 16 session slots are
// occupied and a 17th call is queued.
func TestWP02ControlMessagesNotBlockedByFullSlots(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.MaxWorkerCalls = 200
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		<-release
		return okPayload("done"), nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	sess := startStdio(t, srv, nil)

	var msgs []map[string]any
	for i := range MaxSessionInflightCalls {
		msgs = append(msgs, workerCall(fmt.Sprintf("b%d", i), "block"))
	}
	sess.send(t, msgs...)
	deadline := time.Now().Add(3 * time.Second)
	for worker.active.Load() < MaxSessionInflightCalls && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := worker.active.Load(); got != MaxSessionInflightCalls {
		t.Fatalf("active %d, want %d", got, MaxSessionInflightCalls)
	}

	// 17th call queues; then cancel it and ping on the same wire batch.
	sess.send(t,
		workerCall("q17", "queued"),
		map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": "q17"}},
		map[string]any{"jsonrpc": "2.0", "id": "ping", "method": "ping"},
	)

	var gotCancel, gotPing bool
	readDeadline := time.Now().Add(3 * time.Second)
	for !gotCancel || !gotPing {
		if time.Now().After(readDeadline) {
			t.Fatalf("control path starved: cancel=%v ping=%v", gotCancel, gotPing)
		}
		resp := sess.read(t, 1)[0]
		id := string(resp.ID)
		switch {
		case id == `"q17"`:
			if resp.code() != "REQUEST_CANCELLED" {
				t.Fatalf("queued call code %s, want REQUEST_CANCELLED", resp.code())
			}
			gotCancel = true
		case id == `"ping"`:
			if resp.code() != "OK" {
				t.Fatalf("ping code %s", resp.code())
			}
			gotPing = true
		}
	}
	if worker.started.Load() != MaxSessionInflightCalls {
		t.Fatalf("cancelled queued call must never start: started %d", worker.started.Load())
	}
	releaseFn()
	// Drain the 16 blockers' responses so the session shuts down cleanly.
	for range MaxSessionInflightCalls {
		resp := sess.read(t, 1)[0]
		if resp.code() != "OK" {
			t.Fatalf("blocker %s: %s", resp.ID, resp.code())
		}
	}
}

// TestWP02QueueOverflowReturnsServerBusy proves the wait queue has a hard
// ceiling: 16 running + MaxSessionQueuedCalls waiting are accepted, the next
// call is rejected with SERVER_BUSY.
func TestWP02QueueOverflowReturnsServerBusy(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.MaxWorkerCalls = 1000
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseFn)
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		<-release
		return okPayload("done"), nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	sess := startStdio(t, srv, nil)

	var blockers []map[string]any
	for i := range MaxSessionInflightCalls {
		blockers = append(blockers, workerCall(fmt.Sprintf("b%d", i), "block"))
	}
	sess.send(t, blockers...)
	deadline := time.Now().Add(3 * time.Second)
	for worker.active.Load() < MaxSessionInflightCalls && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if worker.active.Load() != MaxSessionInflightCalls {
		t.Fatalf("active %d", worker.active.Load())
	}
	// All 16 slot-holders have released their wait tokens once active, so the
	// next MaxSessionQueuedCalls calls fill the wait queue deterministically.
	var queued []map[string]any
	for i := range MaxSessionQueuedCalls + 1 {
		queued = append(queued, workerCall(fmt.Sprintf("q%d", i), "queue"))
	}
	sess.send(t, queued...)

	// The overflow call (last id) must be SERVER_BUSY.
	deadline = time.Now().Add(3 * time.Second)
	var busy *wireResp
	for time.Now().Before(deadline) {
		resp := sess.read(t, 1)[0]
		if string(resp.ID) == fmt.Sprintf(`"q%d"`, MaxSessionQueuedCalls) {
			busy = &resp
			break
		}
	}
	if busy == nil {
		t.Fatal("did not receive SERVER_BUSY for overflow call")
	}
	if busy.code() != CodeServerBusy {
		t.Fatalf("overflow code %q, want %s", busy.code(), CodeServerBusy)
	}
	sc := busy.Result.StructuredContent
	if fmt.Sprint(sc["code"]) != CodeServerBusy || fmt.Sprint(sc["error_code"]) != CodeServerBusy {
		t.Fatalf("busy frame must carry double stable code: %+v", sc)
	}
	wb, ok := sc["worker_budget"].(map[string]any)
	if !ok {
		t.Fatalf("busy frame missing worker_budget: %+v", sc)
	}
	if used, _ := wb["used"].(float64); used != MaxSessionInflightCalls {
		t.Fatalf("used=%v want %d (queued calls reserved nothing)", wb["used"], MaxSessionInflightCalls)
	}
	if wb["scope"] != BudgetScopeDaemonProcess {
		t.Fatalf("scope=%v want %s", wb["scope"], BudgetScopeDaemonProcess)
	}
	if _, present := wb["reservation_seq"]; present {
		t.Fatalf("overflow call reserved no seq: %+v", wb)
	}
	if !busy.Result.IsError || len(busy.Result.Content) != 1 || busy.Result.Content[0]["text"] != CodeServerBusy {
		t.Fatalf("busy content/isError contract changed: %+v", busy.Result)
	}
	releaseFn()
}

// TestWP02EOF DrainIsBounded proves a worker that ignores cancellation cannot
// pin ServeStdio past the bounded drain deadline + grace.
func TestWP02EOFDrainIsBounded(t *testing.T) {
	worker := &ctxWorker{run: func(context.Context, SidecarWorkerRequest) (SidecarWorkerResult, error) {
		time.Sleep(3 * time.Second) // ignores ctx / cancellation
		return okPayload("late"), nil
	}}
	srv := NewServer(newSidecarTestConfig(), nil, nil, worker)
	srv.drainTimeout = 80 * time.Millisecond
	srv.drainGrace = 80 * time.Millisecond
	sess := startStdio(t, srv, nil)
	sess.send(t, workerCall(1, "hang"))
	_ = sess.in.Close()

	start := time.Now()
	var drainErr error
	returned := false
	select {
	case drainErr = <-sess.done:
		returned = true
	case <-time.After(3 * time.Second):
		t.Fatal("ServeStdio did not return within the bounded drain")
	}
	if !returned {
		t.Fatal("no drain completion")
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("bounded drain took %v (err=%v)", elapsed, drainErr)
	}
	// Re-inject so startStdio's cleanup receive succeeds (channel is buffered).
	sess.done <- nil
}

// TestWP02ResponseWriteDeadline proves enc.Encode is bounded by a write
// deadline on a deadline-aware transport when the peer never reads.
func TestWP02ResponseWriteDeadline(t *testing.T) {
	cfg := newSidecarTestConfig()
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		return okPayload("x"), nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	srv.writeTimeout = 150 * time.Millisecond

	client, server := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.ServeStdio(ctx, "L1", server, server) }()

	raw, _ := json.Marshal(workerCall(1, "big"))
	if _, err := client.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
	// The peer never reads; the write deadline must fire. Give the deadline
	// time to trigger, then close the client so the read loop can exit.
	time.Sleep(500 * time.Millisecond)
	_ = client.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected a write/timeout error after closing the stalled peer")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeStdio did not return after stalled write + close")
	}
}
