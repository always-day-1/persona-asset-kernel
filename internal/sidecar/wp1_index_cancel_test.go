package sidecar

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
)

func TestBuildRepoGateCancelledWaiterSkipsPrivateBuild(t *testing.T) {
	dir := wp4InitRepo(t, map[string]string{
		"svc.go": "package svc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	w := NewWorker(config.Default(), nil, nil, nil, nil)
	started := make(chan struct{})
	var startOnce sync.Once
	releaseShared := make(chan struct{})
	var privateBuilds atomic.Int32
	w.indexBuildFn = func(c redaction.Config) *redaction.RepoIndex {
		startOnce.Do(func() { close(started) })
		<-releaseShared
		return redaction.BuildRepoIndex(c)
	}
	w.privateGateFn = func(c redaction.Config) *redaction.Gate {
		privateBuilds.Add(1)
		return redaction.New(c)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := mcp.SidecarWorkerRequest{Mode: "research", TargetPath: dir}

	type outcome struct {
		g    *redaction.Gate
		prep indexPrep
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		g, p, err := w.buildRepoGate(ctx, req, discoverRepoIndexCandidates(dir))
		done <- outcome{g, p, err}
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("shared build not started")
	}
	cancel()
	select {
	case o := <-done:
		if !errors.Is(o.err, context.Canceled) || o.g != nil {
			t.Fatalf("want nil gate + Canceled, got gate=%v err=%v", o.g != nil, o.err)
		}
		if o.prep.status == cacheStatusBypass {
			t.Fatalf("cancelled waiter must not bypass-build: %+v", o.prep)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancelled waiter blocked in private build")
	}
	if privateBuilds.Load() != 0 {
		t.Fatalf("private builds=%d want 0", privateBuilds.Load())
	}
	close(releaseShared)

	deadline := time.Now().Add(10 * time.Second)
	var (
		g2    *redaction.Gate
		prep2 indexPrep
		err2  error
	)
	for time.Now().Before(deadline) {
		g2, prep2, err2 = w.buildRepoGate(context.Background(), req, discoverRepoIndexCandidates(dir))
		if err2 == nil && g2 != nil && prep2.status == cacheStatusHit {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err2 != nil || prep2.status != cacheStatusHit || w.indexCache.BuildCount() != 1 {
		t.Fatalf("shared build should serve later call once: err=%v status=%s builds=%d",
			err2, prep2.status, w.indexCache.BuildCount())
	}
}

func TestBuildRepoGateCancelStormNoPrivateRebuild(t *testing.T) {
	dir := wp4InitRepo(t, map[string]string{
		"svc.go": "package svc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	w := NewWorker(config.Default(), nil, nil, nil, nil)
	started := make(chan struct{})
	var startOnce sync.Once
	releaseShared := make(chan struct{})
	var privateBuilds atomic.Int32
	w.indexBuildFn = func(c redaction.Config) *redaction.RepoIndex {
		startOnce.Do(func() { close(started) })
		<-releaseShared
		return redaction.BuildRepoIndex(c)
	}
	w.privateGateFn = func(c redaction.Config) *redaction.Gate {
		privateBuilds.Add(1)
		return redaction.New(c)
	}
	req := mcp.SidecarWorkerRequest{Mode: "research", TargetPath: dir}
	disc := discoverRepoIndexCandidates(dir)

	const callers = 32
	const cancelled = 8
	ctxs := make([]context.Context, callers)
	cancels := make([]context.CancelFunc, callers)
	for i := range ctxs {
		ctxs[i], cancels[i] = context.WithCancel(context.Background())
		defer cancels[i]()
	}
	type outcome struct {
		g   *redaction.Gate
		err error
	}
	results := make(chan outcome, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			g, _, err := w.buildRepoGate(ctxs[i], req, disc)
			results <- outcome{g: g, err: err}
		}(i)
	}
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("shared build not started")
	}
	deadline := time.Now().Add(10 * time.Second)
	for w.indexCache.CoalescedCount() < callers-1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := w.indexCache.CoalescedCount(); got < callers-1 {
		t.Fatalf("coalesced=%d want %d", got, callers-1)
	}
	for i := 0; i < cancelled; i++ {
		cancels[i]()
	}
	close(releaseShared)
	wg.Wait()
	close(results)

	var cancelErrs, okGates int
	for o := range results {
		if o.err != nil {
			if errors.Is(o.err, context.Canceled) && o.g == nil {
				cancelErrs++
			}
			continue
		}
		if o.g != nil {
			okGates++
		}
	}
	if cancelErrs != cancelled {
		t.Fatalf("cancelled outcomes=%d want %d", cancelErrs, cancelled)
	}
	if okGates != callers-cancelled {
		t.Fatalf("successful gates=%d want %d", okGates, callers-cancelled)
	}
	if privateBuilds.Load() != 0 || w.indexCache.BuildCount() != 1 {
		t.Fatalf("private=%d shared builds=%d want 0/1", privateBuilds.Load(), w.indexCache.BuildCount())
	}
}
