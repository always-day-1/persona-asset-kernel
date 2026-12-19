package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/auditlog"
	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
)

func TestWP6SafeWorkerModeFromArgsWhitelist(t *testing.T) {
	cases := map[string]string{
		`{"mode":"research"}`: "research",
		`{"mode":"doc"}`:      "doc",
		`{"mode":"code"}`:     "code",
		`{"mode":"RESEARCH"}`: "unknown",
		`{"mode":"eval"}`:     "unknown",
		`{"mode":""}`:         "unknown",
		`{}`:                  "unknown",
		`not-json`:            "unknown",
	}
	for raw, want := range cases {
		if got := safeWorkerModeFromArgs(json.RawMessage(raw)); got != want {
			t.Fatalf("safeWorkerModeFromArgs(%s)=%s want %s", raw, got, want)
		}
	}
}

// wp6CountingDocProvider tracks concurrency and can block/slow a doc.
type wp6CountingDocProvider struct {
	mu        sync.Mutex
	metaCalls map[string]int
	outlCalls map[string]int
	active    int32
	peak      int32
	slowDoc   string
	slowDelay time.Duration
	failDoc   string
}

func newWP6CountingDocProvider() *wp6CountingDocProvider {
	return &wp6CountingDocProvider{metaCalls: map[string]int{}, outlCalls: map[string]int{}}
}

func (p *wp6CountingDocProvider) enter() {
	n := atomic.AddInt32(&p.active, 1)
	for {
		peak := atomic.LoadInt32(&p.peak)
		if n <= peak || atomic.CompareAndSwapInt32(&p.peak, peak, n) {
			break
		}
	}
}
func (p *wp6CountingDocProvider) leave() { atomic.AddInt32(&p.active, -1) }

func (p *wp6CountingDocProvider) Meta(ctx context.Context, id string) (dockernel.DocMeta, error) {
	p.enter()
	defer p.leave()
	p.mu.Lock()
	p.metaCalls[id]++
	p.mu.Unlock()
	if id == p.failDoc {
		return dockernel.DocMeta{}, errors.New("provider boom")
	}
	if p.slowDoc == "" || id == p.slowDoc {
		select {
		case <-ctx.Done():
			return dockernel.DocMeta{}, ctx.Err()
		case <-time.After(p.slowDelay):
		}
	}
	// Titles/revisions must not embed the raw controlled doc id (the outer
	// leak backstop treats controlled doc ids as secrets).
	label := strings.TrimPrefix(id, "doc_")
	return dockernel.DocMeta{DocID: id, Title: "标题-" + label, Revision: "rev-" + label}, nil
}

func (p *wp6CountingDocProvider) Outline(ctx context.Context, id string) ([]dockernel.OutlineNode, error) {
	p.enter()
	defer p.leave()
	p.mu.Lock()
	p.outlCalls[id]++
	p.mu.Unlock()
	if id == p.failDoc {
		return nil, errors.New("provider outline boom")
	}
	if p.slowDoc == "" || id == p.slowDoc {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(p.slowDelay):
		}
	}
	return []dockernel.OutlineNode{{SectionID: "s1", Level: 1, Heading: "H"}}, nil
}
func (p *wp6CountingDocProvider) Patch(context.Context, dockernel.PatchRequest) (dockernel.PatchResult, error) {
	return dockernel.PatchResult{}, nil
}
func (p *wp6CountingDocProvider) ReadSection(context.Context, string, string) (string, error) {
	return "", nil
}

// wp6Handle maps a raw doc id to a logical handle that does not embed the
// controlled doc id (mirrors production, where handles and doc ids differ).
func wp6Handle(docID string) string { return "h_" + strings.TrimPrefix(docID, "doc_") }

func wp6DocConfig(t *testing.T, ids []string) *config.Config {
	t.Helper()
	cfg := newSidecarTestConfig()
	cfg.Domains.RepoRefs = map[string]string{}
	cfg.Domains.ControlledDocs = ids
	refs := map[string]string{}
	for _, id := range ids {
		refs[wp6Handle(id)] = id
	}
	cfg.Domains.DocRefs = refs
	return cfg
}

func TestWP6ListAssetsBudgetViewIsZeroIOAndCarriesScope(t *testing.T) {
	prov := newWP6CountingDocProvider()
	cfg := wp6DocConfig(t, []string{"d1", "d2", "d3"})
	srv := NewServer(cfg, dockernel.New(cfg, prov, nil), nil, &stubSidecarWorker{})
	ctx := withSession(context.Background())

	resp := wpCall(t, srv, ctx, "list_assets", map[string]any{"view": "budget"})
	res := wpResult(t, resp)
	if res["isError"] == true {
		t.Fatalf("budget view errored: %+v", res)
	}
	sc, _ := res["structuredContent"].(map[string]any)
	if _, hasAssets := sc["assets"]; hasAssets {
		t.Fatalf("budget view must not include assets: %+v", sc)
	}
	if sc["status"] != "OK" || sc["max_worker_calls"] == nil {
		t.Fatalf("budget view missing status/max: %+v", sc)
	}
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget == nil || budget["scope"] != "daemon_process" {
		t.Fatalf("budget view missing daemon_process scope: %+v", budget)
	}
	prov.mu.Lock()
	metaN, outN := len(prov.metaCalls), len(prov.outlCalls)
	prov.mu.Unlock()
	if metaN != 0 || outN != 0 {
		t.Fatalf("budget view performed provider IO meta=%d outline=%d", metaN, outN)
	}

	// Default full view still enumerates docs.
	full := wpListAssets(t, srv, ctx)
	if len(full["assets"].([]any)) != 3 {
		t.Fatalf("full view should list 3 docs: %+v", full)
	}
}

func TestWP6ListAssetsInvalidViewRejected(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	resp := wpCall(t, srv, withSession(context.Background()), "list_assets", map[string]any{"view": "bogus"})
	code, _, _ := wpErrorStruct(t, resp)
	if code != "INVALID_ARGUMENTS" {
		t.Fatalf("invalid view code=%s want INVALID_ARGUMENTS", code)
	}
}

func TestWP6ListAssetsFullDocEnrichmentBoundedAndOrdered(t *testing.T) {
	prov := newWP6CountingDocProvider()
	prov.slowDelay = 100 * time.Millisecond // slowDoc empty => every call delays
	ids := []string{"doc_a", "doc_b", "doc_c", "doc_d", "doc_e"}
	cfg := wp6DocConfig(t, ids)
	srv := NewServer(cfg, dockernel.New(cfg, prov, nil), nil, &stubSidecarWorker{})

	start := time.Now()
	sc := wpListAssets(t, srv, withSession(context.Background()))
	elapsed := time.Since(start)

	assets := sc["assets"].([]any)
	if len(assets) != 5 {
		t.Fatalf("assets=%d want 5", len(assets))
	}
	// Original sorted-handle order preserved.
	for i, id := range ids {
		a := assets[i].(map[string]any)
		if a["asset_ref"] != wp6Handle(id) {
			t.Fatalf("asset[%d]=%v want %s (order)", i, a["asset_ref"], wp6Handle(id))
		}
		label := strings.TrimPrefix(id, "doc_")
		if a["title"] != "标题-"+label {
			t.Fatalf("doc %s missing title after concurrent enrichment: %+v", id, a)
		}
	}
	peak := atomic.LoadInt32(&prov.peak)
	if peak < 2 {
		t.Fatalf("doc enrichment never overlapped (peak=%d); expected concurrency", peak)
	}
	if peak > 3 {
		t.Fatalf("doc provider concurrency peak=%d want <=3", peak)
	}
	// Serial would take ~1s (10 calls x 100ms); bounded concurrency ~400ms.
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("bounded concurrent enrichment took %v, expected overlap", elapsed)
	}
}

func TestWP6ListAssetsSlowDocFailsSoftWithoutBlockingOthers(t *testing.T) {
	prov := newWP6CountingDocProvider()
	prov.slowDoc = "doc_slow"
	prov.slowDelay = 5 * time.Second
	cfg := wp6DocConfig(t, []string{"doc_fast", "doc_slow"})
	srv := NewServer(cfg, dockernel.New(cfg, prov, nil), nil, &stubSidecarWorker{})
	srv.docListTimeout = 80 * time.Millisecond

	start := time.Now()
	sc := wpListAssets(t, srv, withSession(context.Background()))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("slow doc must fail-soft quickly, took %v", elapsed)
	}
	byRef := map[string]map[string]any{}
	for _, a := range sc["assets"].([]any) {
		m := a.(map[string]any)
		byRef[m["asset_ref"].(string)] = m
	}
	fast := byRef[wp6Handle("doc_fast")]
	if fast["title"] != "标题-fast" {
		t.Fatalf("fast doc must still enrich: %+v", fast)
	}
	slow := byRef[wp6Handle("doc_slow")]
	if _, ok := slow["title"]; ok {
		t.Fatalf("timed-out slow doc must omit title: %+v", slow)
	}
	if _, ok := slow["revision"]; ok {
		t.Fatalf("timed-out slow doc must omit revision: %+v", slow)
	}
	if slow["section_count"].(float64) != 0 {
		t.Fatalf("slow doc section_count=%v want 0", slow["section_count"])
	}
	raw, _ := json.Marshal(sc)
	if strings.Contains(string(raw), "provider boom") || strings.Contains(string(raw), "context deadline") {
		t.Fatalf("provider error text must not reach response: %s", raw)
	}
}

func TestWP6QueuedCancelCarriesStartedFalse(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.MaxWorkerCalls = 200
	release := make(chan struct{})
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
	sess.send(t,
		workerCall("q17", "queued"),
		map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": "q17"}},
	)
	resp := sess.read(t, 1)[0]
	if string(resp.ID) != `"q17"` || resp.code() != "REQUEST_CANCELLED" {
		t.Fatalf("queued cancel frame id=%s code=%s", resp.ID, resp.code())
	}
	sc := resp.Result.StructuredContent
	if sc["started"] != false || sc["budget_reserved"] != false {
		t.Fatalf("queued cancel must be started=false/budget_reserved=false: %+v", sc)
	}
	budget, _ := sc["worker_budget"].(map[string]any)
	if budget == nil || int(budget["used"].(float64)) != MaxSessionInflightCalls {
		t.Fatalf("queued cancel budget should reflect %d reserved blockers: %+v", MaxSessionInflightCalls, budget)
	}
	close(release)
	for range MaxSessionInflightCalls {
		sess.read(t, 1)
	}
}

func TestWP6CancelAuditStatsAndBreaker(t *testing.T) {
	cfg := newSidecarTestConfig()
	cfg.Sidecar.RedactionBreakerThreshold = 1
	logPath := filepath.Join(t.TempDir(), "security.jsonl")
	logger, err := auditlog.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	worker := &stubSidecarWorker{fn: func(SidecarWorkerRequest) (SidecarWorkerResult, error) {
		if calls.Add(1) == 1 {
			return SidecarWorkerResult{}, context.Canceled
		}
		return okPayload("after-cancel"), nil
	}}
	srv := NewServer(cfg, nil, nil, worker)
	srv.SetSecurityLogger(logger)
	ctx := withSession(context.Background())

	first := wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "cancel me",
	})
	if code, _, _ := wpErrorStruct(t, first); code != "REQUEST_CANCELLED" {
		t.Fatalf("first call code=%s want REQUEST_CANCELLED", code)
	}
	// A second call must still be accepted: cancellation is inconclusive and
	// must not open the redaction breaker.
	second := wpCall(t, srv, ctx, "l2_worker_run", map[string]any{
		"mode": "research", "asset_ref": "repo_main", "task_brief": "after",
	})
	if second.Result.(map[string]any)["isError"] == true {
		t.Fatalf("call after cancel must be accepted (breaker closed): %+v", second.Result)
	}
	if calls.Load() != 2 {
		t.Fatalf("worker calls=%d want 2", calls.Load())
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var runResults []map[string]any
	var decisions int
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		switch ev["event"] {
		case auditlog.EventWorkerRun:
			runResults = append(runResults, ev)
		case auditlog.EventSecurityDecision:
			decisions++
		}
	}
	if len(runResults) != 2 { // one cancelled + one OK
		t.Fatalf("worker_run events=%d want 2", len(runResults))
	}
	sawCancelled := false
	for _, ev := range runResults {
		if ev["result"] == auditlog.ResultCancelled {
			sawCancelled = true
			if ev["error_code"] != CodeRequestCancelled {
				t.Fatalf("cancel run error_code=%v want REQUEST_CANCELLED", ev["error_code"])
			}
		}
	}
	if !sawCancelled {
		t.Fatalf("missing cancelled worker_run event: %s", raw)
	}
	if decisions != 0 {
		t.Fatalf("cancellation must not emit a security_decision, got %d", decisions)
	}

	sum := auditlog.Summarize(bytes.NewReader(raw), time.Time{})
	if sum.CancelledRuns != 1 || sum.ByResult[auditlog.ResultError] != 0 {
		t.Fatalf("stats cancelled=%d error=%d", sum.CancelledRuns, sum.ByResult[auditlog.ResultError])
	}
	if sum.CircuitOpens != 0 {
		t.Fatalf("cancel must not count as circuit open: %d", sum.CircuitOpens)
	}
}

func TestWP6TerminalBudgetWithoutSessionFallsBackToSeq(t *testing.T) {
	srv := NewServer(newSidecarTestConfig(), nil, nil, &stubSidecarWorker{})
	b := srv.terminalBudget(context.Background(), 3)
	if b.Used != 3 || b.ReservationSeq != 3 || b.Remaining != 2 || b.Scope != "daemon_process" {
		t.Fatalf("no-session terminal budget wrong: %+v", b)
	}
}
