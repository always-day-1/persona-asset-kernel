package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
	"github.com/always-day-1/persona-asset-kernel/internal/llm"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

// ctxCheckingDoc wraps memoryDocProvider and rejects calls whose ctx is already
// done. The plain memory provider ignores ctx, so without this wrapper the old
// expired-cleanup-ctx bug would not be observable. It also counts commit-phase
// calls.
type ctxCheckingDoc struct {
	*memoryDocProvider
	mu         sync.Mutex
	metaCalls  int
	patchCalls int
}

func (c *ctxCheckingDoc) Meta(ctx context.Context, docID string) (dockernel.DocMeta, error) {
	if err := ctx.Err(); err != nil {
		return dockernel.DocMeta{}, err
	}
	c.mu.Lock()
	c.metaCalls++
	c.mu.Unlock()
	return c.memoryDocProvider.Meta(ctx, docID)
}

func (c *ctxCheckingDoc) Patch(ctx context.Context, req dockernel.PatchRequest) (dockernel.PatchResult, error) {
	if err := ctx.Err(); err != nil {
		return dockernel.PatchResult{}, err
	}
	c.mu.Lock()
	c.patchCalls++
	c.mu.Unlock()
	return c.memoryDocProvider.Patch(ctx, req)
}

func (c *ctxCheckingDoc) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.metaCalls, c.patchCalls
}

// B3 #1: a model phase longer than the (short) cleanup budget must still commit,
// because the write window is created fresh at the commit entry from request.
func TestWP1DocCommitAfterModelLongerThanCleanupBudget(t *testing.T) {
	w, prov := docFixture(t, func(mcp.SidecarWorkerRequest, *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
		time.Sleep(120 * time.Millisecond) // model work outlives the 40ms entry budget
		return SessionOutput{
			Payload:    map[string]any{"status": "OK", "summary": "完成"},
			DocUpdates: map[string]string{"blk_001": goodDocBody},
		}, nil
	})
	t.Setenv(dockernel.DocJournalDirEnv, filepath.Join(t.TempDir(), "ops"))
	checking := &ctxCheckingDoc{memoryDocProvider: prov}
	w.docs = dockernel.New(w.cfg, checking, nil)
	w.cleanupBudget = 40 * time.Millisecond
	w.modelBudget = 5 * time.Second

	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatalf("commit after long model phase must succeed: %v", err)
	}
	if prov.revision != 2 {
		t.Fatalf("want revision 1->2, got %d", prov.revision)
	}
	gate := docGate(t, res.Payload)
	if gate["committed"] != true || gate["passed"] != true {
		t.Fatalf("doc gate not committed: %+v", gate)
	}
}

// B3 #2: when the shared model budget is exhausted but the executor returns
// harvested output with nil error, the commit still runs under a fresh write
// budget; the model budget is not reset and no second model attempt starts.
func TestWP1DocCommitAfterModelBudgetExhausted(t *testing.T) {
	t.Setenv(dockernel.DocJournalDirEnv, filepath.Join(t.TempDir(), "ops"))
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}
	cfg.Sidecar.ModeFallbackPools = map[string]string{"doc": fallbackPool}
	prov := &memoryDocProvider{
		docID: "sandbox-doc-1", title: "受控副本", revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
			{SectionID: "blk_002", Heading: "附注", Level: 1, Content: "旁注"},
			{SectionID: "audit_anchor", Heading: "归档保护区", Level: 1, Protected: true, Content: "审计锚点"},
		},
	}
	calls := 0
	w := NewWorker(cfg, dockernel.New(cfg, prov, nil), nil, nil, funcExecutor{
		fn: func(ctx context.Context, _ mcp.SidecarWorkerRequest, _ *dockernel.WorkspaceSnapshot) (SessionOutput, error) {
			calls++
			<-ctx.Done() // wait out the 40ms model budget
			return SessionOutput{
				Payload:    map[string]any{"status": "OK", "summary": "超时前已完成"},
				DocUpdates: map[string]string{"blk_001": goodDocBody},
			}, nil
		},
	})
	w.MinDocCards = 2
	w.AuditLog = nil
	w.cleanupBudget = 5 * time.Second
	w.modelBudget = 40 * time.Millisecond

	res, err := w.Run(context.Background(), docRequest(primaryPool))
	if err != nil {
		t.Fatalf("harvested output after model deadline must still commit: %v", err)
	}
	if prov.revision != 2 {
		t.Fatalf("want commit revision 2, got %d", prov.revision)
	}
	if calls != 1 {
		t.Fatalf("model budget must not be reset or replayed, executor calls=%d", calls)
	}
	if gate := docGate(t, res.Payload); gate["committed"] != true {
		t.Fatalf("expected committed gate: %+v", gate)
	}
}

// wp1BlockingLLM blocks Complete until ctx ends and reports it is an agent pool.
type wp1BlockingLLM struct {
	started chan struct{}
	once    sync.Once
}

func (l *wp1BlockingLLM) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.CompletionResponse, error) {
	l.once.Do(func() { close(l.started) })
	<-ctx.Done()
	return llm.CompletionResponse{}, ctx.Err()
}

func (l *wp1BlockingLLM) AgentPool(string) bool { return true }

// B3 #3: an external cancel during the real doc agent workspace path must skip
// the commit (no commit Meta/Patch after export), return REQUEST_CANCELLED, and
// remove the asset-kernel-docwork-* temp directory.
func TestWP1ExternalCancelSkipsCommitAndCleansDocWorkDir(t *testing.T) {
	tmpRoot := t.TempDir()
	t.Setenv("TMPDIR", tmpRoot)

	cfg := docAgentTestConfig(t)
	prov := &memoryDocProvider{
		docID: "sandbox-doc-1", title: "受控副本", revision: 1,
		sections: []dockernel.WorkspaceSection{
			{SectionID: "blk_001", Heading: "决策", Level: 1, Content: "待撰写"},
			{SectionID: "audit_anchor", Heading: "保护区", Level: 1, Protected: true, Content: "锚点"},
		},
	}
	checking := &ctxCheckingDoc{memoryDocProvider: prov}
	docsK := dockernel.New(cfg, checking, nil)
	repoK := repokernel.New(cfg, nil)
	blockLLM := &wp1BlockingLLM{started: make(chan struct{})}
	w := NewWorker(cfg, docsK, repoK, blockLLM, nil)
	w.MinDocCards = 2
	w.AuditLog = nil
	w.cleanupBudget = 5 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := w.Run(ctx, mcp.SidecarWorkerRequest{
			Mode: "doc", AssetRef: "target_doc", AssetType: "doc", DocID: "sandbox-doc-1",
			Pool: "agent_pool", TaskBrief: "重写",
		})
		done <- err
	}()
	select {
	case <-blockLLM.started:
	case <-time.After(2 * time.Second):
		t.Fatal("doc agent never started")
	}
	metaAtStart, patchAtStart := checking.counts()
	cancel()
	select {
	case err := <-done:
		if err == nil || err.Error() != dockernel.CodeRequestCancelled {
			t.Fatalf("want REQUEST_CANCELLED, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run did not return after cancel")
	}
	metaAfter, patchAfter := checking.counts()
	if metaAfter != metaAtStart || patchAfter != patchAtStart {
		t.Fatalf("cancel must not trigger commit calls: meta %d->%d patch %d->%d",
			metaAtStart, metaAfter, patchAtStart, patchAfter)
	}
	if prov.revision != 1 {
		t.Fatalf("revision must stay 1, got %d", prov.revision)
	}
	entries, err := os.ReadDir(tmpRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if name := e.Name(); len(name) >= len("asset-kernel-docwork-") && name[:len("asset-kernel-docwork-")] == "asset-kernel-docwork-" {
			t.Fatalf("docwork temp dir not cleaned: %s", name)
		}
	}
}

func docAgentTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Domains.ControlledDocs = []string{"sandbox-doc-1"}
	cfg.Domains.DocRefs = map[string]string{"target_doc": "sandbox-doc-1"}
	cfg.InnerLLM.DefaultPool = "agent_pool"
	cfg.InnerLLM.Pools = map[string]config.LLMPoolConfig{
		"agent_pool": {Mode: "worktree_agent", MaxTokens: 16384, AgentMaxTurns: 18},
	}
	return cfg
}
