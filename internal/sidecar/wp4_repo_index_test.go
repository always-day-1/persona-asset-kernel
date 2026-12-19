package sidecar

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
	"github.com/always-day-1/persona-asset-kernel/internal/mcp"
	"github.com/always-day-1/persona-asset-kernel/internal/redaction"
	"github.com/always-day-1/persona-asset-kernel/internal/repokernel"
)

func wp4Git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=tester@example.com",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, string(out))
	}
}

func wp4InitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	wp4Git(t, dir, "init", "-q")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wp4Git(t, dir, "add", "-A")
	wp4Git(t, dir, "commit", "-q", "-m", "init")
	return dir
}

// TestRepoIndexSingleflightCoalesces verifies 32 concurrent same-key callers
// trigger exactly one build; cancelling the first waiter does not affect the
// others; a later call reuses the latest snapshot.
func TestRepoIndexSingleflightCoalesces(t *testing.T) {
	c := newRepoIndexCache()
	key := repoIndexKey{root: "/repo", treeOID: "tree", configHash: "cfg"}

	var builds atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	build := func() (*redaction.RepoIndex, error) {
		builds.Add(1)
		once.Do(func() { close(started) })
		<-release
		return &redaction.RepoIndex{}, nil
	}

	const n = 32
	var wg sync.WaitGroup
	statuses := make(chan string, n)
	errs := make(chan error, n)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			callCtx := context.Background()
			if i == 0 {
				callCtx = ctx
			}
			ri, status, err := c.getOrBuild(callCtx, key, build)
			if i == 0 && !errors.Is(err, context.Canceled) {
				errs <- errors.New("first waiter should observe cancellation")
				return
			}
			if i != 0 && err != nil {
				errs <- err
				return
			}
			if ri != nil {
				statuses <- status
			}
		}(i)
	}

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("build never started")
	}
	// Cancel the first waiter while the shared build is still blocked, then
	// release the build for all remaining waiters.
	time.Sleep(50 * time.Millisecond)
	cancel()
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(statuses)
	close(errs)

	for err := range errs {
		t.Error(err)
	}
	var built, coalesced, hit int
	for s := range statuses {
		switch s {
		case cacheStatusMiss:
			built++
		case cacheStatusCoalesced:
			coalesced++
		case cacheStatusHit:
			hit++
		}
	}
	if builds.Load() != 1 {
		t.Fatalf("build count=%d want 1", builds.Load())
	}
	// The cancelled first waiter sends no status; the other 31 all receive the
	// shared result, either as the leader (built) or coalesced waiters.
	if built+coalesced != n-1 || built > 1 {
		t.Fatalf("statuses built=%d coalesced=%d hit=%d, want %d successful shared results", built, coalesced, hit, n-1)
	}
	if hit != 0 {
		t.Fatalf("no hit expected mid-flight, got %d", hit)
	}

	// A subsequent call takes the latest snapshot without another build.
	ri, status, err := c.getOrBuild(context.Background(), key, build)
	if err != nil || ri == nil || status != cacheStatusHit {
		t.Fatalf("post-build reuse: ri=%v status=%s err=%v", ri != nil, status, err)
	}
	if builds.Load() != 1 {
		t.Fatalf("build count after hit=%d want 1", builds.Load())
	}

	// A different key builds independently.
	key2 := repoIndexKey{root: "/repo", treeOID: "tree2", configHash: "cfg"}
	_, _, err = c.getOrBuild(context.Background(), key2, func() (*redaction.RepoIndex, error) {
		builds.Add(1)
		return &redaction.RepoIndex{}, nil
	})
	if err != nil || builds.Load() != 2 {
		t.Fatalf("different key should build once: builds=%d err=%v", builds.Load(), err)
	}
}

// TestRepoIndexC32Singleflight holds the leader build open until all 31 other
// callers have joined, then cancels only the leader. It asserts exactly one
// build and 31 coalesced waiters (deterministic counterpart to the timing-
// dependent worker concurrency test).
func TestRepoIndexC32Singleflight(t *testing.T) {
	c := newRepoIndexCache()
	key := repoIndexKey{root: "/repo", treeOID: "tree", configHash: "cfg"}
	started := make(chan struct{})
	release := make(chan struct{})
	var builds atomic.Int32
	var once sync.Once
	build := func() (*redaction.RepoIndex, error) {
		builds.Add(1)
		once.Do(func() { close(started) })
		<-release
		return &redaction.RepoIndex{}, nil
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	leaderErr := make(chan error, 1)
	go func() {
		_, _, err := c.getOrBuild(leaderCtx, key, build)
		leaderErr <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("leader build did not start")
	}

	const waiters = 31
	type result struct {
		status string
		err    error
	}
	results := make(chan result, waiters)
	var wg sync.WaitGroup
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ri, status, err := c.getOrBuild(context.Background(), key, build)
			if err == nil && ri == nil {
				err = errors.New("nil index")
			}
			results <- result{status: status, err: err}
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for c.CoalescedCount() < waiters {
		if time.Now().After(deadline) {
			t.Fatalf("coalesced=%d want %d", c.CoalescedCount(), waiters)
		}
		time.Sleep(time.Millisecond)
	}
	cancelLeader()
	select {
	case err := <-leaderErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("leader error=%v want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled leader did not return")
	}
	close(release)
	wg.Wait()
	close(results)

	for res := range results {
		if res.err != nil {
			t.Fatal(res.err)
		}
		if res.status != cacheStatusCoalesced {
			t.Fatalf("status=%s want coalesced", res.status)
		}
	}
	if got := builds.Load(); got != 1 {
		t.Fatalf("build calls=%d want 1", got)
	}
	if got := c.BuildCount(); got != 1 {
		t.Fatalf("cache builds=%d want 1", got)
	}
	if got := c.CoalescedCount(); got != waiters {
		t.Fatalf("coalesced=%d want %d", got, waiters)
	}
}

// TestRepoIndexDifferentRootsConcurrent proves different repository keys do
// not share an in-flight call or corrupt each other's cache state under -race.
func TestRepoIndexDifferentRootsConcurrent(t *testing.T) {
	c := newRepoIndexCache()
	const roots = 2
	const callersPerRoot = 8
	var builds [roots]atomic.Int32
	started := make(chan int, roots)
	release := make(chan struct{})
	errs := make(chan error, roots*callersPerRoot)
	var wg sync.WaitGroup
	for r := 0; r < roots; r++ {
		key := repoIndexKey{root: fmt.Sprintf("/repo-%d", r), treeOID: "tree", configHash: "cfg"}
		for i := 0; i < callersPerRoot; i++ {
			wg.Add(1)
			go func(r int, key repoIndexKey) {
				defer wg.Done()
				_, _, err := c.getOrBuild(context.Background(), key, func() (*redaction.RepoIndex, error) {
					builds[r].Add(1)
					started <- r
					<-release
					return &redaction.RepoIndex{}, nil
				})
				errs <- err
			}(r, key)
		}
	}
	for i := 0; i < roots; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("not every root build started")
		}
	}
	// Both leaders are blocked. Wait until every remaining caller joined one
	// of the two in-flight calls; otherwise a late caller may legitimately see
	// the other root as the single latest snapshot and rebuild its own root.
	deadline := time.Now().Add(5 * time.Second)
	for c.CoalescedCount() < roots*(callersPerRoot-1) {
		if time.Now().After(deadline) {
			t.Fatalf("coalesced=%d want %d", c.CoalescedCount(), roots*(callersPerRoot-1))
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for r := 0; r < roots; r++ {
		if got := builds[r].Load(); got != 1 {
			t.Fatalf("root %d builds=%d want 1", r, got)
		}
	}
	if got := c.BuildCount(); got != roots {
		t.Fatalf("total builds=%d want %d", got, roots)
	}
}

// TestRepoIndexCacheStaleBuildNotCached verifies a stale build error is not
// published and the next call rebuilds.
func TestRepoIndexCacheStaleBuildNotCached(t *testing.T) {
	c := newRepoIndexCache()
	key := repoIndexKey{root: "/r", treeOID: "t", configHash: "h"}
	var attempts atomic.Int32
	_, _, err := c.getOrBuild(context.Background(), key, func() (*redaction.RepoIndex, error) {
		attempts.Add(1)
		return nil, errRepoIndexStale
	})
	if !errors.Is(err, errRepoIndexStale) {
		t.Fatalf("want stale error, got %v", err)
	}
	if c.Latest(key) != nil {
		t.Fatal("stale result must not become the latest snapshot")
	}
	_, _, err = c.getOrBuild(context.Background(), key, func() (*redaction.RepoIndex, error) {
		attempts.Add(1)
		return &redaction.RepoIndex{}, nil
	})
	if err != nil || attempts.Load() != 2 {
		t.Fatalf("failed/stale build should be retried: attempts=%d err=%v", attempts.Load(), err)
	}
}

func TestRepoIndexFreshnessCleanAndBypass(t *testing.T) {
	ctx := context.Background()
	clean := wp4InitRepo(t, map[string]string{
		"svc.go": "package svc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	disc := discoverRepoIndexCandidates(clean)
	f := evaluateIndexFreshness(ctx, disc)
	if !f.clean || f.treeOID == "" {
		t.Fatalf("clean repo should be cacheable: %+v", f)
	}

	// Modified tracked file.
	if err := os.WriteFile(filepath.Join(clean, "svc.go"), []byte("package svc\n\nfunc Add(a, b int) int { return a + b + 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	disc = discoverRepoIndexCandidates(clean)
	if f = evaluateIndexFreshness(ctx, disc); f.clean {
		t.Fatal("modified tracked tree must bypass cache")
	}

	// Untracked candidate.
	wp4Git(t, clean, "checkout", "-q", "--", "svc.go")
	if err := os.WriteFile(filepath.Join(clean, "new_secret.env"), []byte("X=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	disc = discoverRepoIndexCandidates(clean)
	if f = evaluateIndexFreshness(ctx, disc); f.clean {
		t.Fatal("untracked file must bypass cache")
	}

	// Ignored candidate that the indexer still reads: remove the untracked
	// probe, commit .gitignore so the only anomaly is the ignored candidate.
	if err := os.Remove(filepath.Join(clean, "new_secret.env")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clean, ".gitignore"), []byte(".ignored.env\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wp4Git(t, clean, "add", ".gitignore")
	wp4Git(t, clean, "commit", "-q", "-m", "ignore")
	if err := os.WriteFile(filepath.Join(clean, ".ignored.env"), []byte("IGNORED=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	disc = discoverRepoIndexCandidates(clean)
	f = evaluateIndexFreshness(ctx, disc)
	if f.clean || f.reason != "ignored_candidate" {
		t.Fatalf("git-ignored index candidate must bypass as ignored_candidate, got %+v", f)
	}

	// Non-git directory.
	plain := t.TempDir()
	disc = discoverRepoIndexCandidates(plain)
	if f = evaluateIndexFreshness(ctx, disc); f.clean || f.reason != "non_git" {
		t.Fatalf("non-git dir must bypass with non_git, got %+v", f)
	}
}

// TestRepoIndexWorkerConcurrentCoalesce drives buildRepoGate with 32
// goroutines over one clean git repo and asserts exactly one real build.
func TestRepoIndexWorkerConcurrentCoalesce(t *testing.T) {
	dir := wp4InitRepo(t, map[string]string{
		"svc.go": strings.Repeat("package svc\n\nfunc Compute(window, retry int) int { return window + retry }\n", 40),
	})
	cfg := config.Default()
	w := NewWorker(cfg, nil, nil, nil, nil)
	ctx := context.Background()
	req := mcp.SidecarWorkerRequest{Mode: "research", TargetPath: dir}

	const n = 32
	var wg sync.WaitGroup
	statuses := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			disc := discoverRepoIndexCandidates(dir)
			_, prep, _ := w.buildRepoGate(ctx, req, disc)
			status := prep.status
			statuses <- status
		}()
	}
	wg.Wait()
	close(statuses)
	for s := range statuses {
		if s != cacheStatusMiss && s != cacheStatusCoalesced && s != cacheStatusHit {
			t.Fatalf("unexpected cache status %q", s)
		}
	}
	if got := w.indexCache.BuildCount(); got != 1 {
		t.Fatalf("worker build count=%d want 1", got)
	}
}

// TestCodePublishInvalidatesStaleIndex exercises the REAL CopyHarvestPlan
// publish (uncommitted canary) plus the worker invalidation hook, then asserts
// the rebuilt gate catches the canary verbatim.
func TestCodePublishInvalidatesStaleIndex(t *testing.T) {
	canary := "canarypublish alpha beta gamma delta epsilon zeta eta theta iota kappa"
	dir := wp4InitRepo(t, map[string]string{
		"svc.go": "package svc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{filepath.Dir(dir)}
	repoK := repokernel.New(cfg, nil)
	w := NewWorker(cfg, nil, repoK, nil, nil)
	ctx := context.Background()
	req := mcp.SidecarWorkerRequest{Mode: "code", TargetPath: dir}

	// First clean build populates the single snapshot.
	disc1 := discoverRepoIndexCandidates(dir)
	g1, prep1, _ := w.buildRepoGate(ctx, req, disc1)
	status1 := prep1.status
	if status1 != cacheStatusMiss {
		t.Fatalf("first status=%s want miss", status1)
	}
	if w.indexCache.BuildCount() != 1 || w.indexCache.latest == nil {
		t.Fatalf("expected one cached snapshot, builds=%d", w.indexCache.BuildCount())
	}
	// The pre-publish gate must not contain the canary.
	if v := g1.InspectJSON(map[string]any{"summary": canary}); !v.Passed {
		t.Fatal("canary should be absent before publish")
	}

	// Produce a real isolated-copy delta containing the canary and publish it
	// into the target worktree WITHOUT a commit (the code_publish path).
	base, copyDir, cleanup, err := repoK.MaterializeIsolatedCopy(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	canaryFile := filepath.Join(copyDir, "canary_record.txt")
	if err := os.WriteFile(canaryFile, []byte(canary+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan, err := repoK.PlanCopyHarvest(ctx, base, copyDir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.PublishCopyPlan(ctx); err != nil {
		t.Fatalf("PublishCopyPlan: %v", err)
	}
	// This is exactly the hook runOnce invokes immediately after a successful
	// PublishCopyPlan.
	w.invalidateRepoIndex(dir)
	if w.indexCache.latest != nil {
		t.Fatal("publish must invalidate the cached snapshot")
	}

	// Second call must rebuild and catch the uncommitted canary.
	disc2 := discoverRepoIndexCandidates(dir)
	g2, prep2, _ := w.buildRepoGate(ctx, req, disc2)
	status2 := prep2.status
	if status2 != cacheStatusBypass {
		t.Fatalf("post-publish dirty tree should bypass cache, status=%s", status2)
	}
	v := g2.InspectJSON(map[string]any{"summary": "leaked: " + canary})
	if v.Passed {
		t.Fatal("published uncommitted canary must be indexed and blocked")
	}
	if !containsRule(v, "RAW_DATA_RECORD_MATCH") {
		t.Fatalf("want RAW_DATA_RECORD_MATCH, got %+v", v.Violations)
	}
}

func containsRule(v redaction.Verdict, id string) bool {
	for _, vi := range v.Violations {
		if vi.RuleID == id {
			return true
		}
	}
	return false
}
