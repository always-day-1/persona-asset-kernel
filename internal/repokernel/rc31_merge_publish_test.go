package repokernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

// TestRC31PlanPublishRevalidatesTargetAcrossGateWindow covers the worker
// path: the plan is taken before the outbound gate and published after it, so
// a retarget during that window must be caught by PublishCopyPlan.
func TestRC31PlanPublishRevalidatesTargetAcrossGateWindow(t *testing.T) {
	// Outside t.TempDir(): the repos' parent is a controlled path.
	tempRoot, err := os.MkdirTemp("", "rc31-l2-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempRoot) })
	t.Setenv(config.EnvL2TempRoot, tempRoot)
	repoA := initTempGitGoRepo(t, "")
	repoB := initTempGitGoRepo(t, "")
	roRepo := initTempGitGoRepo(t, "")
	baseDir := t.TempDir()
	activeLink := filepath.Join(baseDir, "active")
	if err := os.Symlink(repoA, activeLink); err != nil {
		t.Fatal(err)
	}
	cfg := repoTestConfig(repoA)
	cfg.Domains.ControlledPaths = []string{filepath.Dir(repoA), filepath.Dir(repoB), filepath.Dir(roRepo), baseDir}
	cfg.Domains.RepoRefs = map[string]string{"ro": roRepo, "repo_b": repoB, "active": activeLink}
	cfg.Domains.ReadOnlyRefs = []string{"ro"}
	k := New(cfg, nil)

	baseSnap, workCopy, cleanup, err := k.MaterializeIsolatedCopy(context.Background(), activeLink)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	realTemp, _ := filepath.EvalSymlinks(tempRoot)
	if filepath.Dir(workCopy) != realTemp || !strings.HasPrefix(filepath.Base(workCopy), CodeCopyPrefix) {
		t.Fatalf("isolated copy %q not created under L2 temp root %q with prefix %q", workCopy, realTemp, CodeCopyPrefix)
	}
	if _, err := os.Stat(workCopy + ".lock"); err != nil || !lockHeld(workCopy+".lock") {
		t.Fatalf("copy lock missing or not held: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workCopy, "calc", "calc.go"), []byte("package calc\n\nfunc Add(a, b int) int { return a + b + 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan, err := k.PlanCopyHarvestForTarget(context.Background(), baseSnap, workCopy, nil, nil, "active", activeLink)
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Result().ModifiedFiles; len(got) != 1 || got[0] != "calc/calc.go" {
		t.Fatalf("unexpected plan: %v", got)
	}
	retarget := func(dst string) {
		t.Helper()
		_ = os.Remove(activeLink)
		if err := os.Symlink(dst, activeLink); err != nil {
			t.Fatal(err)
		}
	}
	untouched := func() {
		t.Helper()
		for _, repo := range []string{repoA, repoB, roRepo} {
			data, err := os.ReadFile(filepath.Join(repo, "calc", "calc.go"))
			if err != nil || strings.Contains(string(data), "+ 1") {
				t.Fatalf("repo %s modified before a valid publish: %q %v", repo, string(data), err)
			}
		}
	}

	retarget(roRepo)
	if err := plan.PublishCopyPlan(context.Background()); err == nil || err.Error() != "MODE_DENIED" {
		t.Fatalf("expected MODE_DENIED after retarget to read-only repo, got %v", err)
	}
	untouched()

	retarget(repoB)
	if err := plan.PublishCopyPlan(context.Background()); !errors.Is(err, errBaseChanged) {
		t.Fatalf("expected WORKTREE_BASE_CHANGED after retarget to another repo, got %v", err)
	}
	untouched()

	retarget(repoA)
	if err := plan.PublishCopyPlan(context.Background()); err != nil {
		t.Fatalf("publish to the original target failed: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(repoA, "calc", "calc.go")); err != nil || !strings.Contains(string(data), "+ 1") {
		t.Fatalf("repoA not published: %q %v", string(data), err)
	}
}
