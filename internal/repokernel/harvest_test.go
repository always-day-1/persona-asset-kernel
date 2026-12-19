package repokernel

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/always-day-1/persona-asset-kernel/internal/config"
)

func initHarvestGitRepo(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	runGit("init", "-q")
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.mjs"), []byte("export const v = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{\"name\":\"demo\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "initial")
	head := runGit("rev-parse", "HEAD")
	return dir, head[:len(head)-1]
}

func TestHarvestWorktreeInPlaceStripsNodeModulesAndOutOfScopeFiles(t *testing.T) {
	dir, baseCommit := initHarvestGitRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{filepath.Dir(dir)}
	k := New(cfg, nil)

	// Simulate an L2 code worker that fixes scripts/shot.mjs, adds a regression test,
	// AND accidentally leaves behind node_modules/@scope/pkg, __pycache__, an out-of-scope
	// tracked edit (README.md), and an out-of-scope untracked scratch file.
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.mjs"), []byte("export const v = 2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scripts", "shot.test.mjs"), []byte("import assert from 'node:assert';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	depFile := filepath.Join(dir, "node_modules", "@scope", "editor-core", "dist", "index.js")
	if err := os.MkdirAll(filepath.Dir(depFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(depFile, []byte("module.exports = {};\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pyCache := filepath.Join(dir, "__pycache__", "tmp.pyc")
	if err := os.MkdirAll(filepath.Dir(pyCache), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pyCache, []byte("pyc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# unauthorized edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stray.log"), []byte("debug\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := k.HarvestWorktreeInPlace(
		context.Background(),
		dir,
		baseCommit,
		[]string{"scripts/", "package.json"},
		nil,
	)
	if err != nil {
		t.Fatalf("HarvestWorktreeInPlace failed: %v", err)
	}

	wantModified := []string{"scripts/shot.mjs", "scripts/shot.test.mjs"}
	if !slices.Equal(res.ModifiedFiles, wantModified) {
		t.Fatalf("expected modified=%v, got %v (reverted=%v stripped=%v)", wantModified, res.ModifiedFiles, res.RevertedPaths, res.StrippedByproducts)
	}
	if res.StrippedCount < 2 {
		t.Fatalf("expected node_modules and __pycache__ stripped, got %+v", res)
	}
	if res.RevertedCount < 2 {
		t.Fatalf("expected README.md and stray.log reverted, got %+v", res)
	}

	// Verify node_modules, __pycache__, stray.log are gone and README.md was restored.
	for _, removed := range []string{"node_modules", "__pycache__", "stray.log"} {
		if _, err := os.Lstat(filepath.Join(dir, removed)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, stat err=%v", removed, err)
		}
	}
	readme, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil || string(readme) != "# demo\n" {
		t.Fatalf("expected README.md restored to base commit, got %q err=%v", string(readme), err)
	}
}

func TestHarvestWorktreeFromCopyStripsNodeModulesEvenWithoutExplicitAllowedPaths(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{filepath.Dir(dir)}
	k := New(cfg, nil)

	snap, _, err := k.SnapshotWorktree(context.Background(), dir)
	if err != nil {
		t.Fatalf("SnapshotWorktree: %v", err)
	}
	copyDir := t.TempDir()
	if err := snap.materialize(copyDir); err != nil {
		t.Fatalf("materialize: %v", err)
	}

	// Edit scripts/shot.mjs AND drop node_modules in copyDir.
	if err := os.WriteFile(filepath.Join(copyDir, "scripts", "shot.mjs"), []byte("export const v = 99;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nm := filepath.Join(copyDir, "node_modules", "pkg", "index.js")
	if err := os.MkdirAll(filepath.Dir(nm), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nm, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	plan, err := k.PlanCopyHarvest(context.Background(), snap, copyDir, nil, nil)
	if err != nil {
		t.Fatalf("PlanCopyHarvest: %v", err)
	}
	if err := plan.PublishCopyPlan(context.Background()); err != nil {
		t.Fatalf("PublishCopyPlan: %v", err)
	}
	res := plan.Result()
	if !slices.Equal(res.ModifiedFiles, []string{"scripts/shot.mjs"}) {
		t.Fatalf("unexpected modified files: %+v", res)
	}
	if res.StrippedCount == 0 {
		t.Fatalf("expected stripped_count > 0 for node_modules, got %+v", res)
	}
	if _, err := os.Lstat(filepath.Join(dir, "node_modules")); !os.IsNotExist(err) {
		t.Fatalf("node_modules must never be published into target worktree")
	}
}

func TestValidateGitRepoAndZeroMutationIsolatedCopy(t *testing.T) {
	dir, _ := initHarvestGitRepo(t)
	parentDir := filepath.Dir(dir)
	cfg := config.Default()
	cfg.Domains.ControlledPaths = []string{parentDir}
	k := New(cfg, nil)

	// Non-git parent directory must be rejected deterministically.
	if _, err := k.ValidateGitRepo(context.Background(), parentDir); err == nil || !strings.Contains(err.Error(), "INVALID_GIT_WORKTREE") {
		t.Fatalf("expected INVALID_GIT_WORKTREE on parent dir, got %v", err)
	}
	if root, err := k.ValidateGitRepo(context.Background(), dir); err != nil || root == "" {
		t.Fatalf("expected valid git repo, got root=%q err=%v", root, err)
	}

	// PlanCopyHarvest without PublishCopyPlan filters scope and leaves source untouched.
	base, copyDir, cleanup, err := k.MaterializeIsolatedCopy(context.Background(), dir)
	if err != nil {
		t.Fatalf("MaterializeIsolatedCopy: %v", err)
	}
	defer cleanup()

	if err := os.WriteFile(filepath.Join(copyDir, "scripts", "shot.mjs"), []byte("export const v = 42;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copyDir, "README.md"), []byte("# out of scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nm := filepath.Join(copyDir, "node_modules", "dep", "index.js")
	if err := os.MkdirAll(filepath.Dir(nm), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nm, []byte("module.exports = 1"), 0o644); err != nil {
		t.Fatal(err)
	}

	plan, err := k.PlanCopyHarvest(context.Background(), base, copyDir, []string{"scripts/"}, nil)
	if err != nil {
		t.Fatalf("PlanCopyHarvest: %v", err)
	}
	res := plan.Result()
	if !slices.Equal(res.ModifiedFiles, []string{"scripts/shot.mjs"}) {
		t.Fatalf("expected only scripts/shot.mjs, got %+v", res)
	}
	if res.RevertedCount != 1 || res.StrippedCount == 0 {
		t.Fatalf("expected reverted=1 and stripped>0, got %+v", res)
	}
	// Target repo must remain 100% untouched when publish=false.
	orig, err := os.ReadFile(filepath.Join(dir, "scripts", "shot.mjs"))
	if err != nil || string(orig) != "export const v = 1;\n" {
		t.Fatalf("target repo was modified in publish=false mode: %q err=%v", string(orig), err)
	}
}
