package repokernel

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func wp04Git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=tester@example.com",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

// wp04PlanCopy materializes an isolated copy, applies edit(rel -> content) and
// returns the planned delta plus the cleanup func.
func wp04PlanCopy(t *testing.T, k *Kernel, dir string, edits map[string]string) (*CopyHarvestPlan, func()) {
	t.Helper()
	base, copyDir, cleanup, err := k.MaterializeIsolatedCopy(context.Background(), dir)
	if err != nil {
		t.Fatalf("MaterializeIsolatedCopy: %v", err)
	}
	for rel, content := range edits {
		full := filepath.Join(copyDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := k.PlanCopyHarvest(context.Background(), base, copyDir, nil, nil)
	if err != nil {
		cleanup()
		t.Fatalf("PlanCopyHarvest: %v", err)
	}
	return plan, cleanup
}

func TestWP04PathCASDisjointTasksBothPublish(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	ctx := context.Background()

	planA, cleanA := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer cleanA()
	planB, cleanB := wp04PlanCopy(t, k, dir, map[string]string{
		"go.mod": "module demo\n\ngo 1.23\n// disjoint edit\n",
	})
	defer cleanB()

	if err := planA.PublishCopyPlan(ctx); err != nil {
		t.Fatalf("publish A: %v", err)
	}
	// B's base snapshot predates A; a full-tree CAS would reject this.
	if err := planB.PublishCopyPlan(ctx); err != nil {
		t.Fatalf("disjoint publish B must succeed under path CAS, got %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "calc/calc.go")); !strings.Contains(string(got), "a + b") {
		t.Fatalf("A content missing: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "go.mod")); !strings.Contains(string(got), "disjoint edit") {
		t.Fatalf("B content missing: %q", got)
	}
}

func TestWP04PathCASDisjointConcurrentPublish(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	ctx := context.Background()

	planA, cleanA := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer cleanA()
	planB, cleanB := wp04PlanCopy(t, k, dir, map[string]string{
		"protected/policy.txt": "UPDATED_POLICY_V2\n",
	})
	defer cleanB()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, p := range []*CopyHarvestPlan{planA, planB} {
		wg.Add(1)
		go func(p *CopyHarvestPlan) {
			defer wg.Done()
			errs <- p.PublishCopyPlan(ctx)
		}(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent disjoint publish failed: %v", err)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "calc/calc.go")); !strings.Contains(string(got), "a + b") {
		t.Fatalf("A missing")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "protected/policy.txt")); string(got) != "UPDATED_POLICY_V2\n" {
		t.Fatalf("B missing: %q", got)
	}
}

func TestWP04PathCASSameFileConflictSecondRejectedFirstIntact(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	ctx := context.Background()

	planA, cleanA := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer cleanA()
	planB, cleanB := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a*b }\n",
	})
	defer cleanB()

	if err := planA.PublishCopyPlan(ctx); err != nil {
		t.Fatalf("publish A: %v", err)
	}
	err := planB.PublishCopyPlan(ctx)
	if !errors.Is(err, errBaseChanged) {
		t.Fatalf("expected REPO_BASE_CHANGED for same-file conflict, got %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "calc/calc.go"))
	if !strings.Contains(string(got), "a + b") || strings.Contains(string(got), "a*b") {
		t.Fatalf("first publisher content must remain intact, got %q", got)
	}
}

func TestWP04PathCASUnrelatedDirtyFileAllowed(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	ctx := context.Background()

	plan, clean := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer clean()

	// User's unrelated uncommitted dirty file exists before publish.
	if err := os.WriteFile(filepath.Join(dir, "protected/policy.txt"), []byte("user dirty work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := plan.PublishCopyPlan(ctx); err != nil {
		t.Fatalf("unrelated dirty file must not block path CAS: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "protected/policy.txt")); string(got) != "user dirty work\n" {
		t.Fatalf("unrelated dirty content must be preserved, got %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "calc/calc.go")); !strings.Contains(string(got), "a + b") {
		t.Fatalf("target edit not published: %q", got)
	}
}

func TestWP04PathCASHeadChangeRejected(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	ctx := context.Background()

	plan, clean := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer clean()

	// A concurrent commit moves HEAD on an unrelated file.
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\n\ngo 1.23\n// concurrent commit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wp04Git(t, dir, "add", "-A")
	wp04Git(t, dir, "commit", "-q", "-m", "concurrent")

	err := plan.PublishCopyPlan(ctx)
	if !errors.Is(err, errHeadChanged) {
		t.Fatalf("expected REPO_HEAD_CHANGED, got %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "calc/calc.go"))
	if strings.Contains(string(got), "a + b") {
		t.Fatalf("publish must not land after HEAD moved, got %q", got)
	}
}

func TestWP04PathCASBranchSwitchRejected(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)

	plan, clean := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer clean()

	// Switch to a new branch at the SAME commit: SHA is unchanged but ref moved.
	wp04Git(t, dir, "checkout", "-q", "-b", "wp04-other-branch")
	err := plan.PublishCopyPlan(context.Background())
	if !errors.Is(err, errBranchSwitched) {
		t.Fatalf("expected REPO_BRANCH_SWITCHED, got %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "calc/calc.go"))
	if strings.Contains(string(got), "a + b") {
		t.Fatalf("publish must not land after branch switch, got %q", got)
	}
}

func TestWP04PathCASParentSymlinkRejected(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)

	outside := t.TempDir()
	plan, clean := wp04PlanCopy(t, k, dir, map[string]string{
		"newpkg/deep/file.go": "package deep\n",
	})
	defer clean()

	// Turn the not-yet-created parent into a symlink to an outside directory.
	if err := os.Symlink(outside, filepath.Join(dir, "newpkg")); err != nil {
		t.Fatal(err)
	}
	err := plan.PublishCopyPlan(context.Background())
	if !errors.Is(err, errScope) {
		t.Fatalf("expected PATH_TRAVERSAL_DENIED for symlink parent, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(outside, "deep", "file.go")); !os.IsNotExist(err) {
		t.Fatalf("write escaped through symlink: %v", err)
	}
}

func TestWP04PathCASTargetSymlinkRejected(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)

	outside := t.TempDir()
	plan, clean := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer clean()

	// Swap the target for a symlink to an outside file.
	target := filepath.Join(dir, "calc", "calc.go")
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(outside, "calc.go")
	if err := os.WriteFile(outFile, []byte("outside original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outFile, target); err != nil {
		t.Fatal(err)
	}
	if err := plan.PublishCopyPlan(context.Background()); !errors.Is(err, errScope) {
		t.Fatalf("expected PATH_TRAVERSAL_DENIED for symlink target, got %v", err)
	}
	got, _ := os.ReadFile(outFile)
	if string(got) != "outside original\n" {
		t.Fatalf("symlink target was modified: %q", got)
	}
}

func TestWP04PathCASNlinkHardlinkRejected(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)

	plan, clean := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer clean()

	// Give the existing target a second hard link (Nlink == 2).
	target := filepath.Join(dir, "calc", "calc.go")
	if err := os.Link(target, target+".hardlink"); err != nil {
		t.Fatal(err)
	}
	err := plan.PublishCopyPlan(context.Background())
	if !errors.Is(err, errScope) {
		t.Fatalf("expected PATH_TRAVERSAL_DENIED for Nlink!=1, got %v", err)
	}
	got, _ := os.ReadFile(target)
	if strings.Contains(string(got), "a + b") {
		t.Fatalf("hardlinked target must not be replaced, got %q", got)
	}
}

func TestWP04RestoreFailureReturnsUncertain(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	snap, err := k.takeSnapshot(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	rel := "calc/calc.go"
	after := snap.edit()
	after.files[rel] = fileState{exists: true, mode: 0o644, data: []byte("package calc\n// published\n")}

	// Simulate a successful publish write, then sabotage rollback by turning
	// the target path into a directory.
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.WriteFile(full, after.files[rel].data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(full); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(full, 0o755); err != nil {
		t.Fatal(err)
	}
	err = restorePaths(snap, after, []string{rel}, nil)
	if !errors.Is(err, errUncertain) {
		t.Fatalf("expected REPO_STATE_UNCERTAIN when rollback cannot restore, got %v", err)
	}
}

func TestWP04HeadStatePinnedInSnapshot(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	snap, err := k.takeSnapshot(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if snap.headSHA == "" || !strings.HasPrefix(snap.headRef, "refs/heads/") {
		t.Fatalf("snapshot must record HEAD sha and ref, got sha=%q ref=%q", snap.headSHA, snap.headRef)
	}
}
